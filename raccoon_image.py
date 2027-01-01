# -*- coding: utf-8 -*-
"""生图 / 改图。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import base64
import json
import secrets
import time

from raccoon_base import (
    CREDIT_COOLDOWN, DEFAULTS, EP_IMAGES_EDIT, EP_IMAGES_GEN, HOURLY_LIMIT_DEFAULT,
    IMAGE_ALIASES, IMAGE_LIMITER_RETRIES, IMAGE_LIMITER_WAIT, IMAGE_MODEL_ID, MAX_IMAGE_EDGE,
    MAX_IMAGE_EDIT_COUNT, MAX_IMAGE_PIXELS, _SIZE_RE,
)
from raccoon_config import save_config
from raccoon_errors import (
    RaccoonAuthError, RaccoonBadRequest, RaccoonBusy, RaccoonError, RaccoonRejected,
    RaccoonRestricted, RaccoonServerError, RaccoonUnavailable, RaccoonUpstreamError,
)
from raccoon_http import (
    _classify_error, _error_code, _error_text, _limiter_signal, _raise_classified,
    _risk_control_code,
)
from raccoon_stream import _rate_retry_backoff, _safe_header_title


# ---------------------------------------------------------------------------
# 生图 / 改图
# ---------------------------------------------------------------------------

def is_image_model(name):
    val = str(name or "").strip().lower()
    if not val:
        return False
    if val == IMAGE_MODEL_ID:
        return True
    return val in IMAGE_ALIASES


def clamp_image_size(size):
    """将请求尺寸等比压入 3840 边长与 3840×2160 总像素上限内（不使用 math 模块）。"""
    text = str(size or "").strip()
    m = _SIZE_RE.match(text)
    if not m:
        return text, False
    w, h = int(m.group(1)), int(m.group(2))
    if w <= 0 or h <= 0:
        return text, False
    ow, oh = w, h
    longest = w if w >= h else h
    if longest > MAX_IMAGE_EDGE:
        w = w * MAX_IMAGE_EDGE // longest
        h = h * MAX_IMAGE_EDGE // longest
    if w * h > MAX_IMAGE_PIXELS:
        scale = (float(MAX_IMAGE_PIXELS) / float(w * h)) ** 0.5
        w = int(w * scale)
        h = int(h * scale)
    if w > 8:
        w = (w // 8) * 8
    if h > 8:
        h = (h // 8) * 8
    w = max(1, w)
    h = max(1, h)
    if w == ow and h == oh:
        return text, False
    return "%dx%d" % (w, h), True


def _sniff_image_type(raw):
    head = raw[:16] if isinstance(raw, (bytes, bytearray)) else bytes(raw[:16])
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpg"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp", "webp"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif", "gif"
    return "application/octet-stream", "png"


def _decode_image_input(item):
    if isinstance(item, (bytes, bytearray, memoryview)):
        raw = item
        mime, ext = _sniff_image_type(raw)
        return raw, mime, ext
    val = str(item or "").strip()
    if not val:
        raise RaccoonBadRequest("image 不能为空")
    if val.startswith("http://") or val.startswith("https://"):
        import raccoon_media
        val = raccoon_media.resolve_input_image(val)
    if val.startswith("data:"):
        header, _, b64 = val.partition(",")
        if not b64:
            raise RaccoonBadRequest("无效的 data URI 图片")
        val = b64
    padded = val.replace("-", "+").replace("_", "/")
    pad = (-len(padded)) % 4
    if pad:
        padded += "=" * pad
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        raise RaccoonBadRequest("无法解码 base64 图片输入")
    if not raw:
        raise RaccoonBadRequest("解码后的图片为空")
    mime, ext = _sniff_image_type(raw)
    return raw, mime, ext


def _build_edit_multipart(prompt, image_bytes_list, size="", quality="", n=None, response_format=""):
    boundary = "----wbRaccoonBoundary" + secrets.token_hex(12)
    parts = []

    def add_field(name, value):
        parts.append(("--" + boundary + "\r\n").encode("ascii"))
        parts.append(('Content-Disposition: form-data; name="%s"\r\n\r\n' % name).encode("utf-8"))
        parts.append(str(value).encode("utf-8") + b"\r\n")

    add_field("prompt", prompt)
    if size:
        add_field("size", size)
    if quality:
        add_field("quality", quality)
    if n is not None:
        add_field("n", str(int(n)))
    if response_format:
        add_field("response_format", response_format)
    for idx, (raw, mime, ext) in enumerate(image_bytes_list):
        parts.append(("--" + boundary + "\r\n").encode("ascii"))
        parts.append((
            'Content-Disposition: form-data; name="image"; filename="image_%d.%s"\r\n'
            'Content-Type: %s\r\n\r\n' % (idx, ext, mime)
        ).encode("utf-8"))
        parts.append(raw)
        parts.append(b"\r\n")
    parts.append(("--" + boundary + "--\r\n").encode("ascii"))
    return b"".join(parts), "multipart/form-data; boundary=" + boundary


def image_cost_points(config):
    """单张图预估消耗的积分；0 表示尚未校准，不做拦截。"""
    try:
        value = float((config or {}).get("image_cost_points") or 0)
    except (TypeError, ValueError):
        return 0.0
    return value if value > 0 else 0.0


def _image_cost_block(acct, config):
    """派发前预算预检：余额还不够一张图就当场拒，别浪费一次上游调用。"""
    cost = image_cost_points(config)
    if not cost:
        return None
    remain = acct.available_credits()
    if remain is None:
        return None
    if remain - cost < 0:
        return ("积分余额 %g 不足以生图（单张预计 %g 分），"
                "请先领取每日积分或充值后重试" % (remain, cost))
    return None


def _learn_image_cost(acct, before):
    """生图成功后用余额差值校准单张成本；用户已显式配置时不覆盖。"""
    import raccoon_client as _rc
    if before is None:
        return
    cfg = getattr(acct.pool, "config", DEFAULTS)
    if image_cost_points(cfg) > 0:
        return
    try:
        after = _rc.fetch_balance(acct, cfg, timeout=15.0)
    except (RaccoonError, OSError, ValueError):
        return
    spent = float(before) - float(after["remain"])
    if not 0 < spent <= 100000:
        return
    try:
        save_config(acct.pool.accounts_dir, {"image_cost_points": spent})
    except (ValueError, OSError):
        pass


def _post_image(config, path, raw_body, content_type, turn_title="", allowed_accounts=None):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"])
    exclude = set()
    last_error = None
    timeout = float(config.get("image_timeout_seconds", 300.0))
    rate_retries = 0
    for _ in range(max(3, len(pool.accounts) + 1)):
        acct = pool.pick(model=IMAGE_MODEL_ID, exclude=exclude, allowed_accounts=allowed_accounts)
        if acct is None:
            limited = pool.hourly_limited_accounts(exclude=exclude,
                                                    allowed_accounts=allowed_accounts)
            if limited:
                raise RaccoonBusy(
                    "小浣熊 %d 个账号已达每小时成功调用预算（hourly_limit=%d），请稍后重试"
                    % (len(limited), int(config.get("hourly_limit", HOURLY_LIMIT_DEFAULT) or 0)),
                    status=429)
            break
        if not pool.acquire(acct):
            continue
        try:
            _rc._ensure_token(acct, config)
            credit_before = acct.available_credits()
            blocked = _image_cost_block(acct, config)
            if blocked:
                raise RaccoonBadRequest(blocked)
            headers = _rc._auth_headers(acct, config)
            headers["Content-Type"] = content_type
            headers["Accept"] = "application/json"
            safe_title = _safe_header_title(turn_title)
            if safe_title:
                headers["X-RACCOON-Title"] = safe_title
            limiter_tries = 0
            timeout_tries = 0
            limiter_max = int(config.get("image_limiter_retries", IMAGE_LIMITER_RETRIES))
            limiter_wait = float(config.get("image_limiter_wait_seconds", IMAGE_LIMITER_WAIT))
            timeout_max = int(config.get("image_timeout_retries", 2))
            while True:
                try:
                    status, raw = _rc._http(
                        "POST", _rc.LLM_BASE + path, headers=headers, body=raw_body,
                        timeout=timeout, proxy=getattr(acct, "proxy", ""),
                    )
                except RaccoonUnavailable:
                    # 生图耗时长：超时/网络抖动原地重试，不换号（换号只会把每个号记一次错）
                    timeout_tries += 1
                    if timeout_tries > timeout_max:
                        raise
                    time.sleep(1.5)
                    continue
                text = raw.decode("utf-8", "replace")
                if status >= 400:
                    lower = text.lower()
                    if _limiter_signal(lower) and limiter_tries < limiter_max:
                        # 上游排队限流（200103）：等 1~2s 原地重试，实测 100% 成功
                        limiter_tries += 1
                        time.sleep(limiter_wait)
                        continue
                    kind = _classify_error(status, text)
                    _raise_classified(kind, status, _error_text(raw) or ("HTTP %d" % status),
                                      code=(_error_code(text)
                                            or _risk_control_code(text) or None))
                break
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise RaccoonServerError("小浣熊生图返回非 JSON 对象", status=502)
            pool.note_success(acct, model=IMAGE_MODEL_ID)
            pool.release(acct)
            _learn_image_cost(acct, credit_before)
            return parsed, acct
        except RaccoonBadRequest:
            pool.release(acct)
            raise
        except RaccoonRejected:
            pool.release(acct)
            raise
        except RaccoonAuthError as exc:
            pool.note_auth_failure(acct, str(exc))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except RaccoonBusy as exc:
            pool.note_rate_limit(acct, str(exc), model=IMAGE_MODEL_ID)
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
            rate_retries += 1
            if len(exclude) < len(pool.accounts):
                _rate_retry_backoff(rate_retries)
        except RaccoonUpstreamError as exc:
            is_rate = exc.code != "CREDIT_EXHAUSTED" and exc.status == 429
            if exc.code == "CREDIT_EXHAUSTED":
                pool.note_error(acct, str(exc), soft=True,
                                cooldown=float(config.get("credit_cooldown_seconds", CREDIT_COOLDOWN)))
            elif is_rate:
                pool.note_rate_limit(acct, str(exc), model=IMAGE_MODEL_ID)
            else:
                pool.note_error(acct, str(exc))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
            if is_rate:
                rate_retries += 1
                if len(exclude) < len(pool.accounts):
                    _rate_retry_backoff(rate_retries)
        except RaccoonRestricted as exc:
            if not acct.restricted():
                pool.note_restriction(acct, str(exc), code=getattr(exc, "code", ""))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except RaccoonError as exc:
            pool.note_error(acct, str(exc))
            pool.release(acct)
            exclude.add(acct.uid)
            last_error = exc
        except Exception as exc:
            pool.release(acct)
            last_error = RaccoonServerError("小浣熊生图失败：%s" % exc, status=502)
            break
    if last_error is not None:
        raise last_error
    raise RaccoonUnavailable("没有可用的小浣熊账号执行生图请求")


def generate_image(config, payload, allowed_accounts=None):
    import raccoon_client as _rc
    if not config.get("images_enabled", True):
        raise RaccoonBadRequest("小浣熊生图功能已在设置中关闭")
    if not isinstance(payload, dict):
        raise RaccoonBadRequest("请求体必须是 JSON 对象")
    if payload.get("image") is not None:
        raise RaccoonBadRequest("/v1/images/generations 不接受 image 参数，请改用 /v1/images/edits")
    prompt = str(payload.get("prompt") or "").strip()
    if not prompt:
        raise RaccoonBadRequest("prompt 必填且不能为空")
    out_body = {"prompt": prompt}
    if payload.get("size"):
        clamped, _ = clamp_image_size(payload.get("size"))
        if clamped:
            out_body["size"] = clamped
    if payload.get("quality"):
        out_body["quality"] = str(payload.get("quality"))
    if payload.get("n") is not None:
        out_body["n"] = int(payload.get("n"))
    if payload.get("response_format"):
        out_body["response_format"] = str(payload.get("response_format"))
    turn_title = str(payload.get("title") or "").strip()
    raw_body = json.dumps(out_body, ensure_ascii=False).encode("utf-8")
    return _rc._post_image(config, EP_IMAGES_GEN, raw_body, "application/json",
                       turn_title=turn_title, allowed_accounts=allowed_accounts)


def edit_image(config, payload, allowed_accounts=None):
    import raccoon_client as _rc
    if not config.get("images_enabled", True):
        raise RaccoonBadRequest("小浣熊改图功能已在设置中关闭")
    if not isinstance(payload, dict):
        raise RaccoonBadRequest("请求体必须是 JSON 对象")
    prompt = str(payload.get("prompt") or "").strip()
    if not prompt:
        raise RaccoonBadRequest("prompt 必填且不能为空")
    raw_imgs = payload.get("image")
    items = list(raw_imgs) if isinstance(raw_imgs, list) else ([raw_imgs] if raw_imgs is not None else [])
    if not items:
        raise RaccoonBadRequest("改图必须至少提供一张 image")
    if len(items) > MAX_IMAGE_EDIT_COUNT:
        raise RaccoonBadRequest("单次改图最多 %d 张参考图" % MAX_IMAGE_EDIT_COUNT)
    import raccoon_media
    decoded = []
    total_input_bytes = 0
    for item in items:
        entry = _decode_image_input(item)
        total_input_bytes += len(entry[0])
        raccoon_media.assert_total_input_image_bytes(total_input_bytes)
        decoded.append(entry)
    size_str = ""
    if payload.get("size"):
        size_str, _ = clamp_image_size(payload.get("size"))
    raw_body, content_type = _build_edit_multipart(
        prompt, decoded,
        size=size_str,
        quality=str(payload.get("quality") or ""),
        n=payload.get("n"),
        response_format=str(payload.get("response_format") or ""),
    )
    turn_title = str(payload.get("title") or "").strip()
    return _rc._post_image(config, EP_IMAGES_EDIT, raw_body, content_type,
                       turn_title=turn_title, allowed_accounts=allowed_accounts)
