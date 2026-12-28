# -*- coding: utf-8 -*-
"""单飞续期、IAM 确认、用户资料与可信设备绑定。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import hashlib
import json
import threading
import time
import uuid

from raccoon_base import (
    CLIENT_CHANNEL, CLIENT_NAME, DEFAULTS, EP_DEVICE_BIND, EP_IAM_CONFIRM, EP_REFRESH,
    EP_USER_INFO, REFRESH_SKEW, SESSION_CAP_WINDOW, _beijing_iso, _client_headers,
    _jwt_expiry_ms, _mask_phone, _norm_version, _parse_ts_millis, _strip_bearer,
)
from raccoon_config import _pick_first_text
from raccoon_errors import (
    RaccoonAuthError, RaccoonBadRequest, RaccoonError, RaccoonNotFound, RaccoonRestricted,
    RaccoonServerError, RaccoonUpstreamError,
)
from raccoon_http import (
    _classify_error, _error_text, _model_service_denied_signal, _raise_classified,
    _restricted_signal, _risk_control_code, _service_error_signal, _session_dead_signal,
)
from raccoon_pool import RaccoonAccount


# ---------------------------------------------------------------------------
# 单飞续期与 IAM 会话确认
# ---------------------------------------------------------------------------

#: 已确认过的 token 去重（防同一 token 并发/连续 200901 重复打 /iam/confirm）。
_IAM_CONFIRM_LOCK = threading.Lock()
_IAM_CONFIRM_DONE = {}
_IAM_CONFIRM_FLIGHTS = {}
_IAM_CONFIRM_TTL = 300.0


def _iam_token_key(tok):
    return hashlib.sha256(str(tok or "").encode("utf-8")).hexdigest()[:16]


def confirm_iam(token, config=None, proxy=""):
    import raccoon_client as _rc
    tok = _strip_bearer(token)
    if not tok:
        raise RaccoonBadRequest("token 为空")
    key = _iam_token_key(tok)
    timeout = float((config or {}).get("timeout_seconds", 30.0))
    leader = False
    flight = None
    with _IAM_CONFIRM_LOCK:
        done_at = _IAM_CONFIRM_DONE.get(key)
        if done_at is not None and (time.time() - done_at) < _IAM_CONFIRM_TTL:
            return True
        flight = _IAM_CONFIRM_FLIGHTS.get(key)
        if flight is None:
            flight = threading.Event()
            _IAM_CONFIRM_FLIGHTS[key] = flight
            leader = True
    if not leader:
        flight.wait(timeout=timeout + 1.0)
        with _IAM_CONFIRM_LOCK:
            done_at = _IAM_CONFIRM_DONE.get(key)
            if done_at is not None and (time.time() - done_at) < _IAM_CONFIRM_TTL:
                return True
        # leader 失败：自己再试一次普通请求。
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Authorization": "Bearer " + tok,
    }
    try:
        _rc._json_http("POST", _rc.AUTH_BASE + EP_IAM_CONFIRM, headers=headers,
                       body_obj={}, timeout=timeout, proxy=proxy, unwrap=True)
        with _IAM_CONFIRM_LOCK:
            _IAM_CONFIRM_DONE[key] = time.time()
            if len(_IAM_CONFIRM_DONE) > 256:
                _IAM_CONFIRM_DONE.clear()
        return True
    finally:
        if leader:
            with _IAM_CONFIRM_LOCK:
                _IAM_CONFIRM_FLIGHTS.pop(key, None)
            flight.set()


def _refresh_once(acct, cfg, timeout=None):
    import raccoon_client as _rc
    rt = acct.refresh_token_value()
    if not rt:
        raise RaccoonAuthError("该账号没有 refresh_token，无法续期，请重新登录", status=401)
    if timeout is None:
        timeout = float(cfg.get("timeout_seconds", 30.0))
    else:
        timeout = float(timeout)
    proxy = getattr(acct, "proxy", "")
    headers = _client_headers(cfg)
    headers["Accept"] = "application/json"
    headers["Content-Type"] = "application/json"
    # 官方 1.3.3 起 refresh 还要把被替换的 access token 放进 Authorization
    # （Johorion 0.2.26 / soapwong 0.1.5 转述官方 accountRequests.request('refresh', ..., token(accessToken))）：
    # 只发 body 的旧写法会被回 authorization verify failed，登录态被误判过期。
    current_access = acct.access_token()
    if current_access:
        headers["Authorization"] = "Bearer " + current_access
    status, raw = _rc._http(
        "POST", _rc.AUTH_BASE + EP_REFRESH, headers=headers,
        body=json.dumps({"refresh_token": rt}).encode("utf-8"),
        timeout=timeout, proxy=proxy,
    )
    text = raw.decode("utf-8", "replace")
    if _service_error_signal(text):
        raise RaccoonServerError(
            "小浣熊续期服务暂时不可用：%s" % _error_text(raw), status=502, retryable=True)
    if _model_service_denied_signal(text):
        # 200114：账号级模型服务被拒，不是登录过期（不按 401 处理）
        raise RaccoonRestricted(
            _error_text(raw) or "当前请求无权访问模型服务 [200114]",
            status=403, code="200114")
    if "200113" in text:
        raise RaccoonUpstreamError(
            "小浣熊续期短时限流：%s" % _error_text(raw), status=429, code="RATE_LIMIT")
    if status in (401, 403):
        raise RaccoonAuthError(
            "小浣熊续期被拒（IAM 会话已到期或 refresh_token 失效）：%s" % _error_text(raw),
            status=401,
        )
    if status >= 400:
        kind = _classify_error(status, text)
        _raise_classified(kind, status, _error_text(raw) or ("HTTP %d" % status))
    try:
        envelope = json.loads(text)
    except Exception:
        raise RaccoonServerError("小浣熊续期返回非 JSON：%s" % text[:160], status=502)
    if not isinstance(envelope, dict):
        raise RaccoonServerError("小浣熊续期返回无效对象", status=502)
    code = envelope.get("code")
    if code not in (None, "", 0, "0"):
        code_str = str(code).strip()
        msg = str(envelope.get("message") or envelope.get("msg") or ("续期失败 code=%s" % code))
        if code_str in ("200001", "200003", "200009") or _session_dead_signal(msg.lower()):
            raise RaccoonAuthError(msg, status=401, code=code_str)
        if code_str == "200113":
            raise RaccoonUpstreamError(msg, status=429, code="RATE_LIMIT")
        if code_str in ("200108", "200109") or _restricted_signal(msg.lower()):
            raise RaccoonRestricted(
                msg, status=429,
                code=code_str or _risk_control_code(msg) or "RESTRICTED")
        if _service_error_signal(text):
            raise RaccoonServerError(msg, status=502, retryable=True, code=code_str)
        # 未知业务码不再一律判成登录过期（nircikt 0.4.22：只有精确失效码才标 expired）
        raise RaccoonUpstreamError(msg, status=502, code=code_str)
    data = envelope.get("data") if isinstance(envelope.get("data"), dict) else envelope
    access = _strip_bearer(_pick_first_text(data, ("access_token", "accessToken", "token")))
    if not access:
        raise RaccoonServerError("小浣熊续期响应缺少 access_token，旧凭证未覆盖", status=502)
    new_rt = _strip_bearer(_pick_first_text(data, ("refresh_token", "refreshToken")))
    uid = _pick_first_text(data, ("user_id", "uid", "userId"))
    if uid and acct.uid and not acct.uid.startswith("pu-") and uid != acct.uid and not uid.startswith("pu-"):
        raise RaccoonServerError("小浣熊续期返回了不同账号 (%s != %s)" % (uid, acct.uid), status=502)
    exp_ms = 0
    for key in ("expires_at", "expiresAt", "expire_time", "expireTime"):
        exp_ms = _parse_ts_millis(data.get(key))
        if exp_ms > 0:
            break
    if not exp_ms:
        exp_ms = _jwt_expiry_ms(access)
    return access, new_rt, exp_ms, uid


def _ensure_token(acct, cfg=None, force=False, failed_token=None, timeout=None):
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    if acct.restricted():
        raise RaccoonRestricted("账号风控冷却中，已暂停所有上游请求",
                                status=429, code="RESTRICTED")
    if acct.session_capped():
        raise RaccoonAuthError("小浣熊会话已达 30 天上限，请重新登录", status=401)
    if acct.desktop_imported() and not cfg.get("refresh_desktop_imports", False):
        # refresh 是单次语义：与官方客户端共用一份 refresh_token 会互相顶掉，桌面端直接掉登录
        if force or acct.expired():
            raise RaccoonAuthError(
                "桌面端导入的账号默认不自动续期（避免把官方客户端顶掉登录）；"
                "请重新导入，或在设置里打开 refresh_desktop_imports",
                status=401,
            )
        return False
    if failed_token and acct.access_token() != failed_token:
        return False
    if not acct.can_refresh():
        if force or acct.expired():
            raise RaccoonAuthError(
                "该账号为客户端 IAM 凭据或缺少 refresh_token，已过期，请重新导入/登录",
                status=401,
            )
        return False
    skew = float(cfg.get("refresh_skew_seconds", REFRESH_SKEW))
    if not force and not acct.needs_refresh(skew):
        return False
    rt = acct.refresh_token_value()
    flight_key = "%s|%s" % (acct.uid, rt)
    leader = False
    with _REFRESH_FLIGHTS_LOCK:
        flight = _REFRESH_FLIGHTS.get(flight_key)
        if flight is None:
            flight = {"event": threading.Event(), "result": None, "error": None}
            _REFRESH_FLIGHTS[flight_key] = flight
            leader = True
    if not leader:
        # 跟随者最多等 45s；调用方显式给了 timeout 就以它为准
        flight["event"].wait(timeout=45.0 if timeout is None else min(45.0, float(timeout)))
        if flight["error"] is not None:
            raise flight["error"]
        return True
    try:
        access, new_rt, exp_ms, uid = _refresh_once(acct, cfg, timeout=timeout)
        now_ms = int(time.time() * 1000)
        if exp_ms and (exp_ms - now_ms) < int(SESSION_CAP_WINDOW * 1000):
            acct.update_tokens(access, new_rt, exp_ms)
            acct.mark_session_capped()
            acct.pool.save_state()
            raise RaccoonAuthError(
                "小浣熊会话已到上限（IAM 会话约 30 天，续期不会延长），请重新登录",
                status=401,
            )
        acct.update_tokens(access, new_rt, exp_ms)
        acct.pool.save_state()
        flight["result"] = True
        return True
    except Exception as exc:
        flight["error"] = exc
        raise
    finally:
        flight["event"].set()
        with _REFRESH_FLIGHTS_LOCK:
            _REFRESH_FLIGHTS.pop(flight_key, None)


# ---------------------------------------------------------------------------
# 用户资料与可信设备绑定
# ---------------------------------------------------------------------------

def _is_iam_confirm_required(exc):
    text = str(exc or "").lower()
    code = str(getattr(exc, "code", "") or "")
    return (
        code == "200901"
        or "200901" in text
        or "iam_confirm" in text
        or "iam confirm" in text
    )


def get_user_info(token_or_acct, cfg=None):
    """查询 `/user_info`；若 IAM 票未确认（200901），自动 `/iam/confirm` 后重试一次。"""
    import raccoon_client as _rc
    cfg = cfg or DEFAULTS
    is_acct = isinstance(token_or_acct, RaccoonAccount)
    token = token_or_acct.access_token() if is_acct else _strip_bearer(token_or_acct)
    proxy = getattr(token_or_acct, "proxy", "") if is_acct else ""
    timeout = float(cfg.get("timeout_seconds", 30.0))
    headers = _client_headers(cfg)
    headers["Accept"] = "application/json"
    headers["Authorization"] = "Bearer " + token

    def _call():
        import raccoon_client as _rc
        return _rc._json_http("GET", _rc.AUTH_BASE + EP_USER_INFO, headers=headers,
                          timeout=timeout, proxy=proxy, unwrap=True)

    try:
        data = _call()
    except RaccoonError as exc:
        if _is_iam_confirm_required(exc):
            confirm_iam(token, cfg, proxy=proxy)
            data = _call()
        else:
            raise
    uid = _pick_first_text(data, ("id", "user_id", "uid"))
    nickname = _pick_first_text(data, ("name", "nickname", "office_org_name"))
    org = _pick_first_text(data, ("office_org_name", "org_code"))
    td = data.get("trusted_device") if isinstance(data.get("trusted_device"), dict) else {}
    device_state = str(td.get("device_bind_state") or "").strip()
    device_bound = td.get("bound")
    if isinstance(device_bound, bool) and not device_state:
        device_state = "bound" if device_bound else "unbound"
    phone = _mask_phone(_pick_first_text(data, ("phone", "mobile", "phone_number")))
    profile = {
        "uid": uid,
        "nickname": nickname,
        "org": org,
        "phone": phone,
        "created_at": _pick_first_text(data, ("created_at", "register_time", "createdAt")),
        "device_bound": bool(device_bound) if isinstance(device_bound, bool) else (device_state == "bound"),
        "device_state": device_state,
        "device_reason": str(td.get("reason") or "").strip(),
        "raw": data,
    }
    if is_acct and phone:
        with token_or_acct._lock:
            token_or_acct.auth["phone"] = phone
    return uid, nickname, org, profile


def _device_name_of(uid):
    digest = hashlib.sha256(("device-name|" + str(uid or "")).encode("utf-8")).digest()
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789"
    suffix = "".join(alphabet[digest[i] % len(alphabet)] for i in range(7))
    return "DESKTOP-" + suffix


def _already_bound_error(body_text):
    if "100002" not in str(body_text or ""):
        return False
    lower = str(body_text).lower()
    return any(sig in lower for sig in ("already", "exist", "bound", "mismatch", "已绑定"))


def _bind_device(acct, cfg=None):
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    token = acct.access_token()
    if not token:
        raise RaccoonBadRequest("账号缺少 access_token")
    with acct._lock:
        dev_id = str(acct.auth.get("client_device_id") or "").strip()
        if not dev_id:
            dev_id = str(uuid.uuid4())
            acct.auth["client_device_id"] = dev_id
    ver = _norm_version(cfg.get("client_version"))
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "x-client-name": CLIENT_NAME,
        "x-client-channel": CLIENT_CHANNEL,
        "X-Client-Platform": "desktop-windows",
        "X-Client-Device-ID": dev_id,
        "X-Client-Version": ver,
        "X-Request-Id": str(uuid.uuid4()),
    }
    payload = {
        "client_device_id_source": "unknown",
        "client_device_id": dev_id,
        "client_platform": "desktop-windows",
        "client_version": ver,
        "device_name": _device_name_of(acct.uid),
        "os": "windows",
        "os_version": "10.0.19045",
        "application": "desktop",
        "push_permission": "unknown",
    }
    status, raw = _rc._http(
        "POST", _rc.AUTH_BASE + EP_DEVICE_BIND, headers=headers,
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        timeout=float(cfg.get("timeout_seconds", 30.0)),
        proxy=getattr(acct, "proxy", ""),
    )
    text = raw.decode("utf-8", "replace")
    now_iso = _beijing_iso()
    if status >= 400:
        if _already_bound_error(text):
            with acct._lock:
                acct.auth["device_bound"] = "bound"
                acct.auth["device_checked_at"] = now_iso
                acct.auth.setdefault("device_bound_at", now_iso)
                acct.auth = _rc.save_auth(acct.pool.accounts_dir, acct.auth)
            return ""
        _raise_classified(_classify_error(status, text), status,
                          "绑定可信设备失败：%s" % _error_text(raw))
    try:
        env = json.loads(text)
    except Exception:
        raise RaccoonServerError("绑定设备返回无法解析：%s" % text[:160], status=502)
    data = env.get("data") if isinstance(env.get("data"), dict) else env
    bound_id = str(data.get("device_id") or "").strip()
    with acct._lock:
        acct.auth["client_device_id"] = dev_id
        acct.auth["device_bound"] = "bound"
        acct.auth["device_bound_at"] = now_iso
        acct.auth["device_checked_at"] = now_iso
        acct.auth = _rc.save_auth(acct.pool.accounts_dir, acct.auth)
    return bound_id


def bind_device(cfg, uid):
    import raccoon_client as _rc
    pool = _rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
    acct = pool.get(uid)
    if acct is None:
        raise RaccoonNotFound("account not found")
    _rc._ensure_token(acct, cfg)
    bound_id = _bind_device(acct, cfg)
    _rc.invalidate_overview()
    return {
        "ok": True,
        "uid": acct.uid,
        "device_id": bound_id,
        "device_bound": "bound",
        "message": "可信设备绑定成功" if bound_id else "该会话已绑定可信设备",
    }


# ---- 自「原分节」分节迁入 ----
_REFRESH_FLIGHTS = {}


# ---- 自「原分节」分节迁入 ----
_REFRESH_FLIGHTS_LOCK = threading.Lock()
