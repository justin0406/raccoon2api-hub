# -*- coding: utf-8 -*-
"""HTTP transport 与上游错误精准分类。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的模块级名字在运行时经门面代理（``raccoon_base._facade``）读取，
保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import json
import re
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
import raccoon_socks5

from raccoon_base import _facade as _api


# ---------------------------------------------------------------------------
# HTTP 底层与错误精准分类
# ---------------------------------------------------------------------------

_OPENER_CACHE = {}
_OPENER_LOCK = threading.Lock()
_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _opener(proxy=""):
    proxy = str(proxy or "").strip()
    if not proxy:
        return _api._DIRECT_OPENER
    with _api._OPENER_LOCK:
        opener = _api._OPENER_CACHE.get(proxy)
        if opener is None:
            # 代理槽统一走 raccoon_socks5：http(s) 保持 ProxyHandler，socks5(h)
            # 走纯标准库隧道（RFC 1928/1929），不再被 urllib 当成 HTTP 代理。
            opener = raccoon_socks5.build_opener(proxy)
            _api._OPENER_CACHE[proxy] = opener
        return opener


def _quota_signal(lower):
    # 14018 / 1000007 是实测的余额不足业务码；1000007 来自 rsfree 12-15 线上
    # （HTTP 400 + code 1000007「积分余额不足」）。只认业务码，消息被转译/省略时也不漏判。
    if ("14018" in lower or "1000007" in lower
            or "credits exhausted" in lower or "point_exhausted" in lower):
        return True
    if "insufficient" in lower:
        for word in ("point", "credit", "balance", "quota", "余额", "积分", "额度"):
            if word in lower:
                return True
    for a, b in (("积分", "不足"), ("积分", "耗尽"), ("额度", "不足"), ("额度", "耗尽"),
                 ("余额", "不足"), ("余额", "耗尽"), ("quota", "exceeded"), ("quota", "exhausted")):
        if a in lower and b in lower:
            return True
    return False


def _limiter_signal(lower):
    # 200113 = 短时限流（「短时间内使用量较高 [200113]」，nircikt 0.4.22 实测）：
    # 走普通 429 退避，不能归账号级风控（200109）也不能当请求参数错（400）。
    return ("limiter_request_error" in lower
            or "request exceed max time" in lower
            or "200103" in lower
            or "200113" in lower)


_SERVICE_ERROR_RE = re.compile(r"(?<!\d)20090[1-5](?!\d)")


def _service_error_signal(text):
    """上游业务码 200901–200905 是服务错误，不能判成登录过期或账号风控。

    官方客户端 1.3.3 的 accountState 判定（Johorion / 5115qwq 转述，2026-12-18）：
    未授权 = 200001 / 200003 / 200009；服务错误 = 200901…200905；账号限制 = 200109。
    """
    return bool(_api._SERVICE_ERROR_RE.search(str(text or "")))


def _risk_control_code(text):
    """提取账号级风控业务码；措辞命中按 200109（niyou #171 的官方文案）。"""
    raw = str(text or "")
    if "200108" in raw:
        return "200108"
    if "200109" in raw:
        return "200109"
    for phrase in ("存在异常调用", "检测到异常调用", "非官方客户端"):
        if phrase in raw:
            return "200109"
    return ""


def _model_service_denied_signal(text):
    """200114「当前请求无权访问模型服务」：账号级模型服务被拒（不是登录过期）。

    2026-12-23 起出现（magpie-community 0.1.44/0.1.45 #2917、Johorion 0.2.30、
    wdvipa）：模型列表与全部对话都可能 403/200114，官方桌面端同样被拒。
    """
    raw = str(text or "")
    return "200114" in raw or "无权访问模型服务" in raw


def _restricted_signal(lower):
    """账号级风控（200108/200109）：必须先于通用 429 判定，否则会被当普通限流反复重试。"""
    for sig in ("200108", "200109", "非官方客户端", "临时限制使用",
                "account restricted", "device restricted", "risk control"):
        if sig in lower:
            return True
    return False


def _session_dead_signal(lower):
    # 200001 / 200003 / 200009 同属未授权（官方 1.3.3 accountState；
    # Johorion 0.2.26、soapwong 0.1.5、5115qwq 0.1.5、nircikt 0.4.22 实测）。
    for sig in ("unauthorized", "invalid token", "token expired", "token is expired",
                "token_expired", "authorization_verify_error", "invalid_grant",
                "200001", "200003", "200009", "登录态已失效", "凭证已失效", "请重新登录"):
        if sig in lower:
            return True
    return False


def _rejection_signal(lower):
    """内容 / 策略拒答的措辞：只认明确的审核说法，避免误伤未知 403。"""
    for sig in ("content blocked", "content moderation", "moderation",
                "sensitive content", "unsafe content", "prohibited content",
                "policy violation", "violates policy", "safety policy",
                "not allowed to generate",
                "内容审核", "审核未通过", "内容违规", "违规内容", "敏感内容",
                "涉及敏感", "81011"):
        if sig in lower:
            return True
    return False


def _content_filter_signal(lower):
    """上游明确的内容审核业务码：与状态码无关（rsfree 4043e17b / b3e5ac22）。

    只认业务码/字段名，不认泛化措辞：400 + 「content blocked」这类没有审核码的
    正文仍按 client 处理，保持既有判定不变。1026 必须与审核措辞同现才算数。
    """
    for sig in ("common_sensitive_words", "sensitive_words_error",
                "content has sensitive words", "new_sensitive", "100041"):
        if sig in lower:
            return True
    if "1026" in lower:
        for word in ("sensitive", "audit", "审核", "敏感", "内容"):
            if word in lower:
                return True
    return False


def _context_limit_signal(lower):
    """输入超过模型上下文上限（rsfree b2bd67bb 记录的多套上游文案）。"""
    for sig in ("exceeds the context limit", "range of input length",
                "windowexceedederror", "maximum context length",
                "context length exceeded", "context length exceeds",
                "reduce the length of the messages",
                "exceeds the context window", "context window exceeded",
                "prompt is too long", "input is too long",
                "超出上下文", "上下文长度超", "上下文超限", "上下文窗口超", "输入过长"):
        if sig in lower:
            return True
    return False


def _param_error_signal(lower):
    for sig in ("unexpected keyword argument", "unexpected keyword",
                "invalid parameter", "unsupported parameter",
                "extra fields not permitted", "invalid request body"):
        if sig in lower:
            return True
    return False


def _queue_unavailable(raw):
    flat = str(raw or "").replace("\\", "")
    return bool(re.search(r'"serviceAvailable"\s*:\s*false', flat, re.I))


def _classify_error(status, body_text):
    lower = str(body_text or "").lower()
    if status >= 400 and _api._param_error_signal(lower):
        return "client"
    if _api._service_error_signal(lower):
        # 200901–200905 是上游自身服务错误：即使外层是 401/403 也不能踢账号下线
        return "server"
    if _api._model_service_denied_signal(body_text):
        # 200114 当前请求无权访问模型服务：账号级模型服务被拒，不是登录过期
        return "model_denied"
    if (_api._restricted_signal(lower)
            or (status in (403, 429) and _api._risk_control_code(body_text))):
        return "restricted"
    if status >= 400 and _api._content_filter_signal(lower):
        # 明确审核码：账号无辜，不回显被拒正文（与 403 拒答同一出口）
        return "rejected"
    if status >= 400 and _api._context_limit_signal(lower):
        # 输入超上下文：请求本身的问题，不换号、不冷却
        return "context_limit"
    if status == 403 and _api._rejection_signal(lower) and not _api._session_dead_signal(lower):
        # 内容/策略拒答：账号无辜，不能按 session_dead 走「强刷 token + 重放 + 冷却」
        return "rejected"
    if _api._session_dead_signal(lower):
        # 业务码 200001/200003/200009 可能挂在 400/200 信封里，不只 401/403
        return "session_dead"
    if status in (403, 429) and _api._limiter_signal(lower):
        # 403/429 + 短时排队限流信号（200113/200103/limiter_request_error /
        # request exceed max time）：走普通限流退避，不能按登录失效惩罚账号
        return "soft_rate"
    if status in (401, 403):
        return "session_dead"
    if status == 429:
        return "plan_limit" if _api._quota_signal(lower) else "soft_rate"
    if status in (502, 504):
        return "gateway"
    if status in (408, 499):
        return "client"
    if status >= 500:
        return "server"
    if status == 404:
        return "not_found"
    if _api._queue_unavailable(body_text):
        return "busy"
    if _api._quota_signal(lower) or status == 402:
        return "plan_limit"
    if _api._limiter_signal(lower):
        return "soft_rate"
    if status >= 400:
        return "client"
    return "none"


def _classify_stream_text(raw):
    lower = str(raw or "").lower()
    if _api._queue_unavailable(raw):
        return "busy"
    if _api._service_error_signal(raw):
        return "server"
    if _api._model_service_denied_signal(raw):
        return "model_denied"
    if _api._restricted_signal(lower) or _api._risk_control_code(raw):
        return "restricted"
    if _api._content_filter_signal(lower) and not _api._session_dead_signal(lower):
        return "rejected"
    if _api._context_limit_signal(lower):
        return "context_limit"
    if _api._rejection_signal(lower) and not _api._session_dead_signal(lower):
        return "rejected"
    if _api._quota_signal(lower):
        return "plan_limit"
    if (_api._limiter_signal(lower) or "rate limit" in lower
            or "too many" in lower or "429" in str(raw)):
        return "soft_rate"
    if _api._session_dead_signal(lower) or "401" in str(raw):
        return "session_dead"
    if "server" in lower or "500" in str(raw) or "502" in str(raw):
        return "server"
    return "none"


def _error_text(raw):
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    try:
        parsed = json.loads(text)
    except Exception:
        return text.strip()[:500]
    if isinstance(parsed, dict):
        for key in ("message", "msg", "detail", "error_description"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()[:500]
        err = parsed.get("error")
        if isinstance(err, dict):
            for key in ("message", "detail", "type"):
                val = err.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()[:500]
        elif isinstance(err, str) and err.strip():
            return err.strip()[:500]
        code = parsed.get("code")
        if code not in (None, "", 0, "0"):
            return "code=%s" % code
    return text.strip()[:500]


def _error_code(raw):
    """从 JSON 错误体（顶层或 error/data 内）取业务码；取不到返回空串。"""
    if isinstance(raw, dict):
        parsed = raw
    else:
        text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
        try:
            parsed = json.loads(text)
        except Exception:
            return ""
    if not isinstance(parsed, dict):
        return ""
    for container in (parsed,
                      parsed.get("error") if isinstance(parsed.get("error"), dict) else None,
                      parsed.get("data") if isinstance(parsed.get("data"), dict) else None):
        if not isinstance(container, dict):
            continue
        code = container.get("code")
        if code in (None, "", 0, "0"):
            code = container.get("error_code")
        if code not in (None, "", 0, "0"):
            return str(code)
    return ""


def _raise_classified(kind, status, message, code=None):
    if kind == "context_limit":
        # 固定文案：不回显上游阈值/请求 id；走 BadRequest 分支（release + raise）
        raise _api.RaccoonContextLimit(_api.CONTEXT_LIMIT_MESSAGE, status=400,
                                  code="context_length_exceeded")
    if kind == "rejected":
        # 固定诊断文案：不把上游正文（可能含被拒内容）写进异常与用量流水
        raise _api.RaccoonRejected("上游内容审核拒答（账号未受影响，未重试）",
                              status=status or 403, code=code)
    if kind == "session_dead":
        raise _api.RaccoonAuthError(message, status=status or 401, code=code)
    if kind == "model_denied":
        # 200114：账号级模型服务被拒。不按登录过期强刷 token / 重放；
        # 停放 TTL 走 note_restriction 的 restrict_ttl_seconds 兜底（默认 4h + jitter）。
        raise _api.RaccoonRestricted(message or "当前请求无权访问模型服务 [200114]",
                                     status=status or 403, code="200114")
    if kind == "restricted":
        risk_code = str(code or "")
        if risk_code not in _api.RISK_CONTROL_COOLDOWNS:
            risk_code = _api._risk_control_code(message) or ""
        raise _api.RaccoonRestricted(message, status=status or 400,
                                code=risk_code or "RESTRICTED")
    if kind == "client":
        raise _api.RaccoonBadRequest(message, status=status or 400, code=code)
    if kind == "not_found":
        raise _api.RaccoonNotFound(message, status=status or 404, code=code)
    if kind == "plan_limit":
        raise _api.RaccoonUpstreamError(message, status=status or 429, code="CREDIT_EXHAUSTED")
    if kind == "soft_rate":
        raise _api.RaccoonUpstreamError(message, status=429, code=code or "RATE_LIMIT")
    if kind == "busy":
        raise _api.RaccoonBusy(message, status=429, code=code or "BUSY")
    if kind == "gateway":
        raise _api.RaccoonServerError(message, status=status or 502, retryable=False, code=code)
    if kind == "server":
        raise _api.RaccoonServerError(message, status=status or 502, retryable=True, code=code)
    raise _api.RaccoonUpstreamError(message, status=status or 502, code=code)


def _http(method, url, headers=None, body=None, timeout=30.0, proxy=""):
    req_headers = dict(headers or {})
    req_headers.setdefault("User-Agent", _api.USER_AGENT)
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with _api._opener(proxy).open(req, timeout=timeout) as resp:
            return resp.status, resp.read(_api.ERROR_BODY_MAX * 8)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(_api.ERROR_BODY_MAX)
        except Exception:
            raw = b""
        return exc.code, raw
    except (urllib.error.URLError, socket.timeout, TimeoutError,
            ConnectionError, OSError) as exc:
        reason = getattr(exc, "reason", None) or exc
        raise _api.RaccoonUnavailable("连不上小浣熊：%s - 请检查本机网络或代理。" % reason)


def _json_http(method, url, headers=None, body_obj=None, timeout=30.0, proxy="", unwrap=True):
    raw_body = (json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
                if body_obj is not None else None)
    req_headers = dict(headers or {})
    if body_obj is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req_headers.setdefault("Accept", "application/json")
    status, raw = _api._http(method, url, req_headers, raw_body, timeout=timeout, proxy=proxy)
    text = raw.decode("utf-8", "replace")
    try:
        parsed = json.loads(text) if text.strip() else {}
    except Exception:
        parsed = None
    if status >= 400:
        msg = _api._error_text(raw)
        kind = _api._classify_error(status, text)
        code = _api._error_code(raw) or None
        _api._raise_classified(kind, status, msg or ("HTTP %d" % status), code=code)
    if not isinstance(parsed, dict):
        raise _api.RaccoonServerError("小浣熊返回了无法解析的响应：%s" % text[:200], status=502)
    if not unwrap:
        return parsed
    biz_code = parsed.get("code")
    if biz_code not in (None, "", 0, "0"):
        msg = str(parsed.get("message") or parsed.get("msg")
                  or ("小浣熊拒绝请求 (code=%s)" % biz_code))
        kind = _api._classify_stream_text(text)
        if kind == "none":
            kind = "client"
        status = {
            "client": 400, "rejected": 403, "model_denied": 403, "session_dead": 401,
            "plan_limit": 429, "soft_rate": 429, "busy": 429,
            "restricted": 400, "not_found": 404,
        }.get(kind, 502)
        _api._raise_classified(kind, status, msg, code=str(biz_code))
    data = parsed.get("data")
    return data if isinstance(data, dict) else parsed


