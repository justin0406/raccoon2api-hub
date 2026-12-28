# -*- coding: utf-8 -*-
"""登录、授权码兑换、凭证导入与本机桌面端扫描。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import html
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from raccoon_auth import _bind_device, _refresh_once
from raccoon_base import (
    EP_LOGIN_CODE, OAUTH_TTL, _beijing_iso, _client_headers, _const_eq,
    _has_valid_refresh_token, _is_iam_token, _jwt_expiry_ms, _jwt_user_id, _mask_token,
    _parse_ts_millis, _strip_bearer,
)
from raccoon_config import _clean_dirs, _pick_first_text, _sanitize_auth_doc
from raccoon_errors import RaccoonBadRequest, RaccoonError, RaccoonNotFound, RaccoonServerError
from raccoon_http import _classify_error, _error_text, _raise_classified
from raccoon_pool import RaccoonAccount


# ---------------------------------------------------------------------------
# 登录、授权码兑换、凭证粘贴与本机桌面端扫描
# ---------------------------------------------------------------------------

def parse_callback_code(raw):
    text = str(raw or "").strip()
    if not text:
        return "", "", False
    text = re.split(r"[\r\n]", text, maxsplit=1)[0].strip()
    if text.startswith("ac_") and "://" not in text and "?" not in text:
        return text, "", True
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return "", "", False
    scheme = parsed.scheme.lower()
    if scheme == "office-raccoon":
        if parsed.netloc != "auth" or parsed.path != "/callback":
            return "", "", False
    elif scheme in ("http", "https"):
        if parsed.path != "/auth/callback":
            return "", "", False
    else:
        return "", "", False
    qs = urllib.parse.parse_qs(parsed.query)
    code = (qs.get("code") or qs.get("authorization_code") or [""])[0].strip()
    state = (qs.get("state") or [""])[0].strip()
    return code, state, bool(code)


def _exchange_authorization_code(cfg, code):
    import raccoon_client as _rc
    headers = _client_headers(cfg)
    headers["Accept"] = "application/json"
    headers["Content-Type"] = "application/json"
    timeout = float(cfg.get("timeout_seconds", 30.0))
    status, raw = _rc._http(
        "POST", _rc.AUTH_BASE + EP_LOGIN_CODE, headers=headers,
        body=json.dumps({"authorization_code": code}).encode("utf-8"),
        timeout=timeout,
    )
    text = raw.decode("utf-8", "replace")
    try:
        env = json.loads(text) if text.strip() else {}
    except Exception:
        env = {}
    if isinstance(env, dict) and str(env.get("code") or "") == "200035":
        raise RaccoonBadRequest("授权码已失效，请重新发起登录", status=400, code="200035")
    if status >= 400:
        _raise_classified(_classify_error(status, text), status, _error_text(raw))
    if isinstance(env, dict) and env.get("code") not in (None, "", 0, "0"):
        raise RaccoonBadRequest(str(env.get("message") or env.get("msg") or "换票失败"))
    data = env.get("data") if isinstance(env.get("data"), dict) else env
    access = _strip_bearer(_pick_first_text(data, ("access_token", "accessToken")))
    refresh = _strip_bearer(_pick_first_text(data, ("refresh_token", "refreshToken")))
    if not access:
        raise RaccoonServerError("小浣熊授权码换票未返回 access_token", status=502)
    return {
        "uid": _pick_first_text(data, ("user_id", "uid", "userId")) or _jwt_user_id(access),
        "nickname": _pick_first_text(data, ("office_org_name", "office_identity", "name", "nickname")),
        "access_token": access,
        "refresh_token": refresh,
        "expires_at": _parse_ts_millis(data.get("expires_at")) or _jwt_expiry_ms(access),
    }


def _finish_login(cfg, doc):
    import raccoon_client as _rc
    token = _strip_bearer(doc.get("access_token") or "")
    try:
        uid, nick, _org, profile = _rc.get_user_info(token, cfg)
        if uid:
            doc["uid"] = uid
        if nick:
            doc["nickname"] = nick
        if profile.get("phone"):
            doc["phone"] = profile["phone"]
        if profile.get("created_at"):
            doc["register_at"] = profile["created_at"]
        if profile.get("device_state"):
            doc["device_bound"] = profile["device_state"]
            doc["device_checked_at"] = _beijing_iso()
    except RaccoonError:
        pass
    doc = _sanitize_auth_doc(doc)
    if not doc:
        raise RaccoonBadRequest("无法从凭证识别出账号 uid")
    pool = _rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
    acct = pool.add(doc)
    if acct.auth.get("device_bound") != "bound":
        try:
            _bind_device(acct, cfg)
        except RaccoonError:
            pass
    _rc.invalidate_overview()
    return acct


_OAUTH_LOCK = threading.RLock()
_OAUTH_SESSIONS = {}


class OAuthSession(object):
    def __init__(self, session_id, state, auth_url, redirect):
        self.id = session_id
        self.state = state
        self.auth_url = auth_url
        self.redirect = redirect
        self.created_at = time.time()
        self.status = "pending"
        self.message = "等待浏览器完成授权…"
        self.account = None

    def public(self):
        out = {
            "ok": self.status != "error",
            "status": self.status,
            "message": self.message,
            "session_id": self.id,
            "auth_url": self.auth_url,
        }
        if self.account:
            out["account"] = self.account
        return out


def _gc_oauth(now=None):
    now = time.time() if now is None else now
    for k, s in list(_OAUTH_SESSIONS.items()):
        if now - s.created_at > OAUTH_TTL:
            _OAUTH_SESSIONS.pop(k, None)


def oauth_start(cfg, port=8788):
    import raccoon_client as _rc
    _gc_oauth()
    state = secrets.token_hex(32)
    base = str(cfg.get("callback_base") or "").strip().rstrip("/")
    if not base:
        base = "http://127.0.0.1:%d" % int(port)
    redirect = base + "/auth/callback"
    query = urllib.parse.urlencode({
        "login_source": "desktop",
        "appname": "办公小浣熊客户端",
        "state": state,
        "redirect": redirect,
        "desktop_callback": "loopback",
    })
    auth_url = _rc.ORIGIN + "/code/authorize?" + query
    session = OAuthSession(state, state, auth_url, redirect)
    with _OAUTH_LOCK:
        _OAUTH_SESSIONS[state] = session
    return {
        "ok": True,
        "session_id": state,
        "auth_url": auth_url,
        "redirect": redirect,
        "expires_in": int(OAUTH_TTL),
        "message": "请在浏览器打开授权链接，完成后自动回跳导入",
    }


def _complete_oauth_session(cfg, session, code):
    try:
        doc = _exchange_authorization_code(cfg, code)
        acct = _finish_login(cfg, doc)
        session.status = "done"
        session.message = "登录成功：%s" % (acct.nickname or acct.uid)
        session.account = {"uid": acct.uid, "nickname": acct.nickname}
        return acct
    except Exception as exc:
        session.status = "error"
        session.message = str(exc)
        raise


def oauth_poll(cfg, session_id):
    _gc_oauth()
    with _OAUTH_LOCK:
        session = _OAUTH_SESSIONS.get(str(session_id or "").strip())
    if session is None:
        raise RaccoonNotFound("授权会话不存在或已过期，请重新发起")
    return session.public()


def oauth_callback(cfg, session_id, callback_url):
    import raccoon_client as _rc
    _gc_oauth()
    with _OAUTH_LOCK:
        session = _OAUTH_SESSIONS.get(str(session_id or "").strip())
    if session is None:
        raise RaccoonNotFound("授权会话不存在或已过期，请重新发起")
    code, state, valid = parse_callback_code(callback_url)
    if not valid or not code:
        raise RaccoonBadRequest("无法识别的回调地址，应包含 code= 授权码")
    if state and not _const_eq(state, session.state):
        raise RaccoonBadRequest("state 不匹配：这条回调不属于当前登录会话")
    _rc._complete_oauth_session(cfg, session, code)
    return session.public()


def oauth_callback_get(cfg, query):
    import raccoon_client as _rc
    _gc_oauth()

    def val(k):
        raw = query.get(k)
        if isinstance(raw, list):
            return raw[0] if raw else ""
        return raw or ""

    state = str(val("state") or "").strip()
    code = str(val("code") or val("authorization_code") or "").strip()
    if not state or not code:
        return 400, "<h3>回调缺少 state 或 code，请回到看板使用手动粘贴导入。</h3>"
    with _OAUTH_LOCK:
        session = None
        for s in _OAUTH_SESSIONS.values():
            if _const_eq(state, s.state):
                session = s
                break
    if session is None:
        return 404, "<h3>授权会话不存在或已过期，请回到看板重新发起。</h3>"
    try:
        acct = _rc._complete_oauth_session(cfg, session, code)
        return 200, (
            "<h3>小浣熊授权成功：%s (%s)</h3>"
            "<p>账号已保存并绑定可信设备，可以关闭此页面返回面板。</p>"
            "<script>setTimeout(function(){try{window.close();}catch(e){}}, 800);</script>"
            % (html.escape(str(acct.nickname or "")), html.escape(str(acct.uid or "")))
        )
    except Exception as exc:
        return 400, "<h3>登录失败：%s</h3>" % html.escape(str(exc))


def _import_one_credential(cfg, item):
    """导入单条小浣熊凭据（callback URL / ac_ 授权码 / JSON 对象 / 裸 token）。"""
    import raccoon_client as _rc
    if isinstance(item, str):
        text = item.strip()
        try:
            parsed = json.loads(text)
            item = parsed if isinstance(parsed, dict) else {"text": text}
        except Exception:
            item = {"text": text}
    if not isinstance(item, dict):
        raise RaccoonBadRequest("导入内容格式不正确")
    raw_text = str(
        item.get("input")
        or item.get("text")
        or item.get("callback_url")
        or item.get("callback")
        or item.get("code")
        or ""
    ).strip()
    if raw_text:
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict):
                item = parsed
                raw_text = ""
        except Exception:
            pass
    if raw_text:
        code, _st, valid = parse_callback_code(raw_text)
        if valid and code:
            doc = _exchange_authorization_code(cfg, code)
            acct = _finish_login(cfg, doc)
            return {"ok": True, "account": acct.view(), "message": "授权码导入成功：%s" % acct.nickname}
        token = _strip_bearer(raw_text)
        item = {"access_token": token}
    access = _strip_bearer(_pick_first_text(item, ("access_token", "accessToken", "token", "auth_token", "accessTokenValue")))
    refresh = _strip_bearer(_pick_first_text(item, ("refresh_token", "refreshToken", "refresh")))
    uid = _pick_first_text(item, ("uid", "user_id", "userId", "id"))
    nickname = _pick_first_text(item, ("nickname", "name"))
    raw_exp = item.get("expires_at") or item.get("expiresAt")
    if raw_exp is None and isinstance(item.get("auth"), dict):
        raw_exp = item["auth"].get("expires_at") or item["auth"].get("expiresAt")
    expires_at = _parse_ts_millis(raw_exp)
    if not access and not refresh:
        raise RaccoonBadRequest("请提供 access_token / refresh_token、账号 JSON 或授权回调链接")
    if not access and refresh:
        # 仅提供 refresh_token 时先换一次票
        tmp_doc = {"uid": uid or "pending", "access_token": "", "refresh_token": refresh}
        tmp_pool = _rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
        probe = RaccoonAccount(tmp_doc, tmp_pool)
        access, new_rt, exp_ms, r_uid = _refresh_once(probe, cfg)
        refresh = new_rt or refresh
        expires_at = exp_ms or expires_at
        uid = uid or r_uid
    doc = {
        "uid": uid or _jwt_user_id(access),
        "nickname": nickname,
        "access_token": access,
        "refresh_token": refresh if _has_valid_refresh_token(access, refresh) else "",
        "expires_at": expires_at or _jwt_expiry_ms(access),
    }
    acct = _finish_login(cfg, doc)
    return {"ok": True, "account": acct.view(), "message": "导入成功：%s" % acct.nickname}


def import_credentials(cfg, payload):
    """导入粘贴或 JSON 文件凭据（支持单个对象、嵌套 auth/data、JSON 数组或 {"accounts": [...]}）。"""
    items = None
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, str):
        text = payload.strip()
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                items = parsed
            elif isinstance(parsed, dict):
                payload = parsed
        except Exception:
            pass
    elif isinstance(payload, dict):
        raw_text = str(
            payload.get("input")
            or payload.get("text")
            or payload.get("callback_url")
            or payload.get("callback")
            or payload.get("code")
            or ""
        ).strip()
        if raw_text:
            try:
                parsed = json.loads(raw_text)
                if isinstance(parsed, list):
                    items = parsed
                elif isinstance(parsed, dict):
                    payload = parsed
            except Exception:
                pass
        if items is None and isinstance(payload, dict) and isinstance(payload.get("accounts"), list):
            items = payload["accounts"]

    if items is not None:
        if not items:
            raise RaccoonBadRequest("JSON 账号列表为空")
        imported = []
        errors = []
        for idx, entry in enumerate(items):
            try:
                res = _import_one_credential(cfg, entry)
                _apply_import_meta(cfg, res["account"]["uid"], entry)
                imported.append(res["account"])
            except Exception as exc:
                errors.append("#%d: %s" % (idx + 1, exc))
        if not imported:
            raise RaccoonBadRequest("; ".join(errors[:3]))
        return {
            "ok": True,
            "accounts": imported,
            "account": imported[0],
            "imported": len(imported),
            "failed": len(errors),
            "errors": errors[:5],
            "message": "已导入 %d 个小浣熊账号%s"
            % (len(imported), ("，失败 %d 个" % len(errors)) if errors else ""),
        }
    res = _import_one_credential(cfg, payload)
    _apply_import_meta(cfg, res["account"]["uid"], payload)
    return res


def _apply_import_meta(cfg, uid, item):
    """导入 JSON 里带的账号治理字段（group/weight/reserve_credits/disabled_models）。"""
    import raccoon_client as _rc
    if not uid or not isinstance(item, dict):
        return
    pool = _rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
    if item.get("group") not in (None, ""):
        pool.set_group(uid, item.get("group"))
    if item.get("weight") not in (None, ""):
        try:
            pool.set_weight(uid, item.get("weight"))
        except RaccoonBadRequest:
            pass
    if item.get("reserve_credits") not in (None, ""):
        try:
            pool.set_reserve_credits(uid, item.get("reserve_credits"))
        except RaccoonBadRequest:
            pass
    if isinstance(item.get("disabled_models"), list):
        pool.set_disabled_models(uid, item.get("disabled_models"))


def _is_under_extra(path, extra):
    return os.path.abspath(path) == os.path.abspath(extra)


def desktop_locations(extra_dirs=None):
    """发现本机小浣熊桌面端凭证文件路径列表（仅返回路径元信息，不读取 token）。"""
    out = []
    seen = set()

    def add(path, source):
        if not path:
            return
        norm = os.path.abspath(os.path.expanduser(str(path)))
        if norm in seen:
            return
        seen.add(norm)
        exists = os.path.isfile(norm)
        size = os.path.getsize(norm) if exists else 0
        out.append({"path": norm, "source": source, "exists": exists, "size": size})

    for env_key, sub in (
        ("RACCOON_BOX_AGENT_CONFIG_DIR", "auth.json"),
        ("BOX_AGENT_CONFIG_DIR", "auth.json"),
        ("BOX_AGENT_HOME", os.path.join("config", "auth.json")),
    ):
        base = os.environ.get(env_key, "").strip()
        if base:
            add(os.path.join(base, sub), "env")

    home = os.path.expanduser("~")
    if os.name == "nt":
        for env_key in ("APPDATA", "LOCALAPPDATA"):
            base = os.environ.get(env_key, "").strip()
            if base:
                add(os.path.join(base, "office-raccoon", "agent", "config", "auth.json"), "windows")
        if home and home != "~":
            add(os.path.join(home, ".office-raccoon", "agent", "config", "auth.json"), "windows")
    elif os.sys.platform == "darwin":
        if home and home != "~":
            add(os.path.join(home, "Library", "Application Support",
                             "office-raccoon", "agent", "config", "auth.json"), "macos")
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip() or (
            os.path.join(home, ".config") if home and home != "~" else "")
        if xdg:
            add(os.path.join(xdg, "office-raccoon", "agent", "config", "auth.json"), "linux")

    if home and home != "~":
        add(os.path.join(home, ".box-agent", "config", "auth.json"), "legacy")
        add(os.path.join(home, ".box-agent", "auth.json"), "legacy")

    for raw in _clean_dirs(extra_dirs):
        exp = os.path.expanduser(raw)
        if os.path.isdir(exp):
            for sub in (
                os.path.join("agent", "config", "auth.json"),
                os.path.join("config", "auth.json"),
                "auth.json",
            ):
                add(os.path.join(exp, sub), "custom")
        else:
            add(exp, "custom")
    return out


def desktop_scan(cfg):
    """只读扫描本机桌面端登录态（不暴露明文 token）。"""
    locs = desktop_locations(cfg.get("client_dirs"))
    candidates = []
    for loc in locs:
        if not loc["exists"]:
            continue
        item = {
            "path": loc["path"],
            "source": loc["source"],
            "size": loc["size"],
            "token_masked": "",
            "uid": "",
            "nickname": "",
            "expires_at": 0,
            "has_refresh": False,
            "is_iam": False,
            "note": "",
            "error": "",
        }
        try:
            with open(loc["path"], encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("auth.json 不是 JSON 对象")
            at = _strip_bearer(_pick_first_text(
                raw, ("access_token", "accessToken", "token", "auth_token", "accessTokenValue")))
            rt = _strip_bearer(_pick_first_text(raw, ("refresh_token", "refreshToken")))
            if not at:
                raise ValueError("文件中缺少 access_token")
            is_iam = _is_iam_token(at)
            has_rt = _has_valid_refresh_token(at, rt)
            uid = _pick_first_text(raw, ("uid", "user_id", "userId", "id")) or _jwt_user_id(at)
            nick = _pick_first_text(raw, ("nickname", "name", "office_org_name", "office_identity"))
            exp_ms = _parse_ts_millis(raw.get("expires_at") or raw.get("tokenExpiresAt")) or _jwt_expiry_ms(at)
            item.update({
                "token_masked": _mask_token(at),
                "uid": uid,
                "nickname": nick or uid,
                "expires_at": exp_ms,
                "has_refresh": has_rt,
                "is_iam": is_iam,
                "note": "桌面端 IAM 凭据（30 天有效，无 refresh_token）" if (is_iam and not has_rt) else "",
            })
        except Exception as exc:
            item["error"] = str(exc)[:200]
        candidates.append(item)
    return {"ok": True, "locations": locs, "candidates": candidates}


def _mark_desktop_source(cfg, view):
    """给桌面端导入的账号打 source=desktop 标记（默认不自动续期）。"""
    import raccoon_client as _rc
    uid = str((view or {}).get("uid") or (view or {}).get("name") or "").strip()
    if not uid:
        return
    pool = _rc.pool_for(cfg["accounts_dir"], trigger_auto=False)
    acct = pool.get(uid)
    if acct is None:
        return
    with acct._lock:
        if str(acct.auth.get("source") or "") == "desktop":
            return
        acct.auth["source"] = "desktop"
        acct.auth = _rc.save_auth(pool.accounts_dir, acct.auth)


def desktop_import(cfg, paths=None):
    """从允许的桌面端位置导入凭据；入池前调用 user_info 统一数字 uid 并确认 IAM。"""
    locs = desktop_locations(cfg.get("client_dirs"))
    allowed_paths = {loc["path"] for loc in locs if loc["exists"]}
    if paths:
        targets = []
        for p in paths:
            norm = os.path.abspath(os.path.expanduser(str(p or "")))
            if norm not in allowed_paths:
                raise RaccoonBadRequest("拒绝读取非白名单路径：%s" % p)
            targets.append(norm)
    else:
        targets = sorted(allowed_paths)
    imported = []
    errors = []
    for path in targets:
        try:
            with open(path, encoding="utf-8") as fh:
                raw = json.load(fh)
            if not isinstance(raw, dict):
                raise ValueError("auth.json 格式错误")
            res = import_credentials(cfg, raw)
            imported.append(res["account"])
            _mark_desktop_source(cfg, res["account"])
        except Exception as exc:
            errors.append({"path": path, "error": str(exc)[:200]})
    return {
        "ok": bool(imported) or not errors,
        "imported": imported,
        "errors": errors,
        "message": "已导入 %d 个桌面端账号" % len(imported),
    }
