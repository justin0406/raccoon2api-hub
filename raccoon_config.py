# -*- coding: utf-8 -*-
"""配置读写与账号文件读写。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import json
import os
import re
import secrets
import threading
import raccoon_settings

from raccoon_base import (
    DEFAULTS, MAX_TOKEN_LENGTH, _alert_kind, _has_valid_refresh_token,
    _hourly_limit, _jwt_expiry_ms, _jwt_user_id, _norm_version,
    _parse_ts_millis, _positive_float, _positive_int, _strip_bearer,
    _truthy_flag,
)


# ---------------------------------------------------------------------------
# 配置读写
# ---------------------------------------------------------------------------

def _clean_dirs(raw):
    if isinstance(raw, str):
        items = [s.strip() for s in re.split(r"[\r\n,;]+", raw)]
    elif isinstance(raw, (list, tuple)):
        items = [str(s or "").strip() for s in raw]
    else:
        return []
    out = []
    for item in items:
        if item and item not in out:
            out.append(item)
        if len(out) >= 32:
            break
    return out


def _clean_aliases(raw):
    """模型别名表：{别名或前缀*: 目标模型}，键值都必须是短字符串。"""
    if not isinstance(raw, dict):
        return {}
    out = {}
    for key, val in raw.items():
        k = str(key or "").strip()
        v = str(val or "").strip()
        if not k or not v or len(k) > 120 or len(v) > 120:
            continue
        out[k] = v
        if len(out) >= 64:
            break
    return out


def _clean_extra_fields(raw):
    if isinstance(raw, str):
        items = [s.strip() for s in re.split(r"[\r\n,;]+", raw)]
    elif isinstance(raw, (list, tuple)):
        items = [str(s or "").strip() for s in raw]
    else:
        return []
    out = []
    for item in items:
        if item and item not in out:
            out.append(item)
        if len(out) >= 32:
            break
    return out


def _normalize_config(raw, accounts_dir):
    if not isinstance(raw, dict):
        raw = {}
    min_out = raw.get("min_output_tokens", DEFAULTS["min_output_tokens"])
    try:
        min_out_i = int(min_out)
    except (TypeError, ValueError):
        min_out_i = DEFAULTS["min_output_tokens"]
    if min_out_i > 131072:
        min_out_i = 131072
    if min_out_i < -1:
        min_out_i = -1
    compact_min = raw.get("compact_min_max_tokens", DEFAULTS["compact_min_max_tokens"])
    try:
        compact_min_i = int(compact_min)
    except (TypeError, ValueError):
        compact_min_i = DEFAULTS["compact_min_max_tokens"]
    if compact_min_i > 131072:
        compact_min_i = 131072
    if compact_min_i < 0:
        compact_min_i = 0
    return {
        "enabled": raw.get("enabled") is True,
        "timeout_seconds": _positive_float(
            raw.get("timeout_seconds"), DEFAULTS["timeout_seconds"], 1.0, 600.0),
        "stream_timeout_seconds": _positive_float(
            raw.get("stream_timeout_seconds"),
            DEFAULTS["stream_timeout_seconds"], 1.0, 3600.0),
        "body_timeout_seconds": _positive_float(
            raw.get("body_timeout_seconds"),
            DEFAULTS["body_timeout_seconds"], 0.0, 3600.0),
        "stream_heartbeat_seconds": _positive_float(
            raw.get("stream_heartbeat_seconds"),
            DEFAULTS["stream_heartbeat_seconds"], 0.0, 300.0),
        "image_timeout_seconds": _positive_float(
            raw.get("image_timeout_seconds"),
            DEFAULTS["image_timeout_seconds"], 5.0, 1200.0),
        "image_cost_points": _positive_float(
            raw.get("image_cost_points"),
            DEFAULTS["image_cost_points"], 0.0, 100000.0),
        "models_ttl_seconds": _positive_float(
            raw.get("models_ttl_seconds"),
            DEFAULTS["models_ttl_seconds"], 60.0, 86400.0),
        "max_concurrent": _positive_int(
            raw.get("max_concurrent"), DEFAULTS["max_concurrent"], 1, 10),
        "hourly_limit": _hourly_limit(raw.get("hourly_limit")),
        "busy_wait_seconds": _positive_float(
            raw.get("busy_wait_seconds"),
            DEFAULTS["busy_wait_seconds"], 0.0, 120.0),
        "client_version": _norm_version(raw.get("client_version")),
        "chat_client_version": _norm_version(
            raw.get("chat_client_version") or DEFAULTS["chat_client_version"]),
        "min_output_tokens": min_out_i,
        "compact_min_max_tokens": compact_min_i,
        "compact_hallucination_guard":
            raw.get("compact_hallucination_guard", True) is not False,
        "strip_temperature": raw.get("strip_temperature", True) is not False,
        "include_upstream_hidden": raw.get("include_upstream_hidden", True) is not False,
        "images_enabled": raw.get("images_enabled", True) is not False,
        "credits_auto_claim": _truthy_flag(raw.get("credits_auto_claim", True)),
        "callback_base": str(raw.get("callback_base") or "").strip()[:300],
        "client_dirs": _clean_dirs(raw.get("client_dirs")),
        "soft_cooldown_seconds": _positive_float(
            raw.get("soft_cooldown_seconds"),
            DEFAULTS["soft_cooldown_seconds"], 0.0, 3600.0),
        "soft_cooldown_max_seconds": _positive_float(
            raw.get("soft_cooldown_max_seconds"),
            DEFAULTS["soft_cooldown_max_seconds"], 0.0, 86400.0),
        "model_denied_cooldown_seconds": _positive_float(
            raw.get("model_denied_cooldown_seconds"),
            DEFAULTS["model_denied_cooldown_seconds"], 0.0, 86400.0),
        "edge_cooldown_seconds": _positive_float(
            raw.get("edge_cooldown_seconds"),
            DEFAULTS["edge_cooldown_seconds"], 0.0, 3600.0),
        "err_cooldown_seconds": _positive_float(
            raw.get("err_cooldown_seconds"),
            DEFAULTS["err_cooldown_seconds"], 0.0, 86400.0),
        "err_threshold": _positive_int(
            raw.get("err_threshold"), DEFAULTS["err_threshold"], 1, 100),
        "credit_cooldown_seconds": _positive_float(
            raw.get("credit_cooldown_seconds"),
            DEFAULTS["credit_cooldown_seconds"], 0.0, 86400.0),
        "auth_cooldown_seconds": _positive_float(
            raw.get("auth_cooldown_seconds"),
            DEFAULTS["auth_cooldown_seconds"], 0.0, 3600.0),
        "auth_cooldown_max_seconds": _positive_float(
            raw.get("auth_cooldown_max_seconds"),
            DEFAULTS["auth_cooldown_max_seconds"], 0.0, 86400.0),
        "refresh_skew_seconds": _positive_float(
            raw.get("refresh_skew_seconds"),
            DEFAULTS["refresh_skew_seconds"], 60.0, 172800.0),
        "strict_models": raw.get("strict_models", True) is not False,
        "model_aliases": _clean_aliases(raw.get("model_aliases")),
        "loop_guard": raw.get("loop_guard", True) is not False,
        "reasoning_escalation": raw.get("reasoning_escalation", True) is not False,
        "refresh_desktop_imports": raw.get("refresh_desktop_imports", False) is True,
        "chat_extra_fields": _clean_extra_fields(raw.get("chat_extra_fields")),
        "restrict_ttl_seconds": _positive_float(
            raw.get("restrict_ttl_seconds"), DEFAULTS["restrict_ttl_seconds"],
            0.0, 86400.0),
        "restrict_jitter_seconds": _positive_float(
            raw.get("restrict_jitter_seconds"), DEFAULTS["restrict_jitter_seconds"],
            0.0, 3600.0),
        "image_limiter_retries": _positive_int(
            raw.get("image_limiter_retries"), DEFAULTS["image_limiter_retries"], 0, 10),
        "image_limiter_wait_seconds": _positive_float(
            raw.get("image_limiter_wait_seconds"),
            DEFAULTS["image_limiter_wait_seconds"], 0.0, 30.0),
        "image_timeout_retries": _positive_int(
            raw.get("image_timeout_retries"), DEFAULTS["image_timeout_retries"], 0, 5),
        "alert_webhook_url": str(raw.get("alert_webhook_url") or "").strip()[:500],
        "alert_webhook_kind": _alert_kind(raw.get("alert_webhook_kind")),
        "alert_dedup_seconds": _positive_float(
            raw.get("alert_dedup_seconds"), DEFAULTS["alert_dedup_seconds"],
            0.0, 86400.0),
        "accounts_dir": accounts_dir,
    }


def load_config(accounts_dir):
    raw = raccoon_settings.load(accounts_dir).get("raccoon")
    return _normalize_config(raw, accounts_dir)


def save_config(accounts_dir, patch):
    if not isinstance(patch, dict):
        raise ValueError("raccoon settings must be an object")
    with _LOCK:
        current = load_config(accounts_dir)
        merged = dict(current)
        for key in DEFAULTS:
            if key in patch:
                merged[key] = patch[key]
        cleaned = _normalize_config(merged, accounts_dir)
        # 请求头只装 latin-1 可打印字符：非 ASCII 版本号（如输入法全角）落盘后
        # 会在每次发上游请求时抛 UnicodeEncodeError。仅在启用时拦截；存量已写坏
        # 时必须允许 {"enabled": False} 自救关闭。
        if cleaned.get("enabled"):
            for ver_key in ("client_version", "chat_client_version"):
                ver = str(cleaned.get(ver_key) or "").strip()
                if any(ord(ch) < 32 or ord(ch) > 126 for ch in ver):
                    raise ValueError("%s must be printable ASCII" % ver_key)
        data = raccoon_settings.load(accounts_dir)
        data["raccoon"] = {k: cleaned[k] for k in DEFAULTS}
        raccoon_settings.save(accounts_dir, data)
        return load_config(accounts_dir)


def configured(accounts_dir):
    return load_config(accounts_dir)["enabled"]


def configured_config(config):
    return bool(config and config.get("enabled"))


def masked_config(accounts_dir):
    import raccoon_client as _rc
    cfg = load_config(accounts_dir)
    pool = _rc.pool_for(accounts_dir, trigger_auto=False)
    out = {k: v for k, v in cfg.items() if k != "accounts_dir"}
    out["configured"] = bool(cfg["enabled"])
    out["accounts"] = len(pool.accounts) if pool else 0
    out["healthy"] = pool.stats()["healthy"] if pool else 0
    return out


# ---------------------------------------------------------------------------
# 账号文件读写与凭据规整
# ---------------------------------------------------------------------------

def accounts_path(accounts_dir):
    return os.path.join(accounts_dir, "raccoon")


def _safe_uid_filename(uid):
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(uid or "").strip()).strip("._")
    return "%s.json" % (safe or "unknown")


def _atomic_write(path, payload):
    """原子写凭据/状态文件：临时文件 O_EXCL + 0600 创建，写完 flush + fsync 再替换。

    凭据文件不能出现「先以默认权限写盘再 chmod」的窗口，也不能在掉电时留下半截文件。
    """
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(folder)


def _fsync_dir(folder):
    """把目录项也落盘：os.replace 之后掉电不至于丢文件。"""
    try:
        dfd = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def _pick_first_text(payload, keys):
    if not isinstance(payload, dict):
        return ""
    sources = [payload]
    for sub_key in ("auth", "data", "account"):
        sub = payload.get(sub_key)
        if isinstance(sub, dict):
            sources.append(sub)
    for key in keys:
        for src in sources:
            val = src.get(key)
            if isinstance(val, bool):
                continue
            if val is not None:
                text = str(val).strip()
                if text:
                    return text
    return ""


def _sanitize_auth_doc(data):
    if not isinstance(data, dict):
        return None
    access = _strip_bearer(_pick_first_text(
        data, ("access_token", "accessToken", "token", "auth_token", "accessTokenValue")))
    refresh = _strip_bearer(_pick_first_text(
        data, ("refresh_token", "refreshToken", "refresh")))
    if not access and not refresh:
        return None
    if len(access) > MAX_TOKEN_LENGTH or len(refresh) > MAX_TOKEN_LENGTH:
        return None
    if not _has_valid_refresh_token(access, refresh):
        refresh = ""
    uid = _pick_first_text(data, ("uid", "user_id", "userId", "id"))
    if not uid and access:
        uid = _jwt_user_id(access)
    if not uid:
        return None
    nickname = _pick_first_text(data, ("nickname", "name", "office_org_name")) or uid
    expires_at = _parse_ts_millis(data.get("expires_at") or data.get("expiresAt"))
    if not expires_at and access:
        expires_at = _jwt_expiry_ms(access)
    doc = dict(data)
    doc["uid"] = uid
    doc["nickname"] = nickname
    doc["access_token"] = access
    if refresh:
        doc["refresh_token"] = refresh
    else:
        doc.pop("refresh_token", None)
    doc.pop("refreshToken", None)
    doc.pop("accessToken", None)
    if expires_at:
        doc["expires_at"] = expires_at
    return doc


def load_auths(accounts_dir):
    folder = accounts_path(accounts_dir)
    out = []
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return out
    seen = {}
    for name in names:
        if not name.endswith(".json") or name == "state.json" or ".tmp." in name:
            continue
        path = os.path.join(folder, name)
        try:
            with open(path, encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception:
            continue
        doc = _sanitize_auth_doc(raw)
        if not doc:
            continue
        doc["_path"] = path
        uid = doc["uid"]
        if uid in seen:
            continue
        seen[uid] = len(out)
        out.append(doc)
    return out


def save_auth(accounts_dir, auth):
    import raccoon_client as _rc
    doc = _sanitize_auth_doc(auth)
    if doc is None:
        doc = dict(auth)
    uid = doc.get("uid") or "unknown"
    target = os.path.join(accounts_path(accounts_dir), _safe_uid_filename(uid))
    old_path = auth.get("_path")
    doc.pop("_path", None)
    _rc._atomic_write(target, doc)
    if old_path and os.path.abspath(old_path) != os.path.abspath(target):
        try:
            os.remove(old_path)
        except OSError:
            pass
    doc["_path"] = target
    return doc


def delete_auth(accounts_dir, uid, path=None):
    removed = False
    for candidate in (path, os.path.join(accounts_path(accounts_dir), _safe_uid_filename(uid))):
        if not candidate:
            continue
        try:
            os.remove(candidate)
            removed = True
        except FileNotFoundError:
            pass
    return removed


# ---- 自「原分节」分节迁入 ----
_LOCK = threading.RLock()
