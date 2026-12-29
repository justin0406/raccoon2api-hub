# -*- coding: utf-8 -*-
"""概览、健康检查与管理操作。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import random
import time
import raccoon_settings

from raccoon_base import REFRESH_SKEW, SEED_MODELS, _beijing_iso
from raccoon_errors import RaccoonAuthError, RaccoonError, RaccoonNotFound, RaccoonSlotFullError, RaccoonUnavailable
from raccoon_points import _normalize_uids


# ---------------------------------------------------------------------------
# 概览、健康检查与管理操作
# ---------------------------------------------------------------------------

def overview(config, force=False):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"])
    stats = pool.stats()
    credit_remain = 0.0
    for acct in pool.accounts:
        c = acct.auth.get("credit")
        if c is not None:
            try:
                credit_remain += float(c)
            except (TypeError, ValueError):
                pass
    stats["credits"] = round(credit_remain, 2)
    accounts = pool.list()
    models = []
    seen = set()
    for acct in pool.accounts:
        for item in acct.models or ():
            mid = str(item.get("id") or "")
            if mid and mid.lower() not in seen:
                seen.add(mid.lower())
                models.append({"id": mid, "name": item.get("name") or mid})
    if not models:
        models = [{"id": mid, "name": mid} for mid in SEED_MODELS]
    return {
        "service": "raccoon",
        "region": "cn",
        "online": bool(config.get("enabled")),
        "base_url": _rc.ORIGIN,
        "stats": stats,
        "accounts": accounts,
        "models": models,
    }


def health(config, force=False):
    import raccoon_client as _rc
    now = time.time()
    if not force and (now - _HEALTH_CACHE["at"]) < 5.0 and _HEALTH_CACHE["value"]:
        return dict(_HEALTH_CACHE["value"])
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    stats = pool.stats()
    val = {
        "ok": bool(config.get("enabled")),
        "configured": bool(config.get("enabled")),
        "accounts": stats["total"],
        "healthy": stats["healthy"],
        "needs_relogin": stats.get("needs_relogin", 0),
        "base_url": _rc.ORIGIN,
    }
    _HEALTH_CACHE.update({"at": now, "value": val})
    return dict(val)


def invalidate_overview():
    _HEALTH_CACHE["at"] = 0.0


def _check_slot_cap(pool, slot_id):
    """绑定/启用前检查代理槽剩余名额；max_accounts=0 表示不限。"""
    slot_id = str(slot_id or "").strip()
    if not slot_id:
        return
    slot = next((s for s in raccoon_settings.proxy_slots(pool.accounts_dir)
                 if s.get("id") == slot_id), None)
    if not slot:
        return
    try:
        max_accounts = int(slot.get("max_accounts") or 0)
    except (TypeError, ValueError):
        max_accounts = 0
    if max_accounts <= 0:
        return
    with pool._lock:
        bound = sum(
            1 for acct in pool.accounts
            if acct.proxy_slot == slot_id and not acct.disabled)
    if bound >= max_accounts:
        raise RaccoonSlotFullError(
            "proxy slot %s is full (%d/%d enabled accounts)"
            % (slot_id, bound, max_accounts))


def enable(config, uid):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    acct = pool.get(uid)
    if acct is None:
        raise RaccoonNotFound("account not found")
    if acct.disabled and acct.proxy_slot:
        _check_slot_cap(pool, acct.proxy_slot)
    if not pool.enable(uid):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "message": "已启用 %s" % uid}


def disable(config, uid, reason="manual disable"):
    import raccoon_client as _rc
    if not _rc.pool_for(config["accounts_dir"], trigger_auto=False).disable(uid, reason):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "message": "已停用 %s" % uid}


def remove(config, uid):
    import raccoon_client as _rc
    if not _rc.pool_for(config["accounts_dir"], trigger_auto=False).remove(uid):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "deleted": True, "message": "已删除 %s" % uid}


def clear_cooldown(config, uid):
    import raccoon_client as _rc
    if not _rc.pool_for(config["accounts_dir"], trigger_auto=False).clear_cooldown(uid):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "message": "已清冷却 %s" % uid}


def set_note(config, uid, note):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    if not pool.set_note(uid, note):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "uid": uid, "note": pool.get(uid).note}


def set_group(config, uid, group):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    if not pool.set_group(uid, group):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "uid": uid, "group": pool.get(uid).group}


def set_weight(config, uid, weight):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    if not pool.set_weight(uid, weight):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "uid": uid, "weight": pool.get(uid).weight}


def set_reserve_credits(config, uid, value):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    if not pool.set_reserve_credits(uid, value):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "uid": uid, "reserve_credits": pool.get(uid).reserve_credits}


def set_disabled_models(config, uid, models):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    if not pool.set_disabled_models(uid, models):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "uid": uid, "disabled_models": list(pool.get(uid).disabled_models)}


def set_tasks_enabled(config, uid, enabled):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    if not pool.set_tasks_enabled(uid, enabled):
        raise RaccoonNotFound("account not found")
    _rc.invalidate_overview()
    return {"ok": True, "uid": uid, "tasks_enabled": bool(pool.get(uid).tasks_enabled)}


def test_account(config, uid):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    acct = pool.get(uid)
    if acct is None:
        raise RaccoonNotFound("account not found")
    if acct.restricted():
        return {"ok": False, "uid": acct.uid,
                "message": "账号风控冷却中，已暂停所有上游请求"}
    try:
        _rc._ensure_token(acct, config)
        _, _, _, prof = _rc.get_user_info(acct, config)
        with acct._lock:
            if prof.get("device_state"):
                acct.auth["device_bound"] = prof["device_state"]
                acct.auth["device_checked_at"] = _beijing_iso()
                acct.auth = _rc.save_auth(pool.accounts_dir, acct.auth)
        models = _rc.ensure_models(acct, config, force=True, timeout=15.0)
        bal = _rc.fetch_balance(acct, config, timeout=15.0)
        pool.note_success(acct, count_hourly=False)
        _rc.invalidate_overview()
        return {
            "ok": True,
            "uid": acct.uid,
            "models": len(models),
            "credits": bal["remain"],
            "device_bound": prof.get("device_state") or "",
            "message": "连接正常",
        }
    except RaccoonError as exc:
        return {"ok": False, "uid": acct.uid, "message": str(exc)[:300]}


def refresh_credits(config, uids=None, timeout=None):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    uid_set = _normalize_uids(uids)
    refreshed = 0
    errors = []
    for acct in list(pool.accounts):
        if uid_set is not None:
            if acct.uid not in uid_set:
                continue
        elif acct.disabled:
            continue
        if acct.restricted():
            continue
        try:
            _rc._ensure_token(acct, config, timeout=timeout)
            _rc.fetch_balance(acct, config, timeout=float(timeout) if timeout else 15.0)
            refreshed += 1
        except RaccoonError as exc:
            errors.append("%s: %s" % (acct.nickname, str(exc)[:160]))
    _rc.invalidate_overview()
    return {
        "ok": not errors,
        "refreshed": refreshed,
        "errors": errors[:3],
        "message": "已刷新 %d 个小浣熊账号积分" % refreshed,
    }


def _classify_keepalive_error(exc):
    if isinstance(exc, RaccoonAuthError):
        if str(getattr(exc, "code", "") or "") == "REFRESH_UNCERTAIN":
            return "uncertain", True
        return "auth_rejected", False
    status = getattr(exc, "status", None)
    if isinstance(exc, RaccoonUnavailable) or status is None or status >= 500:
        return "uncertain", True
    return "error", False


def keepalive(config, uids=None, timeout=None):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    uid_set = _normalize_uids(uids)
    refreshed = 0
    failed = 0
    auth_rejected = 0
    uncertain = 0
    errors = []
    skew = float(config.get("refresh_skew_seconds", REFRESH_SKEW))
    if uid_set is not None:
        accounts = [
            acct for acct in list(pool.accounts)
            if acct.uid in uid_set and not acct.disabled
        ]
    else:
        accounts = [
            acct for acct in list(pool.accounts)
            if not acct.disabled and getattr(acct, "tasks_enabled", True)
        ]
    random.shuffle(accounts)
    attempted = 0
    for acct in accounts:
        if acct.restricted():
            continue
        needs_net = (not acct.session_capped()
                     and acct.can_refresh()
                     and acct.needs_refresh(skew))
        if needs_net:
            if attempted > 0:
                delay = raccoon_settings.sample_checkin_delay(config["accounts_dir"])
                if delay > 0:
                    time.sleep(delay)
            attempted += 1
        try:
            if _rc._ensure_token(acct, config, force=False, timeout=timeout):
                refreshed += 1
        except RaccoonError as exc:
            failed += 1
            kind, token_state_uncertain = _classify_keepalive_error(exc)
            if kind == "auth_rejected":
                auth_rejected += 1
            elif kind == "uncertain":
                uncertain += 1
            errors.append({
                "uid": getattr(acct, "uid", ""),
                "label": (getattr(acct, "nickname", "")
                          or getattr(acct, "uid", "") or "unknown"),
                "kind": kind,
                "token_state_uncertain": token_state_uncertain,
                "status": getattr(exc, "status", None),
                "message": str(exc).strip() or exc.__class__.__name__,
            })
    _rc.invalidate_overview()
    checked_total = len(accounts) if uid_set is not None else len(pool.accounts)
    ok = (failed == 0)
    if ok:
        message = "已检查 %d 个账号，续期 %d 个" % (checked_total, refreshed)
    else:
        parts = [
            "已检查 %d 个账号，续期 %d 个，失败 %d 个"
            % (checked_total, refreshed, failed)
        ]
        if auth_rejected:
            parts.append("拒签需重登 %d 个" % auth_rejected)
        if uncertain:
            parts.append("网络/服务端结果不确定 %d 个" % uncertain)
        parts.append("首个错误（%s）：%s"
                     % (errors[0]["label"], errors[0]["message"]))
        message = "，".join(parts)
    return {
        "ok": ok,
        "refreshed": refreshed,
        "failed": failed,
        "auth_rejected": auth_rejected,
        "uncertain": uncertain,
        "errors": errors,
        "message": message,
    }


def set_all(config, enabled, uids=None, reason=""):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    uid_set = _normalize_uids(uids)
    targets = [
        acct for acct in list(pool.accounts)
        if uid_set is None or acct.uid in uid_set
    ]
    updated = 0
    skipped_full = 0
    for acct in targets:
        if enabled:
            if acct.disabled and acct.proxy_slot:
                try:
                    _check_slot_cap(pool, acct.proxy_slot)
                except RaccoonSlotFullError:
                    skipped_full += 1
                    continue
            if pool.enable(acct.uid):
                updated += 1
        else:
            if pool.disable(acct.uid, reason=reason or "manual disable"):
                updated += 1
    _rc.invalidate_overview()
    msg = ("已启用 %d 个小浣熊账号" if enabled else "已停用 %d 个小浣熊账号") % updated
    if skipped_full:
        msg += "（%d 个因代理槽已满额跳过）" % skipped_full
    return {
        "ok": True,
        "enabled": bool(enabled),
        "updated": updated,
        "skipped_full": skipped_full,
        "total": len(targets),
        "message": msg,
    }


def apply_proxy_slots(accounts_dir, slots=None):
    import raccoon_client as _rc
    _rc.pool_for(accounts_dir, trigger_auto=False).apply_proxy_slots(slots)


def set_proxy_slot(config, uid, slot_id):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    acct = pool.get(uid)
    if acct is None:
        raise RaccoonNotFound("account not found")
    slot_id = str(slot_id or "").strip()
    if slot_id and slot_id != acct.proxy_slot and not acct.disabled:
        _check_slot_cap(pool, slot_id)
    with acct._lock:
        acct.proxy_slot = slot_id
        acct.auth["proxySlot"] = slot_id
        acct.auth = _rc.save_auth(pool.accounts_dir, acct.auth)
    pool.apply_proxy_slots()
    _rc.invalidate_overview()
    return {
        "ok": True,
        "uid": acct.uid,
        "proxy_slot": acct.proxy_slot,
        "proxy": acct.proxy,
        "message": "出口已更新",
    }


def drop_missing_bindings(accounts_dir, slots):
    import raccoon_client as _rc
    valid = {entry["id"] for entry in (slots or ())}
    pool = _rc.pool_for(accounts_dir, trigger_auto=False)
    changed = 0
    for acct in list(pool.accounts):
        if acct.proxy_slot and acct.proxy_slot not in valid:
            with acct._lock:
                acct.proxy_slot = ""
                acct.auth.pop("proxySlot", None)
                acct.auth.pop("proxy_slot", None)
                acct.auth = _rc.save_auth(accounts_dir, acct.auth)
            changed += 1
    pool.apply_proxy_slots(slots)
    return changed


# ---- 自「原分节」分节迁入 ----
_HEALTH_CACHE = {"at": 0.0, "value": {}}
