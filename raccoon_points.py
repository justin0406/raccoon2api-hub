# -*- coding: utf-8 -*-
"""积分查询、流水对账与每日签到。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import datetime
import os
import random
import threading
import time
import urllib.parse
import raccoon_settings

from raccoon_base import (
    BILLS_INCOME_QUERY, BILLS_RECENT_QUERY, BILLS_V2_LIMIT, BILLS_V2_MAX_PAGES,
    DEFAULTS, EP_BALANCE, EP_BILLS, EP_DAILY_CLAIM_PREPARE, EP_SETTING_INFO,
    _BEIJING_TZ, _beijing_iso, _beijing_today, _parse_iso_seconds,
)
from raccoon_errors import RaccoonBadRequest, RaccoonError, RaccoonNotFound, RaccoonServerError


# ---------------------------------------------------------------------------
# 积分查询、流水对账与每日签到
# ---------------------------------------------------------------------------

def fetch_balance(acct, cfg=None, timeout=15.0):
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    headers = _rc._auth_headers(acct, cfg)
    data = _rc._json_http("GET", _rc.POINTS_BASE + EP_BALANCE, headers=headers,
                      timeout=float(timeout), proxy=getattr(acct, "proxy", ""), unwrap=True)
    remain = _rc._as_float(data.get("available_points"))
    if remain is None:
        raise RaccoonServerError("小浣熊积分响应缺少 available_points", status=502)
    daily = _rc._as_float(data.get("daily_points")) or 0.0
    monthly = _rc._as_float(data.get("monthly_points")) or 0.0
    reward = _rc._as_float(data.get("reward_points")) or 0.0
    topup = _rc._as_float(data.get("topup_points")) or 0.0
    with acct._lock:
        acct.auth["credit"] = remain
        acct.auth["credit_daily"] = daily
        acct.auth["credit_monthly"] = monthly
        acct.auth["credit_reward"] = reward
        acct.auth["credit_topup"] = topup
        acct.auth["credit_at"] = _beijing_iso()
        acct.auth = _rc.save_auth(acct.pool.accounts_dir, acct.auth)
    return {
        "remain": remain,
        "daily": daily,
        "monthly": monthly,
        "reward": reward,
        "topup": topup,
        "unit": "积分",
    }


def _fetch_income_bills_v2(acct, cfg=None, headers=None, timeout=15.0):
    """v2 收入流水（cursor 分页，最多 5 页）；只在 v1 失败时调用。"""
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    headers = headers or _rc._auth_headers(acct, cfg)
    proxy = getattr(acct, "proxy", "")
    items = []
    cursor = ""
    seen_cursors = set()
    for _page in range(max(1, int(BILLS_V2_MAX_PAGES))):
        query = "paging.limit=%d&type=income" % int(BILLS_V2_LIMIT)
        if cursor:
            query += "&cursor=" + urllib.parse.quote(str(cursor), safe="")
        data = _rc._json_http("GET", _rc.POINTS_V2_BASE + EP_BILLS + "?" + query,
                              headers=headers, timeout=float(timeout),
                              proxy=proxy, unwrap=True)
        page_items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(page_items, list):
            break
        items.extend(page_items)
        paging = data.get("paging") if isinstance(data.get("paging"), dict) else {}
        nxt = data.get("next_cursor")
        if nxt in (None, ""):
            nxt = paging.get("next_cursor")
        nxt = str(nxt or "").strip()
        if not nxt or not page_items or nxt in seen_cursors:
            break
        seen_cursors.add(nxt)
        cursor = nxt
    return items


def fetch_income_bills(acct, cfg=None, timeout=15.0):
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    headers = _rc._auth_headers(acct, cfg)
    proxy = getattr(acct, "proxy", "")
    try:
        data = _rc._json_http("GET", _rc.POINTS_BASE + EP_BILLS + "?" + BILLS_INCOME_QUERY,
                              headers=headers, timeout=float(timeout),
                              proxy=proxy, unwrap=True)
        return data.get("items") or []
    except RaccoonError:
        # v1 对部分 OAuth 票恒 403（magpie#1833 42/42），12-27 又有 v1/v2 同时 403 样本；
        # 只在 v1 失败时回落 v2 分页，不动 POINTS_BASE（fetch_balance 仍走 v1）。
        return _fetch_income_bills_v2(acct, cfg, headers=headers, timeout=timeout)


def fetch_recent_bills(acct, cfg=None, limit=100, timeout=15.0):
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    lim = min(max(1, int(limit)), 200)
    headers = _rc._auth_headers(acct, cfg)
    data = _rc._json_http("GET", _rc.POINTS_BASE + EP_BILLS + "?" + (BILLS_RECENT_QUERY % lim),
                      headers=headers, timeout=float(timeout),
                      proxy=getattr(acct, "proxy", ""), unwrap=True)
    return data.get("items") or []


def _earliest_daily_expiry(items):
    import raccoon_client as _rc
    now_ts = time.time()
    by_exp = {}
    for row in items or ():
        if not isinstance(row, dict) or row.get("biz_type") != "daily_grant":
            continue
        exp = _parse_iso_seconds(row.get("expire_at"))
        if exp <= now_ts:
            continue
        pts = _rc._as_float(row.get("points")) or 0.0
        if pts > 0:
            exp_i = int(exp)
            by_exp[exp_i] = by_exp.get(exp_i, 0.0) + pts
    if not by_exp:
        return 0, 0.0
    earliest = min(by_exp)
    return earliest, by_exp[earliest]


def _check_daily_grant(items):
    import raccoon_client as _rc
    today = _beijing_today()
    today_ok = False
    ever_ok = False
    for row in items or ():
        if not isinstance(row, dict) or row.get("biz_type") != "daily_grant":
            continue
        # 实到账才计数：points 缺失或 0 的 daily_grant 行不算到账（对齐 bridge v0.1.3）。
        if (_rc._as_float(row.get("points")) or 0.0) <= 0:
            continue
        ever_ok = True
        # created_at 才是发放时刻；grant_at 是账期零点（另一项目的 E-041 实测）。
        stamp = str(row.get("created_at") or row.get("grant_at") or "")
        if len(stamp) >= 10 and stamp[:10] == today:
            today_ok = True
    return today_ok, ever_ok


def credit_detail(config, uid):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"], trigger_auto=False)
    acct = pool.get(uid)
    if acct is None:
        raise RaccoonNotFound("account not found")
    _rc._ensure_token(acct, config)
    bal = _rc.fetch_balance(acct, config)
    try:
        income_items = _rc.fetch_income_bills(acct, config)
    except RaccoonError:
        income_items = []
    try:
        recent_items = fetch_recent_bills(acct, config, limit=100)
    except RaccoonError:
        recent_items = []
    exp_ts, exp_pts = _earliest_daily_expiry(income_items)
    if exp_ts:
        with acct._lock:
            acct.auth["credit_expire"] = exp_ts
            acct.auth["credit_expire_points"] = exp_pts
            acct.auth = _rc.save_auth(pool.accounts_dir, acct.auth)
    device_state = str(acct.auth.get("device_bound") or "")
    try:
        _, _, _, prof = _rc.get_user_info(acct, config)
        if prof.get("device_state"):
            device_state = prof["device_state"]
            with acct._lock:
                acct.auth["device_bound"] = device_state
                acct.auth["device_checked_at"] = _beijing_iso()
                acct.auth = _rc.save_auth(pool.accounts_dir, acct.auth)
    except RaccoonError:
        pass
    spent_7d = 0.0
    spent_today = 0.0
    today = _beijing_today()
    cutoff = time.time() - 7 * 86400
    sources_agg = {}
    for row in recent_items or income_items:
        if not isinstance(row, dict):
            continue
        pts = _rc._as_float(row.get("points")) or 0.0
        created = str(row.get("created_at") or "")
        if pts < 0:
            ts = _parse_iso_seconds(created)
            if ts >= cutoff:
                spent_7d += -pts
            if len(created) >= 10 and created[:10] == today:
                spent_today += -pts
            continue
        if pts == 0:
            continue
        label = str(row.get("event_name") or "")
        biz = str(row.get("biz_type") or "")
        if biz == "daily_grant":
            key, name = "daily", "每日积分"
        elif "新人" in label:
            key, name = "new_user", "新人注册礼包"
        elif "桌面" in label:
            key, name = "desktop_login", "桌面端登录奖励"
        elif "手机" in label or "移动" in label:
            key, name = "mobile_login", "移动端登录奖励"
        else:
            key, name = "other", "其它奖励"
        bucket = sources_agg.setdefault(key, {"key": key, "name": name, "points": 0.0, "count": 0, "last_at": ""})
        bucket["points"] += pts
        bucket["count"] += 1
        if created > bucket["last_at"]:
            bucket["last_at"] = created
    wallet = [
        {"name": "每日积分", "remain": bal["daily"], "size": bal["daily"], "unit": "积分",
         "expire": exp_ts if bal["daily"] > 0 else 0},
        {"name": "每月会员积分", "remain": bal["monthly"], "size": bal["monthly"], "unit": "积分", "expire": 0},
        {"name": "奖励积分", "remain": bal["reward"], "size": bal["reward"], "unit": "积分", "expire": 0},
        {"name": "充值积分", "remain": bal["topup"], "size": bal["topup"], "unit": "积分", "expire": 0},
    ]
    return {
        "ok": True,
        "uid": acct.uid,
        "nickname": acct.nickname,
        "device_bound": device_state,
        "balance": bal,
        "wallet": [w for w in wallet if w["remain"] > 0],
        "expire": exp_ts,
        "expire_points": exp_pts,
        "spent_today": round(spent_today, 2),
        "spent_7d": round(spent_7d, 2),
        "sources": list(sources_agg.values()),
        "fetched_at": time.time(),
    }


def _checkin_lock(uid, accounts_dir=""):
    # 键含账号目录：多实例共用同一 uid 时互不阻塞（上游 1134fd9 的同类修复）
    key = (os.path.abspath(str(accounts_dir)) if accounts_dir else "", str(uid))
    with _CHECKIN_LOCKS_LOCK:
        lock = _CHECKIN_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _CHECKIN_LOCKS[key] = lock
        return lock


def checkin_account(acct, cfg=None, timeout=15.0):
    lock = _checkin_lock(
        acct.uid, getattr(getattr(acct, "pool", None), "accounts_dir", ""))
    if not lock.acquire(False):
        return {"ok": False, "status": "busy", "credits": 0.0,
                "message": "该账号签到正在进行中，稍后刷新即可"}
    try:
        return _checkin_account(acct, cfg=cfg, timeout=timeout)
    finally:
        lock.release()


def _setting_claim_fields(data):
    """从 setting_info 的 data 提取 daily_point_claim 字段（纯函数）。"""
    import raccoon_client as _rc
    data = data if isinstance(data, dict) else {}
    claim = data.get("daily_point_claim") if isinstance(data.get("daily_point_claim"), dict) else {}
    return {
        "enabled": claim.get("enabled") is True,
        "status": str(claim.get("status") or "").strip().lower(),
        "points": _rc._as_float(claim.get("points")) or 0.0,
        "business_date_timestamp": claim.get("business_date_timestamp"),
        "business_date": str(claim.get("business_date") or "").strip(),
    }


def _claim_business_day(claim):
    """daily_point_claim 的业务日（北京时间 YYYY-MM-DD）；无法判定返回空串。

    business_date_timestamp 是北京业务日零点的毫秒时间戳（兼容秒级输入）。
    """
    if not isinstance(claim, dict):
        return ""
    ts = claim.get("business_date_timestamp")
    if ts is not None and not isinstance(ts, bool):
        try:
            num = float(ts)
        except (TypeError, ValueError):
            num = 0.0
        if num > 0:
            if num > 1e12:
                num /= 1000.0
            try:
                return datetime.datetime.fromtimestamp(num, _BEIJING_TZ).strftime("%Y-%m-%d")
            except (OverflowError, OSError, ValueError):
                pass
    raw = str(claim.get("business_date") or "").strip()
    if len(raw) >= 10:
        return raw[:10]
    return ""


def fetch_daily_claim_state(acct, cfg=None, timeout=15.0):
    """只读 GET setting_info 的 daily_point_claim；失败或缺字段返回 None（不抛）。"""
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    try:
        data = _rc._json_http("GET", _rc.ORIGIN + EP_SETTING_INFO,
                              headers=_rc._auth_headers(acct, cfg),
                              timeout=float(timeout),
                              proxy=getattr(acct, "proxy", ""), unwrap=True)
    except RaccoonError:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("daily_point_claim"), dict):
        return None
    out = _setting_claim_fields(data)
    out["business_day"] = _claim_business_day(out)
    return out


def probe_daily_claim(acct, cfg=None, timeout=15.0):
    """探测今日是否有待领的每日积分。

    上游 2026-12-09 把每日赠送从「登录自动发放」改成手动领取：

        POST /api/web/points/v2/daily-claim/prepare  {}  → {claim_token, points}
        POST /api/web/points/v2/daily-claim  {claim_token, captcha_param}

    第二步要过阿里云验证码 2.0（SceneId 1pkmy0x3），服务端拿不到票据，
    所以这里只做第一步探测：有 claim_token 就说明今天还有分没领。
    """
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    try:
        data = _rc._json_http("POST", _rc.POINTS_V2_BASE + EP_DAILY_CLAIM_PREPARE,
                          headers=_rc._auth_headers(acct, cfg), body_obj={},
                          timeout=float(timeout),
                          proxy=getattr(acct, "proxy", ""), unwrap=True)
    except RaccoonError:
        return {"claimable": False, "points": 0.0, "business_date": ""}
    if not isinstance(data, dict):
        return {"claimable": False, "points": 0.0, "business_date": ""}
    points = _rc._as_float(data.get("points")) or 0.0
    business_date = str(data.get("business_date") or "").strip()
    if business_date and len(business_date) >= 10 and business_date[:10] != _beijing_today():
        # prepare 在业务日尚未切换时会发昨日槽位：不能报「待人工领取」。
        return {"claimable": False, "points": 0.0, "business_date": business_date,
                "not_yet": True}
    return {
        "claimable": bool(str(data.get("claim_token") or "").strip()),
        "points": points,
        "business_date": business_date,
    }


def _checkin_account(acct, cfg=None, timeout=15.0):
    import raccoon_client as _rc
    cfg = cfg or getattr(acct.pool, "config", DEFAULTS)
    bal = _rc.fetch_balance(acct, cfg, timeout=timeout)
    credits = bal["remain"]
    today = _beijing_today()
    try:
        income_items = _rc.fetch_income_bills(acct, cfg, timeout=timeout)
        today_ok, ever_ok = _check_daily_grant(income_items)
        bill_err = None
    except RaccoonError as exc:
        # ① 不再拿 bal["daily"] > 0 兜底：daily_points 是近 7 天未用完的每日池余量，
        # 账单接口报错时会把今天没领误判成已到账并写 checked_in 锁死全天。
        income_items = []
        today_ok = False
        ever_ok = False
        bill_err = exc

    def _mark_already(message):
        res = {"ok": True, "status": "already", "credits": credits,
               "message": message, "checked_at": _beijing_iso()}
        acct.checkin = res
        with acct._lock:
            acct.auth["checked_in"] = today
            acct.auth = _rc.save_auth(acct.pool.accounts_dir, acct.auth)
        acct.pool.save_state()
        return res

    if today_ok:
        return _mark_already("今日每日积分已到账")

    # ② setting_info.daily_point_claim 只读辅助确认：账单比 setting_info 晚 7–12 秒
    # 入账；必须 enabled 且业务日为北京今日才采信 claimed（防跨日残留），
    # 业务日明确非今日时判 pending（上游业务日尚未切换）。
    claim_info = _rc.fetch_daily_claim_state(acct, cfg, timeout=timeout)
    claim_day = str((claim_info or {}).get("business_day") or "")
    claim_status = str((claim_info or {}).get("status") or "")
    if claim_info and claim_info.get("enabled"):
        if claim_day and claim_day != today:
            res = {"ok": False, "status": "pending", "credits": credits,
                   "message": "上游每日积分业务日尚未切换（当前业务日 %s），稍后再试" % claim_day,
                   "checked_at": _beijing_iso()}
            acct.checkin = res
            acct.pool.save_state()
            return res
        if claim_status == "claimed" and claim_day == today:
            return _mark_already("今日每日积分已到账（setting_info 确认）")
        if claim_status == "claimable" and claim_day == today:
            points = float(claim_info.get("points") or 0.0)
            res = {"ok": False, "status": "manual", "credits": credits,
                   "pending_points": points, "claim_url": _rc.CLAIM_PAGE,
                   "message": "今日 %g 积分待人工领取（上游要求验证码）" % points,
                   "checked_at": _beijing_iso()}
            acct.checkin = res
            # 不打 checked_in：manual 只代表「有领取槽」，不等于已处理。
            acct.pool.save_state()
            return res

    # 旧接口（desktop/mobile login points grant）自 2026-12-09 起恒返回
    # granted:false，不再重试它们；改为探测 v2 daily-claim 是否有待领额度。
    claim = probe_daily_claim(acct, cfg, timeout=timeout)
    if claim.get("not_yet"):
        res = {"ok": False, "status": "pending", "credits": credits,
               "message": "上游每日积分业务日尚未切换（%s），稍后再试"
                          % (claim.get("business_date") or "未知"),
               "checked_at": _beijing_iso()}
        acct.checkin = res
        acct.pool.save_state()
        return res
    if claim["claimable"]:
        # prepare 只代表「今天有领取槽」，不代表没领到：实测上游在 web 客户端
        # 无验证码放行时，到账记录会比 prepare 晚几秒落库（2026-12-12 00:10:32
        # 探测 → 00:10:35 到账）。所以再等一拍重读流水，避免误报「待人工领取」。
        time.sleep(_rc.DAILY_GRANT_SETTLE_SECONDS)
        try:
            income_items = _rc.fetch_income_bills(acct, cfg, timeout=timeout)
            today_ok, ever_ok = _check_daily_grant(income_items)
            bal = _rc.fetch_balance(acct, cfg, timeout=timeout)
            credits = bal["remain"]
        except RaccoonError:
            pass
        if today_ok:
            res = {"ok": True, "status": "ok", "credits": credits,
                   "message": "本次已到账（探测后自动放行）",
                   "checked_at": _beijing_iso()}
            acct.checkin = res
            with acct._lock:
                acct.auth["checked_in"] = _beijing_today()
                acct.auth = _rc.save_auth(acct.pool.accounts_dir, acct.auth)
            acct.pool.save_state()
            return res
        points = claim["points"]
        res = {"ok": False, "status": "manual", "credits": credits,
               "pending_points": points, "claim_url": _rc.CLAIM_PAGE,
               "message": "今日 %g 积分待人工领取（上游要求验证码）" % points,
               "checked_at": _beijing_iso()}
        acct.checkin = res
        # 不打 auth["checked_in"]：manual 只代表「有领取槽」，不等于已处理。
        # 打上标记会让白天不再重试，误判就再也自愈不了（2026-12-12 凌晨实测
        # 过一次：00:10:32 判 manual，00:10:35 上游其实已到账）。当天重试次数
        # 由 AUTO_CHECKIN_MAX_ATTEMPTS 限流，不会无限撞风控。
        acct.pool.save_state()
        return res

    device_state = str(acct.auth.get("device_bound") or "")
    reg_at = str(acct.auth.get("register_at") or "")
    try:
        _, _, _, prof = _rc.get_user_info(acct, cfg)
        if prof.get("device_state"):
            device_state = prof["device_state"]
        if prof.get("created_at"):
            reg_at = prof["created_at"]
        with acct._lock:
            if device_state:
                acct.auth["device_bound"] = device_state
                acct.auth["device_checked_at"] = _beijing_iso()
            if reg_at:
                acct.auth["register_at"] = reg_at
            acct.auth = _rc.save_auth(acct.pool.accounts_dir, acct.auth)
    except RaccoonError:
        pass

    if reg_at and reg_at[:10] == _beijing_today():
        status, ok, msg = "pending", False, "账号今天注册，每日积分次日首批发放"
    elif bill_err is None and not ever_ok:
        if device_state == "unbound":
            status, ok, msg = "unbound", False, "账号未绑定可信设备，请点「补绑设备」后再试"
        elif not device_state:
            status, ok, msg = "pending", False, "历史上无发放记录且设备状态未知，稍后重试"
        else:
            bound_ts = _parse_iso_seconds(acct.auth.get("device_bound_at"))
            if bound_ts and (time.time() - bound_ts) < 72 * 3600:
                status, ok, msg = "pending", False, "刚绑定可信设备，等待上游首次发放每日积分"
            else:
                status, ok, msg = "ineligible", False, "该账号已绑设备但历史上从未获得每日积分"
    else:
        status, ok, msg = "pending", False, "上游今日尚未发放，稍后再试"
    res = {"ok": ok, "status": status, "credits": credits,
           "device_bound": device_state, "message": msg, "checked_at": _beijing_iso()}
    acct.checkin = res
    acct.pool.save_state()
    return res


def _normalize_uids(uids):
    if uids is None:
        return None
    if (isinstance(uids, str)
            or not isinstance(uids, (list, tuple, set, frozenset))):
        raise RaccoonBadRequest("uids must be a list")
    return {str(u or "").strip() for u in uids if str(u or "").strip()}


def checkin(config, uid="", uids=None):
    depth = getattr(_AUTO_CHECKIN_SUPPRESS, "depth", 0)
    _AUTO_CHECKIN_SUPPRESS.depth = depth + 1
    try:
        return _checkin(config, uid, uids=uids)
    finally:
        _AUTO_CHECKIN_SUPPRESS.depth = depth


def _checkin(config, uid="", uids=None):
    import raccoon_client as _rc
    pool = _rc.pool_for(config["accounts_dir"])
    if uid:
        acct = pool.get(uid)
        if acct is None:
            raise RaccoonNotFound("account not found")
        if acct.restricted():
            return {"uid": acct.uid, "ok": False, "status": "restricted",
                    "message": "账号风控冷却中，已暂停上游请求"}
        _rc._ensure_token(acct, config)
        res = _rc.checkin_account(acct, cfg=config)
        _rc.invalidate_overview()
        return res
    # 只有「纯自动批量」（uid 与 uids 都为空）才受时间窗约束。定时任务
    # raccoon_scheduler 走的正是这条路径；面板单账号「签到」或指定 uids 的
    # 重检属于人工操作，任何时刻都能跑。
    if not uid and not _normalize_uids(uids) and _rc._beijing_hour() < _rc.CHECKIN_EARLIEST_HOUR:
        return {
            "ok": True, "checked": 0, "total": 0, "manual": 0,
            "skipped": True,
            "message": "北京时间 08:00 前不自动签到（凌晨上游账单未同步）",
            "results": [],
        }
    uid_set = _normalize_uids(uids)
    results = []
    pending = []
    now = time.time()
    for acct in list(pool.accounts):
        if uid_set is not None and acct.uid not in uid_set:
            continue
        if acct.disabled:
            continue
        if acct.restricted(now):
            results.append({"uid": acct.uid, "ok": False, "status": "restricted",
                            "message": "账号风控冷却中，已跳过"})
            continue
        if acct.checked_in_today(now):
            results.append({"uid": acct.uid, "ok": True, "status": "already",
                            "message": "今日已签到（已跳过）"})
        else:
            pending.append(acct)
    random.shuffle(pending)
    for idx, acct in enumerate(pending):
        if idx > 0:
            delay = raccoon_settings.sample_checkin_delay(config["accounts_dir"])
            if delay > 0:
                time.sleep(delay)
        try:
            _rc._ensure_token(acct, config)
            results.append({"uid": acct.uid, **_rc.checkin_account(acct, cfg=config)})
        except RaccoonError as exc:
            results.append({"uid": acct.uid, "ok": False, "status": "failed", "message": str(exc)})
    _rc.invalidate_overview()
    ok_count = sum(1 for r in results if r.get("ok"))
    manual = sum(1 for r in results if r.get("status") == "manual")
    message = "已检查 %d 个账号，其中 %d 个今日积分已到账" % (len(results), ok_count)
    if manual:
        message += "；%d 个待人工领取（上游要求验证码）" % manual
    return {
        "ok": all(r.get("ok") for r in results) if results else True,
        "checked": ok_count,
        "total": len(results),
        "manual": manual,
        "message": message,
        "results": results,
    }


def _auto_checkin_worker(accounts, cfg):
    import raccoon_client as _rc
    for acct in accounts:
        if acct.disabled or acct.restricted() or not getattr(acct, "tasks_enabled", True):
            continue
        try:
            _rc._ensure_token(acct, cfg)
            _rc.checkin_account(acct, cfg=cfg)
        except Exception:
            pass


def _maybe_auto_checkin(pool):
    import raccoon_client as _rc
    try:
        if getattr(_AUTO_CHECKIN_SUPPRESS, "depth", 0):
            return
        if not pool.config.get("credits_auto_claim", True):
            return
        # 凌晨上游账单未同步：此时探测必然判不出真实到账状态，跑一次就白烧
        # 一次风控额度，还会把账号标成今日已处理、白天不再重试。
        if _rc._beijing_hour() < _rc.CHECKIN_EARLIEST_HOUR:
            return
        today = _beijing_today()
        now = time.time()
        key = os.path.abspath(str(pool.accounts_dir or "."))
        pending = []
        with _AUTO_CHECKIN_LOCK:
            state = dict(_AUTO_CHECKIN_STATE.get(key) or {})
            for acct in list(pool.accounts):
                if (acct.disabled or acct.restricted(now) or not acct.uid
                        or not getattr(acct, "tasks_enabled", True)):
                    continue
                if acct.checked_in_today(now):
                    continue
                if float(getattr(acct, "cool_until", 0.0) or 0.0) > now:
                    continue
                entry = state.get(acct.uid) or [today, 0, 0.0]
                if entry[0] != today:
                    entry = [today, 0, 0.0]
                if entry[1] >= AUTO_CHECKIN_MAX_ATTEMPTS:
                    continue
                if entry[2] and (now - entry[2]) < AUTO_CHECKIN_RETRY_GAP:
                    continue
                state[acct.uid] = [today, entry[1] + 1, now]
                pending.append(acct)
            _AUTO_CHECKIN_STATE[key] = state
        if not pending:
            return
        threading.Thread(
            target=_auto_checkin_worker, args=(pending, dict(pool.config)),
            name="raccoon-auto-checkin", daemon=True,
        ).start()
    except Exception:
        return


# ---- 自「原分节」分节迁入 ----
_CHECKIN_LOCKS = {}


# ---- 自「原分节」分节迁入 ----
_CHECKIN_LOCKS_LOCK = threading.Lock()


# ---- 自「原分节」分节迁入 ----
_AUTO_CHECKIN_SUPPRESS = threading.local()


# ---- 自「原分节」分节迁入 ----
_AUTO_CHECKIN_LOCK = threading.Lock()


# ---- 自「原分节」分节迁入 ----
_AUTO_CHECKIN_STATE = {}


# ---- 自「原分节」分节迁入 ----
AUTO_CHECKIN_MAX_ATTEMPTS = 3


# ---- 自「原分节」分节迁入 ----
AUTO_CHECKIN_RETRY_GAP = 3600.0
