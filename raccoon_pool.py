# -*- coding: utf-8 -*-
"""账号与账号池。

从 ``raccoon_client.py`` 的原有 ``# ----`` 分节机械搬移而来；行为与拆分前逐字等价。
跨模块的纯工具/常量直接 import；测试会 monkeypatch 或存在循环依赖的名字经
``raccoon_client`` 晚绑定读取，保持拆分前「单模块全局命名空间」下 monkeypatch 的语义。
"""

import json
import os
import random
import threading
import time
import raccoon_settings

from raccoon_errors import RaccoonBadRequest
from raccoon_base import (
    AUTH_COOLDOWN, AUTH_COOLDOWN_MAX, AUTH_ERR_CAP, DEFAULTS, ERR_COOLDOWN,
    ERR_THRESHOLD, EP_CHAT, HOURLY_WINDOW_SECONDS, MODEL_DENIED_COOLDOWN, RATE_ERR_CAP,
    RATE_PENALTY_WINDOW, RATE_WINDOW_SECONDS, REFRESH_SKEW, RESTRICT_JITTER,
    RESTRICT_TTL, RISK_CONTROL_COOLDOWNS, SESSION_CAP_RECOVER, SOFT_COOLDOWN,
    SOFT_COOLDOWN_MAX, _alert_webhook, _beijing_iso, _beijing_today,
    _client_headers, _fmt_duration, _has_valid_refresh_token, _is_iam_token,
    _jwt_expiry_ms, _mask_phone, _normalize_millis, _parse_ts_millis, _strip_bearer,
)
from raccoon_config import _sanitize_auth_doc, accounts_path, delete_auth, load_auths, load_config
from raccoon_http import _risk_control_code
from raccoon_points import _maybe_auto_checkin


# ---------------------------------------------------------------------------
# 账号与账号池
# ---------------------------------------------------------------------------

class RaccoonAccount(object):
    """一个商汤小浣熊账号。"""

    realm = "raccoon"
    product = "raccoon"
    chat_path = EP_CHAT

    def __init__(self, auth, pool):
        self.auth = dict(auth)
        self.pool = pool
        self.uid = str(auth.get("uid") or "")
        self.name = self.uid
        self.nickname = str(auth.get("nickname") or self.uid)
        self.email = str(auth.get("email") or "")
        self.proxy_slot = str(auth.get("proxySlot") or auth.get("proxy_slot") or "").strip()
        self.proxy = ""
        self.disabled = False
        self.disabled_reason = ""
        self.manual_disabled = False
        self.needs_relogin = False
        self.auth_err_count = 0
        self.cool_until = 0.0
        #: 账号级风控限制到期时间（只放内存：重启后重新探测一次，胜过磁盘过期封禁）。
        self.restricted_until = 0.0
        self.err_count = 0
        self.last_error = ""
        self.active_concurrent = 0
        self.max_concurrent = pool.config.get("max_concurrent", 2)
        self.last_used = 0.0
        self.rate_err_count = 0
        self.recent_requests = []
        self.recent_successes = []
        self.recent_429s = []
        self.model_cool_until = {}
        self.models = []
        self.model_unusable = {}
        self.models_fetched_at = 0.0
        self.checkin = None
        self.note = ""
        self.group = ""
        self.weight = 1
        self.reserve_credits = None
        self.disabled_models = []
        self.tasks_enabled = True
        self.info = None
        self.info_fetched_at = 0.0
        self._lock = threading.RLock()
        self._refresh_lock = threading.RLock()
        self._models_lock = threading.RLock()
        self._info_lock = threading.RLock()

    def chat_base_url(self):
        import raccoon_client as _rc
        return _rc.LLM_BASE

    def access_token(self):
        with self._lock:
            return _strip_bearer(self.auth.get("access_token") or "")

    def refresh_token_value(self):
        with self._lock:
            return _strip_bearer(self.auth.get("refresh_token") or "")

    def is_iam(self):
        return _is_iam_token(self.access_token())

    def session_capped(self):
        with self._lock:
            return bool(self.auth.get("session_capped"))

    def can_refresh(self):
        with self._lock:
            if self.auth.get("session_capped"):
                return False
            at = _strip_bearer(self.auth.get("access_token") or "")
            rt = _strip_bearer(self.auth.get("refresh_token") or "")
            return _has_valid_refresh_token(at, rt)

    def desktop_imported(self):
        """凭据是否来自官方桌面端快照（默认不自动续期，避免把桌面端顶掉登录）。"""
        with self._lock:
            return str(self.auth.get("source") or "") == "desktop"

    def expires_at(self):
        with self._lock:
            ms = _parse_ts_millis(self.auth.get("expires_at"))
            if not ms:
                at = self.auth.get("access_token") or ""
                if at:
                    ms = _jwt_expiry_ms(at)
            return ms / 1000.0 if ms > 0 else 0.0

    def token_remaining(self):
        exp = self.expires_at()
        if not exp:
            return 0.0
        return max(0.0, exp - time.time())

    def expired(self):
        exp = self.expires_at()
        return bool(exp and exp <= time.time())

    def expiring_soon(self, skew=REFRESH_SKEW):
        exp = self.expires_at()
        return bool(exp and (exp - time.time()) <= float(skew))

    def needs_refresh(self, skew=REFRESH_SKEW):
        with self._lock:
            if self.auth.get("session_capped"):
                return False
            if not self.can_refresh():
                return False
            exp = self.expires_at()
            if not exp:
                return False
            return (time.time() + float(skew)) >= exp

    def update_tokens(self, access, refresh="", expires_at_ms=0, uid="", nickname=""):
        import raccoon_client as _rc
        with self._lock:
            if access:
                self.auth["access_token"] = _strip_bearer(access)
            if refresh and _has_valid_refresh_token(self.auth.get("access_token"), refresh):
                self.auth["refresh_token"] = _strip_bearer(refresh)
            elif _is_iam_token(self.auth.get("access_token")):
                self.auth.pop("refresh_token", None)
            if expires_at_ms and expires_at_ms > 0:
                self.auth["expires_at"] = _normalize_millis(expires_at_ms)
            else:
                exp = _jwt_expiry_ms(self.auth.get("access_token"))
                if exp > 0:
                    self.auth["expires_at"] = exp
            if uid and str(uid).strip():
                self.uid = str(uid).strip()
                self.name = self.uid
                self.auth["uid"] = self.uid
            if nickname and str(nickname).strip():
                self.nickname = str(nickname).strip()
                self.auth["nickname"] = self.nickname
            exp_ms = _parse_ts_millis(self.auth.get("expires_at"))
            if self.auth.get("session_capped") and exp_ms > int((time.time() + SESSION_CAP_RECOVER) * 1000):
                self.auth["session_capped"] = False
            # 续期成功即解除「结果未知」标记（新 RT 会改 digest，同 RT 成功也解除）
            for _uncertain_key in ("refresh_uncertain_digest", "refresh_uncertain_at",
                                   "refresh_uncertain_reason"):
                self.auth.pop(_uncertain_key, None)
            self.auth["updated_at"] = int(time.time())
            self.auth = _rc.save_auth(self.pool.accounts_dir, self.auth)
            self.needs_relogin = False
            self.auth_err_count = 0
            if not self.manual_disabled:
                self.disabled = False
                self.disabled_reason = ""
                self.last_error = ""

    def mark_session_capped(self):
        import raccoon_client as _rc
        with self._lock:
            self.auth["session_capped"] = True
            self.auth = _rc.save_auth(self.pool.accounts_dir, self.auth)
            self.needs_relogin = True
            self.last_error = "会话已达 30 天上限，需重新登录或同步官方客户端"

    def reserve_hit(self):
        with self._lock:
            rc = self.reserve_credits
        if rc is None or rc <= 0:
            return False
        avail = self.available_credits()
        if avail is None:
            return False
        return avail <= rc

    def healthy(self, now=None):
        now = time.time() if now is None else now
        if self.reserve_hit():
            return False
        return ((not self.disabled) and (not self.needs_relogin)
                and now >= self.cool_until and now >= self.restricted_until)

    def checked_in_today(self, now=None):
        today = _beijing_today(now)
        entry = self.checkin if isinstance(self.checkin, dict) else {}
        if entry.get("ok") and str(entry.get("checked_at") or "").startswith(today):
            return True
        with self._lock:
            return str(self.auth.get("checked_in") or "") == today

    def has_model(self, model):
        import raccoon_client as _rc
        return _rc.model_for_account(model, self.models) is not None

    def model_for(self, model):
        """该账号目录里接单这个请求模型的写法（bare ↔ -p 映射）；None=不接单。"""
        import raccoon_client as _rc
        return _rc.model_for_account(model, self.models)

    def model_usable(self, model, now=None):
        mid = str(model or "").strip().lower()
        if not mid:
            return True
        now = time.time() if now is None else now
        with self._lock:
            if mid in self.disabled_models:
                return False
            until = self.model_cool_until.get(mid)
            if until is not None:
                if now < float(until):
                    return False
                self.model_cool_until.pop(mid, None)
        entry = self.model_unusable.get(mid)
        if not entry:
            return True
        ttl = float(self.pool.config.get("model_unusable_ttl_seconds", 1800.0))
        return (now - float(entry[1])) >= ttl

    def record_request(self, now=None):
        now = time.time() if now is None else float(now)
        cutoff = now - RATE_WINDOW_SECONDS
        with self._lock:
            self.recent_requests = [ts for ts in self.recent_requests if ts >= cutoff]
            self.recent_requests.append(now)

    def recent_request_count(self, now=None):
        now = time.time() if now is None else float(now)
        cutoff = now - RATE_WINDOW_SECONDS
        with self._lock:
            self.recent_requests = [ts for ts in self.recent_requests if ts >= cutoff]
            return len(self.recent_requests)

    def record_hourly_success(self, now=None):
        """记录一次成功上游调用（滚动 1h；只放内存，与上游 Go 预算同语义）。"""
        now = time.time() if now is None else float(now)
        cutoff = now - HOURLY_WINDOW_SECONDS
        with self._lock:
            self.recent_successes = [ts for ts in self.recent_successes if ts >= cutoff]
            self.recent_successes.append(now)

    def recent_success_count(self, now=None):
        now = time.time() if now is None else float(now)
        cutoff = now - HOURLY_WINDOW_SECONDS
        with self._lock:
            self.recent_successes = [ts for ts in self.recent_successes if ts >= cutoff]
            return len(self.recent_successes)

    def hourly_available(self, now=None):
        limit = int(self.pool.config.get("hourly_limit", DEFAULTS["hourly_limit"]) or 0)
        if limit <= 0:
            return True
        return self.recent_success_count(now) < limit

    def restricted(self, now=None):
        now = time.time() if now is None else float(now)
        return now < self.restricted_until

    def record_429(self, now=None):
        now = time.time() if now is None else float(now)
        cutoff = now - RATE_PENALTY_WINDOW
        with self._lock:
            self.recent_429s = [ts for ts in self.recent_429s if ts >= cutoff]
            self.recent_429s.append(now)

    def recent_429_count(self, now=None):
        now = time.time() if now is None else float(now)
        cutoff = now - RATE_PENALTY_WINDOW
        with self._lock:
            self.recent_429s = [ts for ts in self.recent_429s if ts >= cutoff]
            return len(self.recent_429s)

    def available_credits(self):
        with self._lock:
            raw = self.auth.get("credit")
        if raw is None or isinstance(raw, bool):
            return None
        try:
            return float(raw)
        except (TypeError, ValueError):
            return None

    def set_model_cooldown(self, model, delay, now=None):
        mid = str(model or "").strip().lower()
        if not mid or delay <= 0:
            return
        now = time.time() if now is None else float(now)
        with self._lock:
            self.model_cool_until[mid] = max(
                float(self.model_cool_until.get(mid, 0.0)), now + float(delay))

    def clear_model_cooldown(self, model=None):
        with self._lock:
            if model:
                self.model_cool_until.pop(str(model).strip().lower(), None)
            else:
                self.model_cool_until.clear()

    def active_model_cooldowns(self, now=None):
        now = time.time() if now is None else float(now)
        out = {}
        with self._lock:
            expired = []
            for mid, until in self.model_cool_until.items():
                if now < float(until):
                    out[mid] = max(1, int(round(float(until) - now)))
                else:
                    expired.append(mid)
            for mid in expired:
                self.model_cool_until.pop(mid, None)
        return out

    def mark_model_unusable(self, model, reason):
        mid = str(model or "").strip().lower()
        if mid:
            self.model_unusable[mid] = (str(reason or "")[:160], time.time())

    def mark_model_usable(self, model):
        mid = str(model or "").strip().lower()
        if mid:
            self.model_unusable.pop(mid, None)

    def view(self):
        import raccoon_client as _rc
        now = time.time()
        cooling = (not self.disabled) and now < self.cool_until
        reason = self.disabled_reason or self.last_error
        with self._lock:
            auth_copy = dict(self.auth)
        credit_val = auth_copy.get("credit")
        credits = None
        if credit_val is not None:
            try:
                remain_val = float(credit_val)
            except (TypeError, ValueError):
                remain_val = None
            if remain_val is not None:
                credits = {
                    "remain": remain_val,
                    "daily": float(auth_copy.get("credit_daily") or 0),
                    "monthly": float(auth_copy.get("credit_monthly") or 0),
                    "reward": float(auth_copy.get("credit_reward") or 0),
                    "topup": float(auth_copy.get("credit_topup") or 0),
                    "expiring": float(auth_copy.get("credit_expire_points") or 0),
                    "expire_at": int(auth_copy.get("credit_expire") or 0),
                    "unit": "积分",
                }
        exp_ts = self.expires_at()
        checkin = self.checkin
        if isinstance(checkin, dict) and checkin.get("status") == "manual":
            # 领取入口以当前 CLAIM_PAGE 为准：state.json 里存的可能是旧地址。
            checkin = dict(checkin)
            checkin["claim_url"] = _rc.CLAIM_PAGE
        return {
            "name": self.name,
            "uid": self.uid,
            "nickname": self.nickname,
            "user_name": self.nickname,
            "email": self.email,
            "phone": _mask_phone(str(auth_copy.get("phone") or "")),
            "credits": credits,
            "checkin": checkin,
            "disabled": self.disabled,
            "needs_relogin": bool(self.needs_relogin),
            "session_capped": bool(auth_copy.get("session_capped")),
            "can_refresh": self.can_refresh(),
            "refresh_uncertain": bool(_rc.refresh_uncertain(self)),
            "is_iam": self.is_iam(),
            "device_bound": str(auth_copy.get("device_bound") or ""),
            "client_device_id": str(auth_copy.get("client_device_id") or ""),
            "cooling": cooling,
            "until": (time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(self.cool_until))
                      if cooling else ""),
            "restricted": bool(now < self.restricted_until),
            "restricted_until": (time.strftime("%Y-%m-%dT%H:%M:%S",
                                               time.localtime(self.restricted_until))
                                 if now < self.restricted_until else ""),
            "err_count": self.err_count,
            "rate_err_count": self.rate_err_count,
            "rpm_1m": self.recent_request_count(now),
            "recent_429": self.recent_429_count(now),
            "model_cooldowns": self.active_model_cooldowns(now),
            "reason": reason,
            "last_error": self.last_error,
            "active_concurrent": self.active_concurrent,
            "max_concurrent": self.max_concurrent,
            "hourly_limit": int(self.pool.config.get("hourly_limit", DEFAULTS["hourly_limit"]) or 0),
            "hourly_used": self.recent_success_count(now),
            "token_remaining": _fmt_duration(self.token_remaining()) if exp_ts else "",
            "expires_at": (time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(exp_ts))
                           if exp_ts else ""),
            "models": len(self.models),
            "proxy_slot": self.proxy_slot,
            "proxy": self.proxy,
            "note": self.note,
            "group": self.group,
            "weight": int(self.weight or 1),
            "reserve_credits": self.reserve_credits,
            "reserve_hit": self.reserve_hit(),
            "disabled_models": list(self.disabled_models),
            "tasks_enabled": bool(self.tasks_enabled),
        }


#: 错误类状态落盘的合并窗口（秒）：窗口内多次写合并成一次原子写
STATE_SAVE_DELAY = 1.5


class RaccoonPool(object):
    def __init__(self, accounts_dir, config):
        self.accounts_dir = accounts_dir
        self.folder = accounts_path(accounts_dir)
        self.state_file = os.path.join(self.folder, "state.json")
        self.config = dict(config)
        self.accounts = []
        # 账号/目录变更计数：供 catalog_id_set 等进程内缓存做失效判断
        self.version = 0
        self._lock = threading.RLock()
        self._release_cond = threading.Condition()
        self._affinity = {}
        # state.json 合并写：note_error/note_rate_limit/note_auth_failure 这类错误风暴
        # 热路径不每个请求 fsync，而是 1.5s 窗口内合并成一次原子写；save_state()
        # 默认仍然立即落盘（管理操作/测试可随时强制 flush）。
        self.save_delay = STATE_SAVE_DELAY
        self._save_timer_lock = threading.Lock()
        self._save_dirty = False
        self._save_timer = None
        self.load()

    def load(self):
        auths = load_auths(self.accounts_dir)
        state = self._load_state()
        accounts = []
        for auth in auths:
            acct = RaccoonAccount(auth, self)
            entry = state.get(acct.uid) or {}
            acct.err_count = int(entry.get("err_count") or 0)
            acct.cool_until = float(entry.get("cool_until") or 0)
            acct.restricted_until = float(entry.get("restricted_until") or 0)
            acct.disabled = bool(entry.get("disabled"))
            acct.disabled_reason = str(entry.get("reason") or "")
            acct.last_error = str(entry.get("last_error") or "")
            acct.manual_disabled = entry.get("manual_disabled") is True
            acct.needs_relogin = bool(entry.get("needs_relogin")) or bool(acct.auth.get("session_capped"))
            acct.auth_err_count = int(entry.get("auth_err_count") or 0)
            acct.note = str(entry.get("note") or "")[:200]
            acct.group = str(entry.get("group") or "").strip()[:40]
            try:
                w = int(entry.get("weight") or 1)
            except (TypeError, ValueError):
                w = 1
            acct.weight = max(1, min(100, w))
            raw_rc = entry.get("reserve_credits")
            if raw_rc is None or raw_rc == "":
                acct.reserve_credits = None
            else:
                try:
                    acct.reserve_credits = max(0.0, float(raw_rc))
                except (TypeError, ValueError):
                    acct.reserve_credits = None
            raw_dm = entry.get("disabled_models")
            acct.disabled_models = sorted({
                str(m).strip().lower() for m in (raw_dm or []) if str(m).strip()
            }) if isinstance(raw_dm, list) else []
            acct.tasks_enabled = bool(entry.get("tasks_enabled", True))
            if isinstance(entry.get("checkin"), dict):
                acct.checkin = entry["checkin"]
            accounts.append(acct)
        with self._lock:
            self.accounts = accounts
            self.version += 1
        self.apply_proxy_slots()

    def _load_state(self):
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                raw = json.load(fh)
        except Exception:
            return {}
        if isinstance(raw, dict) and isinstance(raw.get("accounts"), list):
            raw = raw["accounts"]
        out = {}
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict) and item.get("name"):
                    out[str(item["name"])] = item
        return out

    def save_state(self, defer=False):
        """写 state.json；defer=True 时进入 1.5s 合并窗口，由后台定时器/下次
        save_state() 立即 flush。显式 save_state() 永远立即写盘并取消待写。"""
        if defer:
            self._schedule_state_save()
            return
        with self._save_timer_lock:
            self._save_dirty = False
            timer = self._save_timer
            self._save_timer = None
        if timer is not None:
            timer.cancel()
        self._write_state_now()

    def _schedule_state_save(self):
        with self._save_timer_lock:
            self._save_dirty = True
            timer = self._save_timer
            if timer is not None and timer.is_alive():
                return
            delay = max(0.0, float(self.save_delay))
            timer = threading.Timer(delay, self._flush_deferred_state)
            timer.daemon = True
            self._save_timer = timer
            timer.start()

    def _flush_deferred_state(self):
        with self._save_timer_lock:
            self._save_timer = None
            if not self._save_dirty:
                return
            self._save_dirty = False
        self._write_state_now()

    def _write_state_now(self):
        import raccoon_client as _rc
        items = []
        with self._lock:
            accounts = list(self.accounts)
        for acct in accounts:
            items.append({
                "name": acct.uid,
                "err_count": acct.err_count,
                "cool_until": acct.cool_until,
                "restricted_until": acct.restricted_until,
                "disabled": acct.disabled,
                "manual_disabled": bool(acct.manual_disabled),
                "needs_relogin": bool(acct.needs_relogin),
                "auth_err_count": acct.auth_err_count,
                "reason": acct.disabled_reason,
                "last_error": acct.last_error,
                "checkin": acct.checkin,
                "note": acct.note,
                "group": acct.group,
                "weight": int(acct.weight or 1),
                "reserve_credits": acct.reserve_credits,
                "disabled_models": list(acct.disabled_models),
                "tasks_enabled": bool(acct.tasks_enabled),
            })
        try:
            _rc._atomic_write(self.state_file, items)
        except Exception:
            pass

    def get(self, uid):
        with self._lock:
            for acct in self.accounts:
                if acct.uid == uid or acct.name == uid:
                    return acct
        return None

    def list(self):
        with self._lock:
            accounts = list(self.accounts)
        return [acct.view() for acct in sorted(accounts, key=lambda a: a.uid)]

    def apply_proxy_slots(self, slots=None):
        if slots is None:
            slots = raccoon_settings.proxy_slots(self.accounts_dir)
        by_id = {entry["id"]: entry for entry in slots if entry.get("enabled")}
        with self._lock:
            for acct in self.accounts:
                slot = by_id.get(acct.proxy_slot)
                acct.proxy = (raccoon_settings.resolve_proxy_url(slot["url"], uid=acct.uid)
                              if slot else "")

    def stats(self):
        now = time.time()
        total = healthy = disabled = cooling = relogin = 0
        with self._lock:
            accounts = list(self.accounts)
        for acct in accounts:
            total += 1
            if acct.disabled:
                disabled += 1
            elif acct.needs_relogin:
                relogin += 1
            elif now < acct.cool_until or now < acct.restricted_until:
                cooling += 1
            else:
                healthy += 1
        return {
            "total": total,
            "healthy": healthy,
            "disabled": disabled,
            "cooling": cooling,
            "needs_relogin": relogin,
        }

    def add(self, auth):
        import raccoon_client as _rc
        doc = _sanitize_auth_doc(auth)
        if doc is None:
            raise RaccoonBadRequest("凭证缺少有效的 access_token 或 uid")
        with self._lock:
            existing = self.get(doc["uid"])
            if existing is not None:
                merged = dict(existing.auth)
                merged.pop("_path", None)
                # 导入 IAM 桌面票时保留已有账号的 refresh_token，不降级
                old_rt = _strip_bearer(merged.get("refresh_token") or "")
                new_rt = _strip_bearer(doc.get("refresh_token") or "")
                for k, v in doc.items():
                    if k != "_path":
                        merged[k] = v
                if not new_rt and old_rt and not _is_iam_token(merged.get("access_token")):
                    merged["refresh_token"] = old_rt
                elif new_rt and new_rt != old_rt:
                    # 重新登录/导入换了新 refresh_token：旧 RT 的「续期结果未知」标记作废
                    for _uncertain_key in ("refresh_uncertain_digest", "refresh_uncertain_at",
                                           "refresh_uncertain_reason"):
                        merged.pop(_uncertain_key, None)
                if not merged.get("proxySlot") and existing.proxy_slot:
                    merged["proxySlot"] = existing.proxy_slot
                merged["session_capped"] = False
                saved = _rc.save_auth(self.accounts_dir, merged)
                existing.auth = saved
                existing.nickname = saved.get("nickname") or existing.uid
                existing.email = str(saved.get("email") or existing.email)
                existing.proxy_slot = str(saved.get("proxySlot") or "").strip()
                existing.needs_relogin = False
                existing.auth_err_count = 0
                if not existing.manual_disabled:
                    existing.disabled = False
                    existing.disabled_reason = ""
                    existing.last_error = ""
                    existing.err_count = 0
                    existing.cool_until = 0.0
                existing.models_fetched_at = 0.0
                self.version += 1
                self.save_state()
                self.apply_proxy_slots()
                return existing
            if not doc.get("imported_at"):
                doc["imported_at"] = _beijing_iso()
            saved = _rc.save_auth(self.accounts_dir, doc)
            acct = RaccoonAccount(saved, self)
            self.accounts.append(acct)
            self.version += 1
        self.save_state()
        self.apply_proxy_slots()
        return acct

    def remove(self, uid):
        acct = self.get(uid)
        if acct is None:
            return False
        path = acct.auth.get("_path")
        with self._lock:
            self.accounts = [a for a in self.accounts if a.uid != uid]
            self.version += 1
        delete_auth(self.accounts_dir, uid, path=path)
        self.save_state()
        return True

    def enable(self, uid):
        acct = self.get(uid)
        if acct is None:
            return False
        acct.disabled = False
        acct.disabled_reason = ""
        acct.manual_disabled = False
        acct.needs_relogin = False
        acct.auth_err_count = 0
        acct.last_error = ""
        acct.err_count = 0
        acct.cool_until = 0.0
        self.save_state()
        return True

    def disable(self, uid, reason="manual disable"):
        acct = self.get(uid)
        if acct is None:
            return False
        acct.disabled = True
        acct.disabled_reason = reason
        acct.manual_disabled = True
        acct.last_error = reason
        self.save_state()
        return True

    def clear_cooldown(self, uid):
        acct = self.get(uid)
        if acct is None:
            return False
        acct.cool_until = 0.0
        acct.err_count = 0
        acct.auth_err_count = 0
        acct.rate_err_count = 0
        acct.last_error = ""
        acct.restricted_until = 0.0
        with acct._lock:
            acct.recent_429s = []
        acct.clear_model_cooldown()
        self.save_state()
        return True

    def set_note(self, uid, note):
        acct = self.get(uid)
        if acct is None:
            return False
        acct.note = str(note or "").strip()[:200]
        self.save_state()
        return True

    def set_group(self, uid, group):
        acct = self.get(uid)
        if acct is None:
            return False
        acct.group = str(group or "").strip()[:40]
        self.save_state()
        return True

    def set_weight(self, uid, weight):
        acct = self.get(uid)
        if acct is None:
            return False
        if isinstance(weight, bool):
            raise RaccoonBadRequest("weight must be an integer")
        try:
            val = int(weight)
        except (TypeError, ValueError):
            raise RaccoonBadRequest("weight must be an integer")
        acct.weight = max(1, min(100, val))
        self.save_state()
        return True

    def set_reserve_credits(self, uid, value):
        acct = self.get(uid)
        if acct is None:
            return False
        if value is None or str(value).strip() == "":
            acct.reserve_credits = None
        else:
            if isinstance(value, bool):
                raise RaccoonBadRequest("reserve_credits must be a number")
            try:
                num = float(value)
            except (TypeError, ValueError):
                raise RaccoonBadRequest("reserve_credits must be a number")
            if num < 0:
                raise RaccoonBadRequest("reserve_credits cannot be negative")
            acct.reserve_credits = round(num, 2)
        self.save_state()
        return True

    def set_disabled_models(self, uid, models):
        acct = self.get(uid)
        if acct is None:
            return False
        if models is None:
            clean = []
        elif isinstance(models, list):
            clean = sorted({str(m).strip().lower() for m in models if str(m).strip()})
        else:
            raise RaccoonBadRequest("models must be a list")
        acct.disabled_models = clean
        self.save_state()
        return True

    def set_tasks_enabled(self, uid, enabled):
        acct = self.get(uid)
        if acct is None:
            return False
        acct.tasks_enabled = bool(enabled)
        self.save_state()
        return True

    def bind_session(self, session_key, uid):
        if not session_key or not uid:
            return
        with self._lock:
            self._affinity[session_key] = uid
            if len(self._affinity) > 4096:
                for k in list(self._affinity)[:1024]:
                    self._affinity.pop(k, None)

    def pick(self, model="", session_key=None, exclude=None, allowed_accounts=None):
        exclude = set(exclude or ())
        now = time.time()
        with self._lock:
            accounts = list(self.accounts)
            sticky_uid = self._affinity.get(session_key) if session_key else None
        if sticky_uid and sticky_uid not in exclude and (
                allowed_accounts is None or sticky_uid in allowed_accounts):
            acct = self.get(sticky_uid)
            if (acct and acct.healthy(now) and acct.has_model(model)
                    and acct.model_usable(model, now)
                    and acct.active_concurrent < acct.max_concurrent
                    and acct.hourly_available(now)):
                return acct
        candidates = [
            a for a in accounts
            if a.uid not in exclude
            and (allowed_accounts is None or a.uid in allowed_accounts)
            and a.healthy(now)
            and a.active_concurrent < a.max_concurrent
            and a.model_usable(model, now)
            and a.hourly_available(now)
        ]
        capable = [a for a in candidates if a.has_model(model)]
        if model and not capable:
            # 目录已知的候选号全都不含该模型：不拿不支持的号兜底
            # （上游对账号目录外的模型不报错，会静默用默认模型回 200）。
            # 目录未知（models 为空）的号 has_model 为 True，仍会留在 capable。
            return None
        pool = capable or candidates
        if not pool:
            return None
        known_credits = [
            c for c in (a.available_credits() for a in pool)
            if c is not None and c > 0.0
        ]
        avg_credit = (sum(known_credits) / float(len(known_credits))) if known_credits else 0.0

        def _dispatch_key(a):
            active_ratio = a.active_concurrent / float(max(1, a.max_concurrent))
            cred = a.available_credits()
            zero_credit = 1 if (cred is not None and cred <= 0.0) else 0
            r429 = a.recent_429_count(now)
            rpm = a.recent_request_count(now)
            if cred is not None and cred > 0.0 and avg_credit > 0.0:
                credit_factor = max(0.5, min(2.0, cred / avg_credit))
            else:
                credit_factor = 1.0
            eff_weight = credit_factor * max(1, int(a.weight or 1))
            weighted_rpm = round((rpm + 1.0) / eff_weight, 4)
            return (active_ratio, zero_credit, r429, weighted_rpm, a.last_used or 0.0, a.uid)

        pool.sort(key=_dispatch_key)
        return pool[0]

    def acquire(self, acct):
        with acct._lock:
            if acct.active_concurrent >= acct.max_concurrent:
                return False
            acct.active_concurrent += 1
            now = time.time()
            acct.last_used = now
            acct.record_request(now)
            return True

    def release(self, acct):
        released = False
        with acct._lock:
            if acct.active_concurrent > 0:
                acct.active_concurrent -= 1
                released = True
        if released:
            with self._release_cond:
                self._release_cond.notify_all()

    def wait_for_slot(self, timeout):
        with self._release_cond:
            return self._release_cond.wait(max(0.0, float(timeout)))

    def busy_accounts(self, exclude=None, allowed_accounts=None):
        exclude = set(exclude or ())
        now = time.time()
        with self._lock:
            accounts = list(self.accounts)
        return [
            a for a in accounts
            if a.uid not in exclude
            and (allowed_accounts is None or a.uid in allowed_accounts)
            and a.healthy(now)
            and a.active_concurrent >= a.max_concurrent
        ]

    def hourly_limited_accounts(self, exclude=None, allowed_accounts=None):
        """健康但已达滚动 1h 成功调用预算的账号（用于给出明确的 429 文案）。"""
        exclude = set(exclude or ())
        now = time.time()
        with self._lock:
            accounts = list(self.accounts)
        return [
            a for a in accounts
            if a.uid not in exclude
            and (allowed_accounts is None or a.uid in allowed_accounts)
            and a.healthy(now)
            and a.active_concurrent < a.max_concurrent
            and not a.hourly_available(now)
        ]

    def note_success(self, acct, model="", count_hourly=True):
        changed = False
        if (acct.err_count or acct.cool_until or acct.last_error
                or acct.auth_err_count or acct.rate_err_count):
            acct.err_count = 0
            acct.auth_err_count = 0
            acct.rate_err_count = 0
            acct.cool_until = 0.0
            acct.last_error = ""
            changed = True
        if model:
            acct.clear_model_cooldown(model)
        if count_hourly:
            acct.record_hourly_success()
        if changed:
            self.save_state(defer=True)

    def note_auth_failure(self, acct, message):
        text = str(message or "")[:200]
        if not (acct.needs_relogin and acct.last_error):
            acct.last_error = text
        if not acct.needs_relogin:
            acct.auth_err_count = min(acct.auth_err_count + 1, AUTH_ERR_CAP)
            base = float(self.config.get("auth_cooldown_seconds", AUTH_COOLDOWN))
            cap = float(self.config.get("auth_cooldown_max_seconds", AUTH_COOLDOWN_MAX))
            delay = min(cap, base * (2 ** (acct.auth_err_count - 1)))
            if delay > 0:
                acct.cool_until = time.time() + delay
        self.save_state(defer=True)

    def note_error(self, acct, message, soft=False, terminal=False, cooldown=None):
        acct.last_error = str(message or "")[:200]
        if terminal:
            acct.disabled = True
            acct.disabled_reason = acct.last_error
        elif soft:
            if cooldown is None:
                delay = float(self.config.get("soft_cooldown_seconds", SOFT_COOLDOWN))
            else:
                delay = max(0.0, float(cooldown))
            if delay > 0:
                acct.cool_until = time.time() + delay
        else:
            acct.err_count += 1
            threshold = int(self.config.get("err_threshold", ERR_THRESHOLD))
            if acct.err_count >= threshold:
                acct.err_count = 0
                delay = float(self.config.get("err_cooldown_seconds", ERR_COOLDOWN))
                if delay > 0:
                    acct.cool_until = time.time() + delay
        self.save_state(defer=not terminal)

    def note_rate_limit(self, acct, message, model=""):
        now = time.time()
        acct.last_error = str(message or "")[:200]
        acct.rate_err_count = min(acct.rate_err_count + 1, RATE_ERR_CAP)
        acct.record_429(now)
        base = float(self.config.get("soft_cooldown_seconds", SOFT_COOLDOWN))
        cap = max(base, float(self.config.get("soft_cooldown_max_seconds", SOFT_COOLDOWN_MAX)))
        delay = 0.0
        if base > 0.0:
            raw = min(cap, base * (2 ** (acct.rate_err_count - 1)))
            delay = min(cap, raw * random.uniform(0.85, 1.15))
        mid = str(model or "").strip().lower()
        if delay > 0.0:
            if mid and acct.rate_err_count == 1:
                acct.set_model_cooldown(mid, delay, now=now)
            else:
                acct.cool_until = max(acct.cool_until, now + delay)
                if mid:
                    acct.set_model_cooldown(mid, delay, now=now)
        self.save_state(defer=True)
        return delay

    def note_restriction(self, acct, message, ttl=None, code=None):
        """账号级限制/风控：200108=12h / 200109=4h，落盘；无业务码的其它情况回落
        可配 TTL（restrict_ttl_seconds + jitter）。200114 走 note_model_denied 软冷却。

        上游 #171 实测冷却期重试会续封，restricted_until 需跨重启保留；
        手工「解冷却」走 clear_cooldown，才清掉它。
        """
        now = time.time()
        risk_code = str(code or "") if ttl is None else ""
        if risk_code not in RISK_CONTROL_COOLDOWNS and ttl is None:
            risk_code = _risk_control_code(message)
        if risk_code in RISK_CONTROL_COOLDOWNS:
            base = RISK_CONTROL_COOLDOWNS[risk_code]
            jitter = 0.0
        elif ttl is None:
            base = float(self.config.get("restrict_ttl_seconds", RESTRICT_TTL))
            jitter = max(0.0, float(self.config.get("restrict_jitter_seconds",
                                                    RESTRICT_JITTER)))
        else:
            base = max(0.0, float(ttl))
            jitter = 0.0
        delay = (base + random.uniform(0.0, jitter)) if base > 0.0 else 0.0
        acct.last_error = str(message or "")[:200]
        if delay > 0.0:
            acct.restricted_until = max(acct.restricted_until, now + delay)
        self.save_state()
        _alert_webhook(self.config, "restricted",
                       message or "账号级风控限制", uid=acct.uid)
        return delay

    def note_model_denied(self, acct, message, ttl=None):
        """200114「当前请求无权访问模型服务」：短软冷却（cool_until），
        不刷 token、不写 restricted_until（避免把同号仍可用的 v1 非流式/控制面一起停掉）。"""
        now = time.time()
        if ttl is None:
            base = float(self.config.get("model_denied_cooldown_seconds",
                                         MODEL_DENIED_COOLDOWN))
        else:
            base = max(0.0, float(ttl))
        base = max(0.0, base)
        acct.last_error = str(message or "")[:200]
        if base > 0.0:
            acct.cool_until = max(acct.cool_until, now + base)
        self.save_state()
        return base


def pool_for(accounts_dir, trigger_auto=True):
    key = os.path.abspath(str(accounts_dir or "."))
    cfg = load_config(accounts_dir)
    with _POOLS_LOCK:
        pool = _POOLS.get(key)
        if pool is None:
            pool = RaccoonPool(accounts_dir, cfg)
            _POOLS[key] = pool
        else:
            pool.config = cfg
            for acct in pool.accounts:
                acct.max_concurrent = cfg.get("max_concurrent", 5)
    if trigger_auto:
        _maybe_auto_checkin(pool)
    return pool


def invalidate_pool(accounts_dir=None):
    with _POOLS_LOCK:
        if accounts_dir is None:
            _POOLS.clear()
        else:
            _POOLS.pop(os.path.abspath(str(accounts_dir)), None)


# ---- 自「原分节」分节迁入 ----
_POOLS = {}


# ---- 自「原分节」分节迁入 ----
_POOLS_LOCK = threading.Lock()


# ---- 自「原分节」分节迁入 ----
def _auth_headers(acct, config=None):
    h = _client_headers(config)
    h["Accept"] = "application/json"
    token = acct.access_token() if isinstance(acct, RaccoonAccount) else _strip_bearer(acct)
    if token:
        h["Authorization"] = "Bearer " + token
    # 控制面认证请求附带绑定的设备 ID；chat SDK 路径由 _client_chat_once 刻意剥离。
    if isinstance(acct, RaccoonAccount):
        dev = str(acct.auth.get("client_device_id") or "").strip()
        if dev:
            h["X-Client-Device-ID"] = dev
    return h
