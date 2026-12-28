#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Raccoon daily-claim sidecar.

Runs next to the gateway as a separate container. It reads account JSON files
read-only (mounted at /data/raccoon), probes daily_point_claim without a browser,
and only launches the official-page Playwright flow for accounts that are
claimable. It never writes to the gateway data directory; its own state/logs
live under CLAIM_STATE_DIR (/state).

Endpoints (bound to container port 8793, published on host loopback only):
  GET  /health  -> liveness + scheduler state
  GET  /status  -> last run + today's per-account state
                   (X-Claim-Token when CLAIM_TOKEN is set; loopback-only when it is not)
  POST /claim   -> {"uid": "...", "force": false, "dry_run": false} (all accounts if uid omitted)

Schedule: CLAIM_SCHEDULE_TIMES (default "08:05", comma separated, Beijing time),
CLAIM_SCHEDULE_WINDOW_MINUTES (default 20), CLAIM_AUTO=0 disables auto schedule.
"""
import datetime
import hmac
import ipaddress
import json
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.1.1"
ORIGIN = "https://xiaohuanxiong.com"
BEIJING = datetime.timezone(datetime.timedelta(hours=8))
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) RaccoonDesktop/1.3.2 Chrome/130.0.6723.118 "
    "Electron/33.2.0 Safari/537.36"
)
ACCOUNT_SKIP_FILES = {"state.json", "provider-catalog.json"}
INCOME_BILLS_PATH = "/api/web/points/v1/bills?paging.limit=100&type=income"
#: v1 对部分 OAuth 票恒 403（magpie#1833）；v1 非 200 时读 v2（type=income）。
INCOME_BILLS_V2_PATH = "/api/web/points/v2/bills?paging.limit=100&type=income"

ACCOUNTS_DIR = os.environ.get("CLAIM_ACCOUNTS_DIR", "/data/raccoon")
STATE_DIR = os.environ.get("CLAIM_STATE_DIR", "/state")
CLAIM_SCRIPT = os.environ.get("CLAIM_SCRIPT", "/app/raccoon_claim_slider.py")
PORT = int(os.environ.get("CLAIM_PORT", "8793"))
# 代码默认只监听回环：容器里访问需要一个显式的 CLAIM_BIND=0.0.0.0（compose 已写）。
BIND = os.environ.get("CLAIM_BIND", "127.0.0.1")
AUTO = os.environ.get("CLAIM_AUTO", "1") != "0"
SCHEDULE_TIMES = [t.strip() for t in os.environ.get("CLAIM_SCHEDULE_TIMES", "08:05").split(",") if t.strip()]
SCHEDULE_WINDOW_MIN = max(1, int(os.environ.get("CLAIM_SCHEDULE_WINDOW_MINUTES", "20")))
# 子进程最坏 ≈ 启动 90s + goto 90s + 轮询 budget 90s + 收尾 ≈ 296s；
# 260s 会把「已经领取成功」的账号按超时杀掉并误停后续账号，所以默认必须 >= 300。
PROTO_TIMEOUT = int(os.environ.get("CLAIM_PROTO_TIMEOUT", "300"))
PROTO_BUDGET = str(os.environ.get("CLAIM_BUDGET_SECONDS", "90"))
GOTO_TIMEOUT = str(os.environ.get("CLAIM_GOTO_TIMEOUT", "90"))
# Empty = bundled Playwright chromium (headless shell on Linux, lower memory footprint).
BROWSER_CHANNEL = os.environ.get("CLAIM_BROWSER_CHANNEL", "")
DRY_RUN_DEFAULT = os.environ.get("CLAIM_DRY_RUN", "0") == "1"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
DEBUG_DIR = os.path.join(STATE_DIR, "debug")
STATE_KEEP_DAYS = 14
DEBUG_KEEP_DAYS = 7
# /claim 的共享密钥：未配置就拒绝一切 /claim（定时任务不受影响）。
CLAIM_TOKEN = os.environ.get("CLAIM_TOKEN", "").strip()
MAX_BODY_BYTES = 65536
MAX_ATTEMPTS_PER_UID_PER_DAY = max(1, int(os.environ.get("CLAIM_MAX_ATTEMPTS_PER_UID", "5")))
# 一批跑超过这么久就放弃剩余账号并释放锁（看门狗）。
BATCH_WATCHDOG_SECONDS = max(60, int(os.environ.get("CLAIM_BATCH_WATCHDOG_SECONDS", "1800")))
# 批次策略（v0.1.1）：单号失败（captcha / auth_required / 超时 / 脚本错误）只记 failures
# 并继续尝试下一个账号；2026-12-26 08:05 首号 3 次滑块被拒 (1000201) 后「失败即停」
# 曾让第二个号连试都没试。看门狗与批次级异常仍会中止剩余账号。
# 账号同步脚本失败时在账号目录留下的标记：侧车看到就延后本轮定时任务。
SYNC_FAILED_MARKER = ".sync-failed"


def now_bj():
    return datetime.datetime.now(BEIJING)


def beijing_today():
    return now_bj().strftime("%Y-%m-%d")


def log(msg):
    sys.stdout.write("[%s] %s\n" % (now_bj().strftime("%H:%M:%S"), msg))
    sys.stdout.flush()


def _is_loopback_client(host):
    """client_address[0] 是否回环；IPv4-mapped IPv6（::ffff:127.0.0.1）也算。"""
    try:
        ip = ipaddress.ip_address(str(host or "").split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def _bill_day(item):
    raw = item.get("created_at") or item.get("grant_at") or ""
    if not isinstance(raw, str) or len(raw) < 10:
        return raw[:10] if isinstance(raw, str) else ""
    try:
        s = raw.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(BEIJING)
        return dt.strftime("%Y-%m-%d")
    except Exception:
        return raw[:10]


def _grant_total(items, today):
    total = 0
    for it in items or ():
        if not isinstance(it, dict):
            continue
        kind = it.get("biz_type")
        name = it.get("event_name") or ""
        is_grant = kind == "daily_grant" or (kind is None and name == "每日积分发放")
        if not is_grant or _bill_day(it) != today:
            continue
        try:
            pts = int(it.get("points") or 0)
        except Exception:
            pts = 0
        if pts > 0:
            total += pts
    return total


def _account_headers(doc):
    token = str(doc.get("access_token") or doc.get("token") or "").strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    headers = {
        "Accept": "application/json",
        "Authorization": "Bearer " + token,
        "X-Raccoon-Language": "zh",
        "x-client-name": "@raccoon/office-desktop",
        "x-client-platform": "desktop-windows-x64",
        "x-client-version": str(doc.get("client_version") or "v1.3.2"),
        "x-client-channel": "official",
        "User-Agent": DEFAULT_UA,
    }
    org = str(doc.get("org") or doc.get("org_code") or "").strip()
    if org and org != "personal":
        headers["X-Org-Code"] = org
    return headers, token


def _api_get(doc, path, timeout=15):
    headers, _token = _account_headers(doc)
    if not _token:
        return {"http": 0, "error": "missing access_token", "json": None}
    req = urllib.request.Request(ORIGIN + path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                payload = json.loads(raw)
            except Exception:
                payload = {"_raw": raw[:200]}
            return {"http": resp.status, "json": payload}
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", "replace")
            payload = json.loads(raw)
        except Exception:
            payload = {}
        return {"http": exc.code, "json": payload, "error": "HTTP %s" % exc.code}
    except Exception as exc:  # noqa: BLE001
        return {"http": 0, "json": None, "error": "%s: %s" % (type(exc).__name__, str(exc)[:160])}


def _setting_claim_fields(res):
    """从 setting_info 响应提取领取状态字段（纯函数，便于录制回放）。"""
    res = res if isinstance(res, dict) else {}
    payload = res.get("json") if isinstance(res.get("json"), dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    claim = data.get("daily_point_claim") if isinstance(data.get("daily_point_claim"), dict) else {}
    return {
        "http": res.get("http"),
        "error": res.get("error"),
        "enabled": claim.get("enabled") is True,
        "status": str(claim.get("status") or ""),
        "points": claim.get("points"),
        "available_points": data.get("available_points"),
        "business_date_timestamp": claim.get("business_date_timestamp"),
        "business_date": str(claim.get("business_date") or ""),
    }


def _claim_business_day(claim):
    """daily_point_claim 业务日（北京时间 YYYY-MM-DD）；无法判定返回 ""。"""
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
                return datetime.datetime.fromtimestamp(num, BEIJING).strftime("%Y-%m-%d")
            except (OverflowError, OSError, ValueError):
                pass
    raw = str(claim.get("business_date") or "").strip()
    if len(raw) >= 10:
        return raw[:10]
    return ""


def _bills_grant_points_today(res, today):
    """从收入流水响应求当日 daily_grant 合计；非 200 / 畸形结构按 0。"""
    res = res if isinstance(res, dict) else {}
    if res.get("http") != 200:
        return 0
    payload = res.get("json") if isinstance(res.get("json"), dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    items = data.get("items") if isinstance(data.get("items"), list) else []
    return _grant_total(items, today)


def probe_from_responses(setting_res, bills_res, today):
    """把录播/实测的 setting_info 与 bills 响应合成账号探测结果。"""
    out = {"status": "", "enabled": False, "points": None, "available_points": None,
           "bill_points_today": 0, "http": 0, "error": None}
    out.update(_setting_claim_fields(setting_res))
    out["bill_points_today"] = _bills_grant_points_today(bills_res, today)
    out["today"] = str(today or "")
    return out


def classify_probe(pre, today=None):
    """按探测结果判定账号当日处置：done / inactive / claimable。

    账单到账（>0）是金额主证据；setting_info 的 claimed 必须 enabled 且业务日为
    北京今日才采信（防昨日残留把今天误判已领）；账单为 0 时 credit 记 0，
    不再拿待领面额 points 充当已入账金额。
    """
    pre = pre if isinstance(pre, dict) else {}
    day = str(today or pre.get("today") or beijing_today())
    bill = pre.get("bill_points_today", 0) or 0
    if bill > 0:
        return "done", bill, "今日已领取（账单）"
    claim_day = _claim_business_day(pre)
    if claim_day and claim_day != day:
        return "inactive", 0, "not claimable (business_date=%s)" % claim_day
    if pre.get("enabled") is True and pre.get("status") == "claimed" and claim_day == day:
        return "done", 0, "今日已领取（setting_info 业务日为今日；账单未确认金额）"
    if not pre.get("enabled") or pre.get("status") != "claimable":
        return "inactive", 0, "not claimable (%s)" % (pre.get("status") or "unknown")
    return "claimable", 0, ""


def probe_account(doc, today):
    """Read-only probe: setting_info + today's income bills（v1 非 200 时回退 v2）。"""
    setting_res = _api_get(doc, "/api/web/office/v3/setting_info")
    bills_res = _api_get(doc, INCOME_BILLS_PATH)
    if not (isinstance(bills_res, dict) and bills_res.get("http") == 200):
        alt = _api_get(doc, INCOME_BILLS_V2_PATH)
        if isinstance(alt, dict) and alt.get("http") == 200:
            bills_res = alt
    return probe_from_responses(setting_res, bills_res, today)


def load_gateway_account_state(accounts_dir=None):
    """Map uid -> state entry from gateway's state.json (read-only)."""
    path = os.path.join(accounts_dir or ACCOUNTS_DIR, "state.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            rows = json.load(fh)
    except Exception:
        return {}
    out = {}
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict) and row.get("name"):
                out[str(row["name"])] = row
    return out


def load_accounts(accounts_dir=None):
    """Return [(uid, path, doc)] sorted by uid; skips state/provider-catalog."""
    accounts_dir = accounts_dir or ACCOUNTS_DIR
    accounts = []
    try:
        names = sorted(os.listdir(accounts_dir))
    except OSError as exc:
        log("accounts dir unreadable: %s" % exc)
        return accounts
    for name in names:
        if not name.endswith(".json") or name in ACCOUNT_SKIP_FILES:
            continue
        path = os.path.join(accounts_dir, name)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except Exception as exc:
            log("skip %s: %s" % (name, str(exc)[:120]))
            continue
        if not isinstance(doc, dict):
            continue
        if doc.get("access_token") is None and doc.get("token") is None:
            continue  # not an account credential file
        uid = str(doc.get("uid") or os.path.splitext(name)[0])
        accounts.append((uid, path, doc))
    return accounts


def _load_state(path=None):
    try:
        with open(path or STATE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data.setdefault("days", {})
            data.setdefault("schedule_done", {})
            return data
    except Exception:
        pass
    return {"version": 1, "days": {}, "schedule_done": {}, "last_run": None}


def _atomic_write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp.%d" % os.getpid()
    # state.json 里有 uid / 结局 / stderr 尾巴，按 0600 写
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _prune_debug(debug_dir, keep_days=DEBUG_KEEP_DAYS, now=None):
    """按 mtime 清掉 debug 目录里 keep_days 之前的截图 / 日志。

    失败截图与 stderr tail 含账号昵称、积分等 PII，不能只增不删。
    """
    if not debug_dir:
        return 0
    try:
        names = os.listdir(debug_dir)
    except OSError:
        return 0
    cutoff = (time.time() if now is None else float(now)) - keep_days * 86400
    removed = 0
    for name in names:
        path = os.path.join(debug_dir, name)
        try:
            if os.path.isdir(path):
                continue
            if os.path.getmtime(path) < cutoff:
                os.unlink(path)
                removed += 1
        except OSError:
            continue
    return removed


def _prune_state(state, today=None, debug_dir=None):
    today = datetime.date.fromisoformat(today or beijing_today())
    keep = []
    for day in list(state.get("days", {}).keys()):
        try:
            d = datetime.date.fromisoformat(day)
        except Exception:
            state["days"].pop(day, None)
            continue
        if (today - d).days > STATE_KEEP_DAYS:
            keep.append(day)
    for day in keep:
        state["days"].pop(day, None)
    # keep schedule markers only for recent days
    for key in list(state.get("schedule_done", {}).keys()):
        if key[:10] < (today - datetime.timedelta(days=STATE_KEEP_DAYS)).isoformat():
            state["schedule_done"].pop(key, None)
    for day in list((state.get("attempts") or {}).keys()):
        try:
            d = datetime.date.fromisoformat(day)
        except Exception:
            state["attempts"].pop(day, None)
            continue
        if (today - d).days > STATE_KEEP_DAYS:
            state["attempts"].pop(day, None)
    try:
        _prune_debug(debug_dir if debug_dir is not None else DEBUG_DIR)
    except Exception as exc:  # noqa: BLE001 - 清理失败不能影响主流程
        log("debug prune failed: %s" % exc)
    return state


def _open_private(path):
    """按 0600 创建并打开一个输出文件（截图 / 日志里可能有昵称、积分等 PII）。"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", errors="replace")


def _kill_group(proc):
    if proc is None:
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass


def _tail_lines(path, count=8, max_bytes=8192):
    """读文件末尾最多 count 行（只读最后 max_bytes，不把整份日志读进内存）。"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            start = max(0, size - max_bytes)
            fh.seek(start)
            text = fh.read()
    except OSError:
        return []
    if start > 0:
        cut = text.find("\n")
        text = text[cut + 1:] if cut >= 0 else ""
    return [line for line in text.splitlines() if line.strip()][-count:]


def _run_prototype(account_path, uid, debug_dir=None, script=None, proto_timeout=None,
                   budget=None, goto_timeout=None, browser_channel=None, env=None):
    """Run the standalone official-page script in a subprocess; return parsed result.

    子进程输出重定向到 debug 目录下的文件而不是管道：孤儿 Chromium 持有管道时
    第二次 `communicate()` 会永久阻塞，批处理线程卡死、`run_lock` 永不释放。
    所有等待都带超时，killpg 之后最多再等 5s。
    """
    debug_dir = debug_dir or DEBUG_DIR
    script = script or CLAIM_SCRIPT
    proto_timeout = int(proto_timeout or PROTO_TIMEOUT)
    budget = str(PROTO_BUDGET if budget is None else budget)
    goto_timeout = str(GOTO_TIMEOUT if goto_timeout is None else goto_timeout)
    browser_channel = BROWSER_CHANNEL if browser_channel is None else browser_channel
    env = os.environ.copy() if env is None else env
    os.makedirs(debug_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out_path = os.path.join(debug_dir, "claim-%s-%s.out" % (uid, stamp))
    err_path = os.path.join(debug_dir, "claim-%s-%s.err" % (uid, stamp))
    fd, result_path = tempfile.mkstemp(prefix="claim-%s-" % uid, suffix=".json")
    os.close(fd)
    cmd = [
        sys.executable, script,
        "--account-file", account_path,
        "--timeout", budget,
        "--goto-timeout", goto_timeout,
        "--browser-channel", browser_channel,
        "--fast-exit",
        "--result-file", result_path,
        "--debug-dir", debug_dir,
    ]
    started = time.time()
    timed_out = False
    proc = None
    try:
        out_fh = _open_private(out_path)
        try:
            err_fh = _open_private(err_path)
            try:
                proc = subprocess.Popen(
                    cmd, stdout=out_fh, stderr=err_fh, text=True,
                    start_new_session=True, env=env,
                )
            finally:
                err_fh.close()
        finally:
            out_fh.close()
        try:
            proc.wait(timeout=proto_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        # Always sweep the whole process group: --fast-exit leaves Playwright's
        # Node driver / Chromium children behind intentionally so we never block on
        # browser.close() on a tiny swapped VPS.
        _kill_group(proc)
    except Exception as exc:  # noqa: BLE001 - 起不来也要能返回结果
        log("prototype launch failed for uid=%s: %r" % (uid, exc))
    result = None
    try:
        with open(result_path, "r", encoding="utf-8") as fh:
            result = json.load(fh)
    except Exception:
        result = None
    finally:
        try:
            os.unlink(result_path)
        except OSError:
            pass
    tail = _tail_lines(err_path, 8)
    if result is None:
        result = {"ok": False, "outcome": "error",
                  "message": "timeout" if timed_out else "prototype produced no result"}
        if tail:
            result["stderr_tail"] = tail
    if timed_out and not result.get("ok"):
        result["outcome"] = "error"
        result["ok"] = False
        result["message"] = "prototype timed out after %ss" % proto_timeout
        if tail:
            result["stderr_tail"] = tail
    result["subprocess_rc"] = proc.returncode if proc is not None else None
    result["subprocess_ms"] = int((time.time() - started) * 1000)
    return result


def _compact_result(res):
    """Keep a small, secret-free record for state.json."""
    claims = []
    for row in (res.get("claim_responses") or [])[-4:]:
        if isinstance(row, dict):
            claims.append({"kind": row.get("kind"), "http": row.get("http"),
                           "code": row.get("code"), "biz": row.get("biz")})
    out = {
        "outcome": res.get("outcome"),
        "ok": bool(res.get("ok")),
        "message": str(res.get("message") or "")[:200],
        "drags": res.get("drags", 0),
        "refreshes": res.get("refreshes", 0),
        "elapsed_ms": res.get("elapsed_ms"),
        "claims": claims,
        "credit": res.get("credit"),
    }
    after = res.get("after") if isinstance(res.get("after"), dict) else {}
    if after:
        out["after_status"] = after.get("status")
        out["after_available_points"] = after.get("available_points")
    bills = res.get("bills_after") if isinstance(res.get("bills_after"), dict) else {}
    if bills:
        out["bill_points_today"] = bills.get("grant_points_today")
    if res.get("stderr_tail"):
        out["stderr_tail"] = [str(x)[:160] for x in res["stderr_tail"][-3:]]
    return out


class Sidecar:
    def __init__(self, state_file=None, accounts_dir=None, debug_dir=None,
                 clock=None, prober=None, runner=None, watchdog_seconds=None):
        self.run_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.running = False
        self.stop_event = threading.Event()
        self._scheduler_thread = None
        # 时钟与 IO 全部可注入：单测不碰真实 /state、/data，也不启浏览器
        self.state_file = state_file or STATE_FILE
        self.accounts_dir = accounts_dir or ACCOUNTS_DIR
        self.debug_dir = debug_dir or DEBUG_DIR
        self.clock = clock or now_bj
        self.prober = prober or probe_account
        self.runner = runner or _run_prototype
        self.watchdog_seconds = float(watchdog_seconds or BATCH_WATCHDOG_SECONDS)
        self.started_at = self.clock().isoformat(timespec="seconds")
        self._run_token = None
        self._run_started_mono = None
        self._sync_warned_at = 0.0
        # 账号间随机延时；单测里设成 0 免得白等
        self.account_delay = None

    # ---- state helpers -----------------------------------------------------
    def _today(self):
        return self.clock().strftime("%Y-%m-%d")

    def _mutate_state(self, fn):
        with self.state_lock:
            state = _load_state(self.state_file)
            fn(state)
            _prune_state(state, today=self._today(), debug_dir=self.debug_dir)
            _atomic_write(self.state_file, state)
            return state

    def _day_records(self, day):
        with self.state_lock:
            state = _load_state(self.state_file)
            return dict((state.get("days") or {}).get(day) or {})

    def _attempt_count(self, uid, day):
        with self.state_lock:
            state = _load_state(self.state_file)
            bucket = (state.get("attempts") or {}).get(day) or {}
            try:
                return int(bucket.get(uid) or 0)
            except (TypeError, ValueError):
                return 0

    def _note_attempt(self, uid, day):
        def upd(st):
            bucket = st.setdefault("attempts", {}).setdefault(day, {})
            try:
                current = int(bucket.get(uid) or 0)
            except (TypeError, ValueError):
                current = 0
            bucket[uid] = current + 1
        self._mutate_state(upd)

    def _acquire_run(self):
        """拿批处理锁；上一批卡死超过看门狗时间就换一把新锁，让新批次能继续。

        返回 (lock, True) 或 (None, False)。调用方必须释放返回的那把锁——
        卡死的旧线程还持有旧锁对象。
        """
        lock = self.run_lock
        if lock.acquire(False):
            return lock, True
        started = self._run_started_mono
        if started is not None and (time.monotonic() - started) > self.watchdog_seconds:
            log("previous batch exceeded %ds watchdog; abandoning it and taking a fresh lock"
                % self.watchdog_seconds)
            self.run_lock = threading.Lock()
            lock = self.run_lock
            if lock.acquire(False):
                return lock, True
        return None, False

    # ---- core batch --------------------------------------------------------
    def run_batch(self, trigger="api", only_uid="", force=False, dry_run=False, schedule_key=""):
        lock, acquired = self._acquire_run()
        if not acquired:
            return {"ok": False, "outcome": "busy", "message": "a claim batch is already running"}
        token = object()
        self._run_token = token
        run_started_mono = time.monotonic()
        self._run_started_mono = run_started_mono
        self.running = True
        started = self.clock()
        day = self._today()
        summary = {"trigger": trigger, "day": day, "started_at": started.isoformat(timespec="seconds"),
                   "finished_at": None, "accounts": [], "ok": True, "outcome": "completed"}
        try:
            accounts = load_accounts(self.accounts_dir)
            if only_uid:
                accounts = [a for a in accounts if a[0] == str(only_uid)]
                if not accounts:
                    return {"ok": False, "outcome": "not_found", "message": "uid not found"}
            if not accounts:
                # 定时槽位不能在这里落 key：一次同步失败 / 目录空就等于当天全部账号漏领且无告警
                log("no account files found; schedule slot %s left unmarked so it can retry"
                    % (schedule_key or "-"))
                return {"ok": True, "outcome": "no_accounts", "message": "no account files found",
                        "accounts": []}
            if schedule_key:
                # 标记挪到成功路径：拿到锁且账号列表非空之后才写
                self._mutate_state(lambda s: s.setdefault("schedule_done", {}).__setitem__(
                    schedule_key, started.isoformat(timespec="seconds")))
            gw_state = load_gateway_account_state(self.accounts_dir)
            day_records = self._day_records(day)
            now_ts = time.time()

            for idx, (uid, path, doc) in enumerate(accounts):
                if (self._run_token is not token
                        or time.monotonic() - run_started_mono > self.watchdog_seconds):
                    # 看门狗：本批跑太久（或已被新批次接管），放弃剩余账号并释放锁
                    log("batch watchdog: giving up the remaining %d account(s)"
                        % (len(accounts) - idx))
                    summary["ok"] = False
                    summary["outcome"] = "watchdog_timeout"
                    break
                rec = {"uid": uid, "outcome": "skipped"}
                summary["accounts"].append(rec)
                gw = gw_state.get(uid) or {}
                if gw.get("disabled") or gw.get("manual_disabled"):
                    rec.update(outcome="skipped_disabled", message="gateway account disabled")
                    self._record(day, uid, rec)
                    continue
                if gw.get("needs_relogin"):
                    rec.update(outcome="skipped_needs_relogin", message="gateway account needs relogin")
                    self._record(day, uid, rec)
                    continue
                try:
                    if float(gw.get("restricted_until") or 0) > now_ts:
                        rec.update(outcome="skipped_restricted", message="gateway account restricted")
                        self._record(day, uid, rec)
                        continue
                    if float(gw.get("cool_until") or 0) > now_ts:
                        rec.update(outcome="skipped_cooldown", message="gateway account cooling down")
                        self._record(day, uid, rec)
                        continue
                except (TypeError, ValueError):
                    pass

                if not dry_run and not force:
                    prev = day_records.get(uid)
                    if isinstance(prev, dict) and prev.get("outcome") not in (None, "inactive", "claimable"):
                        rec.update(outcome="skipped_done_today", previous=prev.get("outcome"),
                                   message="already handled today")
                        continue

                pre = self.prober(doc, day)
                rec["before"] = {k: pre.get(k) for k in
                                 ("http", "status", "enabled", "points", "available_points",
                                  "bill_points_today", "error", "business_date_timestamp")}
                verdict, credit, verdict_msg = classify_probe(pre, today=day)
                if verdict == "done":
                    rec.update(outcome="done", ok=True, credit=credit,
                               message=verdict_msg)
                    rec["_state_outcome"] = "done"
                    self._record(day, uid, rec)
                    continue
                if verdict == "inactive":
                    rec.update(outcome="inactive", message=verdict_msg)
                    rec["_state_outcome"] = "inactive"
                    self._record(day, uid, rec)
                    continue
                if dry_run:
                    rec.update(outcome="claimable", message="dry_run: claimable, browser not started")
                    continue

                log("uid=%s claimable, launching official-page claim" % uid)
                res = self.runner(path, uid)
                compact = _compact_result(res)
                rec.update(compact)
                rec["_state_outcome"] = compact.get("outcome")
                self._record(day, uid, rec)
                log("uid=%s result=%s credit=%s drags=%s elapsed_ms=%s message=%s" % (
                    uid, rec.get("outcome"), rec.get("credit"), rec.get("drags"),
                    rec.get("elapsed_ms"), str(rec.get("message"))[:160]))
                if not rec.get("ok") and rec.get("outcome") not in ("done", "claimed"):
                    summary["failures"] = int(summary.get("failures") or 0) + 1
                    # 单号验证码失败 / 需重登 / 超时 / 脚本错误都只记 failures，
                    # 不再刹车：后面的账号仍按计划尝试（看门狗与批次级异常除外）。
                if idx < len(accounts) - 1:
                    delay = (self.account_delay if self.account_delay is not None
                             else random.uniform(4.0, 8.0))
                    log("sleep %.1fs before next account" % delay)
                    time.sleep(delay)

            # persist last run summary (without transient helper keys)
            for rec in summary["accounts"]:
                rec.pop("_state_outcome", None)
            summary["finished_at"] = now_bj().isoformat(timespec="seconds")
            self._mutate_state(lambda st: st.__setitem__("last_run", summary))
            return summary
        except Exception as exc:  # noqa: BLE001
            log("batch error: %r" % (exc,))
            summary.update(ok=False, outcome="error", message="%s: %s" % (type(exc).__name__, str(exc)[:200]))
            summary["finished_at"] = now_bj().isoformat(timespec="seconds")
            try:
                self._mutate_state(lambda st: st.__setitem__("last_run", summary))
            except Exception:
                pass
            return summary
        finally:
            if self._run_token is token:
                self.running = False
                self._run_started_mono = None
            lock.release()

    def _record(self, day, uid, rec):
        entry = {k: v for k, v in rec.items() if not k.startswith("_") and k != "before"}

        def upd(st):
            st.setdefault("days", {}).setdefault(day, {})[uid] = entry
        self._mutate_state(upd)

    # ---- scheduler ---------------------------------------------------------
    def scheduler_loop(self):
        while not self.stop_event.is_set():
            try:
                if AUTO and SCHEDULE_TIMES:
                    now = self.clock()
                    today = now.strftime("%Y-%m-%d")
                    for hhmm in SCHEDULE_TIMES:
                        try:
                            hh, mm = [int(x) for x in hhmm.split(":", 1)]
                        except ValueError:
                            continue
                        start = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
                        if not (start <= now < start + datetime.timedelta(minutes=SCHEDULE_WINDOW_MIN)):
                            continue
                        key = "%s %s" % (today, hhmm)
                        with self.state_lock:
                            st = _load_state(self.state_file)
                            if key in (st.get("schedule_done") or {}):
                                continue
                        marker = os.path.join(self.accounts_dir, SYNC_FAILED_MARKER)
                        if os.path.exists(marker):
                            # 账号同步失败：本轮先不跑（也不落 key），等下一次同步成功再领
                            now_mono = time.monotonic()
                            if now_mono - self._sync_warned_at > 300:
                                self._sync_warned_at = now_mono
                                log("account sync marked failed (%s); delaying scheduled run %s"
                                    % (marker, key))
                            continue
                        log("scheduled run %s" % key)
                        res = self.run_batch(trigger="schedule", schedule_key=key)
                        if res.get("outcome") == "busy":
                            continue
                        log("scheduled run finished: outcome=%s accounts=%d failures=%d" % (
                            res.get("outcome"), len(res.get("accounts") or []),
                            int(res.get("failures") or 0)))
            except Exception as exc:  # noqa: BLE001
                log("scheduler error: %r" % (exc,))
            self.stop_event.wait(15)

    def start(self):
        os.makedirs(STATE_DIR, exist_ok=True)
        self._scheduler_thread = threading.Thread(target=self.scheduler_loop,
                                                  name="claim-scheduler", daemon=True)
        self._scheduler_thread.start()

    def health(self):
        return {
            "ok": True, "service": "raccoon-claim-sidecar", "version": VERSION,
            "running": self.running, "started_at": self.started_at,
            "auto": AUTO, "schedule_times": SCHEDULE_TIMES,
            "schedule_window_minutes": SCHEDULE_WINDOW_MIN,
            "accounts_dir": ACCOUNTS_DIR, "state_dir": STATE_DIR,
        }

    def status(self):
        state = _load_state(self.state_file)
        day = self._today()
        return {
            "ok": True, "version": VERSION, "running": self.running,
            "today": day, "today_accounts": (state.get("days") or {}).get(day) or {},
            "last_run": state.get("last_run"),
            "schedule_done": state.get("schedule_done") or {},
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "raccoon-claim-sidecar/" + VERSION

    def log_message(self, fmt, *args):  # silence default access log; keep concise json lines
        return

    def _json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _status_authorized(self):
        """与 /claim 同一个 CLAIM_TOKEN；未配置 token 时只允许回环来源。"""
        if CLAIM_TOKEN:
            provided = str(self.headers.get("X-Claim-Token") or "")
            return hmac.compare_digest(provided.encode("utf-8"),
                                       CLAIM_TOKEN.encode("utf-8"))
        return _is_loopback_client(self.client_address[0])

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._json(200, self.server.app.health())
        if path == "/status":
            if not self._status_authorized():
                if CLAIM_TOKEN:
                    return self._json(401, {"ok": False,
                                            "error": "invalid X-Claim-Token"})
                return self._json(403, {
                    "ok": False,
                    "error": "CLAIM_TOKEN not configured; /status allowed from loopback only",
                })
            return self._json(200, self.server.app.status())
        return self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/claim":
            return self._json(404, {"ok": False, "error": "not found"})
        # 共享密钥：没配就 fail-closed（定时任务不走 HTTP，不受影响）
        if not CLAIM_TOKEN:
            return self._json(503, {"ok": False,
                                    "error": "CLAIM_TOKEN not configured; /claim disabled"})
        provided = str(self.headers.get("X-Claim-Token") or "")
        if not hmac.compare_digest(provided, CLAIM_TOKEN):
            return self._json(401, {"ok": False, "error": "invalid X-Claim-Token"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._json(400, {"ok": False, "error": "invalid Content-Length"})
        if length < 0 or length > MAX_BODY_BYTES:
            # body 没读：必须关连接，否则残留字节会被当成下一个请求行
            self.close_connection = True
            return self._json(413, {"ok": False, "error": "payload too large"})
        try:
            raw = self.rfile.read(length) if length > 0 else b""
            payload = json.loads(raw.decode("utf-8")) if raw.strip() else {}
            if not isinstance(payload, dict):
                payload = {}
        except Exception:
            return self._json(400, {"ok": False, "error": "invalid json"})
        uid = str(payload.get("uid") or "").strip()
        if not uid:
            # 省略 uid 等于对全部账号跑真实领取：全量只能走定时任务
            return self._json(400, {"ok": False, "error": "uid is required"})
        app = self.server.app
        dry_run = bool(payload.get("dry_run")) or DRY_RUN_DEFAULT
        day = app._today()
        if not dry_run:
            if app._attempt_count(uid, day) >= MAX_ATTEMPTS_PER_UID_PER_DAY:
                return self._json(429, {"ok": False, "outcome": "rate_limited",
                                        "error": "daily attempt limit reached for uid"})
            app._note_attempt(uid, day)
        try:
            res = app.run_batch(
                trigger="api",
                only_uid=uid,
                force=bool(payload.get("force")),
                dry_run=dry_run,
            )
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False, "error": str(exc)[:200]})
        code = 409 if res.get("outcome") == "busy" else 200
        return self._json(code, res)


def main():
    if not CLAIM_TOKEN:
        log("WARNING: CLAIM_TOKEN not set -> POST /claim is disabled and GET /status is "
            "loopback-only (scheduled runs unaffected)")
    try:
        need = int(float(PROTO_BUDGET)) + int(float(GOTO_TIMEOUT)) + 60
    except (TypeError, ValueError):
        need = 0
    if need and PROTO_TIMEOUT < need:
        log("WARNING: CLAIM_PROTO_TIMEOUT=%ss < budget+goto+60=%ss; "
            "a slow but successful claim may be killed and counted as an error"
            % (PROTO_TIMEOUT, need))
    app = Sidecar()
    app.start()
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    server.app = app
    log("raccoon-claim-sidecar %s listening on %s:%d auto=%s schedule=%s" % (
        VERSION, BIND, PORT, AUTO, ",".join(SCHEDULE_TIMES) or "off"))

    def _stop(signum, frame):
        log("signal %s, shutting down" % signum)
        app.stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        app.stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
