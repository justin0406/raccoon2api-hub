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
  POST /claim   -> {"uid": "...", "force": false, "dry_run": false} (all accounts if uid omitted)

Schedule: CLAIM_SCHEDULE_TIMES (default "08:05", comma separated, Beijing time),
CLAIM_SCHEDULE_WINDOW_MINUTES (default 20), CLAIM_AUTO=0 disables auto schedule.
"""
import datetime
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

VERSION = "0.1.0"
ORIGIN = "https://xiaohuanxiong.com"
BEIJING = datetime.timezone(datetime.timedelta(hours=8))
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) RaccoonDesktop/1.3.2 Chrome/130.0.6723.118 "
    "Electron/33.2.0 Safari/537.36"
)
ACCOUNT_SKIP_FILES = {"state.json", "provider-catalog.json"}
INCOME_BILLS_PATH = "/api/web/points/v1/bills?paging.limit=100&type=income"

ACCOUNTS_DIR = os.environ.get("CLAIM_ACCOUNTS_DIR", "/data/raccoon")
STATE_DIR = os.environ.get("CLAIM_STATE_DIR", "/state")
CLAIM_SCRIPT = os.environ.get("CLAIM_SCRIPT", "/app/raccoon_claim_slider.py")
PORT = int(os.environ.get("CLAIM_PORT", "8793"))
BIND = os.environ.get("CLAIM_BIND", "0.0.0.0")
AUTO = os.environ.get("CLAIM_AUTO", "1") != "0"
SCHEDULE_TIMES = [t.strip() for t in os.environ.get("CLAIM_SCHEDULE_TIMES", "08:05").split(",") if t.strip()]
SCHEDULE_WINDOW_MIN = max(1, int(os.environ.get("CLAIM_SCHEDULE_WINDOW_MINUTES", "20")))
PROTO_TIMEOUT = int(os.environ.get("CLAIM_PROTO_TIMEOUT", "260"))
PROTO_BUDGET = str(os.environ.get("CLAIM_BUDGET_SECONDS", "90"))
GOTO_TIMEOUT = str(os.environ.get("CLAIM_GOTO_TIMEOUT", "90"))
# Empty = bundled Playwright chromium (headless shell on Linux, lower memory footprint).
BROWSER_CHANNEL = os.environ.get("CLAIM_BROWSER_CHANNEL", "")
DRY_RUN_DEFAULT = os.environ.get("CLAIM_DRY_RUN", "0") == "1"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
DEBUG_DIR = os.path.join(STATE_DIR, "debug")
STATE_KEEP_DAYS = 14


def now_bj():
    return datetime.datetime.now(BEIJING)


def beijing_today():
    return now_bj().strftime("%Y-%m-%d")


def log(msg):
    sys.stdout.write("[%s] %s\n" % (now_bj().strftime("%H:%M:%S"), msg))
    sys.stdout.flush()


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


def probe_account(doc, today):
    """Read-only probe: setting_info + today's income bills."""
    out = {"status": "", "enabled": False, "points": None, "available_points": None,
           "bill_points_today": 0, "http": 0, "error": None}
    res = _api_get(doc, "/api/web/office/v3/setting_info")
    out["http"] = res.get("http")
    out["error"] = res.get("error")
    payload = res.get("json") or {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    claim = data.get("daily_point_claim") if isinstance(data.get("daily_point_claim"), dict) else {}
    out["enabled"] = claim.get("enabled") is True
    out["status"] = str(claim.get("status") or "")
    out["points"] = claim.get("points")
    out["available_points"] = data.get("available_points")
    bills = _api_get(doc, INCOME_BILLS_PATH)
    if bills.get("http") == 200:
        bj = bills.get("json") or {}
        bdata = bj.get("data") if isinstance(bj.get("data"), dict) else {}
        items = bdata.get("items") if isinstance(bdata.get("items"), list) else []
        out["bill_points_today"] = _grant_total(items, today)
    return out


def load_gateway_account_state():
    """Map uid -> state entry from gateway's state.json (read-only)."""
    path = os.path.join(ACCOUNTS_DIR, "state.json")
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


def load_accounts():
    """Return [(uid, path, doc)] sorted by uid; skips state/provider-catalog."""
    accounts = []
    try:
        names = sorted(os.listdir(ACCOUNTS_DIR))
    except OSError as exc:
        log("accounts dir unreadable: %s" % exc)
        return accounts
    for name in names:
        if not name.endswith(".json") or name in ACCOUNT_SKIP_FILES:
            continue
        path = os.path.join(ACCOUNTS_DIR, name)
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


def _load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as fh:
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
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _prune_state(state):
    today = datetime.date.fromisoformat(beijing_today())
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
    return state


def _run_prototype(account_path, uid):
    """Run the standalone official-page script in a subprocess; return parsed result."""
    os.makedirs(DEBUG_DIR, exist_ok=True)
    fd, result_path = tempfile.mkstemp(prefix="claim-%s-" % uid, suffix=".json")
    os.close(fd)
    cmd = [
        sys.executable, CLAIM_SCRIPT,
        "--account-file", account_path,
        "--timeout", PROTO_BUDGET,
        "--goto-timeout", GOTO_TIMEOUT,
        "--browser-channel", BROWSER_CHANNEL,
        "--fast-exit",
        "--result-file", result_path,
        "--debug-dir", DEBUG_DIR,
    ]
    env = os.environ.copy()
    started = time.time()
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        start_new_session=True, env=env,
    )
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=PROTO_TIMEOUT)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            proc.kill()
        stdout, stderr = proc.communicate()
    # Always sweep the whole process group: --fast-exit leaves Playwright's
    # Node driver / Chromium children behind intentionally so we never block on
    # browser.close() on a tiny swapped VPS.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        pass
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
    tail = [line for line in (stderr or "").splitlines() if line.strip()][-8:]
    if tail:
        try:
            os.makedirs(DEBUG_DIR, exist_ok=True)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            with open(os.path.join(DEBUG_DIR, "claim-%s-%s.log" % (uid, stamp)), "w",
                      encoding="utf-8") as fh:
                fh.write("\n".join(tail) + "\n")
        except OSError:
            pass
    if result is None:
        result = {"ok": False, "outcome": "error",
                  "message": "timeout" if timed_out else "prototype produced no result"}
        if tail:
            result["stderr_tail"] = tail
    if timed_out and not result.get("ok"):
        result["outcome"] = "error"
        result["ok"] = False
        result["message"] = "prototype timed out after %ss" % PROTO_TIMEOUT
        if tail:
            result["stderr_tail"] = tail
    result["subprocess_rc"] = proc.returncode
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
    def __init__(self):
        self.run_lock = threading.Lock()
        self.state_lock = threading.Lock()
        self.running = False
        self.started_at = now_bj().isoformat(timespec="seconds")
        self.stop_event = threading.Event()
        self._scheduler_thread = None

    # ---- state helpers -----------------------------------------------------
    def _mutate_state(self, fn):
        with self.state_lock:
            state = _load_state()
            fn(state)
            _prune_state(state)
            _atomic_write(STATE_FILE, state)
            return state

    def _day_records(self, day):
        with self.state_lock:
            state = _load_state()
            return dict((state.get("days") or {}).get(day) or {})

    # ---- core batch --------------------------------------------------------
    def run_batch(self, trigger="api", only_uid="", force=False, dry_run=False, schedule_key=""):
        if not self.run_lock.acquire(False):
            return {"ok": False, "outcome": "busy", "message": "a claim batch is already running"}
        self.running = True
        started = now_bj()
        day = beijing_today()
        if schedule_key:
            self._mutate_state(lambda s: s.setdefault("schedule_done", {}).__setitem__(
                schedule_key, started.isoformat(timespec="seconds")))
        summary = {"trigger": trigger, "day": day, "started_at": started.isoformat(timespec="seconds"),
                   "finished_at": None, "accounts": [], "ok": True, "outcome": "completed"}
        try:
            accounts = load_accounts()
            if only_uid:
                accounts = [a for a in accounts if a[0] == str(only_uid)]
                if not accounts:
                    return {"ok": False, "outcome": "not_found", "message": "uid not found"}
            if not accounts:
                return {"ok": True, "outcome": "no_accounts", "message": "no account files found",
                        "accounts": []}
            gw_state = load_gateway_account_state()
            day_records = self._day_records(day)
            now_ts = time.time()

            for idx, (uid, path, doc) in enumerate(accounts):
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

                pre = probe_account(doc, day)
                rec["before"] = {k: pre.get(k) for k in
                                 ("http", "status", "enabled", "points", "available_points",
                                  "bill_points_today", "error")}
                if pre.get("bill_points_today", 0) > 0 or pre.get("status") == "claimed":
                    rec.update(outcome="done", ok=True,
                               credit=pre.get("bill_points_today") or pre.get("points") or 0,
                               message="今日已领取（账单或 setting_info）")
                    rec["_state_outcome"] = "done"
                    self._record(day, uid, rec)
                    continue
                if not pre.get("enabled") or pre.get("status") != "claimable":
                    rec.update(outcome="inactive",
                               message="not claimable (%s)" % (pre.get("status") or "unknown"))
                    rec["_state_outcome"] = "inactive"
                    self._record(day, uid, rec)
                    continue
                if dry_run:
                    rec.update(outcome="claimable", message="dry_run: claimable, browser not started")
                    continue

                log("uid=%s claimable, launching official-page claim" % uid)
                res = _run_prototype(path, uid)
                compact = _compact_result(res)
                rec.update(compact)
                rec["_state_outcome"] = compact.get("outcome")
                self._record(day, uid, rec)
                log("uid=%s result=%s credit=%s drags=%s elapsed_ms=%s message=%s" % (
                    uid, rec.get("outcome"), rec.get("credit"), rec.get("drags"),
                    rec.get("elapsed_ms"), str(rec.get("message"))[:160]))
                if not rec.get("ok") and rec.get("outcome") not in ("done", "claimed"):
                    # Safety brake: stop the remaining accounts on a captcha/other failure.
                    summary["ok"] = False
                    summary["outcome"] = "stopped_after_failure"
                    summary["stopped_uid"] = uid
                    break
                if idx < len(accounts) - 1:
                    delay = random.uniform(4.0, 8.0)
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
            self.running = False
            self.run_lock.release()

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
                    now = now_bj()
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
                            st = _load_state()
                            if key in (st.get("schedule_done") or {}):
                                continue
                        log("scheduled run %s" % key)
                        res = self.run_batch(trigger="schedule", schedule_key=key)
                        if res.get("outcome") == "busy":
                            continue
                        log("scheduled run finished: outcome=%s accounts=%d" % (
                            res.get("outcome"), len(res.get("accounts") or [])))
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
        state = _load_state()
        day = beijing_today()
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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/health":
            return self._json(200, self.server.app.health())
        if path == "/status":
            return self._json(200, self.server.app.status())
        return self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/claim":
            return self._json(404, {"ok": False, "error": "not found"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            payload = json.loads(raw.decode("utf-8")) if raw.strip() else {}
            if not isinstance(payload, dict):
                payload = {}
        except Exception:
            return self._json(400, {"ok": False, "error": "invalid json"})
        try:
            uid = str(payload.get("uid") or "")
            res = self.server.app.run_batch(
                trigger="api" if not payload.get("scheduled") else "api",
                only_uid=uid,
                force=bool(payload.get("force")),
                dry_run=bool(payload.get("dry_run")) or DRY_RUN_DEFAULT,
            )
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False, "error": str(exc)[:200]})
        code = 409 if res.get("outcome") == "busy" else 200
        return self._json(code, res)


def main():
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
