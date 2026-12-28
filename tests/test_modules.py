# -*- coding: utf-8 -*-
"""零覆盖模块的无网络单测。

覆盖：raccoon_media（3xx 不跟随 / 体积上限）、raccoon_sanitize、raccoon_loopguard
（缓冲上限 + 归一化判据）、raccoon_scheduler（卡死不堆叠）、raccoon_settings
（损坏拒写 / 0600 / 并发 save / normalize 异常）、sidecar/claim（账单日、状态裁剪、
run_batch 槽位状态机、/claim 鉴权与限额）、raccoon_client（deadline / 软超时 /
成功记账时机）、网关 usage 轮转与尾部读取。

不联网、不起浏览器：时钟与 IO 全部注入。
"""

import datetime
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

gw, rc, raccoon_settings = H.modules()
import raccoon_loopguard  # noqa: E402
import raccoon_media  # noqa: E402
import raccoon_sanitize  # noqa: E402
import raccoon_scheduler  # noqa: E402

_SIDE = os.path.join(H.ROOT, "sidecar", "claim")
if _SIDE not in sys.path:
    sys.path.insert(0, _SIDE)
import claim_sidecar as cs  # noqa: E402


# ---------------------------------------------------------------------------
# raccoon_media：禁跟随 3xx + 体积上限
# ---------------------------------------------------------------------------

class _FakeResponse(object):
    def __init__(self, status, headers=None, body=b""):
        self.status = status
        self._headers = dict(headers or {})
        self._body = body

    def getheader(self, name, default=None):
        return self._headers.get(name, default)

    def read(self, amt=None):
        return self._body if amt is None else self._body[:amt]


class _FakeConn(object):
    """记录请求次数的假连接：用来证明 3xx 之后没有第二次请求。"""
    requests = []
    response = None

    def __init__(self, host, port, connect_ip, timeout):
        self.host = host

    def request(self, method, path, headers=None):
        type(self).requests.append((method, path))

    def getresponse(self):
        return type(self).response

    def close(self):
        pass


class MediaGuardTest(unittest.TestCase):
    def setUp(self):
        self._saved = (raccoon_media._validated_target,
                       raccoon_media._PinnedHTTPConnection)
        raccoon_media._validated_target = lambda url, label="输入图": (
            urllib.parse.urlsplit(url), 80, "93.184.216.34")
        raccoon_media._PinnedHTTPConnection = _FakeConn
        _FakeConn.requests = []

    def tearDown(self):
        (raccoon_media._validated_target,
         raccoon_media._PinnedHTTPConnection) = self._saved

    def _respond(self, status, headers=None, body=b""):
        _FakeConn.response = _FakeResponse(status, headers, body)

    def test_redirect_is_not_followed(self):
        self._respond(302, {"Location": "http://127.0.0.1/admin"})
        with self.assertRaises(rc.RaccoonBadRequest) as ctx:
            raccoon_media.resolve_input_image("http://example.com/a.png")
        self.assertIn("重定向", str(ctx.exception))
        self.assertEqual(len(_FakeConn.requests), 1, "3xx 之后不能再发第二次请求")

    def test_declared_oversize_is_rejected_before_read(self):
        big = raccoon_media.MAX_INPUT_IMAGE_BYTES + 4096
        self._respond(200, {"Content-Length": str(big)}, b"")
        with self.assertRaises(rc.RaccoonBadRequest) as ctx:
            raccoon_media.resolve_input_image("http://example.com/a.png")
        self.assertIn("上限", str(ctx.exception))

    def test_streamed_oversize_is_rejected(self):
        body = b"\x89PNG" + b"x" * (raccoon_media.MAX_INPUT_IMAGE_BYTES + 2048)
        self._respond(200, {}, body)  # 没有 Content-Length：靠读上限兜住
        with self.assertRaises(rc.RaccoonBadRequest):
            raccoon_media.resolve_input_image("http://example.com/a.png")

    def test_small_png_is_inlined_with_sniffed_mime(self):
        self._respond(200, {"Content-Type": "application/octet-stream"},
                      b"\x89PNG\r\n\x1a\n" + b"0" * 32)
        out = raccoon_media.resolve_input_image("http://example.com/a.bin")
        self.assertTrue(out.startswith("data:image/png;base64,"))

    def test_http_error_status_is_rejected(self):
        self._respond(404, {}, b"nope")
        with self.assertRaises(rc.RaccoonBadRequest):
            raccoon_media.resolve_input_image("http://example.com/a.png")

    def test_non_http_scheme_and_local_path_rejected(self):
        for value in ("file:///etc/passwd", "/etc/passwd", "ftp://example.com/a.png"):
            with self.assertRaises(rc.RaccoonBadRequest):
                raccoon_media.resolve_input_image(value)
        self.assertEqual(_FakeConn.requests, [])

    def test_oversize_inline_data_url_rejected(self):
        body = "A" * ((raccoon_media.MAX_INPUT_IMAGE_BYTES + 1024) * 4 // 3)
        with self.assertRaises(rc.RaccoonBadRequest):
            raccoon_media.resolve_input_image("data:image/png;base64," + body)

    def test_is_public_ip_table(self):
        for bad in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "169.254.169.254",
                    "100.64.0.1", "::1", "::ffff:100.64.0.1", "0.0.0.0"):
            self.assertFalse(raccoon_media.is_public_ip(bad), bad)
        self.assertTrue(raccoon_media.is_public_ip("93.184.216.34"))


# ---------------------------------------------------------------------------
# raccoon_sanitize
# ---------------------------------------------------------------------------

class SanitizeTest(unittest.TestCase):
    def test_plain_text_has_no_fingerprint(self):
        self.assertFalse(raccoon_sanitize.has_fingerprint("帮我写一段 SQL"))
        self.assertEqual(raccoon_sanitize.sanitize_text("帮我写一段 SQL"),
                         "帮我写一段 SQL")

    def test_billing_header_line_is_stripped(self):
        text = "x-anthropic-billing-hdr: cc_abc=1\nhello"
        self.assertTrue(raccoon_sanitize.has_fingerprint(text))
        out = raccoon_sanitize.sanitize_text(text)
        self.assertNotIn("cc_abc", out)
        self.assertIn("hello", out)

    def test_billing_header_both_spellings_detected(self):
        # header / hdr 两条常量都要留：只含 hdr 的文本靠它才能进快路径
        self.assertTrue(raccoon_sanitize.has_fingerprint("x-anthropic-billing-hdr: v"))
        self.assertTrue(raccoon_sanitize.has_fingerprint("x-anthropic-billing-header: v"))

    def test_claude_code_intro_is_replaced(self):
        text = "You are Claude Code, Anthropic's official CLI tool for Claude. 帮我改代码"
        self.assertTrue(raccoon_sanitize.has_fingerprint(text))
        out = raccoon_sanitize.sanitize_text(text)
        self.assertNotIn("Claude Code", out)

    def test_billing_false_keeps_header(self):
        text = "x-anthropic-billing-hdr: cc_abc=1\nhello"
        out = raccoon_sanitize.sanitize_text(text, billing=False)
        self.assertIn("cc_abc", out)

    def test_global_switch_off(self):
        with mock.patch.object(raccoon_sanitize, "_SANITIZE_ENABLED", False):
            text = "You are Claude Code, Anthropic's official CLI tool for Claude."
            self.assertEqual(raccoon_sanitize.sanitize_text(text), text)

# ---------------------------------------------------------------------------
# raccoon_loopguard：缓冲上限 + 谨慎放宽的判据
# ---------------------------------------------------------------------------

class LoopGuardTest(unittest.TestCase):
    def _feed_all(self, guard, text):
        for i in range(0, len(text), 64):
            if guard.feed(text[i:i + 64]):
                return True
        return False

    def test_exact_line_repeat_still_trips(self):
        guard = raccoon_loopguard.LoopGuard()
        line = "这是一行足够长的重复内容用于测试\n"
        self.assertTrue(self._feed_all(guard, line * 12))

    def test_numbered_line_repeat_now_trips(self):
        guard = raccoon_loopguard.LoopGuard()
        lines = "".join("第%d步：打开终端并进入项目目录\n" % i for i in range(1, 12))
        self.assertTrue(self._feed_all(guard, lines), "带序号的复读应该被认出来")

    def test_numeric_table_is_not_killed(self):
        guard = raccoon_loopguard.LoopGuard()
        rows = "".join("| 2024-01-%02d | %d |\n" % (i, 100 + i) for i in range(1, 30))
        self.assertFalse(self._feed_all(guard, rows), "纯数字表格是正常输出，必须放过")

    def test_normal_prose_is_not_killed(self):
        guard = raccoon_loopguard.LoopGuard()
        words = ["天气", "代码", "部署", "回滚", "监控", "告警", "扩容", "缓存"]
        lines = []
        for i in range(40):
            lines.append("第 %d 段讲的是%s与%s的关系，和上一段并不一样。\n"
                         % (i, words[i % len(words)], words[(i + 3) % len(words)]))
        self.assertFalse(self._feed_all(guard, "".join(lines)))

    def test_period_repeat_still_trips(self):
        guard = raccoon_loopguard.LoopGuard()
        self.assertTrue(self._feed_all(guard, "abcdefghij" * 40))

    def test_buffer_and_window_are_bounded(self):
        guard = raccoon_loopguard.LoopGuard()
        self._feed_all(guard, "x" * 200000)  # 一直不换行
        self.assertLessEqual(len(guard._buf), 4096)
        self.assertLessEqual(len(guard._recent), guard.window)

    def test_recent_is_rebuilt_in_batches(self):
        guard = raccoon_loopguard.LoopGuard(check_every=64)
        guard.feed("a" * 10)
        self.assertEqual(guard._recent, "", "不到 check_every 不该重建窗口")


# ---------------------------------------------------------------------------
# raccoon_scheduler：任务体卡住不堆叠
# ---------------------------------------------------------------------------

class SchedulerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="raccoon-sched-")
        self.addCleanup(self.tmp.cleanup)
        self.logs = []
        self._min = raccoon_scheduler.MIN_INTERVAL
        raccoon_scheduler.MIN_INTERVAL = 0.05
        self.addCleanup(lambda: setattr(raccoon_scheduler, "MIN_INTERVAL", self._min))

    def _scheduler(self):
        return raccoon_scheduler.Scheduler(self.tmp.name, log=self.logs.append)

    def test_blocking_task_does_not_stack(self):
        sched = self._scheduler()
        calls = []
        release = threading.Event()

        def fn():
            calls.append(1)
            release.wait(5.0)

        thread = threading.Thread(target=sched._loop, args=("keepalive", 0.1, fn),
                                  daemon=True)
        thread.start()
        time.sleep(0.4)
        sched._stop.set()
        release.set()
        thread.join(timeout=3.0)
        self.assertEqual(len(calls), 1, "上一轮还在跑时不能再起一个")
        joined = "\n".join(self.logs)
        self.assertIn("未结束", joined)
        self.assertIn("上一轮仍在运行", joined)

    def test_stop_reports_threads_that_did_not_exit(self):
        sched = self._scheduler()
        release = threading.Event()

        def fn():
            release.wait(5.0)

        thread = threading.Thread(target=sched._loop, args=("credits", 0.1, fn),
                                  daemon=True)
        thread.start()
        time.sleep(0.25)
        sched.stop(join_timeout=0.05)
        release.set()
        self.assertIn("定时任务未退出", "\n".join(self.logs))

    def test_task_bodies_pass_explicit_timeout(self):
        sched = self._scheduler()
        seen = {}

        def fake_keepalive(cfg, uids=None, timeout=None):
            seen["keepalive"] = timeout
            return {"refreshed": 0, "errors": []}

        def fake_credits(cfg, uids=None, timeout=None):
            seen["credits"] = timeout
            return {"refreshed": 0, "errors": []}

        sched._config = lambda: {"accounts_dir": self.tmp.name}
        with mock.patch.object(rc, "keepalive", fake_keepalive), \
                mock.patch.object(rc, "refresh_credits", fake_credits):
            sched._keepalive()
            sched._credits()
        self.assertEqual(seen["keepalive"], raccoon_scheduler.TASK_HTTP_TIMEOUT)
        self.assertEqual(seen["credits"], raccoon_scheduler.TASK_HTTP_TIMEOUT)

    def test_keepalive_failure_is_logged(self):
        sched = self._scheduler()
        sched._config = lambda: {"accounts_dir": self.tmp.name}
        fake = {"ok": False, "refreshed": 0, "failed": 1,
                "message": "已检查 1 个账号，续期 0 个，失败 1 个"}
        with mock.patch.object(rc, "keepalive", return_value=fake):
            sched._keepalive()
        self.assertTrue(any("小浣熊自动保活异常" in line and "失败 1 个" in line
                            for line in self.logs), self.logs)

    def test_status_reports_task_runtime(self):
        sched = self._scheduler()
        with sched._lock:
            sched._runtime = {"keepalive": {
                "interval": 1800.0, "running": False, "last_run": 0.0,
                "last_done": 0.0, "last_ok": None, "last_error": "",
                "last_duration": 0.0, "next_run": 0.0,
            }}
        sched._run_once("keepalive", lambda: None)
        rt = sched.status()["tasks"]["keepalive"]
        self.assertTrue(rt["last_ok"])
        self.assertFalse(rt["running"])
        self.assertGreater(rt["last_done"], 0.0)

        def boom():
            raise RuntimeError("boom")

        sched._run_once("keepalive", boom)
        rt = sched.status()["tasks"]["keepalive"]
        self.assertFalse(rt["last_ok"])
        self.assertIn("boom", rt["last_error"])


# ---------------------------------------------------------------------------
# raccoon_settings
# ---------------------------------------------------------------------------

class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="raccoon-settings-")
        self.addCleanup(self.tmp.cleanup)
        raccoon_settings._LOAD_CACHE.clear()
        raccoon_settings._LOAD_ERRORS.clear()

    def _path(self):
        return raccoon_settings.settings_path(self.tmp.name)

    def test_corrupt_file_is_never_overwritten(self):
        with open(self._path(), "w", encoding="utf-8") as fh:
            fh.write("{ this is not json")
        # 故意不先 load()：损坏拒写不能只在同进程 load 过之后才生效
        with self.assertRaises(raccoon_settings.SettingsCorrupt):
            raccoon_settings.save(self.tmp.name, {"enabled": True})
        with open(self._path(), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "{ this is not json")

    def test_non_object_json_is_corrupt(self):
        with open(self._path(), "w", encoding="utf-8") as fh:
            fh.write("[1, 2, 3]")
        with self.assertRaises(raccoon_settings.SettingsCorrupt):
            raccoon_settings.save(self.tmp.name, {"enabled": True})

    def test_saved_file_is_0600(self):
        raccoon_settings.save(self.tmp.name, {"enabled": True})
        mode = os.stat(self._path()).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_concurrent_saves_do_not_corrupt(self):
        errors = []

        def worker(idx):
            try:
                data = raccoon_settings.load(self.tmp.name)
                data["k%d" % idx] = idx
                raccoon_settings.save(self.tmp.name, data)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])
        with open(self._path(), encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertIsInstance(data, dict)

    def test_normalize_proxy_url_strict(self):
        norm = raccoon_settings.normalize_proxy_url
        self.assertEqual(norm("host:1080"), "http://host:1080")
        self.assertEqual(norm("socks5://10.0.0.2:1080:alice:secret"),
                         "socks5://alice:secret@10.0.0.2:1080")
        # 口令里的 : 与 @ 必须被 quote，而不是拼出一个错误地址
        self.assertEqual(norm("http://user:pa:ss@host:8080"),
                         "http://user:pa%3Ass@host:8080")
        self.assertEqual(norm("http://u:p@ss@h:1"), "http://u:p%40ss@h:1")
        self.assertEqual(norm("http://[::1]:1080"), "http://[::1]:1080")
        for bad in ("http://host", "host:port:user:pa:ss", "http://h:1:2:3:4",
                    "http://host:1080/path", "@host:1"):
            with self.assertRaises(ValueError, msg=bad):
                norm(bad)

    def test_set_proxy_slots_rejects_unparsable_url(self):
        with self.assertRaises(ValueError):
            raccoon_settings.set_proxy_slots(self.tmp.name,
                                             [{"url": "host:port:user:pa:ss"}])

    def test_proxy_slots_read_tolerates_legacy_url(self):
        raccoon_settings.save(self.tmp.name, {
            "proxy_slots": [{"id": "slot-1", "url": "legacy-garbage"}]})
        slots = raccoon_settings.proxy_slots(self.tmp.name)
        self.assertEqual(len(slots), 1)
        self.assertEqual(slots[0]["url"], "legacy-garbage")

    def test_slot_max_accounts_parse_and_clamp(self):
        slots = raccoon_settings.set_proxy_slots(self.tmp.name, [
            {"url": "http://h:1", "max_accounts": "3"},
            {"url": "http://h:2", "max_accounts": 0},
            {"url": "http://h:3", "max_accounts": True},
            {"url": "http://h:4", "max_accounts": 99999},
            {"url": "http://h:5", "max_accounts": -2},
            {"url": "http://h:6", "max_accounts": 1.5},
        ])
        self.assertEqual([s["max_accounts"] for s in slots],
                         [3, 0, 0, 10000, 0, 0])


# ---------------------------------------------------------------------------
# sidecar/claim：账单日 / 状态裁剪 / 槽位状态机 / /claim 闸门
# ---------------------------------------------------------------------------

_FIXED_NOW = datetime.datetime(2026, 12, 23, 8, 5, tzinfo=cs.BEIJING)


def _probe_claimable(doc, today):
    return {"http": 200, "status": "claimable", "enabled": True, "points": 300,
            "available_points": 0, "bill_points_today": 0, "error": None}


class SidecarPureTest(unittest.TestCase):
    def test_bill_day(self):
        self.assertEqual(cs._bill_day({"created_at": "2026-12-23T01:00:00Z"}),
                         "2026-12-23")
        self.assertEqual(cs._bill_day({"created_at": "2026-12-23T09:00:00+08:00"}),
                         "2026-12-23")
        # UTC 23:30 = 北京次日 07:30
        self.assertEqual(cs._bill_day({"grant_at": "2026-12-22T23:30:00Z"}),
                         "2026-12-23")
        self.assertEqual(cs._bill_day({"created_at": "bad"}), "bad")
        self.assertEqual(cs._bill_day({}), "")

    def test_grant_total(self):
        today = "2026-12-23"
        items = [
            {"biz_type": "daily_grant", "points": 300,
             "created_at": "2026-12-23T01:00:00Z"},
            {"biz_type": None, "event_name": "每日积分发放", "points": 100,
             "created_at": "2026-12-23T02:00:00Z"},
            {"biz_type": "daily_grant", "points": 300,
             "created_at": "2026-12-22T01:00:00Z"},
            {"biz_type": "other", "points": 999,
             "created_at": "2026-12-23T01:00:00Z"},
            {"biz_type": "daily_grant", "points": -5,
             "created_at": "2026-12-23T01:00:00Z"},
            "not a dict",
        ]
        self.assertEqual(cs._grant_total(items, today), 400)
        self.assertEqual(cs._grant_total(None, today), 0)

    def test_classify_probe_requires_today_for_setting_claimed(self):
        today = "2026-12-23"
        ms_today = int(datetime.datetime(2026, 12, 23, tzinfo=cs.BEIJING).timestamp() * 1000)
        ms_yday = ms_today - 86400 * 1000
        stale = {"enabled": True, "status": "claimed", "points": 300,
                 "bill_points_today": 0, "business_date_timestamp": ms_yday}
        self.assertEqual(cs.classify_probe(stale, today=today)[0], "inactive")
        fresh = {"enabled": True, "status": "claimed", "points": 300,
                 "bill_points_today": 0, "business_date_timestamp": ms_today}
        verdict, credit, msg = cs.classify_probe(fresh, today=today)
        self.assertEqual((verdict, credit), ("done", 0))
        self.assertIn("账单未确认金额", msg)
        bill = {"enabled": True, "status": "claimable", "points": 300,
                "bill_points_today": 300}
        self.assertEqual(cs.classify_probe(bill, today=today)[:2], ("done", 300))
        # 缺 business_date_timestamp 的 claimed 不采信（防跨日残留）
        no_date = {"enabled": True, "status": "claimed", "points": 300,
                   "bill_points_today": 0}
        self.assertEqual(cs.classify_probe(no_date, today=today)[0], "inactive")

    def test_prune_state_drops_old_days_and_debug_files(self):
        state = {"days": {"2026-11-01": {"u": {}}, "2026-12-23": {"u": {}}},
                 "schedule_done": {"2026-11-01 08:05": "x", "2026-12-23 08:05": "y"},
                 "attempts": {"2026-11-01": {"u": 3}, "2026-12-23": {"u": 1}}}
        debug = tempfile.mkdtemp(prefix="raccoon-debug-")
        self.addCleanup(lambda: [os.unlink(os.path.join(debug, name))
                                 for name in os.listdir(debug)])
        old = os.path.join(debug, "claim-old.png")
        new = os.path.join(debug, "claim-new.png")
        for path in (old, new):
            with open(path, "wb") as fh:
                fh.write(b"x")
        stale = time.time() - (cs.DEBUG_KEEP_DAYS + 1) * 86400
        os.utime(old, (stale, stale))
        cs._prune_state(state, today="2026-12-23", debug_dir=debug)
        self.assertNotIn("2026-11-01", state["days"])
        self.assertIn("2026-12-23", state["days"])
        self.assertNotIn("2026-11-01 08:05", state["schedule_done"])
        self.assertNotIn("2026-11-01", state["attempts"])
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.exists(new))


class SidecarBatchTest(unittest.TestCase):
    def setUp(self):
        self._log = cs.log
        cs.log = lambda message: None
        self.addCleanup(lambda: setattr(cs, "log", self._log))
        self.tmp = tempfile.TemporaryDirectory(prefix="raccoon-sidecar-")
        self.addCleanup(self.tmp.cleanup)
        self.acc_dir = os.path.join(self.tmp.name, "accounts")
        os.makedirs(self.acc_dir, exist_ok=True)
        self.state_file = os.path.join(self.tmp.name, "state.json")
        self.debug_dir = os.path.join(self.tmp.name, "debug")
        self.calls = []

    def _write_account(self, uid):
        with open(os.path.join(self.acc_dir, uid + ".json"), "w",
                  encoding="utf-8") as fh:
            json.dump({"uid": uid, "access_token": "tok"}, fh)

    def _app(self, runner=None, **kw):
        def default_runner(path, uid):
            self.calls.append(uid)
            return {"ok": True, "outcome": "claimed", "credit": 300, "message": "ok"}

        app = cs.Sidecar(state_file=self.state_file, accounts_dir=self.acc_dir,
                         debug_dir=self.debug_dir, clock=lambda: _FIXED_NOW,
                         prober=_probe_claimable, runner=runner or default_runner,
                         **kw)
        app.account_delay = 0
        return app

    def test_no_accounts_does_not_mark_schedule_slot(self):
        app = self._app()
        res = app.run_batch(trigger="schedule", schedule_key="2026-12-23 08:05")
        self.assertEqual(res["outcome"], "no_accounts")
        state = cs._load_state(self.state_file)
        self.assertEqual(state.get("schedule_done"), {},
                         "同步失败 / 目录空时不能把当天的槽位消耗掉")

    def test_schedule_slot_marked_only_after_accounts_loaded(self):
        self._write_account("1001")
        app = self._app()
        res = app.run_batch(trigger="schedule", schedule_key="2026-12-23 08:05")
        self.assertEqual(res["outcome"], "completed")
        state = cs._load_state(self.state_file)
        self.assertIn("2026-12-23 08:05", state["schedule_done"])

    def test_non_brake_failure_does_not_stop_remaining_accounts(self):
        for uid in ("1001", "1002"):
            self._write_account(uid)

        def runner(path, uid):
            self.calls.append(uid)
            if uid == "1001":
                return {"ok": False, "outcome": "error", "message": "timeout"}
            return {"ok": True, "outcome": "claimed", "credit": 300}

        app = self._app(runner=runner)
        res = app.run_batch()
        self.assertEqual(self.calls, ["1001", "1002"],
                         "超时 / 脚本错误不该让后面的账号全部漏领")
        self.assertTrue(res["ok"])
        self.assertEqual(res.get("failures"), 1)

    def test_captcha_failure_does_not_stop_remaining_accounts(self):
        for uid in ("1001", "1002"):
            self._write_account(uid)

        def runner(path, uid):
            self.calls.append(uid)
            if uid == "1001":
                return {"ok": False, "outcome": "captcha", "message": "slider failed"}
            return {"ok": True, "outcome": "claimed", "credit": 300}

        app = self._app(runner=runner)
        res = app.run_batch()
        self.assertEqual(self.calls, ["1001", "1002"],
                         "单号滑块失败只记失败，不能让后面的账号全部漏领")
        self.assertEqual(res["outcome"], "completed")
        self.assertEqual(res.get("failures"), 1)
        self.assertEqual(res["accounts"][0]["outcome"], "captcha")
        self.assertEqual(res["accounts"][1]["outcome"], "claimed")

    def test_auth_required_failure_does_not_stop_remaining_accounts(self):
        for uid in ("1001", "1002"):
            self._write_account(uid)

        def runner(path, uid):
            self.calls.append(uid)
            if uid == "1001":
                return {"ok": False, "outcome": "auth_required", "message": "login"}
            return {"ok": True, "outcome": "claimed", "credit": 300}

        app = self._app(runner=runner)
        res = app.run_batch()
        self.assertEqual(self.calls, ["1001", "1002"])
        self.assertEqual(res.get("failures"), 1)
        self.assertEqual(res["accounts"][1]["outcome"], "claimed")

    def test_all_accounts_captcha_fail_still_completes_batch(self):
        for uid in ("1001", "1002"):
            self._write_account(uid)

        def runner(path, uid):
            self.calls.append(uid)
            return {"ok": False, "outcome": "captcha", "message": "slider failed"}

        app = self._app(runner=runner)
        res = app.run_batch()
        self.assertEqual(self.calls, ["1001", "1002"])
        self.assertEqual(res["outcome"], "completed")
        self.assertEqual(res.get("failures"), 2)
        self.assertNotIn("stopped_after_failure", res.get("outcome"))

    def test_watchdog_gives_up_remaining_accounts(self):
        for uid in ("1001", "1002", "1003"):
            self._write_account(uid)

        def runner(path, uid):
            self.calls.append(uid)
            time.sleep(0.05)
            return {"ok": True, "outcome": "claimed", "credit": 300}

        app = self._app(runner=runner, watchdog_seconds=0.01)
        res = app.run_batch()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(res["outcome"], "watchdog_timeout")

    def test_stale_lock_is_replaced_after_watchdog(self):
        self._write_account("1001")
        app = self._app()
        app.run_lock.acquire(False)  # 模拟上一批卡死、锁永不释放
        app._run_started_mono = time.monotonic() - (app.watchdog_seconds + 10)
        res = app.run_batch()
        self.assertNotEqual(res.get("outcome"), "busy")
        self.assertTrue(res["ok"])


class SidecarHttpTest(unittest.TestCase):
    def setUp(self):
        self._log = cs.log
        cs.log = lambda message: None
        self.addCleanup(lambda: setattr(cs, "log", self._log))
        self.tmp = tempfile.TemporaryDirectory(prefix="raccoon-sidecar-http-")
        self.addCleanup(self.tmp.cleanup)
        acc_dir = os.path.join(self.tmp.name, "accounts")
        os.makedirs(acc_dir, exist_ok=True)
        with open(os.path.join(acc_dir, "1001.json"), "w", encoding="utf-8") as fh:
            json.dump({"uid": "1001", "access_token": "tok"}, fh)
        self.app = cs.Sidecar(state_file=os.path.join(self.tmp.name, "state.json"),
                              accounts_dir=acc_dir,
                              debug_dir=os.path.join(self.tmp.name, "debug"),
                              clock=lambda: _FIXED_NOW, prober=_probe_claimable,
                              runner=lambda path, uid: {"ok": True, "outcome": "claimed",
                                                        "credit": 300})
        self.app.account_delay = 0
        self.server = cs.ThreadingHTTPServer(("127.0.0.1", 0), cs.Handler)
        self.server.app = self.app
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True,
                                       kwargs={"poll_interval": 0.02})
        self.thread.start()
        self.addCleanup(self._stop)
        saved = (cs.CLAIM_TOKEN, cs.MAX_ATTEMPTS_PER_UID_PER_DAY)
        self.addCleanup(lambda: (setattr(cs, "CLAIM_TOKEN", saved[0]),
                                 setattr(cs, "MAX_ATTEMPTS_PER_UID_PER_DAY", saved[1])))

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def _post(self, body=b"{}", headers=None, declared_length=None):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.server.server_address[1], timeout=10)
        try:
            conn.putrequest("POST", "/claim")
            length = len(body) if declared_length is None else declared_length
            conn.putheader("Content-Length", str(length))
            conn.putheader("Content-Type", "application/json")
            for key, val in (headers or {}).items():
                conn.putheader(key, val)
            conn.endheaders()
            if body:
                conn.send(body)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_claim_disabled_without_token(self):
        cs.CLAIM_TOKEN = ""
        status, _ = self._post(b'{"uid": "1001"}')
        self.assertEqual(status, 503)

    def test_wrong_token_rejected(self):
        cs.CLAIM_TOKEN = "secret"
        status, _ = self._post(b'{"uid": "1001"}', {"X-Claim-Token": "nope"})
        self.assertEqual(status, 401)

    def test_uid_is_required(self):
        cs.CLAIM_TOKEN = "secret"
        status, _ = self._post(b"{}", {"X-Claim-Token": "secret"})
        self.assertEqual(status, 400, "省略 uid 等于对全部账号跑真实领取")

    def test_oversize_body_rejected(self):
        cs.CLAIM_TOKEN = "secret"
        status, _ = self._post(b"{}", {"X-Claim-Token": "secret"},
                               declared_length=cs.MAX_BODY_BYTES + 1)
        self.assertEqual(status, 413)

    def test_daily_attempt_cap(self):
        cs.CLAIM_TOKEN = "secret"
        cs.MAX_ATTEMPTS_PER_UID_PER_DAY = 1
        status, _ = self._post(b'{"uid": "1001"}', {"X-Claim-Token": "secret"})
        self.assertEqual(status, 200)
        status, _ = self._post(b'{"uid": "1001"}', {"X-Claim-Token": "secret"})
        self.assertEqual(status, 429)


# ---------------------------------------------------------------------------
# raccoon_client：deadline / 软超时 / 成功记账时机
# ---------------------------------------------------------------------------

class _StubAccount(object):
    def __init__(self, uid="1001"):
        self.uid = uid
        self.marked = []

    def mark_model_usable(self, model):
        self.marked.append(model)


class _StubPool(object):
    def __init__(self, accounts=()):
        self.accounts = list(accounts)
        self.events = []

    def pick(self, **kw):
        exclude = set(kw.get("exclude") or ())
        for acct in self.accounts:
            if acct.uid not in exclude:
                return acct
        return None

    def busy_accounts(self, **kw):
        return []

    def hourly_limited_accounts(self, **kw):
        return []

    def acquire(self, acct):
        return True

    def release(self, acct):
        self.events.append(("release", acct.uid))

    def wait_for_slot(self, timeout):
        self.events.append(("wait", timeout))

    def note_error(self, acct, message, **kw):
        self.events.append(("note_error", message, kw))

    def note_success(self, acct, **kw):
        self.events.append(("note_success", kw))

    def note_rate_limit(self, acct, message, model=""):
        self.events.append(("rate_limit", message))

    def bind_session(self, key, uid):
        pass


class ClientBudgetTest(unittest.TestCase):
    def test_expired_deadline_raises_timeout(self):
        pool = _StubPool([_StubAccount()])
        with mock.patch.object(rc, "pool_for", lambda *a, **k: pool):
            with self.assertRaises(rc.RaccoonTimeout):
                rc.open_chat({"accounts_dir": "."}, {"model": "m"},
                             deadline=time.time() - 1)

    def test_timeout_is_recorded_as_soft_error(self):
        pool = _StubPool([_StubAccount()])
        with mock.patch.object(rc, "pool_for", lambda *a, **k: pool), \
                mock.patch.object(rc, "_ensure_token", lambda *a, **k: False), \
                mock.patch.object(rc, "_client_chat_once",
                                  side_effect=rc.RaccoonTimeout("boom")):
            with self.assertRaises(rc.RaccoonTimeout):
                rc.open_chat({"accounts_dir": "."}, {"model": "m"},
                             deadline=time.time() + 30)
        soft = [e for e in pool.events if e[0] == "note_error" and e[2].get("soft")]
        hard = [e for e in pool.events if e[0] == "note_error" and not e[2].get("soft")]
        self.assertTrue(soft, "超时必须走 note_error(soft=True)")
        self.assertEqual(hard, [], "超时不能按硬错误计 err_count（3 次即 600s 冷却）")
        self.assertEqual([e for e in pool.events if e[0] == "note_success"], [],
                         "流没正常结束之前不能记成功")

    def test_acquire_failure_waits_instead_of_spinning(self):
        acct = _StubAccount()
        pool = _StubPool([acct])
        pool.acquire = lambda a: False
        pool.pick = lambda **kw: acct
        with mock.patch.object(rc, "pool_for", lambda *a, **k: pool):
            with self.assertRaises(rc.RaccoonTimeout):
                rc.open_chat({"accounts_dir": "."}, {"model": "m"},
                             deadline=time.time() + 0.3)
        waits = [e for e in pool.events if e[0] == "wait"]
        self.assertTrue(waits, "acquire 失败必须 wait_for_slot，不能空转把 CPU 打满")


class StreamAccountingTest(unittest.TestCase):
    class _Raw(object):
        def __init__(self, lines):
            self._lines = list(lines)
            self.closed = False

        def readline(self):
            return self._lines.pop(0) if self._lines else b""

        def close(self):
            self.closed = True

    def _stream(self, pool):
        raw = self._Raw([
            b'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}\n\n',
            b"data: [DONE]\n\n",
        ])
        return rc.RaccoonStream(raw, "m", _StubAccount(), pool)

    def test_success_noted_after_normal_end(self):
        pool = _StubPool()
        frames = list(self._stream(pool))
        self.assertTrue(frames)
        self.assertEqual([e for e in pool.events if e[0] == "note_success"],
                         [("note_success", {"model": "m"})])

    def test_success_not_noted_when_stream_abandoned(self):
        pool = _StubPool()
        stream = self._stream(pool)
        it = iter(stream)
        next(it)
        stream.close()
        self.assertEqual([e for e in pool.events if e[0] == "note_success"], [])


# ---------------------------------------------------------------------------
# 网关：usage 轮转 / 尾部读取 / 写失败与响应头守卫
# ---------------------------------------------------------------------------

class GatewayUsageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="raccoon-usage-")
        self.addCleanup(self.tmp.cleanup)
        saved = (gw.DATA_DIR, gw.USAGE_ROTATE_BYTES)
        gw.DATA_DIR = self.tmp.name
        self.addCleanup(lambda: (setattr(gw, "DATA_DIR", saved[0]),
                                 setattr(gw, "USAGE_ROTATE_BYTES", saved[1])))

    def test_usage_rotates_when_large(self):
        gw.USAGE_ROTATE_BYTES = 1024
        path = gw.usage_path()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"kind": "chat", "n": 0}) + "\n")
            fh.write("x" * 2048 + "\n")
        gw.record_usage({"kind": "chat", "n": 1})
        self.assertTrue(os.path.exists(path + ".1"))
        self.assertEqual([row.get("n") for row in gw.read_usage(10)], [1])

    def test_record_usage_reuses_append_handle_and_reopens_on_rotate(self):
        gw.USAGE_ROTATE_BYTES = 256
        path = gw.usage_path()
        gw.record_usage({"kind": "chat", "n": 1})
        first = gw._USAGE_HANDLE
        self.assertIsNotNone(first)
        gw.record_usage({"kind": "chat", "n": 2})
        self.assertIs(gw._USAGE_HANDLE, first, "连续写入应复用同一长驻句柄")
        self.assertEqual([r.get("n") for r in gw.read_usage(10)], [1, 2])
        # 模拟体积到阈值：先关闭/改名旧文件，再开新句柄写当前文件
        gw._USAGE_HANDLE_SIZE = gw.USAGE_ROTATE_BYTES
        gw.record_usage({"kind": "chat", "n": 3})
        self.assertIsNot(gw._USAGE_HANDLE, first)
        self.assertTrue(os.path.exists(path + ".1"))
        self.assertEqual([r.get("n") for r in gw.read_usage(10)], [3])
        with open(path + ".1", "r", encoding="utf-8") as fh:
            old_rows = json.loads(fh.read().splitlines()[-1])
        self.assertEqual(old_rows.get("n"), 2)
        with gw._USAGE_LOCK:
            gw._close_usage_handle_locked()

    def test_read_usage_returns_tail_of_large_file(self):
        path = gw.usage_path()
        with open(path, "w", encoding="utf-8") as fh:
            for i in range(4000):
                fh.write(json.dumps({"kind": "chat", "n": i, "pad": "p" * 40}) + "\n")
        rows = gw.read_usage(10)
        self.assertEqual([row["n"] for row in rows], list(range(3990, 4000)))
        self.assertEqual(len(gw.read_usage(1)), 1)

    def test_read_usage_missing_file(self):
        self.assertEqual(gw.read_usage(5), [])

    def test_read_usage_skips_non_dict_and_caps_limit(self):
        path = gw.usage_path()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("not json\n")
            fh.write("[1, 2, 3]\n")
            fh.write('"just a string"\n')
            for i in range(2500):
                fh.write(json.dumps({"kind": "chat", "n": i}) + "\n")
        rows = gw.read_usage(10 ** 8)
        self.assertEqual(len(rows), gw.USAGE_READ_LIMIT_MAX)
        self.assertTrue(all(isinstance(r, dict) for r in rows))
        self.assertEqual(rows[-1]["n"], 2499)
        self.assertEqual(len(gw.read_usage("bad-limit")), 200)

    def test_usage_summary_tolerates_malformed_rows(self):
        rows = [
            "not-a-dict", None, 42,
            {"status": None, "model": "m", "usage": {"total_tokens": "12",
                                                     "prompt_tokens": {"x": 1}}},
            {"status": "500", "model": "m", "account": "a",
             "usage": {"completion_tokens": "bad", "total_tokens": 5}},
            {"status": 200, "model": None, "account": None, "usage": "oops"},
            {"status": 502, "model": "m2", "account": "a", "usage": [1, 2]},
        ]
        summary = gw.usage_summary(rows)
        totals = summary["totals"]
        self.assertEqual(totals["requests"], 4)
        self.assertEqual(totals["errors"], 2)
        self.assertEqual(totals["total_tokens"], 17)
        self.assertEqual(totals["completion_tokens"], 0)
        self.assertEqual(summary["by_model"]["m"]["total_tokens"], 17)
        self.assertEqual(summary["by_account"]["a"]["errors"], 2)
        self.assertEqual(gw.usage_summary("bad")["totals"]["requests"], 0)

    def test_client_socket_timeout_default(self):
        self.assertEqual(gw.Handler.timeout, 120)
        self.assertFalse(gw.Handler._headers_sent)

    def test_write_frame_converts_client_failure(self):
        class _Boom(object):
            def write(self, data):
                raise BrokenPipeError("gone")

            def flush(self):
                pass

        handler = gw.Handler.__new__(gw.Handler)
        handler.wfile = _Boom()
        with self.assertRaises(gw._ClientGone):
            handler._write_frame(b"data: x\n\n")

    def test_send_is_noop_after_headers_sent(self):
        handler = gw.Handler.__new__(gw.Handler)
        handler._headers_sent = True

        def _boom(*args, **kwargs):
            raise AssertionError("SSE 头已发出后不能再写一次 HTTP 响应")

        handler.send_response = _boom
        handler._send(500, b"{}")
        handler._error(500, "boom")


class _FacadeDeadlineWiringTest(unittest.TestCase):
    """open_chat 把请求 deadline 传给 _client_chat_once（从而覆盖流式正文）。"""

    def test_deadline_forwarded_to_chat_once(self):
        pool = _StubPool([_StubAccount()])
        seen = {}

        class _Stream(object):
            pass

        def fake(acct, body, cfg, model, **kw):
            seen["deadline"] = kw.get("deadline")
            return _Stream()

        with mock.patch.object(rc, "pool_for", lambda *a, **k: pool), \
                mock.patch.object(rc, "_ensure_token", lambda *a, **k: False), \
                mock.patch.object(rc, "_client_chat_once", side_effect=fake):
            deadline = time.time() + 30
            stream, _acct, _model = rc.open_chat(
                {"accounts_dir": "."}, {"model": "m"}, deadline=deadline)
        self.assertIsNotNone(stream)
        self.assertEqual(seen.get("deadline"), deadline)


class SidecarStatusAuthTest(unittest.TestCase):
    """GET /status：设了 CLAIM_TOKEN 要带头；没设只允许回环。"""

    def _get(self, path):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.server.server_address[1], timeout=10)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def _get_with_token(self, path, token):
        conn = http.client.HTTPConnection("127.0.0.1",
                                          self.server.server_address[1], timeout=10)
        try:
            conn.request("GET", path, headers={"X-Claim-Token": token})
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def setUp(self):
        self._log = cs.log
        cs.log = lambda message: None
        self.addCleanup(lambda: setattr(cs, "log", self._log))
        self.tmp = tempfile.TemporaryDirectory(prefix="raccoon-sidecar-status-")
        self.addCleanup(self.tmp.cleanup)
        acc_dir = os.path.join(self.tmp.name, "accounts")
        os.makedirs(acc_dir, exist_ok=True)
        self.app = cs.Sidecar(state_file=os.path.join(self.tmp.name, "state.json"),
                              accounts_dir=acc_dir,
                              debug_dir=os.path.join(self.tmp.name, "debug"),
                              clock=lambda: _FIXED_NOW, prober=_probe_claimable,
                              runner=lambda path, uid: {"ok": True})
        self.server = cs.ThreadingHTTPServer(("127.0.0.1", 0), cs.Handler)
        self.server.app = self.app
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True,
                                       kwargs={"poll_interval": 0.02})
        self.thread.start()
        self.addCleanup(self._stop)
        saved = cs.CLAIM_TOKEN
        self.addCleanup(lambda: setattr(cs, "CLAIM_TOKEN", saved))

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()

    def test_status_requires_header_when_token_set(self):
        cs.CLAIM_TOKEN = "secret"
        status, _ = self._get("/status")
        self.assertEqual(status, 401)
        status, _ = self._get_with_token("/status", "nope")
        self.assertEqual(status, 401)
        status, body = self._get_with_token("/status", "secret")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body.decode("utf-8")).get("ok"))

    def test_status_loopback_only_when_token_unset(self):
        cs.CLAIM_TOKEN = ""
        status, body = self._get("/status")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body.decode("utf-8")).get("ok"))
        # 非回环来源在没有 token 时必须被拒
        self.assertFalse(cs._is_loopback_client("10.0.0.7"))
        self.assertTrue(cs._is_loopback_client("127.0.0.1"))
        self.assertTrue(cs._is_loopback_client("::1"))
        self.assertTrue(cs._is_loopback_client("::ffff:127.0.0.1"))

    def test_health_stays_unauthenticated(self):
        cs.CLAIM_TOKEN = "secret"
        status, _ = self._get("/health")
        self.assertEqual(status, 200)


class PanelSmokeTest(unittest.TestCase):
    """面板单文件冒烟：id 唯一、$('id') 引用全部命中、标签闭合、JS 语法（有 node 时）。"""

    @staticmethod
    def _html():
        with open(os.path.join(H.ROOT, "panel.html"), encoding="utf-8") as fh:
            return fh.read()

    def test_ids_unique_and_all_dollar_references_resolve(self):
        import re
        html = self._html()
        ids = re.findall(r'\bid="([^"]+)"', html)
        self.assertEqual(len(ids), len(set(ids)), "panel.html 存在重复 id")
        refs = set(re.findall(r"\$\('([^']+)'\)", html))
        self.assertTrue(refs)
        self.assertEqual(sorted(refs - set(ids)), [], "面板脚本引用了不存在的 id")
        # R-23：设置表单脏检查 + 模型筛选防抖在位
        self.assertIn("if (CFG_DIRTY) return;", html)
        self.assertIn("if (SLOT_DIRTY) return;", html)
        self.assertIn("setTimeout(renderModels, 120)", html)
        self.assertNotIn("w.name = 'rc_ticket_'", html)

    def test_tags_balanced(self):
        from html.parser import HTMLParser
        void = {"area", "base", "br", "col", "embed", "hr", "img", "input",
                "link", "meta", "param", "source", "track", "wbr"}

        class _P(HTMLParser):
            def __init__(self):
                HTMLParser.__init__(self, convert_charrefs=True)
                self.stack = []
                self.errors = []

            def handle_starttag(self, tag, attrs):
                if tag not in void:
                    self.stack.append(tag)

            def handle_startendtag(self, tag, attrs):
                pass

            def handle_endtag(self, tag):
                if tag in void:
                    return
                if not self.stack or self.stack[-1] != tag:
                    self.errors.append((tag, self.getpos()))
                    return
                self.stack.pop()

        parser = _P()
        parser.feed(self._html())
        self.assertEqual(parser.errors, [])
        self.assertEqual(parser.stack, [])

    def test_inline_scripts_parse_with_node_when_available(self):
        import re
        import shutil
        import subprocess
        import tempfile
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        scripts = re.findall(r"<script[^>]*>(.*?)</script>", self._html(), re.S)
        self.assertTrue(scripts)
        for script in scripts:
            fd, path = tempfile.mkstemp(suffix=".js")
            os.close(fd)
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(script)
                proc = subprocess.run([node, "--check", path],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
            finally:
                os.unlink(path)
