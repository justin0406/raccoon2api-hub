# -*- coding: utf-8 -*-
"""纯单元测试：出站规整、错误分类、模型解析、复读守卫、Anthropic 翻译、帧工具。

不联网、不起 HTTP 服务。
"""

import copy
import json
import os
import random
import string
import sys
import time
import uuid
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

gw, rc, raccoon_settings = H.modules()
import raccoon_anthropic as ra  # noqa: E402
import raccoon_compact_guard as rcg  # noqa: E402
import raccoon_loopguard  # noqa: E402
import raccoon_msg_norm as rmn  # noqa: E402


class BuildChatBodyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-units-")
        self.cfg = rc.load_config(self.tmp.name)

    def test_drops_unknown_fields_and_folds_max_tokens(self):
        body, _ = rc.build_chat_body({
            "model": "raccoon-8c4485",
            "messages": [{"role": "user", "content": "hi"}],
            "temperature": 0.7,
            "presence_penalty": 1,
            "max_completion_tokens": 16,
            "conversation_id": "x",
            "cache_control": {"type": "ephemeral"},
        }, self.cfg)
        self.assertNotIn("temperature", body)
        self.assertNotIn("presence_penalty", body)
        self.assertNotIn("conversation_id", body)
        self.assertNotIn("cache_control", body)
        self.assertNotIn("max_completion_tokens", body)
        self.assertIn("max_tokens", body)
        self.assertGreaterEqual(int(body["max_tokens"]), 16)
        self.assertTrue(body["stream"])
        for key in body:
            self.assertIn(key, rc.CHAT_FIELD_ALLOWLIST)

    def test_reasoning_effort_none_becomes_disabled_thinking(self):
        body, _ = rc.build_chat_body({
            "model": "raccoon-8c4485",
            "messages": [{"role": "user", "content": "hi"}],
            "reasoning_effort": "none",
        }, self.cfg)
        self.assertNotIn("reasoning_effort", body)
        self.assertEqual(body["raccoon_thinking_level"], "off")

    def test_top_level_thinking_dict_is_moved_and_extra_body_kept(self):
        body, _ = rc.build_chat_body({
            "model": "raccoon-8c4485",
            "messages": [{"role": "user", "content": "hi"}],
            "thinking": {"type": "enabled"},
            "extra_body": {"foo": "bar"},
        }, self.cfg)
        self.assertNotIn("thinking", body)
        self.assertEqual(body["raccoon_thinking_level"], "level_3")
        self.assertEqual(body["extra_body"], {"foo": "bar"})

    def test_enable_thinking_false_disables(self):
        body, _ = rc.build_chat_body({
            "model": "raccoon-8c4485",
            "messages": [{"role": "user", "content": "hi"}],
            "enable_thinking": False,
        }, self.cfg)
        self.assertNotIn("enable_thinking", body)
        self.assertEqual(body["raccoon_thinking_level"], "off")

    def test_extra_fields_are_forwarded_when_whitelisted(self):
        cfg = rc.load_config(self.tmp.name)
        cfg["chat_extra_fields"] = ["top_k"]
        body, _ = rc.build_chat_body({
            "model": "raccoon-8c4485",
            "messages": [{"role": "user", "content": "hi"}],
            "top_k": 20,
        }, cfg)
        self.assertEqual(body.get("top_k"), 20)


class ClassifyErrorTest(unittest.TestCase):
    def test_restricted_signal(self):
        self.assertEqual(
            rc._classify_error(429, '{"code":200109,"message":"临时限制使用"}'),
            "restricted")

    def test_soft_rate_still_soft(self):
        self.assertEqual(
            rc._classify_error(429, '{"code":200103,"message":"limiter_request_error"}'),
            "soft_rate")

    def test_403_and_429_limiter_signals_are_soft_rate(self):
        """403/429 带短时限流信号走 soft_rate，不能按 session_dead 扣认证失败。"""
        for body in (
            '{"code":200113,"message":"短时间内使用量较高"}',
            '{"code":200103,"message":"limiter_request_error"}',
            '{"message":"request exceed max time"}',
        ):
            self.assertEqual(rc._classify_error(403, body), "soft_rate", body)
            self.assertEqual(rc._classify_error(429, body), "soft_rate", body)
        self.assertEqual(rc._classify_error(401, '{"code":200113}'), "session_dead")

    def test_risk_wording_only_is_restricted(self):
        self.assertEqual(rc._classify_error(403, '{"message":"检测到异常调用"}'),
                         "restricted")
        self.assertEqual(rc._classify_stream_text('{"message":"检测到异常调用"}'),
                         "restricted")

    def test_error_code_extracts_top_level_and_nested(self):
        self.assertEqual(rc._error_code('{"code":200109}'), "200109")
        self.assertEqual(rc._error_code('{"error":{"code":200108}}'), "200108")
        self.assertEqual(rc._error_code('{"data":{"error_code":"200113"}}'), "200113")
        self.assertEqual(rc._error_code({"data": {"code": 200113}}), "200113")
        self.assertEqual(rc._error_code("not-json"), "")
        self.assertEqual(rc._error_code('{"code":0}'), "")

    def test_json_http_carries_nested_code_and_soft_rate(self):
        from unittest import mock
        raw = b'{"code":200113,"message":"short window"}'
        with mock.patch.object(rc, "_http", lambda *a, **k: (403, raw)):
            with self.assertRaises(rc.RaccoonUpstreamError) as ctx:
                rc._json_http("GET", "https://example.invalid/x", {})
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "200113")
        raw = b'{"data":{"code":"200108"},"message":"x"}'
        with mock.patch.object(rc, "_http", lambda *a, **k: (403, raw)):
            with self.assertRaises(rc.RaccoonRestricted) as ctx:
                rc._json_http("GET", "https://example.invalid/x", {})
        self.assertEqual(ctx.exception.code, "200108")

    def test_param_error_wins_over_restricted_words(self):
        # 参数错优先，避免把 400 的普通报错误判成风控
        kind = rc._classify_error(400, '{"error":{"message":"max_tokens range must be [1, 4096]"}}')
        self.assertNotEqual(kind, "restricted")
        self.assertIn(kind, ("client", "param"))

    def test_stream_text_restricted(self):
        self.assertEqual(
            rc._classify_stream_text('{"code":200108,"message":"非官方客户端"}'),
            "restricted")

    def test_200114_is_model_service_denied_not_session_dead(self):
        """200114「当前请求无权访问模型服务」：账号级模型服务被拒，不是登录过期。"""
        body = '{"code":200114,"message":"当前请求无权访问模型服务"}'
        self.assertEqual(rc._classify_error(403, body), "model_denied")
        self.assertEqual(rc._classify_error(400, body), "model_denied")
        self.assertEqual(rc._classify_stream_text(body), "model_denied")
        self.assertNotEqual(rc._classify_error(403, body), "session_dead")
        self.assertTrue(rc._model_service_denied_signal("当前请求无权访问模型服务"))
        self.assertFalse(rc._model_service_denied_signal('{"code":200113}'))

    def test_200114_raises_restricted_keeping_code(self):
        from unittest import mock
        raw = '{"code":200114,"message":"当前请求无权访问模型服务"}'.encode("utf-8")
        with mock.patch.object(rc, "_http", lambda *a, **k: (403, raw)):
            with self.assertRaises(rc.RaccoonRestricted) as ctx:
                rc._json_http("GET", "https://example.invalid/x", {})
        self.assertEqual(ctx.exception.code, "200114")
        self.assertEqual(ctx.exception.status, 403)
        self.assertIn("无权访问模型服务", str(ctx.exception))
        # HTTP 200 业务信封同样分流，不落到 client / session_dead
        with mock.patch.object(rc, "_http", lambda *a, **k: (200, raw)):
            with self.assertRaises(rc.RaccoonRestricted) as ctx:
                rc._json_http("GET", "https://example.invalid/x", {})
        self.assertEqual(ctx.exception.code, "200114")
        self.assertEqual(ctx.exception.status, 403)
        with self.assertRaises(rc.RaccoonRestricted) as ctx:
            rc._raise_classified("model_denied", 403, "")
        self.assertEqual(ctx.exception.code, "200114")
        self.assertIn("200114", str(ctx.exception))

    def test_credit_exhausted_business_code_1000007(self):
        # 400 + code 1000007 是账号池余额不足（消息被转译时也要认业务码）
        body = '{"error":{"code":1000007,"message":"account balance error","type":"invalid_request_error"}}'
        self.assertEqual(rc._classify_error(400, body), "plan_limit")
        self.assertEqual(rc._classify_stream_text(body), "plan_limit")


class UidScopeValidationTest(unittest.TestCase):
    def test_normalize_uids_scope(self):
        self.assertIsNone(rc._normalize_uids(None))
        self.assertEqual(rc._normalize_uids([]), set())
        self.assertEqual(rc._normalize_uids([" u1 ", "", "u1"]), {"u1"})
        self.assertEqual(rc._normalize_uids(("u1",)), {"u1"})
        for bad in ("u1", {"uid": "u1"}, 3):
            with self.assertRaises(rc.RaccoonBadRequest):
                rc._normalize_uids(bad)

    def test_set_all_empty_uids_is_noop_and_bad_type_rejected(self):
        from unittest import mock
        acct = mock.Mock(uid="u-1", disabled=False, tasks_enabled=True)
        pool = mock.Mock(accounts=[acct])
        pool.enable.return_value = True
        pool.disable.return_value = True
        with mock.patch.object(rc, "pool_for", return_value=pool), \
                mock.patch.object(rc, "invalidate_overview", return_value=None):
            res = rc.set_all({"accounts_dir": "/tmp/raccoon-unused"}, False, uids=[])
            self.assertEqual(res["updated"], 0)
            pool.disable.assert_not_called()
            with self.assertRaises(rc.RaccoonBadRequest):
                rc.set_all({"accounts_dir": "/tmp/raccoon-unused"}, False, uids="abc")


class KeepaliveReportTest(unittest.TestCase):
    def test_keepalive_reports_failures_and_uncertain_states(self):
        from unittest import mock

        def mk(uid, label):
            acct = mock.Mock()
            acct.uid = uid
            acct.nickname = label
            acct.disabled = False
            acct.tasks_enabled = True
            acct.restricted.return_value = False
            acct.session_capped.return_value = False
            acct.can_refresh.return_value = False
            acct.needs_refresh.return_value = False
            return acct

        ok = mk("rc-ok", "acct-ok")
        bad_auth = mk("rc-auth", "acct-auth")
        bad_net = mk("rc-net", "acct-net")
        bad_502 = mk("rc-502", "acct-502")
        bad_429 = mk("rc-429", "acct-429")
        pool = mock.Mock()
        pool.accounts = [ok, bad_auth, bad_net, bad_502, bad_429]

        def fake_ensure(acct, config, force=False, timeout=None):
            if acct.uid == "rc-ok":
                return True
            if acct.uid == "rc-auth":
                raise rc.RaccoonAuthError("invalid refresh token", status=401)
            if acct.uid == "rc-net":
                raise rc.RaccoonUnavailable("connection reset")
            if acct.uid == "rc-429":
                raise rc.RaccoonUpstreamError("limited", status=429, code="200113")
            raise rc.RaccoonServerError("HTTP 502", status=502)

        with mock.patch.object(rc, "pool_for", return_value=pool), \
                mock.patch.object(rc, "_ensure_token", side_effect=fake_ensure), \
                mock.patch.object(rc, "invalidate_overview", return_value=None):
            res = rc.keepalive({"accounts_dir": "/tmp/raccoon-unused"})
        self.assertFalse(res["ok"])
        self.assertEqual(res["refreshed"], 1)
        self.assertEqual(res["failed"], 4)
        self.assertEqual(res["auth_rejected"], 1)
        self.assertEqual(res["uncertain"], 2)
        self.assertEqual(len(res["errors"]), 4)
        kinds = sorted(item["kind"] for item in res["errors"])
        self.assertEqual(kinds, ["auth_rejected", "error", "uncertain", "uncertain"])
        self.assertTrue(all("uid" in item and "label" in item
                            and "token_state_uncertain" in item
                            and "status" in item and "message" in item
                            for item in res["errors"]))
        by_uid = {item["uid"]: item for item in res["errors"]}
        self.assertTrue(by_uid["rc-net"]["token_state_uncertain"])
        self.assertTrue(by_uid["rc-502"]["token_state_uncertain"])
        self.assertFalse(by_uid["rc-429"]["token_state_uncertain"])
        self.assertEqual(by_uid["rc-429"]["kind"], "error")
        self.assertIn("失败 4 个", res["message"])
        self.assertIn("拒签需重登 1 个", res["message"])
        self.assertIn("网络/服务端结果不确定 2 个", res["message"])
        self.assertIn("首个错误", res["message"])


class ConstEqTest(unittest.TestCase):
    """R-15：常量时间比较 encode 后执行，非 ASCII 不抛 TypeError。"""

    def test_non_ascii_compares_without_type_error(self):
        self.assertTrue(rc._const_eq("p\u00e4ss", "p\u00e4ss"))
        self.assertFalse(rc._const_eq("p\u00e4ss", "pass"))
        self.assertTrue(rc._const_eq(b"abc", "abc"))
        self.assertFalse(rc._const_eq("abc", "abd"))


class OAuthCallbackEscapeTest(unittest.TestCase):
    """R-16：/auth/callback 页把上游昵称/uid/异常文本转义后再拼进 HTML。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-oauth-")
        self.cfg = rc.load_config(self.tmp.name)
        state = "s" * 32
        self.session = rc.OAuthSession(state, state, "http://example/auth", "http://127.0.0.1/cb")
        with rc._OAUTH_LOCK:
            rc._OAUTH_SESSIONS[state] = self.session
        self._saved = rc._complete_oauth_session

    def tearDown(self):
        rc._complete_oauth_session = self._saved
        with rc._OAUTH_LOCK:
            rc._OAUTH_SESSIONS.pop(self.session.id, None)

    def test_success_escapes_nickname_and_uid(self):
        class FakeAcct(object):
            nickname = "<script>alert(1)</script>"
            uid = "u<&>\""

        rc._complete_oauth_session = lambda cfg, session, code: FakeAcct()
        status, page = rc.oauth_callback_get(
            self.cfg, {"state": self.session.state, "code": "ac_test"})
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("u&lt;&amp;&gt;&quot;", page)

    def test_failure_escapes_exception_text(self):
        def _boom(cfg, session, code):
            raise RuntimeError("<img src=x onerror=alert(1)>")

        rc._complete_oauth_session = _boom
        status, page = rc.oauth_callback_get(
            self.cfg, {"state": self.session.state, "code": "ac_test"})
        self.assertEqual(status, 400)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", page)


class ResolveModelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-resolve-")
        self.cfg = rc.load_config(self.tmp.name)
        self.cfg["strict_models"] = True
        self._saved = rc.catalog_id_set
        rc.catalog_id_set = lambda cfg: frozenset({"raccoon-8c4485", "sn-glm-5-3"})

    def tearDown(self):
        rc.catalog_id_set = self._saved

    def test_exact_alias(self):
        self.cfg["model_aliases"] = {"gpt-4o": "sn-glm-5-3"}
        model, err = gw.resolve_model("gpt-4o", self.cfg)
        self.assertEqual((model, err), ("sn-glm-5-3", ""))

    def test_prefix_alias(self):
        self.cfg["model_aliases"] = {"claude-*": "sn-glm-5-3"}
        model, err = gw.resolve_model("claude-sonnet-4-20250514", self.cfg)
        self.assertEqual((model, err), ("sn-glm-5-3", ""))

    def test_unknown_model_rejected(self):
        model, err = gw.resolve_model("no-such-model", self.cfg)
        self.assertEqual(model, "no-such-model")
        self.assertIn("未知模型", err)

    def test_known_model_passes(self):
        model, err = gw.resolve_model("sn-glm-5-3", self.cfg)
        self.assertEqual((model, err), ("sn-glm-5-3", ""))

    def test_strict_off_allows_unknown(self):
        self.cfg["strict_models"] = False
        model, err = gw.resolve_model("no-such-model", self.cfg)
        self.assertEqual((model, err), ("no-such-model", ""))

    def test_empty_name_falls_back_to_default(self):
        model, err = gw.resolve_model("", self.cfg)
        self.assertEqual(model, rc.DEFAULT_MODEL)
        self.assertEqual(err, "")

    def test_image_model_always_allowed(self):
        model, err = gw.resolve_model(rc.IMAGE_MODEL_ID, self.cfg)
        self.assertEqual(model, rc.IMAGE_MODEL_ID)
        self.assertEqual(err, "")


class CatalogIdSetTest(unittest.TestCase):
    """R-02：目录 id 集合只读内存缓存，不触发续期/目录拉取，刷新后失效。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-catalog-")
        self.cfg = rc.load_config(self.tmp.name)
        self.cfg["strict_models"] = True
        H.seed_account(self.tmp.name)
        self.pool = rc.pool_for(self.tmp.name, trigger_auto=False)
        self.acct = self.pool.accounts[0]
        self._saved_ensure = rc.ensure_models
        self._saved_token = rc._ensure_token
        self.calls = []

        def _boom_ensure(acct, cfg=None, **kw):
            self.calls.append("ensure_models")
            raise AssertionError("resolve_model 不得同步拉目录")

        def _boom_token(acct, cfg=None):
            self.calls.append("_ensure_token")
            raise AssertionError("resolve_model 不得触发续期")

        rc.ensure_models = _boom_ensure
        rc._ensure_token = _boom_token

    def tearDown(self):
        rc.ensure_models = self._saved_ensure
        rc._ensure_token = self._saved_token

    def _seed_models(self, ids):
        self.acct.models = [{"id": mid} for mid in ids]
        self.acct.models_fetched_at = time.time()
        self.pool.version += 1

    def test_cached_ids_do_not_call_ensure_or_token(self):
        self._seed_models(["sn-glm-5-3"])
        self.assertEqual(rc.catalog_id_set(self.cfg), frozenset({"sn-glm-5-3"}))
        # 缓存命中：不重扫账号 models（这里故意绕过 version/时间戳改内存值）
        self.acct.models = [{"id": "changed"}]
        self.assertEqual(rc.catalog_id_set(self.cfg), frozenset({"sn-glm-5-3"}))
        self.acct.models = [{"id": "sn-glm-5-3"}]
        model, err = gw.resolve_model("sn-glm-5-3", self.cfg)
        self.assertEqual((model, err), ("sn-glm-5-3", ""))
        model, err = gw.resolve_model("nope", self.cfg)
        self.assertIn("未知模型", err)
        self.assertEqual(self.calls, [], "resolve_model 不得触发 ensure_models/_ensure_token")

    def test_cache_invalidates_after_refresh(self):
        self._seed_models(["sn-glm-5-3"])
        model, err = gw.resolve_model("sn-glm-5-3", self.cfg)
        self.assertEqual((model, err), ("sn-glm-5-3", ""))
        self._seed_models(["sn-new-model"])
        self.assertEqual(rc.catalog_id_set(self.cfg), frozenset({"sn-new-model"}))
        self.assertIn("未知模型", gw.resolve_model("sn-glm-5-3", self.cfg)[1])
        self.assertEqual(gw.resolve_model("sn-new-model", self.cfg), ("sn-new-model", ""))
        rc.invalidate_models()
        self.assertEqual(rc.catalog_id_set(self.cfg), frozenset())

    def test_empty_catalog_does_not_block(self):
        self.assertEqual(rc.catalog_id_set(self.cfg), frozenset())
        model, err = gw.resolve_model("any-unknown-model", self.cfg)
        self.assertEqual((model, err), ("any-unknown-model", ""))
        self.assertEqual(self.calls, [])


class LoopGuardTest(unittest.TestCase):
    def test_long_line_repeat_trips(self):
        guard = raccoon_loopguard.LoopGuard()
        line = "这是一行足够长的重复内容用于触发复读守卫"
        hit = False
        for _ in range(12):
            hit = guard.feed(line + "\n") or hit
        self.assertTrue(hit)
        self.assertEqual(guard.tripped, "line")

    def test_repeat_without_newline_trips_period_rule(self):
        guard = raccoon_loopguard.LoopGuard()
        hit = False
        for _ in range(20):
            hit = guard.feed("这是一行足够长的重复内容用于触发复读守卫") or hit
        self.assertTrue(hit)
        self.assertEqual(guard.tripped, "period")

    def test_period_repeat_trips(self):
        guard = raccoon_loopguard.LoopGuard()
        hit = False
        for _ in range(4):
            hit = guard.feed("abc" * 40) or hit
        self.assertTrue(hit)

    def test_varied_text_does_not_trip(self):
        guard = raccoon_loopguard.LoopGuard()
        for i in range(200):
            self.assertFalse(guard.feed("第 %d 行不同的内容 %s" % (i, "x" * (i % 17))))
        self.assertFalse(guard.tripped)

    def test_short_line_repeat_does_not_trip(self):
        guard = raccoon_loopguard.LoopGuard()
        hit = False
        for _ in range(40):
            hit = guard.feed("ok") or hit
        self.assertFalse(hit)

    def test_variable_digits_still_trip_after_normalize(self):
        guard = raccoon_loopguard.LoopGuard()
        hit = False
        for i in range(12):
            hit = guard.feed("第 %d 步：检查配置并重启服务\n" % i) or hit
        self.assertTrue(hit)
        self.assertEqual(guard.tripped, "line")

    def test_numeric_table_not_tripped(self):
        guard = raccoon_loopguard.LoopGuard()
        hit = False
        for i in range(40):
            hit = guard.feed("2024-01-%02d 100\n" % (i % 28 + 1)) or hit
        self.assertFalse(hit)


class LoopGuardPerfTest(unittest.TestCase):
    """R-08：优化后参数与 100KB 混合流耗时上限（防性能回退）。"""

    def test_defaults_tuned(self):
        guard = raccoon_loopguard.LoopGuard()
        self.assertEqual(guard.window, 1024)
        self.assertEqual(guard.check_every, 256)

    def test_hundred_kb_mixed_stream_fast_and_no_trip(self):
        rng = random.Random(7)
        alphabet = string.ascii_letters + "中文测试内容混排" + "  \n" + "0123456789"
        text = "".join(rng.choice(alphabet) for _ in range(100 * 1024))
        guard = raccoon_loopguard.LoopGuard()
        started = time.perf_counter()
        hit = False
        for i in range(0, len(text), 40):
            if guard.feed(text[i:i + 40]):
                hit = True
                break
        elapsed = time.perf_counter() - started
        self.assertFalse(hit)
        # 调参前本机 ~290ms / 报告 209ms；调参后 ~40ms。上限放宽防 CI 抖动
        self.assertLess(elapsed, 0.15, "100KB 混合流耗时 %.1fms 超上限" % (elapsed * 1000))


class AnthropicTranslateTest(unittest.TestCase):
    def test_to_chat_payload_basic(self):
        out = ra.to_chat_payload({
            "model": "claude-sonnet-4",
            "system": "你是助手",
            "max_tokens": 128,
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "你好"}]},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "id": "t1", "name": "get_weather",
                     "input": {"city": "上海"}}]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "t1", "content": "晴"}]},
            ],
            "tools": [{"name": "get_weather", "description": "天气",
                       "input_schema": {"type": "object", "properties": {}}}],
            "tool_choice": {"type": "any"},
            "stop_sequences": ["END"],
        })
        self.assertEqual(out["model"], "claude-sonnet-4")
        self.assertEqual(out["max_tokens"], 128)
        self.assertEqual(out["stop"], ["END"])
        self.assertEqual(out["tool_choice"], "required")
        self.assertEqual(out["messages"][0], {"role": "system", "content": "你是助手"})
        self.assertEqual(out["messages"][1]["content"], "你好")
        self.assertEqual(out["messages"][2]["tool_calls"][0]["function"]["name"], "get_weather")
        self.assertEqual(out["messages"][3]["role"], "tool")
        self.assertEqual(out["messages"][3]["tool_call_id"], "t1")
        self.assertEqual(len(out["messages"]), 4)  # 只有 tool_result 的轮不补空 user 消息
        self.assertEqual(out["tools"][0]["type"], "function")

    def test_to_chat_payload_defaults_max_tokens(self):
        out = ra.to_chat_payload({"messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(out["max_tokens"], 4096)

    def test_image_block_base64(self):
        out = ra.to_chat_payload({"messages": [{"role": "user", "content": [
            {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                         "data": "AAAA"}}]}]})
        content = out["messages"][0]["content"]
        self.assertEqual(content[0]["type"], "image_url")
        self.assertTrue(content[0]["image_url"]["url"].startswith("data:image/png;base64,"))

    def test_from_chat_response_text_and_thinking(self):
        msg = ra.from_chat_response({
            "id": "chatcmpl-1",
            "model": "sn-glm-5-3",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "答案",
                "reasoning_content": "推理"}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7},
        }, model="sn-glm-5-3")
        self.assertEqual(msg["type"], "message")
        self.assertEqual(msg["stop_reason"], "end_turn")
        self.assertEqual([b["type"] for b in msg["content"]], ["thinking", "text"])
        self.assertEqual(msg["content"][1]["text"], "答案")
        self.assertEqual(msg["usage"], {"input_tokens": 11, "output_tokens": 7})

    def test_from_chat_response_tool_use_and_length(self):
        msg = ra.from_chat_response({
            "id": "chatcmpl-2",
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant", "content": None,
                "tool_calls": [{"id": "c1", "function": {
                    "name": "f", "arguments": '{"a":1}'}}]}}],
        })
        self.assertEqual(msg["stop_reason"], "tool_use")
        block = msg["content"][0]
        self.assertEqual(block["type"], "tool_use")
        self.assertEqual(block["input"], {"a": 1})

        msg2 = ra.from_chat_response({
            "id": "x", "choices": [{"index": 0, "finish_reason": "length",
                                    "message": {"content": "部分"}}]})
        self.assertEqual(msg2["stop_reason"], "max_tokens")

    def test_from_chat_response_stop_with_tool_calls_is_tool_use(self):
        # 上游偶发 finish_reason=stop 但已带 tool_calls（niyou b6318da）：不能报 end_turn
        msg = ra.from_chat_response({
            "id": "chatcmpl-3",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "先查一下",
                "tool_calls": [{"id": "c1", "function": {
                    "name": "f", "arguments": '{"a":1}'}}]}}],
        })
        self.assertEqual([b["type"] for b in msg["content"]], ["text", "tool_use"])
        self.assertEqual(msg["stop_reason"], "tool_use")
        plain = ra.from_chat_response({
            "id": "chatcmpl-4",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {
                "role": "assistant", "content": "纯文本"}}],
        })
        self.assertEqual(plain["stop_reason"], "end_turn")

    def test_from_chat_response_empty_content_gets_text_block(self):
        msg = ra.from_chat_response({"id": "x", "choices": [
            {"index": 0, "finish_reason": "stop", "message": {"content": ""}}]})
        self.assertEqual(msg["content"], [{"type": "text", "text": ""}])

    def test_translate_stream_terminates(self):
        frames = [
            'data: {"id":"1","choices":[{"index":0,"delta":{"reasoning_content":"想"},"finish_reason":null}]}\n\n'.encode("utf-8"),
            'data: {"id":"1","choices":[{"index":0,"delta":{"content":"你好"},"finish_reason":"stop"}]}\n\n'.encode("utf-8"),
            b'data: {"id":"1","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3}}\n\n',
            b'data: [DONE]\n\n',
        ]
        out = b"".join(ra.translate_stream(frames, model="sn-glm-5-3", message_id="msg_t"))
        events = H.sse_frames(out)
        types = [e.get("type") for e in events if isinstance(e, dict)]
        self.assertEqual(types[0], "message_start")
        self.assertIn("content_block_start", types)
        self.assertIn("content_block_delta", types)
        self.assertEqual(types[-1], "message_stop")
        self.assertEqual(H.anthropic_text(events), "你好")
        delta = [e for e in events if isinstance(e, dict) and e.get("type") == "message_delta"][0]
        self.assertEqual(delta["delta"]["stop_reason"], "end_turn")
        self.assertEqual(delta["usage"]["output_tokens"], 3)

    def test_translate_stream_error_frame(self):
        frames = ['data: {"error":{"type":"api_error","message":"上游炸了"}}\n\n'.encode("utf-8")]
        out = b"".join(ra.translate_stream(frames, model="m", message_id="msg_e"))
        events = [e for e in H.sse_frames(out) if isinstance(e, dict)]
        self.assertEqual(events[0]["type"], "error")
        self.assertEqual(events[-1]["type"], "message_stop")

    def test_translate_stream_tool_calls(self):
        frames = [
            b'data: {"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1",'
            b'"function":{"name":"f","arguments":"{\\"a\\":"}}]},"finish_reason":null}]}\n\n',
            b'data: {"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,'
            b'"function":{"arguments":"1}"}}]},"finish_reason":"tool_calls"}]}\n\n',
        ]
        out = b"".join(ra.translate_stream(frames, model="m", message_id="msg_tool"))
        events = [e for e in H.sse_frames(out) if isinstance(e, dict)]
        starts = [e for e in events if e.get("type") == "content_block_start"]
        self.assertEqual(starts[0]["content_block"]["type"], "tool_use")
        self.assertEqual(starts[0]["content_block"]["name"], "f")
        delta = [e for e in events if e.get("type") == "message_delta"][0]
        self.assertEqual(delta["delta"]["stop_reason"], "tool_use")

    def test_translate_stream_stop_after_tool_call_is_tool_use(self):
        # 已打开 tool_use 块、收尾帧却给 finish_reason=stop：message_delta 必须是 tool_use
        frames = [
            b'data: {"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1",'
            b'"function":{"name":"f","arguments":"{\\"a\\":"}}]},"finish_reason":null}]}\n\n',
            b'data: {"id":"1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,'
            b'"function":{"arguments":"1}"}}]},"finish_reason":"stop"}]}\n\n',
        ]
        out = b"".join(ra.translate_stream(frames, model="m", message_id="msg_tool_stop"))
        events = [e for e in H.sse_frames(out) if isinstance(e, dict)]
        starts = [e for e in events if e.get("type") == "content_block_start"]
        self.assertEqual(starts[0]["content_block"]["type"], "tool_use")
        delta = [e for e in events if e.get("type") == "message_delta"][0]
        self.assertEqual(delta["delta"]["stop_reason"], "tool_use")

    def test_count_tokens(self):
        small = ra.count_tokens({"messages": [{"role": "user", "content": "hi"}]})
        big = ra.count_tokens({"system": "很长的系统提示" * 50,
                               "messages": [{"role": "user", "content": [
                                   {"type": "text", "text": "问题" * 100}]}]})
        self.assertGreaterEqual(small["input_tokens"], 1)
        self.assertGreater(big["input_tokens"], small["input_tokens"])
        self.assertGreaterEqual(
            ra.count_tokens({"messages": [{"role": "user", "content": [
                {"type": "image", "source": {"type": "base64", "data": "AA"}}]}]})
            ["input_tokens"], 1500)


class FrameToolsTest(unittest.TestCase):
    def test_scan_frame(self):
        content, reasoning, finish, usage = gw.scan_frame(
            ('data: {"choices":[{"index":0,"delta":{"content":"你","reasoning_content":"想"},'
             '"finish_reason":"stop"}],"usage":{"prompt_tokens":1}}\n\n').encode("utf-8"))
        self.assertEqual(content, "你")
        self.assertEqual(reasoning, "想")
        self.assertEqual(finish, "stop")
        self.assertEqual(usage, {"prompt_tokens": 1})

    def test_scan_frame_tolerates_garbage(self):
        self.assertEqual(gw.scan_frame(b"data: not-json\n\n"), ("", "", "", None))
        self.assertEqual(gw.scan_frame(b""), ("", "", "", None))

    def test_suppress_reasoning_frame(self):
        raw = ('data: {"choices":[{"index":0,"delta":{"reasoning_content":"想","content":"你"},'
               '"finish_reason":null}]}\n\n').encode("utf-8")
        out = gw.suppress_reasoning_frame(raw)
        self.assertNotIn(b"reasoning_content", out)
        self.assertIn(b"content", out)

    def test_escalated_body(self):
        body = gw.escalated_body({"model": "m", "max_tokens": 2048})
        self.assertEqual(body["max_tokens"], rc.ESCALATED_MAX_TOKENS)

    def test_estimate_usage(self):
        usage = gw.estimate_usage(
            {"messages": [{"role": "user", "content": "你好世界"}]},
            text="回答内容", reasoning="思考过程")
        self.assertTrue(usage.get("estimated"))
        self.assertGreater(usage["prompt_tokens"], 0)
        self.assertGreater(usage["completion_tokens"], 0)
        self.assertEqual(usage["total_tokens"],
                         usage["prompt_tokens"] + usage["completion_tokens"])


class SseFrameTest(unittest.TestCase):
    def test_frame_is_bytes_and_reuses_parsed_obj(self):
        import raccoon_sse
        raw = b'data: {"choices":[{"delta":{"content":"\u4f60"}}]}\n\n'
        obj = {"choices": [{"delta": {"content": "你"}, "finish_reason": "stop"}],
               "usage": {"total_tokens": 3}}
        frame = raccoon_sse.Frame(raw, obj, raccoon_sse.KIND_DATA)
        self.assertIsInstance(frame, bytes)
        self.assertEqual(frame, raw)
        self.assertEqual(frame.raw, raw)
        self.assertIs(frame.obj, obj)
        self.assertEqual(frame.kind, "data")
        # 下游直接复用 obj（不再解析 raw）：raw 内容故意与 obj 不同也能取到 obj 的值
        self.assertEqual(gw.scan_frame(frame), ("你", "", "stop", {"total_tokens": 3}))
        self.assertEqual(rcg.frame_text(frame), ("你", ""))
        events = b"".join(ra.translate_stream([frame], model="m"))
        self.assertIn("你".encode("utf-8"), events)
        # 普通 bytes 仍按原语义解析
        self.assertEqual(gw.scan_frame(raw), ("你", "", "", None))

    def test_frame_kinds_and_garbage_tolerance(self):
        import raccoon_sse
        comment = raccoon_sse.Frame(b": keep-alive\n\n", None, raccoon_sse.KIND_COMMENT)
        done = raccoon_sse.Frame(b"data: [DONE]\n\n", None, raccoon_sse.KIND_DONE)
        self.assertEqual(comment.kind, "comment")
        self.assertEqual(done.kind, "done")
        self.assertTrue(gw._is_done_frame(done))
        self.assertFalse(gw._is_done_frame(comment))
        self.assertEqual(gw.scan_frame(comment), ("", "", "", None))
        # 未显式给 kind 时按内容分类
        self.assertEqual(raccoon_sse.Frame(b": ping\n").kind, "comment")
        self.assertEqual(raccoon_sse.Frame(b"data: [DONE]\n\n").kind, "done")
        self.assertEqual(raccoon_sse.Frame(b"data: {}\n\n").kind, "data")
        self.assertEqual(raccoon_sse.Frame(b"garbage").kind, "other")
        # 多行/畸形帧宽松解析
        multi = (b'data: {"choices":[{"delta":{"content":"a"}}]}\n'
                 b'data: not-json\n'
                 b'data: {"choices":[{"delta":{"reasoning":"r"}}]}\n')
        self.assertEqual(rcg.frame_text(multi), ("a", "r"))

    def test_raccoon_stream_yields_frames_with_obj(self):
        import raccoon_sse
        class _Raw(object):
            def __init__(self):
                self.lines = [
                    b": keep-alive\n\n",
                    b'data: {"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}\n\n',
                    b"data: [DONE]\n\n",
                ]
            def readline(self):
                return self.lines.pop(0) if self.lines else b""
            def close(self):
                pass
        class _Pool(object):
            def release(self, acct):
                pass
            def note_success(self, acct, **kw):
                pass
        frames = list(rc.RaccoonStream(_Raw(), "m", object(), _Pool()))
        self.assertTrue(all(isinstance(f, raccoon_sse.Frame) for f in frames))
        self.assertEqual(frames[0].kind, "comment")
        data_frames = [f for f in frames if f.kind == "data"]
        self.assertTrue(data_frames)
        chunk = [f for f in data_frames if f.obj["choices"][0]["delta"].get("content") == "hi"][0]
        self.assertIs(raccoon_sse.frame_objects(chunk)[0], chunk.obj)
        self.assertEqual(frames[-1].kind, "done")

    def test_raccoon_stream_drops_empty_tool_name_placeholder(self):
        """niyou PR #276 / v2.9.4：参数分片里的空 function.name 不得覆盖已收到的工具名。"""
        class _Raw(object):
            def __init__(self):
                self.lines = [
                    b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1",'
                    b'"function":{"name":"lookup","arguments":"{\\"q\\":"}}]},"finish_reason":null}]}\n\n',
                    b'data: {"choices":[{"delta":{"tool_calls":[{"index":0,'
                    b'"function":{"name":"","arguments":"\\"x\\"}"}}]},"finish_reason":null}]}\n\n',
                    b'data: {"choices":[{"delta":{"tool_calls":[]},"finish_reason":null}]}\n\n',
                    b"data: [DONE]\n\n",
                ]
            def readline(self):
                return self.lines.pop(0) if self.lines else b""
            def close(self):
                pass
        class _Pool(object):
            def release(self, acct):
                pass
            def note_success(self, acct, **kw):
                pass
        frames = list(rc.RaccoonStream(_Raw(), "m", object(), _Pool()))
        deltas = [f.obj["choices"][0]["delta"] for f in frames
                  if f.kind == "data" and f.obj.get("choices")]
        self.assertEqual(deltas[0]["tool_calls"][0]["function"]["name"], "lookup")
        self.assertEqual(deltas[1]["tool_calls"][0]["function"]["arguments"], '"x"}')
        self.assertNotIn("name", deltas[1]["tool_calls"][0]["function"])
        self.assertEqual(deltas[2], {})

    def test_suppress_and_drop_do_not_mutate_frame_and_keep_sse_terminator(self):
        import raccoon_sse
        obj = {"choices": [{"index": 0, "delta": {"reasoning_content": "想", "content": "你"},
                            "finish_reason": None}]}
        raw = ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode("utf-8")
        frame = raccoon_sse.Frame(raw, obj, raccoon_sse.KIND_DATA)
        out = gw.suppress_reasoning_frame(frame)
        self.assertIsInstance(out, bytes)
        self.assertNotIn(b"reasoning_content", out)
        self.assertTrue(out.endswith(b"\n\n"))
        self.assertIn("reasoning_content", frame.obj["choices"][0]["delta"])
        self.assertEqual(frame.obj["choices"][0]["delta"]["content"], "你")
        dropped = rcg.drop_frame_content(frame)
        self.assertNotIn(b'"content"', dropped)
        self.assertTrue(dropped.endswith(b"\n\n"))
        self.assertIn("content", frame.obj["choices"][0]["delta"])
        # 无需剥离的帧原样返回（保持 Frame 复用）
        plain = {"choices": [{"delta": {"content": "x"}}]}
        f2 = raccoon_sse.Frame(b"data: {}\n\n", plain, raccoon_sse.KIND_DATA)
        self.assertIs(gw.suppress_reasoning_frame(f2), f2)
        plain_reasoning = {"choices": [{"delta": {"reasoning_content": "x"}}]}
        f3 = raccoon_sse.Frame(b"data: {}\n\n", plain_reasoning, raccoon_sse.KIND_DATA)
        self.assertIs(rcg.drop_frame_content(f3), f3)

    def test_aggregate_stream_same_for_frames_and_plain_bytes(self):
        import raccoon_sse
        chunks = [
            {"id": "c1", "created": 5, "choices": [{"index": 0,
             "delta": {"content": "你", "reasoning_content": "想"},
             "finish_reason": None}]},
            {"id": "c1", "created": 5, "choices": [{"index": 0,
             "delta": {"content": "好", "tool_calls": [{"index": 0, "id": "t1",
             "function": {"name": "f", "arguments": "{\"a\""}}]},
             "finish_reason": "tool_calls"}], "usage": {"total_tokens": 9}},
        ]
        plain = [("data: " + json.dumps(c, ensure_ascii=False) + "\n\n").encode("utf-8")
                 for c in chunks]
        frames = [raccoon_sse.Frame(raw, c, raccoon_sse.KIND_DATA)
                  for raw, c in zip(plain, chunks)]
        a = gw.aggregate_stream(iter(plain), "m")
        b = gw.aggregate_stream(iter(frames), "m")
        a.pop("created", None); b.pop("created", None)
        self.assertEqual(a, b)
        self.assertEqual(a["choices"][0]["message"]["content"], "你好")
        self.assertEqual(a["choices"][0]["message"]["reasoning_content"], "想")
        self.assertEqual(a["choices"][0]["message"]["tool_calls"][0]["id"], "t1")


class RestrictionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-restrict-")
        H.seed_account(self.tmp.name)
        H.enable(self.tmp.name, restrict_ttl_seconds=600, restrict_jitter_seconds=0)
        self.pool = rc.pool_for(self.tmp.name, trigger_auto=False)
        self.acct = self.pool.accounts[0]

    def test_note_restriction_marks_unhealthy(self):
        self.assertTrue(self.acct.healthy())
        delay = self.pool.note_restriction(self.acct, "临时限制使用")
        self.assertGreater(delay, 0)
        self.assertFalse(self.acct.healthy())
        view = self.acct.view()
        self.assertTrue(view["restricted"])
        self.assertTrue(view["restricted_until"])

    def test_default_restrict_ttl_is_four_hours(self):
        # 上游实测约 7h 自动解、锁期内重试可能加重（rsfree 5136133），停放从 2h 调到 4h。
        self.assertEqual(rc.DEFAULTS["restrict_ttl_seconds"], 14400.0)

    def test_restriction_is_persisted_and_survives_reload(self):
        self.pool.note_restriction(self.acct, "临时限制使用")
        self.pool.save_state()
        import json
        with open(os.path.join(self.tmp.name, "raccoon", "state.json"),
                  encoding="utf-8") as fh:
            state = json.load(fh)
        blob = json.dumps(state, ensure_ascii=False)
        self.assertIn("restricted_until", blob)
        reloaded = rc.RaccoonPool(self.tmp.name, self.pool.config)
        self.assertFalse(reloaded.get(self.acct.uid).healthy())

    def test_restriction_expires(self):
        self.pool.note_restriction(self.acct, "x", ttl=0.01)
        import time
        time.sleep(0.05)
        self.assertTrue(self.acct.healthy())

    def test_200114_uses_configurable_restrict_ttl(self):
        delay = self.pool.note_restriction(
            self.acct, "当前请求无权访问模型服务", code="200114")
        self.assertEqual(delay, 600.0)
        self.assertTrue(self.acct.view()["restricted"])

    def test_risk_control_codes_and_cooldown_lengths(self):
        self.assertEqual(rc._risk_control_code('{"code":200109,"message":"x"}'), "200109")
        self.assertEqual(rc._risk_control_code('{"error":{"code":"200108"}}'), "200108")
        self.assertEqual(rc._risk_control_code("检测到异常调用或非官方客户端访问"), "200109")
        self.assertEqual(rc._risk_control_code("user_model_rate_limited"), "")
        self.assertEqual(self.pool.note_restriction(self.acct, "检测到异常调用 [200109]"),
                         4 * 3600.0)
        self.acct.restricted_until = 0.0
        self.assertEqual(self.pool.note_restriction(self.acct, "存在异常调用 [200108]"),
                         12 * 3600.0)

    def test_restricted_exception_code_keeps_business_code(self):
        try:
            rc._raise_classified("restricted", 429, "临时限制使用", code="200108")
        except rc.RaccoonRestricted as exc:
            self.assertEqual(exc.code, "200108")
        else:
            self.fail("expected RaccoonRestricted")

    def test_clear_cooldown_also_clears_restriction(self):
        self.pool.note_restriction(self.acct, "检测到异常调用 [200109]")
        self.assertTrue(self.acct.view()["restricted"])
        self.assertTrue(self.pool.clear_cooldown(self.acct.uid))
        self.assertFalse(self.acct.view()["restricted"])
        self.assertTrue(self.acct.healthy())

    def test_background_paths_skip_restricted_account(self):
        from unittest import mock
        self.pool.note_restriction(self.acct, "检测到异常调用 [200109]")
        with mock.patch.object(rc, "_ensure_token",
                               side_effect=AssertionError("restricted account was probed")):
            self.assertEqual(rc.keepalive(self.pool.config)["refreshed"], 0)
            self.assertEqual(rc.refresh_credits(self.pool.config)["refreshed"], 0)
            self.assertTrue(rc.refresh_models(self.pool.config)["ok"])
            rc.model_entries(self.pool.config)
        with mock.patch.object(rc, "_beijing_hour", return_value=12), \
                mock.patch.object(rc, "checkin_account",
                                  side_effect=AssertionError("restricted checkin ran")):
            out = rc.checkin(self.pool.config)
        self.assertEqual(out["results"][0]["status"], "restricted")


class StateSaveCoalesceTest(unittest.TestCase):
    """save_state 合并写：错误风暴窗口内只落盘一次，显式 save_state() 立即 flush。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-state-")
        H.seed_account(self.tmp.name)
        H.enable(self.tmp.name, credits_auto_claim=False)
        self.pool = rc.pool_for(self.tmp.name, trigger_auto=False)
        self.acct = self.pool.accounts[0]
        self.pool.save_delay = 0.15

    def tearDown(self):
        self.pool.save_state()

    def test_error_storm_coalesces_to_single_write(self):
        from unittest import mock
        calls = []
        orig = rc._atomic_write

        def counting(path, obj):
            calls.append(1)
            return orig(path, obj)

        with mock.patch.object(rc, "_atomic_write", side_effect=counting):
            self.pool.save_state()          # 基线立即写
            self.assertEqual(len(calls), 1)
            for i in range(10):
                self.pool.note_error(self.acct, "boom %d" % i, soft=True, cooldown=0.01)
            self.pool.note_rate_limit(self.acct, "rl", model="m")
            self.pool.note_auth_failure(self.acct, "auth")
            self.pool.note_success(self.acct)  # 清空错误状态也走合并写
            self.assertEqual(len(calls), 1, "合并窗口内不能逐次 fsync")
            time.sleep(0.35)
            self.assertEqual(len(calls), 2, "窗口到期后只补写一次")
        with open(self.pool.state_file, encoding="utf-8") as fh:
            state = json.load(fh)
        row = [x for x in state if x.get("name") == self.acct.uid][0]
        self.assertEqual(row["last_error"], "")
        self.assertEqual(row["auth_err_count"], 0)
        self.assertEqual(row["err_count"], 0)

    def test_immediate_save_flushes_pending_and_cancels_timer(self):
        from unittest import mock
        calls = []
        orig = rc._atomic_write

        def counting(path, obj):
            calls.append(1)
            return orig(path, obj)

        with mock.patch.object(rc, "_atomic_write", side_effect=counting):
            self.pool.note_error(self.acct, "boom", soft=True, cooldown=0.01)
            self.assertEqual(len(calls), 0)
            self.pool.save_state()          # 显式调用立即 flush
            self.assertEqual(len(calls), 1)
            time.sleep(0.3)
            self.assertEqual(len(calls), 1, "已立即写盘后定时器不得重复写")
            self.pool.note_rate_limit(self.acct, "rl", model="m")
            time.sleep(0.3)
            self.assertEqual(len(calls), 2, "下一轮合并窗口正常补写")


class DefaultsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-defaults-")

    def test_credits_auto_claim_defaults_on(self):
        cfg = rc.load_config(self.tmp.name)
        self.assertTrue(cfg["credits_auto_claim"])

    def test_credits_auto_claim_can_be_disabled(self):
        cfg = rc.save_config(self.tmp.name, {"credits_auto_claim": False})
        self.assertFalse(cfg["credits_auto_claim"])
        cfg = rc.save_config(self.tmp.name, {"credits_auto_claim": "off"})
        self.assertFalse(cfg["credits_auto_claim"])

    def test_fallback_model_entry_is_marked(self):
        cfg = rc.load_config(self.tmp.name)
        entries = rc.model_entries(cfg)
        chat = [m for m in entries if m.get("id") == rc.DEFAULT_MODEL]
        self.assertEqual(len(chat), 1)
        self.assertTrue(chat[0].get("fallback"))

    def test_strict_models_and_loop_guard_default_on(self):
        cfg = rc.load_config(self.tmp.name)
        self.assertTrue(cfg["strict_models"])
        self.assertTrue(cfg["loop_guard"])
        self.assertTrue(cfg["reasoning_escalation"])
        self.assertFalse(cfg["refresh_desktop_imports"])


class ConfigClientVersionTest(unittest.TestCase):
    """client_version 必须是可打印 ASCII；存量写坏时允许禁用自救。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-clientver-")
        self.path = os.path.join(self.tmp.name, "settings.json")

    def test_non_ascii_rejected_without_persisting(self):
        with self.assertRaises(ValueError):
            rc.save_config(self.tmp.name, {"enabled": True, "client_version": "1．3．2"})
        raw = ""
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as fh:
                raw = fh.read()
        self.assertNotIn("1．3．2", raw)
        saved = rc.save_config(self.tmp.name, {"enabled": True, "client_version": "1.3.2"})
        self.assertTrue(saved["enabled"])
        self.assertEqual(saved["client_version"], "v1.3.2")

    def test_disable_bypasses_stale_bad_version(self):
        rc.save_config(self.tmp.name, {"enabled": True, "client_version": "v1.3.2"})
        with open(self.path, encoding="utf-8") as fh:
            data = json.load(fh)
        data["raccoon"]["client_version"] = "v1．3．2"
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        raccoon_settings._LOAD_CACHE.clear()
        with self.assertRaises(ValueError):
            rc.save_config(self.tmp.name, {"client_version": "v1．3．2"})
        saved = rc.save_config(self.tmp.name, {"enabled": False})
        self.assertFalse(saved["enabled"])
        saved = rc.save_config(self.tmp.name, {"enabled": False, "client_version": "v1．3．2"})
        self.assertFalse(saved["enabled"])

    def test_chat_client_version_normalizes_and_rejects_non_ascii(self):
        saved = rc.save_config(self.tmp.name, {"enabled": True, "chat_client_version": "1.3.10"})
        self.assertEqual(saved["chat_client_version"], "v1.3.10")
        self.assertEqual(saved["client_version"], "v1.3.2")
        with self.assertRaises(ValueError):
            rc.save_config(self.tmp.name, {"enabled": True, "chat_client_version": "1．3．10"})


class ProxySlotCapTest(unittest.TestCase):
    """代理槽 max_accounts 上限：绑定/启用/批量启用不得突破。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-slotcap-")
        for uid in ("u1", "u2", "u3"):
            H.seed_account(self.tmp.name, uid=uid)
        self.cfg = H.enable(self.tmp.name, credits_auto_claim=False)
        raccoon_settings.set_proxy_slots(self.tmp.name, [
            {"id": "slot-1", "url": "http://127.0.0.1:1080", "max_accounts": 1},
            {"id": "slot-2", "url": "http://127.0.0.1:1081"},
        ])
        self.pool = rc.pool_for(self.tmp.name, trigger_auto=False)

    def test_bind_and_enable_respect_cap(self):
        rc.set_proxy_slot(self.cfg, "u1", "slot-1")
        with self.assertRaises(rc.RaccoonSlotFullError):
            rc.set_proxy_slot(self.cfg, "u2", "slot-1")
        self.assertEqual(self.pool.get("u2").proxy_slot, "")
        rc.set_proxy_slot(self.cfg, "u1", "slot-2")  # 释放 slot-1
        rc.set_proxy_slot(self.cfg, "u2", "slot-1")
        rc.disable(self.cfg, "u2")                    # 停用占用不计数
        rc.set_proxy_slot(self.cfg, "u3", "slot-1")
        with self.assertRaises(rc.RaccoonSlotFullError):
            rc.enable(self.cfg, "u2")
        self.assertTrue(self.pool.get("u2").disabled)

    def test_set_all_skips_full_slot_accounts(self):
        for uid in ("u1", "u2", "u3"):
            rc.disable(self.cfg, uid)
            rc.set_proxy_slot(self.cfg, uid, "slot-1")
        res = rc.set_all(self.cfg, True)
        self.assertEqual(res["updated"], 1)
        self.assertEqual(res["skipped_full"], 2)
        self.assertIn("代理槽已满额跳过", res["message"])
        self.assertEqual(sum(1 for a in self.pool.accounts if not a.disabled), 1)

    def test_slot_without_cap_accepts_multiple_accounts(self):
        rc.set_proxy_slot(self.cfg, "u1", "slot-2")
        rc.set_proxy_slot(self.cfg, "u2", "slot-2")
        rc.set_proxy_slot(self.cfg, "u3", "slot-2")
        self.assertEqual(sum(1 for a in self.pool.accounts
                             if a.proxy_slot == "slot-2"), 3)


class HeartbeatRawTest(unittest.TestCase):
    """静默期保活帧：只在首字节之后发，且不破坏帧边界。"""

    class _Source(object):
        def __init__(self, script):
            self.script = list(script)
        def readline(self):
            if not self.script:
                return b""
            item = self.script.pop(0)
            if isinstance(item, tuple):
                time.sleep(item[0])
                return item[1]
            return item
        def close(self):
            pass

    def test_heartbeat_only_after_first_byte(self):
        # 首行按外部约定可能带固有延时（含在 0.6s 里），之后才进入静默期
        src = self._Source([(0.25, b'data: {"a":1}\n'), (0.25, b'data: {"b":2}\n'),
                            (0.0, b"")])
        raw = rc._HeartbeatRaw(src, interval=0.08)
        try:
            first = raw.readline()
            self.assertEqual(first, b'data: {"a":1}\n')
            second = raw.readline()
            self.assertTrue(second.startswith(b":"),
                            "静默期应输出保活注释帧，实际 %r" % (second,))
        finally:
            raw.close()

    def test_no_heartbeat_before_first_byte(self):
        src = self._Source([(0.08, b""), (0.08, b"")])
        raw = rc._HeartbeatRaw(src, interval=0.05)
        try:
            self.assertEqual(raw.readline(), b"")
        finally:
            raw.close()

    def test_heartbeat_does_not_break_frame_boundary(self):
        src = self._Source([(0.0, b'data: {"a":1}\n'), (0.22, b'data: {"b":2}\n'),
                            (0.0, b"")])
        raw = rc._HeartbeatRaw(src, interval=0.08)
        seen = []
        try:
            for _ in range(6):
                line = raw.readline()
                if line == b"":
                    break
                seen.append(line)
        finally:
            raw.close()
        data_lines = [l for l in seen if l.startswith(b"data:")]
        hb_lines = [l for l in seen if l.startswith(b":")]
        self.assertEqual(len(data_lines), 2)
        self.assertGreaterEqual(len(hb_lines), 1)
        for line in data_lines:
            self.assertTrue(line.endswith(b"\n"))

    def test_close_is_idempotent(self):
        raw = rc._HeartbeatRaw(self._Source([b"x\n"]), interval=1.0)
        raw.readline()
        raw.close()
        raw.close()

    def test_queue_is_bounded_when_consumer_stalls(self):
        # R-07：消费者不读、生产者很快时，pump 线程必须被 maxsize 背压
        class _FastSource(object):
            def __init__(self):
                self.read = 0

            def readline(self):
                self.read += 1
                return b'data: {"n":%d}\n' % self.read

            def close(self):
                pass

        src = _FastSource()
        raw = rc._HeartbeatRaw(src, interval=1.0)
        try:
            raw.readline()  # 启动 pump
            time.sleep(0.05)
            self.assertEqual(raw._queue.maxsize, rc._HeartbeatRaw.QUEUE_MAXSIZE)
            self.assertLessEqual(raw._queue.qsize(), rc._HeartbeatRaw.QUEUE_MAXSIZE)
            self.assertLessEqual(src.read, rc._HeartbeatRaw.QUEUE_MAXSIZE + 2,
                                 "队列满后 pump 不得继续读上游")
        finally:
            raw.close()


class CheckinLockTest(unittest.TestCase):
    """签到锁按 (账号目录, uid) 隔离，不同池不互相阻塞。"""

    def test_same_uid_different_dirs_get_different_locks(self):
        a = rc._checkin_lock("10086", "/tmp/pool-a")
        b = rc._checkin_lock("10086", "/tmp/pool-b")
        self.assertIsNot(a, b)
        self.assertIs(a, rc._checkin_lock("10086", "/tmp/pool-a"))
        self.assertIs(b, rc._checkin_lock("10086", "/tmp/pool-b"))

    def test_same_dir_same_uid_shared(self):
        self.assertIs(rc._checkin_lock("1", "/tmp/pool-c"),
                      rc._checkin_lock("1", "/tmp/pool-c"))


class CheckinTimeWindowTest(unittest.TestCase):
    """凌晨上游账单未同步：自动签到不该在 08:00 前跑（mickeu d8efbef 同结论）。"""

    def _pool(self, cool_until=0.0):
        class _Acct(object):
            uid = "9001"
            disabled = False
            tasks_enabled = True
            checkin = None
            auth = {"uid": "9001"}
            cool_until = 0.0

            def checked_in_today(self, now=None):
                return False

            def restricted(self, now=None):
                return False

        class _Pool(object):
            accounts_dir = "/tmp/raccoon-window-test"
            config = dict(rc.DEFAULTS)
            accounts = [_Acct()]

            def save_state(self):
                pass

        pool = _Pool()
        pool.accounts[0].cool_until = cool_until
        return pool

    def _run_at(self, hour, cool_until=0.0):
        """在指定的北京时间小时数上跑一次自动签到调度，返回起过的线程参数。"""
        from unittest import mock

        spawned = []

        class _Thread(object):
            def __init__(self, **kw):
                self._kw = kw

            def start(self):
                spawned.append(self._kw)

        pool = self._pool(cool_until=cool_until)
        with mock.patch.object(rc, "_beijing_hour", lambda now=None: hour), \
                mock.patch.object(rc.threading, "Thread", _Thread):
            rc._AUTO_CHECKIN_STATE.clear()
            rc._maybe_auto_checkin(pool)
            attempts = dict(rc._AUTO_CHECKIN_STATE.get(
                os.path.abspath(pool.accounts_dir)) or {})
        return spawned, attempts

    def test_before_eight_does_nothing_and_burns_no_attempt(self):
        spawned, attempts = self._run_at(3)
        self.assertEqual(spawned, [], "凌晨不该起签到线程")
        self.assertEqual(attempts, {}, "凌晨也不该消耗当天重试次数")

    def test_batch_checkin_skips_before_eight(self):
        """定时任务走批量路径，凌晨也必须被拦住；单账号人工签到不受限。"""
        from unittest import mock
        calls = []

        class _Pool(object):
            accounts_dir = "/tmp/raccoon-window-batch"
            accounts = []

        with mock.patch.object(rc, "_beijing_hour", lambda now=None: 4), \
                mock.patch.object(rc, "pool_for", lambda *a, **k: (_Pool())), \
                mock.patch.object(rc, "checkin_account",
                                  lambda *a, **k: calls.append(a)):
            res = rc._checkin({"accounts_dir": "/tmp/raccoon-window-batch"})
        self.assertTrue(res.get("skipped"))
        self.assertEqual(res["results"], [])
        self.assertIn("08:00", res["message"])
        self.assertEqual(calls, [], "凌晨不该真的去打上游")

    def test_explicit_uids_bypass_window(self):
        """面板「已领，重检」带 uids 属人工操作，凌晨也不该被拦。"""
        from unittest import mock
        calls = []

        class _Acct(object):
            uid = "7001"
            disabled = False
            auth = {}

            def checked_in_today(self, now=None):
                return False

            def restricted(self, now=None):
                return False

        class _Pool(object):
            accounts_dir = "/tmp/raccoon-window-uids"
            accounts = [_Acct()]

            def get(self, uid):
                return _Acct() if uid == "7001" else None

        with mock.patch.object(rc, "_beijing_hour", lambda now=None: 3), \
                mock.patch.object(rc, "pool_for", lambda *a, **k: _Pool()), \
                mock.patch.object(rc, "_ensure_token", lambda *a, **k: None), \
                mock.patch.object(rc, "checkin_account",
                                  lambda acct, **k: calls.append(acct.uid) or
                                  {"ok": True, "status": "already"}), \
                mock.patch.object(rc, "invalidate_overview", lambda: None):
            res = rc._checkin({"accounts_dir": "/tmp/raccoon-window-uids"},
                              uids=["7001"])
        self.assertNotIn("skipped", res)
        self.assertEqual(calls, ["7001"])

    def test_after_eight_runs(self):
        spawned, attempts = self._run_at(9)
        self.assertEqual(len(spawned), 1, "白天应正常起签到线程")
        self.assertEqual(spawned[0].get("name"), "raccoon-auto-checkin")
        self.assertEqual(attempts.get("9001", [None])[0], rc._beijing_today())

    def test_cooling_account_is_skipped(self):
        spawned, attempts = self._run_at(9, cool_until=time.time() + 60)
        self.assertEqual(spawned, [], "普通冷却中的账号不该被自动签到打扰")
        self.assertEqual(attempts, {}, "被跳过的账号不该消耗当天重试次数")


class ManualDailyClaimTest(unittest.TestCase):
    """上游 2026-12-09 起每日积分改 prepare + daily-claim（要验证码），
    签到只能探测出「待人工领取」，不能再自动到账。"""

    def _acct(self):
        class _Pool(object):
            accounts_dir = "/tmp/raccoon-claim-test"
            config = dict(rc.DEFAULTS)

            def save_state(self):
                pass

        auth = {"uid": "4242", "access_token": "tok", "expires_at": 0}
        acct = rc.RaccoonAccount(auth, _Pool())
        acct.checkin = None
        return acct

    def _patch(self, prepare_payload, balance=None, bills=None, bills_seq=None):
        from unittest import mock
        bal = balance or {"remain": 5146.0, "daily": 0.0, "monthly": 0.0}
        calls = []
        seq = [list(x) for x in (bills_seq or [])]
        fixed = list(bills or [])

        def fake_json(method, url, **kw):
            calls.append(url)
            return prepare_payload

        def fake_bills(*a, **k):
            return seq.pop(0) if seq else list(fixed)

        patches = mock.patch.multiple(
            rc,
            _json_http=fake_json,
            fetch_balance=lambda *a, **k: dict(bal),
            fetch_income_bills=fake_bills,
            get_user_info=lambda *a, **k: (_ for _ in ()).throw(
                rc.RaccoonError("skip")),
            save_auth=lambda d, a: a,
            DAILY_GRANT_SETTLE_SECONDS=0.0,
        )
        return patches, calls

    def test_pending_points_report_manual(self):
        payload = {"claim_token": "abc", "points": 300,
                   "business_date": rc._beijing_today()}
        acct = self._acct()
        patcher, calls = self._patch(payload)
        with patcher:
            res = rc._checkin_account(acct)
        self.assertEqual(res["status"], "manual")
        self.assertFalse(res["ok"])
        self.assertEqual(res["pending_points"], 300)
        self.assertIn("待人工领取", res["message"])
        self.assertEqual(res["claim_url"], rc.CLAIM_PAGE)
        self.assertTrue(rc.CLAIM_PAGE.endswith("/work/home"),
                        "领取入口应指向官方「领取积分」按钮页")
        prep = [u for u in calls if u.endswith("/api/web/points/v2/daily-claim/prepare")]
        self.assertEqual(len(prep), 1, "只该探一次 prepare，不再打旧 grant 接口")
        # manual 不等于已处理：不打 checked_in，否则白天重试被跳过、误判无法自愈
        self.assertNotEqual(acct.auth.get("checked_in"), rc._beijing_today())
        self.assertFalse(acct.checked_in_today(), "manual 后应允许当天重试")
        self.assertTrue(prep[0].endswith("/api/web/points/v2/daily-claim/prepare"))

    def test_no_token_means_nothing_to_claim(self):
        patcher, calls = self._patch({"claim_token": "", "points": 0})
        with patcher:
            res = rc._checkin_account(self._acct())
        self.assertNotEqual(res["status"], "manual")
        self.assertNotIn("pending_points", res)

    def test_view_normalizes_stale_claim_url(self):
        acct = self._acct()
        acct.checkin = {"status": "manual", "pending_points": 300,
                        "claim_url": "https://xiaohuanxiong.com/"}
        self.assertEqual(acct.view()["checkin"]["claim_url"], rc.CLAIM_PAGE)
        self.assertEqual(acct.checkin["claim_url"], "https://xiaohuanxiong.com/",
                         "只改视图副本，不回写 state")

    def test_granted_today_short_circuits_without_probe(self):
        bills = [{"biz_type": "daily_grant",
                  "grant_at": rc._beijing_today() + "T00:05:00+08:00",
                  "points": 300}]
        patcher, calls = self._patch({"claim_token": "abc", "points": 300}, bills=bills)
        with patcher:
            res = rc._checkin_account(self._acct())
        self.assertEqual(res["status"], "already")
        self.assertEqual(calls, [], "已到账就不该再探 prepare")

    def test_grant_landing_after_probe_is_not_reported_as_manual(self):
        """prepare 之后几秒才到账的放行场景，别误报「待人工领取」。"""
        granted = [{"biz_type": "daily_grant",
                    "grant_at": rc._beijing_today() + "T00:00:00+08:00",
                    "created_at": rc._beijing_today() + "T00:10:35+08:00",
                    "points": 300}]
        patcher, _calls = self._patch({"claim_token": "abc", "points": 300},
                                      bills_seq=[[], granted, granted])
        with patcher:
            res = rc._checkin_account(self._acct())
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["ok"])
        self.assertNotIn("pending_points", res)

    def test_probe_swallows_upstream_errors(self):
        from unittest import mock
        def boom(*a, **k):
            raise rc.RaccoonError("网络炸了")
        with mock.patch.object(rc, "_json_http", boom):
            out = rc.probe_daily_claim(self._acct())
        self.assertEqual(out, {"claimable": False, "points": 0.0, "business_date": ""})


if __name__ == "__main__":
    unittest.main(verbosity=2)


class AccountGovernanceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-gov-")
        H.seed_account(self.tmp.name)
        H.enable(self.tmp.name)
        self.pool = rc.pool_for(self.tmp.name, trigger_auto=False)
        self.acct = self.pool.accounts[0]

    def test_weight_clamped_and_persisted(self):
        self.assertTrue(self.pool.set_weight(self.acct.uid, 0))
        self.assertEqual(self.acct.weight, 1)
        self.assertTrue(self.pool.set_weight(self.acct.uid, 500))
        self.assertEqual(self.acct.weight, 100)
        self.assertTrue(self.pool.set_weight(self.acct.uid, 7))
        reloaded = rc.RaccoonPool(self.tmp.name, self.pool.config)
        self.assertEqual(reloaded.get(self.acct.uid).weight, 7)
        with self.assertRaises(rc.RaccoonBadRequest):
            self.pool.set_weight(self.acct.uid, True)

    def test_reserve_credits_blocks_selection(self):
        self.acct.auth["credit"] = 5
        self.assertTrue(self.pool.set_reserve_credits(self.acct.uid, 10))
        self.assertTrue(self.acct.reserve_hit())
        self.assertFalse(self.acct.healthy())
        self.assertIsNone(self.pool.pick("raccoon-8c4485"))
        view = self.acct.view()
        self.assertTrue(view["reserve_hit"])
        self.assertEqual(view["reserve_credits"], 10.0)
        self.assertTrue(self.pool.set_reserve_credits(self.acct.uid, None))
        self.assertFalse(self.acct.reserve_hit())

    def test_disabled_models_block_only_that_model(self):
        self.assertTrue(self.pool.set_disabled_models(self.acct.uid, ["Model-A", "model-a", ""]))
        self.assertEqual(self.acct.disabled_models, ["model-a"])
        self.assertFalse(self.acct.model_usable("MODEL-A"))
        self.assertTrue(self.acct.model_usable("other"))
        self.assertIsNone(self.pool.pick("model-a"))
        self.assertIsNotNone(self.pool.pick("other"))
        reloaded = rc.RaccoonPool(self.tmp.name, self.pool.config)
        self.assertEqual(reloaded.get(self.acct.uid).disabled_models, ["model-a"])

    def test_group_and_metadata_persisted(self):
        self.assertTrue(self.pool.set_group(self.acct.uid, " 主力  "))
        self.assertEqual(self.acct.group, "主力")
        self.pool.save_state()
        import json
        with open(os.path.join(self.tmp.name, "raccoon", "state.json"), encoding="utf-8") as fh:
            state = json.load(fh)
        row = [x for x in state if x.get("name") == self.acct.uid][0]
        self.assertEqual(row["group"], "主力")
        self.assertEqual(row["weight"], self.acct.weight)
        self.assertIn("reserve_credits", row)
        self.assertIn("disabled_models", row)


class BodyTimeoutAndAlertTest(unittest.TestCase):
    """正文超时（#103 吸收）与 webhook 告警：配置默认值、超时语义、去重与载荷。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-timeout-")

    def test_body_timeout_default_and_clamp(self):
        cfg = rc.load_config(self.tmp.name)
        self.assertEqual(cfg["body_timeout_seconds"], 300.0)
        self.assertEqual(cfg["alert_webhook_kind"], "json")
        self.assertEqual(cfg["alert_dedup_seconds"], 1800.0)
        cfg = rc.save_config(self.tmp.name, {"body_timeout_seconds": 0})
        self.assertEqual(cfg["body_timeout_seconds"], 0.0)
        cfg = rc.save_config(self.tmp.name, {"body_timeout_seconds": 99999})
        self.assertEqual(cfg["body_timeout_seconds"], 3600.0)
        cfg = rc.save_config(self.tmp.name, {"alert_webhook_kind": "Feishu"})
        self.assertEqual(cfg["alert_webhook_kind"], "feishu")
        cfg = rc.save_config(self.tmp.name, {"alert_webhook_kind": "slack"})
        self.assertEqual(cfg["alert_webhook_kind"], "json")

    def test_aggregate_stream_deadline_raises_timeout(self):
        cursor = iter([b"data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n"])

        class _S(object):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def __iter__(self):
                return cursor

        with self.assertRaises(rc.RaccoonTimeout) as ctx:
            gw.aggregate_stream(_S(), "m", deadline=time.time() - 1)
        self.assertEqual(ctx.exception.status, 504)

    def test_daily_grant_uses_created_at_not_grant_at(self):
        today = rc._beijing_today()
        rows = [{"biz_type": "daily_grant",
                 "points": 300,
                 "grant_at": today + "T00:00:00+08:00",
                 "created_at": "2026-01-01T23:46:27+08:00"}]
        self.assertEqual(rc._check_daily_grant(rows), (False, True))
        rows[0]["created_at"] = today + "T08:46:07+08:00"
        self.assertEqual(rc._check_daily_grant(rows), (True, True))

    def test_daily_grant_requires_positive_points(self):
        today = rc._beijing_today()
        for extra in ({}, {"points": 0}, {"points": None}, {"points": "0"}):
            row = {"biz_type": "daily_grant",
                   "created_at": today + "T08:46:07+08:00"}
            row.update(extra)
            self.assertEqual(rc._check_daily_grant([row]), (False, False), extra)
        self.assertEqual(
            rc._check_daily_grant([{"biz_type": "daily_grant", "points": 300,
                                    "created_at": today + "T08:46:07+08:00"}]),
            (True, True))

    def test_alert_dedup_and_feishu_payload(self):
        from unittest import mock
        sent = []
        done = []

        class _Resp(object):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                return b"{}"

        def _open(req, timeout=None):
            sent.append(req.data)
            done.append(1)
            return _Resp()

        cfg = rc.save_config(self.tmp.name, {
            "alert_webhook_url": "https://example.invalid/hook",
            "alert_webhook_kind": "feishu",
            "alert_dedup_seconds": 600,
        })
        with mock.patch.object(rc.urllib.request, "urlopen", _open):
            self.assertTrue(rc._alert_webhook(cfg, "restricted", "封禁", uid="42"))
            self.assertFalse(rc._alert_webhook(cfg, "restricted", "封禁", uid="42"))
            self.assertTrue(rc._alert_webhook(cfg, "restricted", "封禁", uid="43"))
            for _ in range(50):
                if len(done) >= 2:
                    break
                time.sleep(0.02)
        self.assertEqual(len(done), 2)
        self.assertIn('"msg_type": "text"', sent[0].decode("utf-8"))
        self.assertIn("uid=42", sent[0].decode("utf-8"))

    def test_alert_disabled_without_url(self):
        cfg = rc.load_config(self.tmp.name)
        self.assertFalse(rc._alert_webhook(cfg, "restricted", "封禁", uid="1"))


class CompactionFloorTest(unittest.TestCase):
    """压缩请求的最小输出预算（ShourGG v1.2.13 口径）：只调大 max_tokens。"""

    XML = "<analysis>a</analysis><summary>b</summary> wrap your analysis in <output>"
    MD = "## Primary Request and Intent\nx\n## Key Technical Concepts\ny"

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-compact-")
        self.cfg = rc.load_config(self.tmp.name)

    def _build(self, messages, **extra):
        payload = {"model": "raccoon-8c4485", "messages": messages}
        payload.update(extra)
        return rc.build_chat_body(payload, self.cfg)[0]

    def test_default_floor_is_32768(self):
        self.assertEqual(rc.COMPACT_MIN_MAX_TOKENS, 32768)
        self.assertEqual(self.cfg["compact_min_max_tokens"], 32768)

    def test_raises_small_max_tokens(self):
        body = self._build([{"role": "user", "content": self.XML}], max_tokens=4096)
        self.assertEqual(body["max_tokens"], 32768)

    def test_sets_missing_max_tokens(self):
        body = self._build([{"role": "user", "content": self.XML}])
        self.assertEqual(body["max_tokens"], 32768)

    def test_keeps_larger_max_tokens(self):
        body = self._build([{"role": "user", "content": self.XML}], max_tokens=64000)
        self.assertEqual(body["max_tokens"], 64000)

    def test_markdown_template_and_trailing_reminder(self):
        body = self._build([
            {"role": "user", "content": self.MD},
            {"role": "user", "content": "<system-reminder>2026-01-01</system-reminder>"},
        ], max_tokens=2048)
        self.assertEqual(body["max_tokens"], 32768)

    def test_normal_request_untouched(self):
        body = self._build([{"role": "user", "content": "帮我写段代码"}], max_tokens=4096)
        self.assertEqual(body["max_tokens"], 4096)

    def test_tool_loop_tail_not_compaction(self):
        body = self._build([
            {"role": "user", "content": self.XML},
            {"role": "assistant", "content": "", "tool_calls": [
                {"id": "t1", "type": "function",
                 "function": {"name": "f", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "t1", "content": "ok"},
        ], tools=[{"type": "function", "function": {"name": "f"}}], max_tokens=4096)
        self.assertEqual(body["max_tokens"], 4096)

    def test_history_only_is_not_compaction(self):
        body = self._build([
            {"role": "user", "content": "compact the conversation"},
            {"role": "assistant", "content": "done"},
            {"role": "user", "content": "继续写代码"},
        ], max_tokens=4096)
        self.assertEqual(body["max_tokens"], 4096)

    def test_messages_are_not_modified(self):
        messages = [{"role": "user", "content": self.XML}]
        body = self._build(messages, max_tokens=1024)
        self.assertEqual(body["messages"][0]["content"], self.XML)

    def test_disabled_by_zero(self):
        cfg = dict(self.cfg)
        cfg["compact_min_max_tokens"] = 0
        body = rc.build_chat_body(
            {"model": "raccoon-8c4485", "messages": [{"role": "user", "content": self.XML}],
             "max_tokens": 4096}, cfg)[0]
        self.assertEqual(body["max_tokens"], 4096)

    def test_upstream_range_error_clamps_back(self):
        # 上游回 max_tokens range [1, 4096] 时按 hi 压回，且不二次抬到压缩下限
        body = {"messages": [{"role": "user", "content": self.XML}], "max_tokens": 32768}
        self.assertEqual(rc._output_floor(body, self.cfg), 32768)
        new_body, changed = rc._clamp_max_tokens(body, 1, 4096, rc._output_floor(body, self.cfg))
        self.assertTrue(changed)
        self.assertEqual(new_body["max_tokens"], 4096)


class CompactGuardTest(unittest.TestCase):
    """伪压缩幻觉守卫：纯函数 + 帧级守卫 + 请求侧历史脱毒。"""

    HALL = ("<analysis>用户在写代码</analysis>\n"
            "<summary>## Primary Request and Intent\n写代码\n"
            "## Current Work: 修 bug\n</summary>")

    @staticmethod
    def _frame(delta, finish=None, usage=None):
        payload = {"id": "chatcmpl-x", "object": "chat.completion.chunk",
                   "created": 1, "model": "m",
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        if usage:
            payload["usage"] = usage
        return ("data: " + json.dumps(payload, ensure_ascii=False) + "\n\n").encode("utf-8")

    def _run(self, frames):
        return list(rcg.GuardedStream(iter(frames)))

    def _text(self, frames):
        content = reasoning = ""
        for raw in frames:
            c, r = rcg.frame_text(raw)
            content += c
            reasoning += r
        return content, reasoning

    # ---- 纯函数 ----
    def test_detects_hallucination(self):
        self.assertTrue(rcg.is_spontaneous_compaction_hallucination(self.HALL))
        self.assertTrue(rcg.is_spontaneous_compaction_hallucination(
            "<analysis>按时间顺序梳理这段对话</analysis>"))
        self.assertFalse(rcg.is_spontaneous_compaction_hallucination("正常回答"))
        self.assertFalse(rcg.is_spontaneous_compaction_hallucination(
            "<analysis>只是分析</analysis>"))

    def test_strip_keeps_summary_body(self):
        cleaned, analysis = rcg.strip_compaction_hallucination(self.HALL)
        self.assertNotIn("<analysis>", cleaned)
        self.assertNotIn("<summary>", cleaned)
        self.assertIn("Primary Request and Intent", cleaned)
        self.assertEqual(analysis, "用户在写代码")

    def test_strip_for_history_keeps_progress_only(self):
        cleaned, _ = rcg.strip_compaction_hallucination(self.HALL, for_history=True)
        self.assertEqual(cleaned, "Current Work: 修 bug")

    def test_hoist_closed_thinking_only(self):
        self.assertEqual(rcg.hoist_closed_thinking("<thinking>想</thinking>正文"),
                         ("想", "正文"))
        self.assertIsNone(rcg.hoist_closed_thinking("<thinking>没闭合"))
        self.assertIsNone(rcg.hoist_closed_thinking("正文"))

    def test_prefix_state(self):
        self.assertEqual(rcg.prefix_state(""), "ambiguous")
        self.assertEqual(rcg.prefix_state("  <ana"), "ambiguous")
        self.assertEqual(rcg.prefix_state("<analysis>x"), "analysis")
        self.assertEqual(rcg.prefix_state("<thinking>x"), "thinking")
        self.assertEqual(rcg.prefix_state("你好"), "none")

    def test_large_buffered_stream_is_linear(self):
        # R-14：前缀判定缓存后，长缓冲流不再每帧对整段文本 lower()/正则扫描
        for head in ("<analysis>", "<thinking>"):
            parts = [head] + ["a" * 100] * 3000
            frames = [self._frame({"content": part}) for part in parts]
            started = time.perf_counter()
            out = self._run(frames)
            elapsed = time.perf_counter() - started
            self.assertEqual(len(out), len(frames))
            self.assertLess(elapsed, 0.5,
                            "%s 长缓冲流耗时 %.0fms" % (head, elapsed * 1000))

    def test_closed_thinking_split_across_frames_is_hoisted(self):
        frames = [self._frame({"content": part}) for part in
                  ("<thinking>", "草稿", "</think", "ing>", "正文")]
        content, reasoning = self._text(self._run(frames))
        self.assertIn("草稿", reasoning)
        self.assertIn("正文", content)

    # ---- 帧级守卫 ----
    def test_normal_stream_untouched(self):
        frames = [self._frame({"role": "assistant"}), self._frame({"content": "你好"}),
                  self._frame({"content": "世界"}, finish="stop"), b"data: [DONE]\n\n"]
        out = self._run(frames)
        self.assertEqual(out, frames)

    def test_hallucination_stripped_and_hoisted(self):
        out = self._run([self._frame({"content": self.HALL}, finish="stop"),
                         b"data: [DONE]\n\n"])
        content, reasoning = self._text(out)
        self.assertNotIn("<analysis>", content)
        self.assertIn("Primary Request and Intent", content)
        self.assertEqual(reasoning, "用户在写代码")
        # 补的正文帧必须排在收尾帧之前
        self.assertIn(b'"finish_reason": "stop"', out[-2])
        self.assertIn(b'"content"', out[-3])

    def test_existing_reasoning_not_duplicated(self):
        out = self._run([self._frame({"reasoning_content": "已有"}),
                         self._frame({"content": self.HALL}, finish="stop")])
        content, reasoning = self._text(out)
        self.assertNotIn("<analysis>", content)
        self.assertEqual(reasoning, "已有")

    def test_closed_thinking_hoisted(self):
        out = self._run([self._frame({"content": "<thinking>想</thinking>正文"},
                                     finish="stop")])
        content, reasoning = self._text(out)
        self.assertEqual(content, "正文")
        self.assertEqual(reasoning, "想")

    def test_unclosed_thinking_not_swallowed(self):
        out = self._run([self._frame({"content": "<thinking>没闭合"}, finish="stop")])
        content, _ = self._text(out)
        self.assertEqual(content, "<thinking>没闭合")

    def test_thinking_kept_when_upstream_has_reasoning(self):
        out = self._run([self._frame({"reasoning_content": "已有"}),
                         self._frame({"content": "<thinking>x</thinking>正文"},
                                     finish="stop")])
        content, reasoning = self._text(out)
        self.assertEqual(content, "<thinking>x</thinking>正文")
        self.assertEqual(reasoning, "已有")

    def test_buffer_cap_passes_through(self):
        guard = rcg.GuardedStream(
            iter([self._frame({"content": "<analysis>"}),
                  self._frame({"content": "x" * 4000}, finish="stop")]),
            max_buffer=1024)
        content, _ = self._text(list(guard))
        self.assertTrue(content.startswith("<analysis>"))
        self.assertEqual(len(content), len("<analysis>") + 4000)

    def test_guarded_stream_delegates_context_and_attrs(self):
        class Inner(object):
            auto_retry = True

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def __iter__(self):
                return iter([b"data: [DONE]\n\n"])

        guard = rcg.GuardedStream(Inner())
        self.assertTrue(guard.auto_retry)
        with guard as g:
            self.assertEqual(list(g), [b"data: [DONE]\n\n"])

    # ---- 请求侧历史脱毒 ----
    def test_history_detox(self):
        msgs = [{"role": "user", "content": "hi"},
                {"role": "assistant", "content": self.HALL},
                {"role": "user", "content": "继续"}]
        out = rcg.sanitize_history(msgs)
        self.assertEqual(out[1]["content"], "Current Work: 修 bug")
        self.assertEqual(out[1]["reasoning_content"], "用户在写代码")
        self.assertEqual(msgs[1]["content"], self.HALL)  # 原入参不动

    def test_clean_history_is_identical_object(self):
        msgs = [{"role": "user", "content": "hi"},
                {"role": "assistant", "content": "正常回答"}]
        self.assertIs(rcg.sanitize_history(msgs), msgs)

    def test_build_chat_body_detoxes_history(self):
        tmp = H.new_data_dir("raccoon-guard-")
        cfg = rc.load_config(tmp.name)
        body, _ = rc.build_chat_body({
            "model": "raccoon-8c4485",
            "messages": [{"role": "user", "content": "hi"},
                         {"role": "assistant", "content": self.HALL},
                         {"role": "user", "content": "继续"}],
        }, cfg)
        assistant = [m for m in body["messages"] if m.get("role") == "assistant"][0]
        self.assertNotIn("<analysis>", assistant["content"])

    def test_guard_skipped_for_compaction_request(self):
        body = {"messages": [{"role": "user", "content": self.HALL}]}
        self.assertFalse(rc.compact_guard_enabled(body, {"compact_hallucination_guard": True}))
        self.assertFalse(rc.compact_guard_enabled(
            {"messages": [{"role": "user", "content": "hi"}]},
            {"compact_hallucination_guard": False}))
        self.assertTrue(rc.compact_guard_enabled(
            {"messages": [{"role": "user", "content": "hi"}]},
            {"compact_hallucination_guard": True}))

    def test_guard_skipped_when_prompt_asks_for_analysis(self):
        body = {"messages": [{"role": "user", "content": "请用 <analysis> 标签输出"}]}
        self.assertFalse(rc.compact_guard_enabled(body, {"compact_hallucination_guard": True}))

    def test_config_default_and_switch(self):
        tmp = H.new_data_dir("raccoon-guard-cfg-")
        self.assertTrue(rc.load_config(tmp.name)["compact_hallucination_guard"])
        self.assertFalse(rc._normalize_config(
            {"compact_hallucination_guard": False}, tmp.name)["compact_hallucination_guard"])


class RejectedClassificationTest(unittest.TestCase):
    """内容/策略拒答：独立成类，不惩罚账号（niyou 81011 口径的本地版）。"""

    def test_403_rejection_is_rejected(self):
        for body in ('{"error":{"message":"content blocked by upstream moderation"}}',
                     '{"error_code":"InferHub.ModelArts.81011.403"}',
                     '{"message":"内容审核未通过"}',
                     '{"message":"sensitive content"}'):
            self.assertEqual(rc._classify_error(403, body), "rejected", body)

    def test_403_without_rejection_stays_session_dead(self):
        for body in ('{"message":"forbidden"}', '{"message":"token expired"}'):
            self.assertEqual(rc._classify_error(403, body), "session_dead", body)
        # 空 body 403 是火山 WAF 拦出口 IP（非登录失效），单独归类（不刷 token）
        for body in ("", "   \n"):
            self.assertEqual(rc._classify_error(403, body), "edge_denied", repr(body))
        self.assertEqual(rc._classify_error(403, "<html>waf</html>"), "session_dead")

    def test_401_and_restricted_unchanged(self):
        self.assertEqual(rc._classify_error(401, '{"message":"unauthorized"}'), "session_dead")
        self.assertEqual(rc._classify_error(429, '{"code":200109,"message":"临时限制使用"}'),
                         "restricted")

    def test_400_stays_client(self):
        # 400 本来就不惩罚账号（release + raise），不改判定
        self.assertEqual(rc._classify_error(400, '{"message":"content blocked"}'), "client")

    def test_stream_text_rejection(self):
        self.assertEqual(rc._classify_stream_text('{"code":81011,"message":"content blocked"}'),
                         "rejected")
        self.assertEqual(rc._classify_stream_text('{"message":"敏感内容"}'), "rejected")
        self.assertEqual(rc._classify_stream_text('{"message":"rate limit"}'), "soft_rate")

    def test_raise_uses_fixed_message(self):
        try:
            rc._raise_classified("rejected", 403, "SECRET_PROMPT 原文", code="81011")
        except rc.RaccoonRejected as exc:
            self.assertNotIn("SECRET_PROMPT", str(exc))
            self.assertEqual(exc.status, 403)
            self.assertEqual(exc.code, "81011")
            self.assertFalse(exc.retryable)
        else:
            self.fail("应当抛 RaccoonRejected")

    def test_rejected_is_raccoon_error(self):
        self.assertTrue(issubclass(rc.RaccoonRejected, rc.RaccoonError))


class ChatUrlRouteTest(unittest.TestCase):
    """非流式走同源 /llm/v1，流式留配置基址（rsfree 41afa37）。"""

    def test_nonstream_v2_base_switches_to_v1(self):
        self.assertEqual(
            rc._chat_url({"stream": False}, "https://xiaohuanxiong.com/api/web/llm/v2"),
            "https://xiaohuanxiong.com/api/web/llm/v1/chat/completions")
        self.assertEqual(
            rc._chat_url({}, "https://xiaohuanxiong.com/api/web/llm/v2"),
            "https://xiaohuanxiong.com/api/web/llm/v1/chat/completions")

    def test_stream_stays_on_v2(self):
        self.assertEqual(
            rc._chat_url({"stream": True}, "https://xiaohuanxiong.com/api/web/llm/v2"),
            "https://xiaohuanxiong.com/api/web/llm/v2/chat/completions")

    def test_non_v2_base_untouched(self):
        self.assertEqual(
            rc._chat_url({"stream": False}, "http://127.0.0.1:9999/custom"),
            "http://127.0.0.1:9999/custom/chat/completions")


class ThinkingLevelTest(unittest.TestCase):
    """顶层 raccoon_thinking_level：只在客户端显式传且值合法时放行（rsfree 70ec873）。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-thinking-")
        self.cfg = rc.load_config(self.tmp.name)

    def _body(self, **over):
        payload = {"model": "raccoon-8c4485",
                   "messages": [{"role": "user", "content": "hi"}]}
        payload.update(over)
        body, _title = rc.build_chat_body(payload, self.cfg)
        return body

    def test_explicit_level_passes_through(self):
        self.assertEqual(self._body(raccoon_thinking_level="level_5")
                         ["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(raccoon_thinking_level="off")
                         ["raccoon_thinking_level"], "off")

    def test_not_injected_when_absent(self):
        self.assertNotIn("raccoon_thinking_level", self._body())

    def test_invalid_value_dropped(self):
        for bad in ("level_9", "", 5, None, ["level_1"], True):
            self.assertNotIn("raccoon_thinking_level",
                             self._body(raccoon_thinking_level=bad))

    def test_standard_effort_and_thinking_map_to_native_level(self):
        raccoon_settings.set_model_reasoning_efforts(self.tmp.name, {
            "raccoon-8c4485": {"effort": "low", "override": False},
        })
        self.assertEqual(self._body()["raccoon_thinking_level"], "level_1")
        self.assertEqual(self._body(reasoning_effort="high")["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(thinking={"type": "enabled"})["raccoon_thinking_level"], "level_3")
        self.assertEqual(self._body(enable_thinking=True)["raccoon_thinking_level"], "level_3")
        self.assertEqual(self._body(enable_thinking=False, reasoning_effort="high")
                         ["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(raccoon_thinking_level="level_4")["raccoon_thinking_level"], "level_4")
        raccoon_settings.set_model_reasoning_efforts(self.tmp.name, {
            "raccoon-8c4485": {"effort": "high", "override": True},
        })
        self.assertEqual(self._body()["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(reasoning_effort="low", thinking={"type": "disabled"})
                         ["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(reasoning_effort="low", extra_body={"thinking": {"type": "disabled"}, "keep": 1}),
                         {"model": "raccoon-8c4485", "messages": [{"role": "user", "content": "hi"}],
                          "stream": True, "raccoon_thinking_level": "level_5", "extra_body": {"keep": 1}})
        raccoon_settings.set_model_reasoning_efforts(self.tmp.name, {"raccoon-8c4485": {"effort": ""}})
        for key in ("reasoning_effort", "reasoningEffort", "reasoning", "thinking", "enable_thinking"):
            self.assertNotIn(key, self._body())
        cases = [
            ({"reasoning_effort": "low"}, "level_1"),
            ({"reasoning_effort": "medium"}, "level_3"),
            ({"reasoning_effort": "high"}, "level_5"),
            ({"reasoning_effort": "level_2"}, "level_2"),
            ({"reasoning_effort": "level_4"}, "level_4"),
            ({"reasoningEffort": "HIGH"}, "level_5"),
            ({"reasoning": {"effort": "low"}}, "level_1"),
            ({"thinking": {"type": "enabled"}}, "level_3"),
            ({"thinking": {"type": "disabled"}}, "off"),
            ({"thinking": {"type": "adaptive"}}, "level_3"),
            ({"thinking": "enabled"}, "level_3"),
            ({"enable_thinking": True}, "level_3"),
            ({"enable_thinking": "true"}, "level_3"),
            ({"enable_thinking": 1}, "level_3"),
            ({"enable_thinking": False}, "off"),
            ({"enable_thinking": "false"}, "off"),
            ({"enable_thinking": 0}, "off"),
            ({"reasoning_effort": "none"}, "off"),
            ({"reasoning_effort": "minimal"}, "level_1"),
        ]
        for extra, expected in cases:
            with self.subTest(extra=extra):
                body = self._body(**extra)
                self.assertEqual(body.get("raccoon_thinking_level"), expected)
                self.assertEqual(set(body), {"model", "messages", "stream", "raccoon_thinking_level"})
                self.assertFalse(set(extra) & set(body))
        self.assertNotIn("raccoon_thinking_level", self._body(reasoning_effort="unrecognized"))
        body = self._body(extra_body={"thinking": {"type": "disabled"}, "foo": 1}, reasoning_effort="high")
        self.assertEqual(body["extra_body"], {"thinking": {"type": "disabled"}, "foo": 1})
        self.assertNotIn("raccoon_thinking_level", body)
        self.assertNotIn("reasoning_effort", body)

    def test_native_explicit_level_wins_and_invalid_native_does_not_force_thinking(self):
        for override in (False, True):
            raccoon_settings.set_model_reasoning_efforts(self.tmp.name, {
                "raccoon-8c4485": {"effort": "high", "override": override},
            })
            body = self._body(raccoon_thinking_level="level_2", reasoning_effort="low",
                              extra_body={"thinking": {"type": "disabled"}, "keep": 1})
            self.assertEqual(body["raccoon_thinking_level"], "level_2")
            self.assertEqual(body["extra_body"], {"thinking": {"type": "disabled"}, "keep": 1})
            self.assertEqual(set(body) - {"max_tokens"}, {"model", "messages", "stream", "raccoon_thinking_level", "extra_body"})
            body = self._body(raccoon_thinking_level="level_9")
            self.assertEqual(set(body) - {"max_tokens"}, {"model", "messages", "stream"})

    def test_model_rule_none_keeps_disable_and_explicit_none_beats_default(self):
        raccoon_settings.set_model_reasoning_efforts(self.tmp.name, {
            "raccoon-8c4485": {"effort": "none", "override": False},
        })
        self.assertEqual(self._body()["raccoon_thinking_level"], "off")
        self.assertEqual(self._body(reasoning_effort="high")["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(reasoning_effort="none")["raccoon_thinking_level"], "off")

    def test_no_disable_models_fall_back_to_lowest_level(self):
        # niyou d28856d / #179：不可关闭思考的模型，禁用请求回落到最低非关闭档。
        for effort in ("off", "none"):
            body = self._body(model="sn-minimax-m4", reasoning_effort=effort)
            self.assertEqual(body.get("raccoon_thinking_level"), "level_1")
        body = self._body(model="sn-glm-5-4", thinking={"type": "disabled"})
        self.assertEqual(body.get("raccoon_thinking_level"), "level_1")
        body = self._body(model="sn-minimax-m4", raccoon_thinking_level="off")
        self.assertEqual(body.get("raccoon_thinking_level"), "level_1")
        # 目录没有声明的普通模型仍可关闭
        self.assertEqual(self._body(reasoning_effort="off")["raccoon_thinking_level"], "off")

    def test_raw_levels_boundary_and_high_mapping(self):
        raw = rc._normalize_catalog_entry({
            "name": "sn-minimax-m4", "tags": ["thinking"],
            "params": {"raccoon_thinking": {
                "supported": True, "can_disable": False, "default_level": "level_3",
                "display_levels": ["off", "level_1", "level_3", "level_4", "level_5"],
            }},
        })
        rc._save_provider_catalog(self.tmp.name, [raw])
        cat_path = os.path.join(self.tmp.name, "raccoon", "provider-catalog.json")
        self.assertTrue(os.path.isfile(cat_path))
        with open(cat_path, encoding="utf-8") as fh:
            meta = json.load(fh)["metadata"]["sn-minimax-m4"]["reasoning"]
        self.assertFalse(meta["canDisableThinking"])
        self.assertEqual(meta["rawLevels"], ["off", "level_1", "level_3", "level_4", "level_5"])
        # 同时具备 level_4 / level_5 时 high 映射 level_4；max 仍为 level_5
        self.assertEqual(self._body(model="sn-minimax-m4", reasoning_effort="high")
                         ["raccoon_thinking_level"], "level_4")
        self.assertEqual(self._body(model="sn-minimax-m4", reasoning_effort="max")
                         ["raccoon_thinking_level"], "level_5")
        self.assertEqual(self._body(model="sn-minimax-m4", reasoning_effort="medium")
                         ["raccoon_thinking_level"], "level_3")
        self.assertEqual(self._body(model="sn-minimax-m4", reasoning_effort="off")
                         ["raccoon_thinking_level"], "level_1")
        # 有目录缓存但缺 rawLevels 的其它 no-disable 模型：high 仍回落 level_5
        self.assertEqual(self._body(model="sn-glm-5-4", reasoning_effort="high")
                         ["raccoon_thinking_level"], "level_5")

    def test_kimi_sampling_constraints_only_rewrite_explicit_values(self):
        self.cfg["chat_extra_fields"] = ["presence_penalty", "frequency_penalty"]
        body = self._body(model="sn-kimi-k3-1-pro", top_p=0.7,
                          presence_penalty=0.4, frequency_penalty=-0.3)
        self.assertEqual(body.get("top_p"), 0.95)
        self.assertEqual(body.get("presence_penalty"), 0)
        self.assertEqual(body.get("frequency_penalty"), 0)
        minimal = self._body(model="sn-kimi-k3-1-pro")
        for key in ("top_p", "presence_penalty", "frequency_penalty"):
            self.assertNotIn(key, minimal)
        other = self._body(model="sn-glm-5-4", top_p=0.7, presence_penalty=0.4)
        self.assertEqual(other.get("top_p"), 0.7)
        self.assertEqual(other.get("presence_penalty"), 0.4)
        # 非数值 / bool 不改写
        odd = self._body(model="sn-kimi-k3-1-pro", top_p="0.7", presence_penalty=True)
        self.assertEqual(odd.get("top_p"), "0.7")
        self.assertIs(odd.get("presence_penalty"), True)


class ThinkingCatalogTest(unittest.TestCase):
    def test_settings_cache_is_isolated_by_data_directory(self):
        first = H.new_data_dir("raccoon-settings-one-")
        second = H.new_data_dir("raccoon-settings-two-")
        try:
            raccoon_settings.set_model_reasoning_efforts(first.name, {"raccoon-8c4485": {"effort": "high"}})
            self.assertTrue(raccoon_settings.model_reasoning_efforts(first.name))
            self.assertFalse(raccoon_settings.model_reasoning_efforts(second.name))
            raccoon_settings.set_model_reasoning_efforts(second.name, {"raccoon-8c4485": {"effort": "low"}})
            self.assertEqual(raccoon_settings.model_reasoning_efforts(first.name)["raccoon-8c4485"]["effort"], "high")
            self.assertEqual(raccoon_settings.model_reasoning_efforts(second.name)["raccoon-8c4485"]["effort"], "low")
        finally:
            H.new_data_dir("raccoon-settings-clean-")

    def model(self, params):
        return rc._format_model_entry(rc._normalize_catalog_entry(
            {"name": "declared", "params": {"raccoon_thinking": params}}), 0)

    def test_declared_levels_and_defaults(self):
        model = self.model({"supported": True, "can_disable": True, "default_level": "level_3",
                            "display_levels": [{"value": "level_1"}, {"value": "level_2"},
                                               {"value": "level_3"}, "level_5", {"value": "unknown"}]})
        self.assertEqual(model["reasoning_efforts"], ["low", "medium", "max"])
        self.assertTrue(model["reasoning"])
        self.assertTrue(model["reasoning_can_disable"])
        self.assertEqual(model["reasoning_default_effort"], "medium")
        self.assertEqual(model["reasoning"], {"supported": True, "supportedEfforts": ["low", "medium", "max"],
                                              "canDisableThinking": True, "defaultEffort": "medium"})

    def test_absent_or_unsupported_capability_stays_unknown(self):
        for params in ({}, {"raccoon_thinking": {"supported": False}}, {"raccoon_thinking": {}},
                       {"raccoon_thinking": {"supported": True}}, {"raccoon_thinking": {"supported": 1}},
                       {"raccoon_thinking": {"supported": True, "display_levels": "level_1"}}):
            with self.subTest(params=params):
                model = self.model(params)
                for key in ("reasoning_efforts", "reasoning_can_disable", "reasoning_default_effort", "reasoning"):
                    self.assertNotIn(key, model)

    def test_levels_without_false_assumptions(self):
        for levels, efforts, can_disable in (([], [], True), (["level_4"], ["high"], False),
                                              (["level_5"], ["max"], False), (["level_4", "level_4"], ["high"], False)):
            with self.subTest(levels=levels):
                model = self.model({"supported": True, "display_levels": levels})
                if not efforts:
                    self.assertNotIn("reasoning_efforts", model)
                    self.assertNotIn("reasoning", model)
                    continue
                self.assertEqual(model["reasoning_efforts"], efforts)
                self.assertEqual(model["reasoning_can_disable"], can_disable)
                self.assertEqual(model["reasoning"]["supportedEfforts"], efforts)
                self.assertEqual(model["reasoning"]["canDisableThinking"], can_disable)
        for params in ({"supported": False, "display_levels": ["off"]},
                       {"supported": True, "display_levels": ["off"], "can_disable": False}):
            with self.subTest(params=params):
                model = self.model(params)
                for key in ("reasoning", "reasoning_efforts", "reasoning_can_disable", "reasoning_default_effort"):
                    self.assertNotIn(key, model)
        model = self.model({"supported": True, "display_levels": ["level_3"], "default_level": "level_9"})
        self.assertEqual(model["reasoning_efforts"], ["medium"])
        self.assertNotIn("reasoning_default_effort", model)
        self.assertNotIn("defaultEffort", model["reasoning"])


class UserAgentTest(unittest.TestCase):
    """默认 UA 必须与请求头自称的桌面端人设一致（niyou 64d5d2a / #122）。"""

    def test_default_ua_matches_desktop_persona(self):
        if os.environ.get("WB_RACCOON_USER_AGENT"):
            self.skipTest("WB_RACCOON_USER_AGENT 已覆盖")
        self.assertIn("Windows NT", rc.USER_AGENT)
        self.assertIn("RaccoonDesktop/", rc.USER_AGENT)
        self.assertIn("Electron/", rc.USER_AGENT)
        self.assertNotIn("workbuddy2api-hub", rc.USER_AGENT)


class DesktopIdentityTest(unittest.TestCase):
    """出站身份对齐桌面端 v1.3.2（niyou c729e368 / rsfree 46b6c3e1）。"""

    class _Pool(object):
        config = {}

    def _acct(self, **auth):
        auth.setdefault("uid", "10086")
        auth.setdefault("access_token", "tok")
        return rc.RaccoonAccount(auth, self._Pool())

    def test_default_version_is_1_3_2(self):
        self.assertEqual(rc.DEFAULT_CLIENT_VERSION, "v1.3.2")
        self.assertEqual(rc._client_headers({})["x-client-version"], "v1.3.2")

    def test_desktop_ua_builder(self):
        if os.environ.get("WB_RACCOON_USER_AGENT"):
            self.skipTest("WB_RACCOON_USER_AGENT 已覆盖")
        self.assertIn("RaccoonDesktop/1.3.2", rc.USER_AGENT)
        self.assertIn("RaccoonDesktop/1.3.2", rc._desktop_ua("v1.3.2"))
        self.assertIn("RaccoonDesktop/1.2.0", rc._desktop_ua("1.2.0"))
        self.assertIn("Electron/", rc._desktop_ua("v1.3.2"))

    def test_sdk_headers_official_shape(self):
        h = rc._sdk_client_headers({})
        self.assertEqual(h["User-Agent"], "AsyncOpenAI/Python 2.8.0")
        self.assertEqual(h["X-Stainless-Lang"], "python")
        self.assertEqual(h["X-Stainless-Package-Version"], "2.8.0")
        self.assertEqual(h["X-Stainless-OS"], "Windows")
        self.assertEqual(h["X-Stainless-Arch"], "other:amd64")
        self.assertEqual(h["X-Stainless-Runtime"], "CPython")
        self.assertEqual(h["X-Stainless-Runtime-Version"], "3.12.13")
        self.assertEqual(h["X-Stainless-Async"], "async:asyncio")
        self.assertEqual(h["X-Stainless-Retry-Count"], "0")
        self.assertEqual(h["X-Stainless-Read-Timeout"], "1200.0")
        self.assertEqual(h["X-Stainless-Raw-Response"], "true")
        self.assertEqual(h["X-Client-OS-Version"], "10.0.26100")
        self.assertEqual(h["x-client-name"], "@raccoon/office-desktop")
        self.assertEqual(h["x-client-platform"], "desktop-windows-x64")
        self.assertEqual(h["x-client-version"], "v1.3.9")
        self.assertEqual(h["x-client-channel"], "official")
        self.assertNotIn("X-Client-Device-ID", h)
        h2 = rc._sdk_client_headers({"chat_client_version": "1.3.11", "client_version": "v1.3.4"})
        self.assertEqual(h2["x-client-version"], "v1.3.11")
        self.assertEqual(rc._client_headers({"client_version": "v1.3.4"})["x-client-version"], "v1.3.4")

    def test_conversation_session_id_shape_and_stability(self):
        body = {"messages": [{"role": "system", "content": "sys"},
                             {"role": "user", "content": "same"}]}
        first = rc._conversation_session_id("u1", body)
        self.assertEqual(uuid.UUID(first).version, 4)
        self.assertEqual(len(first), 36)
        self.assertEqual(first, rc._conversation_session_id("u1", body))
        next_turn = {"messages": body["messages"] + [
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "next"}]}
        self.assertEqual(first, rc._conversation_session_id("u1", next_turn))
        self.assertNotEqual(first, rc._conversation_session_id("u2", body))
        self.assertNotEqual(first, rc._conversation_session_id(
            "u1", {"messages": [{"role": "user", "content": "other"}]}))

    def test_conversation_turn_id_shared_within_user_turn(self):
        sid = "11111111-2222-4333-8444-555555555555"
        t1 = rc._conversation_turn_id(sid, {"messages": [{"role": "user", "content": "q1"}]})
        self.assertEqual(t1, sid + "-turn-1")
        with_steps = {"messages": [
            {"role": "user", "content": "q1"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
            {"role": "tool", "tool_call_id": "c1", "content": "ok"},
            {"role": "assistant", "content": "part"},
        ]}
        self.assertEqual(rc._conversation_turn_id(sid, with_steps), t1)
        with_next = {"messages": with_steps["messages"] + [{"role": "user", "content": "q2"}]}
        self.assertEqual(rc._conversation_turn_id(sid, with_next), sid + "-turn-2")
        self.assertEqual(rc._conversation_turn_id(sid, {"messages": []}), "")
        self.assertEqual(rc._conversation_turn_id("", with_steps), "")

    def test_safe_header_title_ascii_contract(self):
        self.assertEqual(rc._safe_header_title(""), "")
        self.assertEqual(rc._safe_header_title("   \n\t"), "")
        self.assertEqual(rc._safe_header_title("纯中文标题"), "Box-Agent")
        self.assertEqual(rc._safe_header_title("hello\r\n world"), "hello world")
        cleaned = rc._safe_header_title("你好 hello\t中文 world")
        self.assertEqual(cleaned, "hello world")
        long_ascii = "a" * 80
        self.assertEqual(len(rc._safe_header_title(long_ascii)), 32)
        self.assertEqual(rc._safe_header_title("Title" + "é" * 10 + "End"), "TitleEnd")


class HourlyBudgetTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-hourly-")
        H.seed_account(self.tmp.name)
        H.enable(self.tmp.name, hourly_limit=2, credits_auto_claim=False)
        self.pool = rc.pool_for(self.tmp.name, trigger_auto=False)
        self.acct = self.pool.accounts[0]

    def test_success_budget_blocks_pick_and_recovers(self):
        self.assertEqual(self.acct.view()["hourly_limit"], 2)
        self.assertEqual(self.acct.view()["hourly_used"], 0)
        self.pool.note_success(self.acct, model="raccoon-8c4485")
        self.pool.note_success(self.acct, model="raccoon-8c4485")
        self.assertEqual(self.acct.view()["hourly_used"], 2)
        self.assertIsNone(self.pool.pick("raccoon-8c4485"))
        self.assertEqual([a.uid for a in self.pool.hourly_limited_accounts()],
                         [self.acct.uid])
        old = time.time() - rc.HOURLY_WINDOW_SECONDS - 1.0
        self.acct.recent_successes = [old, old]
        self.assertIsNotNone(self.pool.pick("raccoon-8c4485"))

    def test_zero_disables_and_manual_count_optout(self):
        self.pool.note_success(self.acct, count_hourly=False)
        self.assertEqual(self.acct.view()["hourly_used"], 0)
        self.pool.config = rc.save_config(self.tmp.name, {"hourly_limit": 0})
        for _ in range(3):
            self.pool.note_success(self.acct)
        self.assertIsNotNone(self.pool.pick("raccoon-8c4485"))

    def test_bounds_and_env_override(self):
        from unittest import mock
        self.assertEqual(rc.DEFAULTS["hourly_limit"], 0)
        with mock.patch.dict(os.environ, {"WB_RACCOON_HOURLY_LIMIT": ""}):
            self.assertEqual(rc._hourly_limit(999), 50)
            self.assertEqual(rc._hourly_limit(-5), 0)
            self.assertEqual(rc._hourly_limit(None), 0)
        with mock.patch.dict(os.environ, {"WB_RACCOON_HOURLY_LIMIT": "7"}):
            self.assertEqual(rc._hourly_limit(999), 7)


class ContextLimitClassificationTest(unittest.TestCase):
    """上下文超限单列：400 + context_length_exceeded，不换号不冷却（rsfree b2bd67bb）。"""

    BODIES = (
        '{"error":{"code":"400","message":"Input exceeds the context limit (1048568 tokens)."}}',
        '{"message":"Range of input length should be [1, 1048576]"}',
        '{"message":"litellm.ContextWindowExceededError: maximum context length is 1048576 tokens"}',
        '{"message":"prompt is too long"}',
        '{"message":"上下文长度超出上限"}',
    )

    def test_http_classification(self):
        for body in self.BODIES:
            for status in (400, 413):
                self.assertEqual(rc._classify_error(status, body), "context_limit", body)

    def test_stream_text_classification(self):
        for body in self.BODIES:
            self.assertEqual(rc._classify_stream_text(body), "context_limit", body)

    def test_raise_uses_fixed_message(self):
        try:
            rc._raise_classified("context_limit", 502,
                                 "1048568 tokens request 021797425498429b4e0bc")
        except rc.RaccoonContextLimit as exc:
            self.assertNotIn("1048568", str(exc))
            self.assertNotIn("021797425498429b4e0bc", str(exc))
            self.assertEqual(exc.status, 400)
            self.assertEqual(exc.code, "context_length_exceeded")
            self.assertIsInstance(exc, rc.RaccoonBadRequest)
        else:
            self.fail("应当抛 RaccoonContextLimit")

    def test_unrelated_errors_unchanged(self):
        self.assertEqual(
            rc._classify_error(400, '{"error":{"message":"max_tokens range must be [1, 4096]"}}'),
            "client")
        self.assertEqual(rc._classify_error(401, '{"message":"unauthorized"}'), "session_dead")
        self.assertEqual(rc._classify_error(429, '{"code":200109,"message":"临时限制使用"}'),
                         "restricted")


class ContentFilterClassificationTest(unittest.TestCase):
    """明确审核码归内容拦截，与状态码无关（rsfree 4043e17b / b3e5ac22）。"""

    SENSITIVE = (
        '{"biz_code":"COMMON_SENSITIVE_WORDS","code":100041,"message":"sensitive_words_error",'
        '"details":"content has sensitive words"}',
        '{"error":{"code":1026,"message":"new_sensitive: image audit rejected"}}',
    )

    def test_explicit_codes_are_rejected_any_status(self):
        for body in self.SENSITIVE:
            for status in (400, 403, 422, 500):
                self.assertEqual(rc._classify_error(status, body), "rejected", (status, body))
            self.assertEqual(rc._classify_stream_text(body), "rejected", body)

    def test_generic_wording_unchanged(self):
        # 既有判定不变：没有审核码的 400 仍是 client，403 才按拒答处理
        self.assertEqual(rc._classify_error(400, '{"message":"content blocked"}'), "client")
        self.assertEqual(rc._classify_error(403, '{"message":"content blocked"}'), "rejected")

    def test_bare_1026_is_not_content_filter(self):
        self.assertEqual(rc._classify_error(400, '{"code":1026,"message":"bad request"}'),
                         "client")


class UpstreamSignalsAndHeadersTest(unittest.TestCase):
    """niyou 6244944 / 6ed5eed：会话失效码 200009 与控制面设备头。"""

    class _Pool(object):
        config = {}

    def _acct(self, **auth):
        auth.setdefault("uid", "10086")
        auth.setdefault("access_token", "tok")
        return rc.RaccoonAccount(auth, self._Pool())

    def test_200009_marks_session_dead_in_stream(self):
        self.assertTrue(rc._session_dead_signal("error code 200009"))
        self.assertEqual(rc._classify_stream_text('{"error":"code 200009 登录态失效"}'),
                         "session_dead")

    def test_200001_and_200003_are_session_dead(self):
        """官方 1.3.3 accountState：200001 / 200003 / 200009 同属未授权。"""
        for code in ("200001", "200003"):
            body = '{"code":%s,"message":"authorization verify failed"}' % code
            self.assertTrue(rc._session_dead_signal(body))
            self.assertEqual(rc._classify_error(400, body), "session_dead", code)
            self.assertEqual(rc._classify_stream_text(body), "session_dead", code)

    def test_200901_to_200905_are_service_errors_not_session_dead(self):
        """200901–200905 是上游服务错误，不能把好号判成登录过期。"""
        for code in range(200901, 200906):
            body = '{"code":%d,"message":"service unavailable"}' % code
            self.assertEqual(rc._classify_error(401, body), "server", code)
            self.assertEqual(rc._classify_stream_text(body), "server", code)
        self.assertFalse(rc._session_dead_signal("200902"))

    def test_200113_is_short_rate_limit(self):
        """200113「短时间内使用量较高」走普通 429 退避，不是风控也不是参数错。"""
        body = '{"code":200113,"message":"短时间内使用量较高 [200113]"}'
        self.assertEqual(rc._classify_error(400, body), "soft_rate")
        self.assertEqual(rc._classify_stream_text(body), "soft_rate")
        self.assertFalse(rc._restricted_signal(body.lower()))

    def test_refresh_sends_current_access_token_in_authorization(self):
        """官方 1.3.3 起 refresh 要把被替换的 access token 放进 Authorization。"""
        from unittest import mock
        acct = self._acct(access_token="access-old", refresh_token="rt-1")
        seen = {}

        def fake_http(method, url, headers=None, body=None, timeout=30.0, proxy="", **kw):
            seen["headers"] = dict(headers or {})
            seen["kwargs"] = dict(kw)
            return 200, json.dumps({
                "code": 0,
                "data": {"access_token": "access-new", "refresh_token": "rt-2"},
            }).encode("utf-8")

        with mock.patch.object(rc, "_http", fake_http):
            access, new_rt, _exp, _uid = rc._refresh_once(acct, {})
        self.assertEqual(access, "access-new")
        self.assertEqual(new_rt, "rt-2")
        self.assertEqual(seen["headers"].get("Authorization"), "Bearer access-old")
        self.assertEqual(seen["headers"].get("x-client-version"), rc.DEFAULT_CLIENT_VERSION)
        self.assertIs(seen["kwargs"].get("single_use"), True)

    def test_refresh_error_classification(self):
        from unittest import mock
        acct = self._acct(access_token="access-old", refresh_token="rt-1")

        def run(status, payload):
            raw = json.dumps(payload).encode("utf-8")
            with mock.patch.object(rc, "_http", lambda *a, **k: (status, raw)):
                with self.assertRaises(rc.RaccoonError) as ctx:
                    rc._refresh_once(acct, {})
            return ctx.exception

        exc = run(200, {"code": 200003, "message": "authorization verify failed"})
        self.assertIsInstance(exc, rc.RaccoonAuthError)
        exc = run(400, {"code": 200901, "message": "iam_confirm_required"})
        self.assertIsInstance(exc, rc.RaccoonServerError)
        self.assertTrue(exc.retryable)
        exc = run(200, {"code": 200113, "message": "短时间内使用量较高"})
        self.assertIsInstance(exc, rc.RaccoonUpstreamError)
        self.assertEqual(exc.status, 429)
        exc = run(200, {"code": 200109, "message": "临时限制使用"})
        self.assertIsInstance(exc, rc.RaccoonRestricted)
        exc = run(200, {"code": 200114, "message": "当前请求无权访问模型服务"})
        self.assertIsInstance(exc, rc.RaccoonRestricted)
        self.assertEqual(exc.code, "200114")
        exc = run(403, {"code": 200114, "message": "当前请求无权访问模型服务"})
        self.assertIsInstance(exc, rc.RaccoonRestricted)
        self.assertNotIsInstance(exc, rc.RaccoonAuthError)
        exc = run(200, {"code": 299999, "message": "unknown business code"})
        self.assertIsInstance(exc, rc.RaccoonUpstreamError)
        self.assertNotIsInstance(exc, rc.RaccoonAuthError)

    def test_control_plane_http_200_business_envelope(self):
        """HTTP 200 + 业务码信封也要按码分类（nircikt 0.4.22 / soapwong 0.1.5）。"""
        from unittest import mock
        cases = [
            ({"code": 200003, "message": "authorization verify failed"}, rc.RaccoonAuthError, 401),
            ({"code": 200113, "message": "短时间内使用量较高"}, rc.RaccoonUpstreamError, 429),
            ({"code": 200901, "message": "service busy"}, rc.RaccoonServerError, 502),
        ]
        for payload, cls, status in cases:
            raw = json.dumps(payload).encode("utf-8")
            with mock.patch.object(rc, "_http", lambda *a, **k: (200, raw)):
                with self.assertRaises(cls) as ctx:
                    rc._json_http("GET", "https://example.invalid/x", {})
            self.assertEqual(ctx.exception.status, status, payload)

    def test_control_plane_auth_carries_bound_device_id(self):
        h = rc._auth_headers(self._acct(client_device_id="dev-rac-001"), {})
        self.assertEqual(h.get("X-Client-Device-ID"), "dev-rac-001")
        self.assertNotIn("X-Client-Device-ID", rc._auth_headers(self._acct(), {}))


class RefreshUncertaintyTest(unittest.TestCase):
    """旋转 refresh_token 单次使用：结果未知落盘阻断重提（niyou PR #277 / #282 语义）。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-refresh-uncertain-")

    def tearDown(self):
        rc.invalidate_pool()

    def _fresh(self, exp_offset=-10, rt="rt-1"):
        H.seed_account(self.tmp.name, exp_offset=exp_offset, refresh_token=rt)
        rc.invalidate_pool()
        pool = rc.pool_for(self.tmp.name, trigger_auto=False)
        return pool, pool.accounts[0]

    def _saved(self, acct):
        for doc in rc.load_auths(self.tmp.name):
            if doc.get("uid") == acct.uid:
                return doc
        return {}

    def test_network_loss_marks_uncertain_and_blocks_replay(self):
        from unittest import mock
        import hashlib
        pool, acct = self._fresh()
        calls = []

        def fake_http(*a, **k):
            calls.append(k)
            raise rc.RaccoonUnavailable("connection reset after send")

        with mock.patch.object(rc, "_http", fake_http):
            with self.assertRaises(rc.RaccoonAuthError) as ctx:
                rc._ensure_token(acct, pool.config)
            self.assertEqual(ctx.exception.code, "REFRESH_UNCERTAIN")
            self.assertTrue(rc.refresh_uncertain(acct))
            self.assertIs(calls[0].get("single_use"), True)
            saved = self._saved(acct)
            self.assertEqual(saved.get("refresh_uncertain_digest"),
                             hashlib.sha256(b"rt-1").hexdigest())
            # 同一枚旧 refresh_token 不得再次自动重提
            with self.assertRaises(rc.RaccoonAuthError):
                rc._ensure_token(acct, pool.config)
            with self.assertRaises(rc.RaccoonAuthError):
                rc._ensure_token(acct, pool.config, force=True)
            self.assertEqual(len(calls), 1)
            # 新凭据（不同 digest）自动解除保护
            acct.update_tokens(H.fake.make_jwt(acct.uid), "rt-new", 0)
            self.assertFalse(rc.refresh_uncertain(acct))
            self.assertNotIn("refresh_uncertain_digest", self._saved(acct))

    def test_not_sent_does_not_mark_uncertain(self):
        from unittest import mock
        pool, acct = self._fresh()
        calls = []

        def fake_http(*a, **k):
            calls.append(1)
            raise rc.UpstreamNotSent("connection refused")

        with mock.patch.object(rc, "_http", fake_http):
            for _ in range(2):
                with self.assertRaises(rc.RaccoonUnavailable):
                    rc._ensure_token(acct, pool.config)
            self.assertFalse(rc.refresh_uncertain(acct))
            self.assertNotIn("refresh_uncertain_digest", acct.auth)
            self.assertEqual(len(calls), 2)

    def test_uncertain_keeps_valid_access_token(self):
        from unittest import mock
        pool, acct = self._fresh(exp_offset=60)  # 6h skew 内、尚未过期
        old_at = acct.access_token()
        calls = []

        def fake_http(*a, **k):
            calls.append(1)
            raise rc.RaccoonUnavailable("read timeout")

        with mock.patch.object(rc, "_http", fake_http):
            self.assertFalse(rc._ensure_token(acct, pool.config))
            self.assertFalse(rc._ensure_token(acct, pool.config))
            self.assertEqual(acct.access_token(), old_at)
            self.assertTrue(rc.refresh_uncertain(acct))
            self.assertEqual(len(calls), 1)
            with self.assertRaises(rc.RaccoonAuthError) as ctx:
                rc._ensure_token(acct, pool.config, force=True)
            self.assertEqual(ctx.exception.code, "REFRESH_UNCERTAIN")
            self.assertEqual(len(calls), 1)

    def test_ambiguous_responses_mark_uncertain(self):
        from unittest import mock
        cases = [
            (502, b'{"message":"bad gateway"}'),
            (302, b""),
            (200, b"not-json"),
            (200, json.dumps({"code": 0, "data": {}}).encode("utf-8")),
        ]
        for status, raw in cases:
            pool, acct = self._fresh(rt="rt-%s" % status)
            calls = []

            def fake_http(*a, **k):
                calls.append(1)
                return status, raw

            with mock.patch.object(rc, "_http", fake_http):
                with self.assertRaises(rc.RaccoonAuthError) as ctx:
                    rc._ensure_token(acct, pool.config)
                self.assertEqual(ctx.exception.code, "REFRESH_UNCERTAIN", (status, raw))
                self.assertTrue(rc.refresh_uncertain(acct), (status, raw))
                with self.assertRaises(rc.RaccoonAuthError):
                    rc._ensure_token(acct, pool.config)
                self.assertEqual(len(calls), 1, (status, raw))

    def test_jwt_identity_mismatch_is_refused_and_marked(self):
        from unittest import mock
        pool, acct = self._fresh()
        old_at = acct.access_token()
        other = H.fake.make_jwt("99999")
        raw = json.dumps({"code": 0, "data": {
            "access_token": other, "refresh_token": "rt-2"}}).encode("utf-8")

        with mock.patch.object(rc, "_http", lambda *a, **k: (200, raw)):
            with self.assertRaises(rc.RaccoonAuthError) as ctx:
                rc._ensure_token(acct, pool.config)
        self.assertEqual(ctx.exception.code, "REFRESH_IDENTITY_MISMATCH")
        self.assertEqual(acct.access_token(), old_at)
        self.assertEqual(acct.refresh_token_value(), "rt-1")
        self.assertTrue(rc.refresh_uncertain(acct))

    def test_keepalive_classifies_uncertain_code(self):
        import raccoon_admin as radmin
        exc = rc.RaccoonAuthError("x", status=401, code="REFRESH_UNCERTAIN")
        self.assertEqual(radmin._classify_keepalive_error(exc), ("uncertain", True))

    def test_dead_session_phrases_are_classified(self):
        for phrase in ("session is not active", "session inactive", "invalid session",
                       "refresh token expired", "refresh token invalid",
                       "session not found", "token is not active"):
            self.assertTrue(rc._session_dead_signal(phrase), phrase)
            body = json.dumps({"message": phrase})
            self.assertEqual(rc._classify_error(400, body), "session_dead", phrase)


# ---------------------------------------------------------------------------
# P0 回归：流式终止帧 / tool_call 分片 / 保活帧 / 会话 key / SSRF / 设置权限
# ---------------------------------------------------------------------------


class AnthropicToolCallFragmentTest(unittest.TestCase):
    """P0-2：同一 tool_call 的第二个参数分片必须先有 content_block_start。"""

    @staticmethod
    def _frame(delta, finish=None):
        return ("data: " + json.dumps(
            {"id": "1", "choices": [{"index": 0, "delta": delta,
                                     "finish_reason": finish}]},
            ensure_ascii=False) + "\n\n").encode("utf-8")

    def _events(self, frames):
        out = b"".join(ra.translate_stream(frames, model="m", message_id="msg_x"))
        return [e for e in H.sse_frames(out) if isinstance(e, dict)]

    def _assert_blocks_well_formed(self, events):
        open_index = None
        for event in events:
            kind = event.get("type")
            if kind == "content_block_start":
                self.assertIsNone(open_index, "块还开着就又 start：%r" % event)
                open_index = event["index"]
            elif kind == "content_block_delta":
                self.assertEqual(open_index, event["index"],
                                 "delta 落在未打开的块上：%r" % event)
            elif kind == "content_block_stop":
                self.assertEqual(open_index, event["index"], "stop 块不匹配：%r" % event)
                open_index = None
        self.assertIsNone(open_index, "流结束时还有块没关")

    def test_second_fragment_keeps_same_block_open(self):
        frames = [
            self._frame({"tool_calls": [{"index": 0, "id": "c1", "function": {
                "name": "f", "arguments": "{\"a\":"}}]}),
            self._frame({"tool_calls": [{"index": 0, "function": {
                "arguments": "1}"}}]}),
            self._frame({}, finish="tool_calls"),
            b"data: [DONE]\n\n",
        ]
        events = self._events(frames)
        self._assert_blocks_well_formed(events)
        blocks = [(e["type"], e["index"]) for e in events
                  if e["type"] in ("content_block_start", "content_block_delta",
                                   "content_block_stop")]
        self.assertEqual(blocks, [("content_block_start", 0),
                                  ("content_block_delta", 0),
                                  ("content_block_delta", 0),
                                  ("content_block_stop", 0)])
        args = "".join(e["delta"]["partial_json"] for e in events
                       if e["type"] == "content_block_delta")
        self.assertEqual(args, '{"a":1}')

    def test_interleaved_fragment_reopens_same_slot(self):
        frames = [
            self._frame({"tool_calls": [{"index": 0, "id": "c1", "function": {
                "name": "f", "arguments": "{\"a\":"}}]}),
            self._frame({"content": "顺口说一句"}),
            self._frame({"tool_calls": [{"index": 0, "function": {
                "arguments": "1}"}}]}),
            self._frame({}, finish="tool_calls"),
        ]
        events = self._events(frames)
        self._assert_blocks_well_formed(events)
        tool_starts = [e for e in events
                       if e["type"] == "content_block_start"
                       and e["content_block"]["type"] == "tool_use"]
        self.assertEqual(len(tool_starts), 2, "交错后必须补一个同 slot 的 start")
        self.assertEqual(tool_starts[0]["index"], tool_starts[1]["index"])
        self.assertEqual(tool_starts[1]["content_block"]["id"], "c1")
        self.assertEqual(tool_starts[1]["content_block"]["name"], "f")


class AnthropicStreamPlumbingTest(unittest.TestCase):
    """P0-3：保活注释帧原样透传；终止帧可扣住以便抬额度重试后续接同一段消息。"""

    def test_keepalive_frames_pass_through(self):
        frames = [
            b": keep-alive\n\n",
            ('data: {"id":"1","choices":[{"index":0,"delta":{"content":"你"},'
             '"finish_reason":null}]}\n\n').encode("utf-8"),
            b": keep-alive\n\n",
            b"data: [DONE]\n\n",
        ]
        out = b"".join(ra.translate_stream(frames, model="m"))
        self.assertEqual(out.count(b": keep-alive"), 2)
        self.assertEqual(H.anthropic_text(H.sse_frames(out)), "你")

    def test_hold_tail_then_continue_same_message(self):
        first = [
            ('data: {"id":"1","choices":[{"index":0,"delta":'
             '{"reasoning_content":"想"},"finish_reason":"length"}]}\n\n').encode("utf-8"),
            b"data: [DONE]\n\n",
        ]
        hold = {}
        out = b"".join(ra.translate_stream(first, model="m", hold=hold))
        self.assertNotIn(b"message_stop", out)
        self.assertNotIn(b"message_delta", out)
        self.assertEqual(len(hold["tail"]), 2)
        self.assertEqual(hold["next_index"], 1)
        retry = [
            ('data: {"id":"1","choices":[{"index":0,"delta":{"content":"答案"},'
             '"finish_reason":"stop"}]}\n\n').encode("utf-8"),
            b"data: [DONE]\n\n",
        ]
        out2 = b"".join(ra.translate_stream(retry, model="m",
                                            continue_index=hold["next_index"]))
        self.assertNotIn(b"message_start", out2)
        self.assertIn(b"message_stop", out2)
        events = [e for e in H.sse_frames(out + out2) if isinstance(e, dict)]
        types = [e["type"] for e in events]
        self.assertEqual(types.count("message_start"), 1)
        self.assertEqual(types.count("message_stop"), 1)
        starts = [e["index"] for e in events if e["type"] == "content_block_start"]
        self.assertEqual(starts, [0, 1])


class SessionKeyLightFingerprintTest(unittest.TestCase):
    """R-10：会话键/会话 ID 不对大图 base64 做整段 json.dumps。"""

    BLOB = "A" * (4 * 1024 * 1024)

    def _body(self):
        return {"model": "raccoon-8c4485", "messages": [{
            "role": "user", "content": [
                {"type": "text", "text": "看看这张图"},
                {"type": "image_url",
                 "image_url": {"url": "data:image/png;base64," + self.BLOB}}]}]}

    def test_session_key_is_stable_and_light(self):
        body = self._body()
        started = time.perf_counter()
        first = gw.session_key_for(body, {})
        elapsed = time.perf_counter() - started
        self.assertTrue(first.startswith("m:"))
        self.assertEqual(first, gw.session_key_for(body, {}))
        self.assertLess(elapsed, 0.05, "session_key_for 耗时 %.1fms" % (elapsed * 1000))
        other = {"messages": [{"role": "user", "content": "纯文本"}]}
        self.assertNotEqual(first, gw.session_key_for(other, {}))

    def test_conversation_session_id_is_stable_and_light(self):
        body = self._body()
        started = time.perf_counter()
        sid = rc._conversation_session_id("10086", body)
        elapsed = time.perf_counter() - started
        self.assertEqual(str(uuid.UUID(sid)), sid)
        self.assertEqual(sid, rc._conversation_session_id("10086", body))
        self.assertLess(elapsed, 0.05,
                        "_conversation_session_id 耗时 %.1fms" % (elapsed * 1000))


class SessionIdKeyTest(unittest.TestCase):
    """P0-4：会话 id 的派生只走轻量哈希，不把 MB 级首条消息塞进内存缓存。"""

    def test_key_is_hashed_and_bounded(self):
        blob = "A" * (2 * 1024 * 1024)
        body = {"messages": [{"role": "user", "content": [
            {"type": "image_url",
             "image_url": {"url": "data:image/png;base64," + blob}}]}]}
        started = time.perf_counter()
        sid = rc._conversation_session_id("10086", body)
        elapsed = time.perf_counter() - started
        self.assertEqual(str(uuid.UUID(sid)), sid)
        self.assertLess(elapsed, 0.05, "_conversation_session_id 耗时 %.1fms" % (elapsed * 1000))
        self.assertEqual(sid, rc._conversation_session_id("10086", body))
        other = rc._conversation_session_id(
            "10086", {"messages": [{"role": "user", "content": "别的会话"}]})
        self.assertNotEqual(sid, other)


class ToolSchemaCacheTest(unittest.TestCase):
    def setUp(self):
        import raccoon_msg_norm as mn
        self.mn = mn
        mn._clear_schema_cache()
        self._saved_max = mn._SCHEMA_CACHE_MAX

    def tearDown(self):
        self.mn._SCHEMA_CACHE_MAX = self._saved_max
        self.mn._clear_schema_cache()

    def _tools(self):
        return [{"type": "function", "function": {
            "name": "search", "description": "web search",
            "parameters": {
                "type": "str",
                "properties": {
                    "query": {"type": "str", "description": "q", "minLength": "1"},
                    "limit": {"type": "int", "minimum": "1", "maximum": 50},
                    "tags": {"type": "array", "items": {"type": "str"}},
                },
                "required": ["query", None],
                "additionalProperties": "false",
            }}}]

    def test_normalizes_and_hits_cache_without_mutating_input(self):
        mn = self.mn
        tools = self._tools()
        original = json.loads(json.dumps(tools))
        obj = {"tools": tools}
        mn.normalize_tools(obj)
        params = obj["tools"][0]["function"]["parameters"]
        self.assertEqual(params["type"], "object")
        self.assertEqual(params["properties"]["query"]["type"], "string")
        self.assertEqual(params["properties"]["limit"]["minimum"], 1)
        self.assertEqual(params["properties"]["limit"]["maximum"], 50)
        self.assertIs(params["additionalProperties"], False)
        self.assertEqual(params["required"], ["query"])
        # 输入 schema 不被原地改写
        self.assertEqual(original, self._tools())
        self.assertEqual(mn._SCHEMA_CACHE_STATS, {"hits": 0, "misses": 1})
        obj2 = {"tools": self._tools()}
        mn.normalize_tools(obj2)
        self.assertEqual(mn._SCHEMA_CACHE_STATS, {"hits": 1, "misses": 1})
        params2 = obj2["tools"][0]["function"]["parameters"]
        self.assertEqual(params2, params)
        self.assertIs(params2, params)  # 命中直接复用归一化结果，不再 deepcopy

    def _single(self, name, typ="str"):
        return {"tools": [{"type": "function", "function": {
            "name": name,
            "parameters": {"type": "object", "properties": {
                "x": {"type": typ, "description": name}}},
        }}]}

    def test_lru_evicts_oldest_and_separates_distinct_schemas(self):
        mn = self.mn
        mn._SCHEMA_CACHE_MAX = 2
        for name in ("a", "b", "c"):
            mn.normalize_tools(self._single(name))
        self.assertEqual(len(mn._SCHEMA_CACHE), 2)
        # a 已被淘汰；b/c 仍命中
        hits = mn._SCHEMA_CACHE_STATS["hits"]
        for name in ("b", "c"):
            mn.normalize_tools(self._single(name))
        self.assertEqual(mn._SCHEMA_CACHE_STATS["hits"], hits + 2)
        # 不同 schema 不串结果
        obj = self._single("d", "int")
        mn.normalize_tools(obj)
        self.assertEqual(obj["tools"][0]["function"]["parameters"]["properties"]["x"]["type"],
                         "integer")

    def test_non_json_serializable_schema_bypasses_cache(self):
        mn = self.mn
        obj = {"tools": [{"type": "function", "function": {
            "name": "odd",
            "parameters": {"type": "object", "properties": {
                "x": {"type": "str", "description": object()}}},
        }}]}
        mn.normalize_tools(obj)
        self.assertEqual(obj["tools"][0]["function"]["parameters"]["properties"]["x"]["type"],
                         "string")
        self.assertEqual(mn._SCHEMA_CACHE_STATS["misses"], 0)

    def test_heavy_tool_set_hot_path_is_fast(self):
        mn = self.mn
        def deep(i, depth):
            if depth <= 0:
                return {"type": "str", "description": "leaf", "minLength": "1"}
            return {"type": "object", "properties": {
                "p%d" % j: deep(j, depth - 1) for j in range(3)},
                "required": ["p0", None]}
        tools = [{"type": "function", "function": {
            "name": "tool_%d" % i, "description": "d%d" % i,
            "parameters": {"type": "object", "properties": {
                "a": deep(i, 3), "b": {"type": "array", "items": {"type": "str"}}}}}}
            for i in range(30)]
        raw = json.dumps({"tools": tools})
        mn.normalize_tools(json.loads(raw))  # 预热（真实请求里同一批工具反复出现）
        t0 = time.perf_counter()
        for _ in range(5):
            mn.normalize_tools(json.loads(raw))
        elapsed = (time.perf_counter() - t0) / 5.0
        self.assertLess(elapsed, 0.05)


class MultipartEditLimitsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-media-")
        self._saved = os.environ.get("RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES")
        os.environ.pop("RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES", None)

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES", None)
        else:
            os.environ["RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES"] = self._saved

    @staticmethod
    def _png(size=16):
        return b"\x89PNG\r\n\x1a\n" + b"P" * max(0, size - 8)

    def _multipart(self, parts, boundary="b123"):
        chunks = []
        for headers, data in parts:
            chunks.append(("--" + boundary + "\r\n").encode())
            chunks.append(headers.encode() + b"\r\n\r\n" + data + b"\r\n")
        chunks.append(("--" + boundary + "--\r\n").encode())
        return b"".join(chunks), "multipart/form-data; boundary=" + boundary

    def test_parse_keeps_raw_image_bytes_without_base64_roundtrip(self):
        import raccoon_media
        png = self._png(64)
        body, ctype = self._multipart([
            ('Content-Disposition: form-data; name="prompt"', b"make it night"),
            ('Content-Disposition: form-data; name="image"; filename="a.png"\r\n'
             "Content-Type: image/png", png),
            ('Content-Disposition: form-data; name="mask"; filename="m.png"\r\n'
             "Content-Type: image/png", b"MASK"),
        ])
        payload = raccoon_media.parse_edit_multipart(body, ctype)
        self.assertEqual(payload["prompt"], "make it night")
        self.assertEqual(len(payload["image"]), 1)
        self.assertEqual(bytes(payload["image"][0]), png)
        self.assertNotIn("mask", payload)
        # 下游解码直接拿到原始字节，且 build_edit_multipart 产出的二进制块逐字节正确
        raw, mime, ext = rc._decode_image_input(payload["image"][0])
        self.assertEqual(bytes(raw), png)
        self.assertEqual((mime, ext), ("image/png", "png"))
        out, out_ct = rc._build_edit_multipart("hi", [(raw, mime, ext)])
        self.assertIn(png, out)
        self.assertIn(b'filename="image_0.png"', out)

    def test_parse_peak_memory_no_longer_multiplies_body(self):
        import tracemalloc
        import raccoon_media
        payload = self._png(4 * 1024 * 1024)
        body, ctype = self._multipart([
            ('Content-Disposition: form-data; name="prompt"', b"x"),
            ('Content-Disposition: form-data; name="image"; filename="a.png"\r\n'
             "Content-Type: image/png", payload),
        ])
        tracemalloc.start()
        try:
            parsed = raccoon_media.parse_edit_multipart(body, ctype)
            _cur, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(len(parsed["image"][0]), len(payload))
        # 索引扫描 + memoryview：解析阶段不再复制 4MB 载荷（旧实现峰值 ~5.7×）
        self.assertLess(peak, 512 * 1024)

    def test_total_input_image_bytes_limit_env_and_json_path(self):
        import raccoon_media
        os.environ["RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES"] = "10"
        png = self._png(8)
        body, ctype = self._multipart([
            ('Content-Disposition: form-data; name="image"; filename="a.png"\r\n'
             "Content-Type: image/png", png),
            ('Content-Disposition: form-data; name="image"; filename="b.png"\r\n'
             "Content-Type: image/png", png),
        ])
        with self.assertRaises(rc.RaccoonBadRequest) as ctx:
            raccoon_media.parse_edit_multipart(body, ctype)
        self.assertIn("总大小", str(ctx.exception))
        # JSON/data-URL 路径同样受总字节上限约束
        cfg = rc.load_config(self.tmp.name)
        import base64 as _b64
        url = "data:image/png;base64," + _b64.b64encode(png).decode()
        with self.assertRaises(rc.RaccoonBadRequest) as ctx2:
            rc.edit_image(cfg, {"prompt": "x", "image": [url, url]})
        self.assertIn("总大小", str(ctx2.exception))
        # 上限放宽后两图可通过拿到上游调用点（打桩避免真请求）
        os.environ["RACCOON_MAX_TOTAL_INPUT_IMAGE_BYTES"] = "100"
        calls = []
        orig = rc._post_image
        rc._post_image = lambda *a, **k: (calls.append(a), ({"ok": 1}, None))[1]
        try:
            rc.edit_image(cfg, {"prompt": "x", "image": [url, url]})
        finally:
            rc._post_image = orig
        self.assertEqual(len(calls), 1)


class MediaSsrfTest(unittest.TestCase):
    """P0-7：SSRF 判定表 + 钉住已校验 IP 下载（不再二次解析）。"""

    def test_is_public_ip_table(self):
        import raccoon_media
        cases = [
            ("127.0.0.1", False), ("10.0.0.1", False), ("172.16.0.1", False),
            ("192.168.1.1", False), ("169.254.169.254", False),
            ("100.64.0.1", False), ("100.127.255.255", False),
            ("::1", False), ("::ffff:127.0.0.1", False),
            ("::ffff:100.64.0.1", False), ("fe80::1", False),
            ("2002:7f00:1::1", False),
            ("8.8.8.8", True), ("1.1.1.1", True), ("2606:4700::1111", True),
        ]
        for text, expected in cases:
            self.assertEqual(raccoon_media.is_public_ip(text), expected, text)

    def test_non_public_and_non_http_urls_rejected(self):
        import raccoon_media
        for url in ("http://127.0.0.1:8788/admin/state",
                    "http://169.254.169.254/latest/meta-data/",
                    "http://100.64.0.1/x.png",
                    "file:///etc/passwd"):
            with self.assertRaises(rc.RaccoonBadRequest, msg=url):
                raccoon_media.assert_public_url(url)

    def _serve(self, responder):
        import http.server
        import threading

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                responder(self)

            def log_message(self, *args):
                pass

        class _Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass  # 客户端提前断开（体积上限用例）是预期行为，别刷栈

        srv = _Server(("127.0.0.1", 0), _Handler)
        threading.Thread(target=srv.serve_forever, daemon=True,
                         kwargs={"poll_interval": 0.01}).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def _pinned(self, port):
        import urllib.parse
        from unittest import mock

        import raccoon_media
        return mock.patch.object(
            raccoon_media, "_validated_target",
            lambda url, label="输入图": (urllib.parse.urlsplit(url), port, "127.0.0.1"))

    def test_redirect_is_not_followed(self):
        import raccoon_media

        def responder(handler):
            handler.send_response(302)
            handler.send_header("Location", "http://127.0.0.1:8788/admin/state")
            handler.end_headers()

        port = self._serve(responder)
        with self._pinned(port):
            with self.assertRaises(rc.RaccoonBadRequest) as ctx:
                raccoon_media.resolve_input_image("http://evil.example/x.png")
        self.assertIn("重定向", str(ctx.exception))

    def test_size_cap_enforced(self):
        import raccoon_media
        payload = b"\x89PNG" + b"0" * (raccoon_media.MAX_INPUT_IMAGE_BYTES + 4096)

        def responder(handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "image/png")
            handler.send_header("Content-Length", str(len(payload)))
            handler.end_headers()
            handler.wfile.write(payload)

        port = self._serve(responder)
        with self._pinned(port):
            with self.assertRaises(rc.RaccoonBadRequest) as ctx:
                raccoon_media.resolve_input_image("http://evil.example/big.png")
        self.assertIn("上限", str(ctx.exception))

    def test_download_dials_validated_ip_not_hostname(self):
        import raccoon_media
        seen = {}
        body = b"\x89PNG\r\n\x1a\n" + b"1" * 32

        def responder(handler):
            seen["host"] = handler.headers.get("Host")
            seen["path"] = handler.path
            handler.send_response(200)
            handler.send_header("Content-Type", "image/png")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        port = self._serve(responder)
        with self._pinned(port):
            out = raccoon_media.resolve_input_image("http://evil.example/pin.png?x=1")
        # evil.example 根本解析不了：能下到图说明连的是钉住的 IP，没有二次解析
        self.assertTrue(out.startswith("data:image/png;base64,"))
        self.assertEqual(seen["host"].split(":")[0], "evil.example")
        self.assertEqual(seen["path"], "/pin.png?x=1")


class SettingsPermissionTest(unittest.TestCase):
    """P0-8：settings.json 含代理口令，必须 0600 落盘；对外只回脱敏地址。"""

    def test_save_creates_0600_even_when_tmp_is_loose(self):
        import stat
        tmp = H.new_data_dir("raccoon-settings-")
        path = raccoon_settings.save(tmp.name, {"proxy_slots": [{"url": "http://u:p@h:1"}]})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            fh.write("{}")
        os.chmod(path + ".tmp", 0o644)
        path = raccoon_settings.save(tmp.name, {"proxy_slots": []})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_mask_proxy_url(self):
        self.assertEqual(raccoon_settings.mask_proxy_url("http://u:p@h:8080"),
                         "http://u:***@h:8080")
        self.assertEqual(raccoon_settings.mask_proxy_url("socks5://h:1080"),
                         "socks5://h:1080")
        self.assertEqual(raccoon_settings.mask_proxy_url("http://u@h:1"),
                         "http://u@h:1")
        self.assertNotIn("secret",
                         raccoon_settings.mask_proxy_url("http://u:secret@h:8080"))


class _StopMain(Exception):
    pass


class _StubHTTPServer(object):
    def __init__(self, addr, handler):
        self.server_address = addr

    def serve_forever(self):
        raise _StopMain()

    def server_close(self):
        pass


class MainFailFastTest(unittest.TestCase):
    """P0-6：监听非回环且缺凭据时拒绝启动；回环与逃生开关保持旧行为。"""

    def setUp(self):
        self.tmp = H.new_data_dir("raccoon-main-")
        self._saved = (gw.HOST, gw.PORT, gw.API_KEY, gw.ADMIN_PASSWORD, gw.DATA_DIR,
                       os.environ.get("RACCOON_DATA_DIR"),
                       os.environ.get("RACCOON_ALLOW_INSECURE"))

    def tearDown(self):
        (gw.HOST, gw.PORT, gw.API_KEY, gw.ADMIN_PASSWORD, gw.DATA_DIR,
         data_dir, insecure) = self._saved
        for key, val in (("RACCOON_DATA_DIR", data_dir),
                         ("RACCOON_ALLOW_INSECURE", insecure)):
            if val is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = val

    def _run(self, host, insecure=None):
        from unittest import mock
        if insecure is None:
            os.environ.pop("RACCOON_ALLOW_INSECURE", None)
        else:
            os.environ["RACCOON_ALLOW_INSECURE"] = insecure
        argv = ["--host", host, "--port", "0", "--data-dir", self.tmp.name,
                "--api-key", "", "--admin-password", "", "--no-scheduler"]
        with mock.patch.object(gw, "ThreadingHTTPServer", _StubHTTPServer):
            return gw.main(argv)

    def test_refuses_non_loopback_without_credentials(self):
        self.assertEqual(self._run("0.0.0.0"), 2)

    def test_loopback_still_starts(self):
        with self.assertRaises(_StopMain):
            self._run("127.0.0.1")

    def test_escape_hatch_allows_non_loopback(self):
        with self.assertRaises(_StopMain):
            self._run("0.0.0.0", insecure="1")


# ---------------------------------------------------------------------------
# raccoon_client 拆分后的门面契约 / 正文 deadline / settings 唯一临时文件
# ---------------------------------------------------------------------------

class ClientSplitFacadeTest(unittest.TestCase):
    """拆分后 raccoon_client 仍是完整门面；绑定在门面上的 monkeypatch 仍生效。"""

    def test_reexports_and_identity(self):
        import raccoon_errors
        import raccoon_http
        self.assertIs(rc.RaccoonError, raccoon_errors.RaccoonError)
        self.assertIs(rc.RaccoonTimeout, raccoon_errors.RaccoonTimeout)
        self.assertIs(rc.RaccoonContextLimit, raccoon_errors.RaccoonContextLimit)
        for name in ("RaccoonPool", "RaccoonAccount", "pool_for", "invalidate_pool",
                     "open_chat", "load_config", "load_auths", "RaccoonStream",
                     "build_chat_body", "checkin", "overview", "save_auth",
                     "desktop_import", "_opener", "_http", "_HeartbeatRaw"):
            self.assertTrue(hasattr(rc, name), name)
        self.assertIs(rc._opener, raccoon_http._opener)
        self.assertEqual(len(rc.__all__), len(set(rc.__all__)))
        self.assertIn("RaccoonPool", rc.__all__)
        self.assertIn("open_chat", rc.__all__)
        for name in rc.__all__:
            self.assertTrue(hasattr(rc, name), name)

    def test_errors_module_is_zero_dependency(self):
        import ast
        import inspect
        import raccoon_errors
        tree = ast.parse(inspect.getsource(raccoon_errors))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertFalse(alias.name.startswith("raccoon"), alias.name)
            elif isinstance(node, ast.ImportFrom):
                self.assertFalse((node.module or "").startswith("raccoon"),
                                 node.module)
        for name in ("RaccoonError", "RaccoonUnavailable", "RaccoonBusy",
                     "RaccoonAuthError", "RaccoonBadRequest", "RaccoonContextLimit",
                     "RaccoonNotFound", "RaccoonConflict", "RaccoonUpstreamError",
                     "RaccoonRestricted", "RaccoonRejected", "RaccoonServerError",
                     "RaccoonTimeout"):
            self.assertTrue(issubclass(getattr(raccoon_errors, name),
                                       raccoon_errors.RaccoonError), name)

    def test_submodules_use_direct_imports_not_facade_proxy(self):
        import pathlib
        import raccoon_base
        self.assertFalse(hasattr(raccoon_base, "_FacadeProxy"))
        self.assertFalse(hasattr(raccoon_base, "_facade"))
        root = pathlib.Path(raccoon_base.__file__).resolve().parent
        for path in sorted(root.glob("raccoon_*.py")):
            src = path.read_text(encoding="utf-8")
            self.assertNotIn("_FacadeProxy", src, path.name)
            self.assertNotIn("from raccoon_base import _facade", src, path.name)
            self.assertNotIn("_api.", src, path.name)

    def test_patching_rc_http_reaches_submodule_calls(self):
        from unittest import mock
        calls = []

        def fake(method, url, *a, **kw):
            calls.append((method, url))
            return 200, json.dumps({"code": 0, "data": {"ok": True}}).encode("utf-8")

        with mock.patch.object(rc, "_http", fake):
            out = rc._json_http("GET", "https://example.invalid/x", {})
        self.assertEqual(out, {"ok": True})
        self.assertEqual(calls, [("GET", "https://example.invalid/x")])


class StreamDeadlineTest(unittest.TestCase):
    class _Raw(object):
        def __init__(self, lines):
            self._lines = list(lines)
            self.closed = False

        def readline(self):
            return self._lines.pop(0) if self._lines else b""

        def close(self):
            self.closed = True

    class _Pool(object):
        def release(self, acct):
            pass

        def note_success(self, acct, **kw):
            pass

    def test_expired_deadline_raises_raccoon_timeout_on_first_read(self):
        stream = rc.RaccoonStream(
            self._Raw([b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n']),
            "m", object(), self._Pool(), deadline=time.time() - 1)
        with self.assertRaises(rc.RaccoonTimeout):
            list(stream)

    def test_future_deadline_keeps_stream_readable(self):
        stream = rc.RaccoonStream(
            self._Raw([b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n',
                       b"data: [DONE]\n\n"]),
            "m", object(), self._Pool(), deadline=time.time() + 30)
        frames = list(stream)
        self.assertTrue(any(b'"content": "hi"' in f for f in frames))
        self.assertEqual(frames[-1], b"data: [DONE]\n\n")

    def test_heartbeat_raw_expired_deadline_raises_raccoon_timeout(self):
        raw = rc._HeartbeatRaw(self._Raw([b""]), interval=0.01,
                               deadline=time.time() - 1)
        try:
            with self.assertRaises(rc.RaccoonTimeout):
                raw.readline()
        finally:
            raw.close()


class SettingsTmpNameTest(unittest.TestCase):
    def test_save_ignores_stale_fixed_tmp_and_cleans_unique_tmp(self):
        tmp = H.new_data_dir("raccoon-settings-")
        path = raccoon_settings.save(tmp.name, {"a": 1})
        stale = path + ".tmp"
        with open(stale, "w", encoding="utf-8") as fh:
            fh.write("stale")
        raccoon_settings.save(tmp.name, {"a": 2})
        with open(stale, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "stale", "固定 .tmp 不再被 save 使用")
        leftovers = [n for n in os.listdir(tmp.name)
                     if n.startswith("settings.json.tmp.")]
        self.assertEqual(leftovers, [])


# ---------------------------------------------------------------------------
# 2026-12-28 批次：签到 ①② / 分类 ③⑧a / ⑤ 模型映射 / ⑦ 代理模板 / ⑧b 手机号
# ---------------------------------------------------------------------------

class DailyClaimHardeningTest(unittest.TestCase):
    """① 账单失败不再拿 daily>0 猜已到账；② setting_info 业务日守卫 + bills v2 回退。"""

    def _acct(self, uid="4242"):
        class _Pool(object):
            accounts_dir = "/tmp/raccoon-claim-hardening"
            config = dict(rc.DEFAULTS)

            def save_state(self):
                pass

        return rc.RaccoonAccount(
            {"uid": uid, "access_token": "tok", "expires_at": 0}, _Pool())

    def _bj_ms(self, shift_days=0):
        import datetime
        tz = datetime.timezone(datetime.timedelta(hours=8))
        day = datetime.datetime.now(tz).replace(hour=0, minute=0, second=0, microsecond=0)
        day += datetime.timedelta(days=shift_days)
        return int(day.timestamp() * 1000)

    def test_bills_error_with_daily_points_does_not_mark_checked_in(self):
        from unittest import mock
        acct = self._acct()
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            return {"claim_token": "", "points": 0}

        with mock.patch.multiple(
                rc,
                fetch_balance=lambda *a, **k: {"remain": 4693.0, "daily": 429.0, "monthly": 0.0},
                fetch_income_bills=lambda *a, **k: (_ for _ in ()).throw(rc.RaccoonError("bills 403")),
                _json_http=fake_json,
                get_user_info=lambda *a, **k: (_ for _ in ()).throw(rc.RaccoonError("skip")),
                save_auth=lambda d, a: a,
                DAILY_GRANT_SETTLE_SECONDS=0.0):
            res = rc._checkin_account(acct)
        self.assertNotEqual(res["status"], "already")
        self.assertFalse(res["ok"])
        self.assertNotEqual(acct.auth.get("checked_in"), rc._beijing_today())
        self.assertFalse(acct.checked_in_today())

    def test_setting_info_claimed_today_marks_already_without_prepare(self):
        from unittest import mock
        acct = self._acct()
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            if url.endswith("/api/web/office/v3/setting_info"):
                return {"available_points": 5000, "daily_point_claim": {
                    "enabled": True, "status": "claimed", "points": 300,
                    "business_date_timestamp": self._bj_ms(0)}}
            raise AssertionError("claimed 已确认，不应再调 prepare: " + url)

        with mock.patch.multiple(
                rc,
                fetch_balance=lambda *a, **k: {"remain": 5000.0, "daily": 300.0, "monthly": 0.0},
                fetch_income_bills=lambda *a, **k: [],
                _json_http=fake_json,
                save_auth=lambda d, a: a,
                DAILY_GRANT_SETTLE_SECONDS=0.0):
            res = rc._checkin_account(acct)
        self.assertEqual(res["status"], "already")
        self.assertTrue(res["ok"])
        self.assertEqual(acct.auth.get("checked_in"), rc._beijing_today())
        self.assertTrue(acct.checked_in_today())
        self.assertEqual(len(calls), 1)
        self.assertIn("setting_info", calls[0])

    def test_setting_info_claimed_yesterday_is_pending(self):
        from unittest import mock
        acct = self._acct()
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            if url.endswith("/api/web/office/v3/setting_info"):
                return {"available_points": 5000, "daily_point_claim": {
                    "enabled": True, "status": "claimed", "points": 300,
                    "business_date_timestamp": self._bj_ms(-1)}}
            raise AssertionError("业务日未切换不应继续 prepare")

        with mock.patch.multiple(
                rc,
                fetch_balance=lambda *a, **k: {"remain": 5000.0, "daily": 300.0, "monthly": 0.0},
                fetch_income_bills=lambda *a, **k: [],
                _json_http=fake_json,
                save_auth=lambda d, a: a,
                DAILY_GRANT_SETTLE_SECONDS=0.0):
            res = rc._checkin_account(acct)
        self.assertEqual(res["status"], "pending")
        self.assertFalse(res["ok"])
        self.assertIn("业务日", res["message"])
        self.assertNotEqual(acct.auth.get("checked_in"), rc._beijing_today())
        self.assertEqual(len(calls), 1)

    def test_setting_info_claimable_today_reports_manual_without_prepare(self):
        from unittest import mock
        acct = self._acct()
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            if url.endswith("/api/web/office/v3/setting_info"):
                return {"available_points": 5000, "daily_point_claim": {
                    "enabled": True, "status": "claimable", "points": 300,
                    "business_date_timestamp": self._bj_ms(0)}}
            raise AssertionError("claimable 已确认，不需要 prepare: " + url)

        with mock.patch.multiple(
                rc,
                fetch_balance=lambda *a, **k: {"remain": 5000.0, "daily": 300.0, "monthly": 0.0},
                fetch_income_bills=lambda *a, **k: [],
                _json_http=fake_json,
                save_auth=lambda d, a: a,
                DAILY_GRANT_SETTLE_SECONDS=0.0):
            res = rc._checkin_account(acct)
        self.assertEqual(res["status"], "manual")
        self.assertEqual(res["pending_points"], 300.0)
        self.assertNotEqual(acct.auth.get("checked_in"), rc._beijing_today())
        self.assertEqual(len(calls), 1)

    def test_prepare_non_today_business_date_is_pending(self):
        from unittest import mock
        acct = self._acct()

        def fake_json(method, url, **kw):
            if url.endswith("/api/web/office/v3/setting_info"):
                raise rc.RaccoonError("setting_info 404")
            return {"claim_token": "abc", "points": 300, "business_date": "2020-01-01"}

        with mock.patch.multiple(
                rc,
                fetch_balance=lambda *a, **k: {"remain": 5000.0, "daily": 300.0, "monthly": 0.0},
                fetch_income_bills=lambda *a, **k: [],
                _json_http=fake_json,
                get_user_info=lambda *a, **k: (_ for _ in ()).throw(rc.RaccoonError("skip")),
                save_auth=lambda d, a: a,
                DAILY_GRANT_SETTLE_SECONDS=0.0):
            res = rc._checkin_account(acct)
        self.assertEqual(res["status"], "pending")
        self.assertFalse(res["ok"])
        self.assertNotIn("pending_points", res)
        self.assertNotEqual(acct.auth.get("checked_in"), rc._beijing_today())

    def test_probe_daily_claim_flags_non_today(self):
        from unittest import mock
        acct = self._acct()
        with mock.patch.object(rc, "_json_http",
                               lambda *a, **k: {"claim_token": "abc", "points": 300,
                                                "business_date": "2020-01-01"}):
            out = rc.probe_daily_claim(acct)
        self.assertFalse(out["claimable"])
        self.assertTrue(out.get("not_yet"))
        self.assertEqual(out["business_date"], "2020-01-01")

    def test_probe_daily_claim_accepts_today_business_date(self):
        from unittest import mock
        acct = self._acct()
        with mock.patch.object(rc, "_json_http",
                               lambda *a, **k: {"claim_token": "abc", "points": 300,
                                                "business_date": rc._beijing_today()}):
            out = rc.probe_daily_claim(acct)
        self.assertTrue(out["claimable"])
        self.assertNotIn("not_yet", out)

    def test_fetch_income_bills_falls_back_to_v2_with_cursor(self):
        from unittest import mock
        acct = self._acct()
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            if "/points/v1/bills" in url:
                raise rc.RaccoonAuthError("403 forbidden", status=403)
            if "cursor=c1" in url:
                return {"items": [{"id": 2}], "paging": {"next_cursor": ""}}
            return {"items": [{"id": 1}], "next_cursor": "c1"}

        with mock.patch.object(rc, "_json_http", fake_json):
            items = rc.fetch_income_bills(acct)
        self.assertEqual([x["id"] for x in items], [1, 2])
        self.assertEqual(len(calls), 3)
        self.assertIn("/points/v1/bills", calls[0])
        self.assertIn("/points/v2/bills", calls[1])
        self.assertIn("type=income", calls[1])
        self.assertIn("paging.limit=100", calls[1])
        self.assertIn("cursor=c1", calls[2])

    def test_fetch_income_bills_v1_success_does_not_touch_v2(self):
        from unittest import mock
        acct = self._acct()
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            return {"items": [{"id": 9}]}

        with mock.patch.object(rc, "_json_http", fake_json):
            items = rc.fetch_income_bills(acct)
        self.assertEqual(items, [{"id": 9}])
        self.assertEqual(len(calls), 1)
        self.assertIn("/points/v1/bills", calls[0])

    def test_claim_business_day_parses_ms_seconds_and_fallback(self):
        self.assertEqual(rc._claim_business_day(
            {"business_date_timestamp": self._bj_ms(0)}), rc._beijing_today())
        self.assertEqual(rc._claim_business_day(
            {"business_date_timestamp": self._bj_ms(0) // 1000}), rc._beijing_today())
        self.assertEqual(rc._claim_business_day({"business_date": "2026-12-23T00:00:00+08:00"}),
                         "2026-12-23")
        self.assertEqual(rc._claim_business_day({}), "")
        self.assertEqual(rc._claim_business_day({"business_date_timestamp": "bad"}), "")


class ClassifyOrderAndEdgeTest(unittest.TestCase):
    def test_quota_before_5xx_and_limiter_before_5xx(self):
        self.assertEqual(rc._classify_error(
            502, '{"code":1000007,"message":"积分余额不足"}'), "plan_limit")
        self.assertEqual(rc._classify_error(504, '{"code":14018}'), "plan_limit")
        self.assertEqual(rc._classify_error(500, "积分余额不足"), "plan_limit")
        self.assertEqual(rc._classify_error(502, '{"code":200113}'), "soft_rate")
        self.assertEqual(rc._classify_error(503, "request exceed max time"), "soft_rate")
        # 429 带余额不足仍是 plan_limit，401+200113 保持 session_dead
        self.assertEqual(rc._classify_error(429, '{"code":1000007}'), "plan_limit")
        self.assertEqual(rc._classify_error(401, '{"code":200113}'), "session_dead")

    def test_edge_denied_raises_busy_not_auth(self):
        with self.assertRaises(rc.RaccoonBusy) as ctx:
            rc._raise_classified("edge_denied", 403, "", code=None)
        self.assertEqual(ctx.exception.status, 429)
        self.assertEqual(ctx.exception.code, "UPSTREAM_EDGE_DENIED")
        self.assertNotIsInstance(ctx.exception, rc.RaccoonAuthError)


class ModelForAccountTest(unittest.TestCase):
    def test_bare_and_paid_suffix_alias(self):
        models = [{"id": "sn-x-p"}, {"id": "sn-y"}]
        self.assertEqual(rc.model_for_account("sn-x", models), "sn-x-p")
        self.assertEqual(rc.model_for_account("sn-x-p", models), "sn-x-p")
        self.assertEqual(rc.model_for_account("sn-y-p", models), "sn-y")
        self.assertEqual(rc.model_for_account("sn-y", models), "sn-y")
        self.assertIsNone(rc.model_for_account("sn-z", models))
        self.assertEqual(rc.model_for_account("anything", []), "anything")
        self.assertEqual(rc.model_for_account("", models), "")
        self.assertEqual(rc.model_for_account(rc.DEFAULT_MODEL, models), rc.DEFAULT_MODEL)
        self.assertEqual(rc.model_for_account(rc.IMAGE_MODEL_ID, models), rc.IMAGE_MODEL_ID)
        self.assertEqual(rc.model_for_account("gpt-image-1", models), "gpt-image-1")
        self.assertEqual(rc.model_for_account("raccoon-chat-ml-5-5", models),
                         "raccoon-chat-ml-5-5")

    def test_pick_requires_catalog_match_and_no_blind_fallback(self):
        tmp = H.new_data_dir("raccoon-modelpick-")
        H.seed_account(tmp.name)
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        acct = pool.accounts[0]
        acct.models = [{"id": "sn-x-p"}]
        acct.models_fetched_at = time.time()
        self.assertTrue(acct.has_model("sn-x"))
        self.assertTrue(acct.has_model("sn-x-p"))
        self.assertFalse(acct.has_model("sn-y"))
        self.assertIs(pool.pick("sn-x"), acct)
        self.assertIs(pool.pick("sn-x-p"), acct)
        self.assertIsNone(pool.pick("sn-y"))
        self.assertIs(pool.pick(rc.DEFAULT_MODEL), acct)
        self.assertIs(pool.pick(rc.IMAGE_MODEL_ID), acct)

    def test_resolve_model_accepts_suffix_twin(self):
        tmp = H.new_data_dir("raccoon-resolvetwin-")
        cfg = rc.load_config(tmp.name)
        cfg["strict_models"] = True
        saved = rc.catalog_id_set
        rc.catalog_id_set = lambda _cfg: frozenset({"sn-glm-5-3-p"})
        try:
            self.assertEqual(gw.resolve_model("sn-glm-5-3", cfg), ("sn-glm-5-3", ""))
            self.assertEqual(gw.resolve_model("sn-glm-5-3-p", cfg), ("sn-glm-5-3-p", ""))
        finally:
            rc.catalog_id_set = saved

    def test_model_entries_mixed_pool_dedupes_suffix(self):
        from unittest import mock
        tmp = H.new_data_dir("raccoon-mixedmodels-")
        H.seed_account(tmp.name, uid="1")
        H.seed_account(tmp.name, uid="2")
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        by_uid = {a.uid: a for a in pool.accounts}
        by_uid["1"].models = [{"id": "sn-x-p", "name": "X Paid"}, {"id": "sn-y-p", "name": "Y"}]
        by_uid["1"].models_fetched_at = time.time()
        by_uid["2"].models = [{"id": "sn-x", "name": "X Free"}, {"id": "sn-z", "name": "Z"}]
        by_uid["2"].models_fetched_at = time.time()
        with mock.patch.object(rc, "_ensure_token", lambda *a, **k: None):
            entries = rc.model_entries(pool.config)
        ids = [e["id"] for e in entries]
        self.assertIn("sn-x", ids)
        self.assertEqual(ids.count("sn-x"), 1)
        self.assertIn("sn-y", ids)
        self.assertIn("sn-z", ids)
        self.assertNotIn("sn-x-p", ids)
        self.assertNotIn("sn-y-p", ids)

    def test_model_entries_single_paid_kind_keeps_suffix(self):
        from unittest import mock
        tmp = H.new_data_dir("raccoon-paidonly-")
        H.seed_account(tmp.name, uid="1")
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        acct = pool.accounts[0]
        acct.models = [{"id": "sn-y-p", "name": "Y"}]
        acct.models_fetched_at = time.time()
        with mock.patch.object(rc, "_ensure_token", lambda *a, **k: None):
            entries = rc.model_entries(pool.config)
        self.assertIn("sn-y-p", [e["id"] for e in entries])

    def test_open_chat_rewrites_model_to_account_spelling(self):
        from unittest import mock
        tmp = H.new_data_dir("raccoon-modelroute-")
        H.seed_account(tmp.name)
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        acct = pool.accounts[0]
        acct.models = [{"id": "sn-x-p"}]
        acct.models_fetched_at = time.time()
        cfg = pool.config
        captured = {}

        def fake_chat_once(acct_, body, cfg_, requested_model, turn_title="", deadline=None):
            captured["body_model"] = body.get("model")
            captured["requested"] = requested_model
            return object()

        with mock.patch.object(rc, "_ensure_token", lambda *a, **k: None), \
                mock.patch.object(rc, "_client_chat_once", fake_chat_once):
            stream, got_acct, requested = rc.open_chat(
                cfg, {"model": "sn-x", "stream": True,
                      "messages": [{"role": "user", "content": "hi"}]})
        self.assertIs(got_acct, acct)
        self.assertEqual(requested, "sn-x")
        self.assertEqual(captured["body_model"], "sn-x-p")
        self.assertEqual(captured["requested"], "sn-x")

    def test_open_chat_unknown_for_catalog_raises_bad_request(self):
        from unittest import mock
        tmp = H.new_data_dir("raccoon-modelroute2-")
        H.seed_account(tmp.name)
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        acct = pool.accounts[0]
        acct.models = [{"id": "sn-a"}]
        acct.models_fetched_at = time.time()
        with mock.patch.object(rc, "_ensure_token", lambda *a, **k: None):
            with self.assertRaises(rc.RaccoonBadRequest) as ctx:
                rc.open_chat(pool.config, {
                    "model": "sn-b", "stream": True,
                    "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(ctx.exception.code, "model_not_found")


class ProxyTemplateTest(unittest.TestCase):
    def test_normalize_preserves_placeholders_and_quotes_password(self):
        url = raccoon_settings.normalize_proxy_url(
            "http://user-{uid}-{session}:p@ss@gate.example.com:8000")
        self.assertIn("{uid}", url)
        self.assertIn("{session}", url)
        self.assertIn("p%40ss", url)

    def test_resolve_only_userinfo_deterministic(self):
        import hashlib
        token = hashlib.sha256(("wb-sticky:" + "10086").encode("utf-8")).hexdigest()[:12]
        url = "http://u-{uid}-s-{session}:pw@host.example.com:8080/path?x={uid}"
        out = raccoon_settings.resolve_proxy_url(url, uid="10086")
        self.assertEqual(out, "http://u-%s-s-%s:pw@host.example.com:8080/path?x={uid}"
                         % (token, token))
        legacy = "http://u-%7Buid%7D:pw@host.example.com:8080"
        self.assertEqual(raccoon_settings.resolve_proxy_url(legacy, uid="10086"),
                         "http://u-%s:pw@host.example.com:8080" % token)
        static = "http://user:pw@host.example.com:8080"
        self.assertEqual(raccoon_settings.resolve_proxy_url(static, uid="10086"), static)
        self.assertEqual(raccoon_settings.resolve_proxy_url("host:8080", uid="1"), "host:8080")

    def test_apply_proxy_slots_resolves_per_account(self):
        tmp = H.new_data_dir("raccoon-proxytpl-")
        H.seed_account(tmp.name, uid="111", proxySlot="slot-1")
        H.seed_account(tmp.name, uid="222", proxySlot="slot-1")
        raccoon_settings.set_proxy_slots(tmp.name, [{
            "id": "slot-1", "url": "http://u-{uid}:p@proxy.example.com:8000",
            "enabled": True}])
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        proxies = {a.uid: a.proxy for a in pool.accounts}
        for uid in ("111", "222"):
            token = raccoon_settings.sticky_session_token(uid)
            self.assertEqual(proxies[uid], "http://u-%s:p@proxy.example.com:8000" % token)
            self.assertNotIn(uid, proxies[uid])


class PhoneAndConfigHardeningTest(unittest.TestCase):
    def test_new_config_defaults_roundtrip(self):
        tmp = H.new_data_dir("raccoon-newcfg-")
        cfg = rc.load_config(tmp.name)
        self.assertEqual(cfg["model_denied_cooldown_seconds"], 1800.0)
        self.assertEqual(cfg["edge_cooldown_seconds"], 60.0)
        saved = rc.save_config(tmp.name, {
            "model_denied_cooldown_seconds": 300,
            "edge_cooldown_seconds": 90,
        })
        self.assertEqual(saved["model_denied_cooldown_seconds"], 300.0)
        self.assertEqual(saved["edge_cooldown_seconds"], 90.0)

    def test_mask_phone(self):
        self.assertEqual(rc._mask_phone("13812348000"), "138****8000")
        self.assertEqual(rc._mask_phone("138****8000"), "138****8000")
        self.assertEqual(rc._mask_phone(""), "")
        self.assertEqual(rc._mask_phone("12345"), "****")

    def test_get_user_info_extracts_masked_phone_into_view(self):
        from unittest import mock
        tmp = H.new_data_dir("raccoon-phone-")
        H.seed_account(tmp.name)
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        acct = pool.accounts[0]
        with mock.patch.object(rc, "_json_http", lambda *a, **k: {
                "id": "10086", "name": "小浣熊", "phone": "13812348000"}):
            uid, nick, _org, profile = rc.get_user_info(acct, pool.config)
        self.assertEqual(uid, "10086")
        self.assertEqual(profile["phone"], "138****8000")
        self.assertEqual(acct.auth["phone"], "138****8000")
        self.assertEqual(acct.view()["phone"], "138****8000")

    def test_confirm_iam_deduplicates_same_token(self):
        from unittest import mock
        import raccoon_auth as ra_mod
        calls = []

        def fake_json(method, url, **kw):
            calls.append(url)
            return {"code": 0}

        ra_mod._IAM_CONFIRM_DONE.clear()
        try:
            with mock.patch.object(rc, "_json_http", fake_json):
                self.assertTrue(ra_mod.confirm_iam("tok-dedup-1"))
                self.assertTrue(ra_mod.confirm_iam("tok-dedup-1"))
            self.assertEqual(len(calls), 1)
        finally:
            ra_mod._IAM_CONFIRM_DONE.clear()

    def test_note_model_denied_soft_cool_until_only(self):
        tmp = H.new_data_dir("raccoon-modeldenied-")
        H.seed_account(tmp.name)
        pool = rc.pool_for(tmp.name, trigger_auto=False)
        acct = pool.accounts[0]
        delay = pool.note_model_denied(acct, "200114 当前请求无权访问模型服务")
        self.assertEqual(delay, 1800.0)
        self.assertAlmostEqual(acct.cool_until - time.time(), 1800.0, delta=5)
        self.assertEqual(acct.restricted_until, 0.0)
        self.assertFalse(acct.view()["restricted"])
        self.assertTrue(acct.view()["cooling"])


class CyclicRefToolSchemaTest(unittest.TestCase):
    """官方 magpie raccoon 0.1.47：循环 $ref 工具 schema 截断（plugins#3066）。"""

    _PART_REF = "#/$defs/GmailMessagePartRequest"

    def _draft_schema(self):
        part = self._PART_REF
        return {
            "type": "object",
            "required": ["draft_id"],
            "properties": {
                "draft_id": {"type": "string"},
                "payload": {"anyOf": [
                    {"$ref": part, "description": "MIME 分部"},
                    {"type": "null"},
                ]},
            },
            "$defs": {
                "GmailMessagePartRequest": {
                    "type": "object",
                    "required": ["mime_type"],
                    "properties": {
                        "mime_type": {"type": "string"},
                        "parts": {"anyOf": [
                            {"type": "array", "items": {"$ref": part}},
                            {"type": "null"},
                        ]},
                    },
                },
            },
        }

    def _body(self, schema, name="update_draft"):
        return {"model": "m", "tools": [
            {"type": "function", "function": {"name": name, "parameters": schema}}]}

    def test_self_cycle_cut_at_four_levels_and_other_tools_untouched(self):
        draft = self._draft_schema()
        plain = {"type": "function", "function": {
            "name": "read_file",
            "parameters": {
                "type": "object",
                "properties": {"path": {"$ref": "#/$defs/Path"}},
                "$defs": {"Path": {"type": "string"}},
            },
        }}
        body = {"model": "m", "tools": [copy.deepcopy(plain),
                                        {"type": "function", "function": {
                                            "name": "update_draft",
                                            "parameters": copy.deepcopy(draft)}}]}
        out = rmn.uncycle_cyclic_tools(body)
        self.assertIsNotNone(out)
        self.assertEqual(out["tools"][0], plain)
        cut = out["tools"][1]["function"]["parameters"]
        self.assertNotIn("$defs", cut)
        self.assertNotIn("$ref", json.dumps(cut))
        self.assertEqual(cut["required"], ["draft_id"])
        self.assertEqual(cut["properties"]["draft_id"], {"type": "string"})
        at = cut["properties"]["payload"]["anyOf"][0]
        self.assertEqual(at.get("description"), "MIME 分部")
        for _ in range(4):
            self.assertEqual(at["properties"]["mime_type"], {"type": "string"})
            at = at["properties"]["parts"]["anyOf"][0]["items"]
        self.assertEqual(at, {"type": "object"})
        self.assertIsNone(rmn.uncycle_cyclic_tools(out), "截断后再无环可截")

    def test_mutual_cycle_with_escaped_and_encoded_pointers(self):
        schema = {
            "type": "object",
            "properties": {"start": {"$ref": "#/$defs/a~1b"}},
            "$defs": {
                "a/b": {"type": "object", "properties": {
                    "next": {"$ref": "#/$defs/b%20name"}}},
                "b name": {"type": "object", "properties": {
                    "back": {"$ref": "#/$defs/a~1b"},
                    "leaf": {"$ref": "#/definitions/z~0"}}},
            },
            "definitions": {"z~": {"type": "string"}},
        }
        self.assertTrue(rmn._cyclic_refs(schema))
        out = rmn.uncycle_cyclic_tools(self._body(schema, "t"))
        self.assertIsNotNone(out)
        params = out["tools"][0]["function"]["parameters"]
        self.assertNotIn("$ref", json.dumps(params))
        self.assertNotIn("$defs", params)
        self.assertNotIn("definitions", params)

    def test_non_cyclic_tools_return_none_and_keep_ref(self):
        schema = {
            "type": "object",
            "properties": {"path": {"$ref": "#/$defs/Path"}},
            "$defs": {"Path": {"type": "string"}},
        }
        body = self._body(copy.deepcopy(schema), "read_file")
        self.assertIsNone(rmn.uncycle_cyclic_tools(body))
        self.assertEqual(body["tools"][0]["function"]["parameters"], schema)
        self.assertIsNone(rmn.uncycle_cyclic_tools({"model": "m"}))
        self.assertIsNone(rmn.uncycle_cyclic_tools(
            {"tools": ["bad", {"function": "x"}, {"function": {"name": "n"}}]}))
        self.assertEqual(rmn._cyclic_refs("not a schema"), set())

    def test_property_named_ref_with_schema_object_is_not_cyclic(self):
        schema = {
            "type": "object",
            "properties": {
                "$ref": {"type": "string"},
                "nested": {"type": "object", "properties": {
                    "$ref": {"type": "object", "properties": {
                        "x": {"type": "string"}}}}},
            },
        }
        self.assertEqual(rmn._cyclic_refs(schema), set())
        self.assertIsNone(rmn.uncycle_cyclic_tools(self._body(schema, "t")))

    def test_root_pointer_cycle_is_cut(self):
        schema = {
            "type": "object",
            "properties": {
                "self": {"$ref": "#"},
                "name": {"type": "string"},
            },
        }
        out = rmn.uncycle_cyclic_tools(self._body(schema, "t"))
        self.assertIsNotNone(out)
        params = out["tools"][0]["function"]["parameters"]
        self.assertNotIn("$ref", json.dumps(params))
        at = params["properties"]["self"]
        for _ in range(4):
            self.assertEqual(at["properties"]["name"], {"type": "string"})
            at = at["properties"]["self"]
        self.assertEqual(at, {"type": "object"})

    def test_external_ref_is_not_cyclic(self):
        schema = {
            "type": "object",
            "properties": {
                "x": {"$ref": "https://example.com/x.json"},
                "y": {"$ref": "#/$defs/Plain"},
            },
            "$defs": {"Plain": {"type": "integer"}},
        }
        self.assertEqual(rmn._cyclic_refs(schema), set())
        self.assertIsNone(rmn.uncycle_cyclic_tools(self._body(schema, "t")))
        # 无 #/ 前缀的碎片引用也不解引
        self.assertIsNone(rmn._ref_target(schema, "#not-a-pointer"))

    def test_node_budget_falls_back_to_shallower_expansion(self):
        part_ref = "#/$defs/N"
        node = {"type": "object", "properties": {
            ("c%d" % i): {"$ref": part_ref} for i in range(4)}}
        schema = {
            "type": "object",
            "properties": {"root": {"$ref": part_ref}},
            "$defs": {"N": node},
        }
        old = rmn._DEEP_NODES
        rmn._DEEP_NODES = 40
        try:
            out = rmn.uncycle_cyclic_tools(self._body(schema, "t"))
        finally:
            rmn._DEEP_NODES = old
        self.assertIsNotNone(out)
        params = out["tools"][0]["function"]["parameters"]
        self.assertNotIn("$ref", json.dumps(params))
        depth = 0
        at = params.get("properties", {}).get("root", {})
        while isinstance(at, dict) and isinstance(at.get("properties"), dict) \
                and "c0" in at["properties"] and depth < 10:
            depth += 1
            at = at["properties"]["c0"]
        self.assertLess(depth, 4, "超过 DEEP_NODES 应回退到更浅层截断")

    def test_cyclic_error_pattern_and_bounded_model_cache(self):
        self.assertTrue(rmn.is_cyclic_ref_error(
            "tools[60].***.parameters contains cyclic $ref"))
        self.assertTrue(rmn.is_cyclic_ref_error("CYCLIC $REF at tools[1]"))
        self.assertFalse(rmn.is_cyclic_ref_error("invalid $ref in tools[0]"))
        self.assertFalse(rmn.is_cyclic_ref_error(""))
        rmn._clear_cyclic_ref_models()
        try:
            for i in range(rmn._CYCLELESS_MAX + 2):
                rmn.remember_cyclic_ref_model("m%d" % i)
            self.assertFalse(rmn.cyclic_ref_model_known("m0"))
            self.assertFalse(rmn.cyclic_ref_model_known("m1"))
            self.assertTrue(rmn.cyclic_ref_model_known("m2"))
            rmn.remember_cyclic_ref_model("m2")  # 刷新 LRU
            rmn.remember_cyclic_ref_model("m-new")
            self.assertTrue(rmn.cyclic_ref_model_known("m2"))
            self.assertFalse(rmn.cyclic_ref_model_known("m3"))
            self.assertFalse(rmn.cyclic_ref_model_known(""))
            rmn.remember_cyclic_ref_model("")
            self.assertFalse(rmn.cyclic_ref_model_known(""))
        finally:
            rmn._clear_cyclic_ref_models()

    def test_rewrite_does_not_mutate_input_and_is_idempotent(self):
        body = self._body(self._draft_schema())
        snapshot = copy.deepcopy(body)
        out = rmn.uncycle_cyclic_tools(body)
        self.assertIsNotNone(out)
        self.assertEqual(body, snapshot)
        self.assertIsNone(rmn.uncycle_cyclic_tools(out))
