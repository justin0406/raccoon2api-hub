# -*- coding: utf-8 -*-
"""网关端到端测试：假上游 + 进程内网关，覆盖 OpenAI / Anthropic / 生图 / 管理面。"""

import http.client
import json
import os
import socket
import sys
import threading
import time
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

gw, rc, raccoon_settings = H.modules()

CHAT = {"model": "raccoon-8c4485",
        "messages": [{"role": "user", "content": "你好"}]}


class GatewayBase(unittest.TestCase):
    seed = True
    desktop_only = False

    def setUp(self):
        os.environ["RACCOON_QUIET"] = "1"
        self.tmp = H.new_data_dir("raccoon-gw-")
        self.data_dir = self.tmp.name
        if self.desktop_only:
            H.seed_account(self.data_dir, exp_offset=-10, source="desktop")
        elif self.seed:
            H.seed_account(self.data_dir)
        # 网关测试只断言显式请求；关闭后台自动签到，避免其请求覆盖假上游的 last_body。
        H.enable(self.data_dir, credits_auto_claim=False)
        self.srv, self.state, self.upstream, self.restore = H.start_upstream()
        self.httpd, self.base = H.start_gateway()
        self._saved = (gw.API_KEY, gw.ADMIN_PASSWORD)
        gw.API_KEY, gw.ADMIN_PASSWORD = "", ""
        for name in ("invalidate_models", "invalidate_overview"):
            fn = getattr(rc, name, None)
            if fn is not None:
                fn()
        # R-02：resolve_model 只读已缓存的目录 id 集合（不 ensure_models/不续期）。
        # 这里按真实部署里一次 /v1/models 之后的状态，把目录预置进账号内存缓存。
        pool = rc.pool_for(self.data_dir, trigger_auto=False)
        if pool.accounts:
            pool.accounts[0].models = rc._parse_catalog(
                {"categories": self.state.catalog_categories})
            pool.accounts[0].models_fetched_at = time.time()
            pool.version += 1

    def tearDown(self):
        gw.API_KEY, gw.ADMIN_PASSWORD = self._saved
        H.stop_gateway(self.httpd)
        H.stop_upstream(self.srv, self.restore)

    # ---- 小工具 ----
    def chat(self, stream=False, **over):
        payload = dict(CHAT)
        payload["stream"] = stream
        payload.update(over)
        return H.call_json(self.base, "POST", "/v1/chat/completions", body=payload)

    def pool(self):
        return rc.pool_for(self.data_dir, trigger_auto=False)

    def chat_requests(self):
        return [r for r in self.state.requests
                if r[0] == "POST" and (
                    r[1].startswith("/api/web/llm/v2/chat/completions")
                    or r[1].startswith("/api/web/llm/v1/chat/completions"))]


class BasicTest(GatewayBase):
    def test_nonstream_chat_routes_to_v1(self):
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_chat_path,
                         "/api/web/llm/v1/chat/completions")
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)

    def test_stream_chat_stays_on_v2(self):
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_chat_path,
                         "/api/web/llm/v2/chat/completions")
        self.assertEqual(H.stream_text(H.sse_frames(raw)), self.state.chat_text)

    def test_thinking_level_reaches_upstream(self):
        status, _h, _data = self.chat(stream=False, raccoon_thinking_level="level_3")
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body.get("raccoon_thinking_level"), "level_3")
        status, _h, _raw = H.call(self.base, "POST", "/v1/chat/completions",
                                  body=dict(CHAT, stream=True,
                                            raccoon_thinking_level="level_5"))
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body.get("raccoon_thinking_level"), "level_5")

    def test_standard_thinking_effort_reaches_routes_and_survives_retry(self):
        status, _h, _data = self.chat(stream=False, reasoning_effort="low", max_tokens=16)
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body["raccoon_thinking_level"], "level_1")
        self.assertEqual(self.state.last_chat_path, "/api/web/llm/v1/chat/completions")
        self.assertEqual(self.state.last_body["max_tokens"], 2048)
        self.state.empty_length_once = True
        status, _h, _raw = H.call(self.base, "POST", "/v1/chat/completions",
                                  body=dict(CHAT, stream=True, reasoning_effort="high", max_tokens=16))
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body["raccoon_thinking_level"], "level_5")
        self.assertEqual(self.state.last_chat_path, "/api/web/llm/v2/chat/completions")
        self.assertEqual(self.state.last_body["max_tokens"], rc.ESCALATED_MAX_TOKENS)
        self.assertNotIn("reasoning_effort", self.state.last_body)

    def test_disabled_thinking_maps_to_off_on_v1(self):
        status, _h, data = self.chat(stream=False, thinking={"type": "disabled"})
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertEqual(self.state.last_body["raccoon_thinking_level"], "off")
        self.assertNotIn("extra_body", self.state.last_body)

    def test_model_thinking_capability_list_and_chat(self):
        model = self.state.catalog_categories[0]["models"][0]
        model["params"] = {"raccoon_thinking": {
            "supported": True, "can_disable": True, "default_level": "level_1",
            "display_levels": [{"value": "level_1"}, {"value": "level_3"}, {"value": "level_5"}],
        }}
        rc.invalidate_models()
        status, _h, models = H.call_json(self.base, "GET", "/v1/models")
        self.assertEqual(status, 200)
        entry = next(x for x in models["data"] if x["id"] == "raccoon-8c4485")
        self.assertEqual(entry["reasoning_efforts"], ["low", "medium", "max"])
        self.assertTrue(entry["reasoning_can_disable"])
        self.assertEqual(entry["reasoning_default_effort"], "low")
        self.assertEqual(entry["reasoning"]["supportedEfforts"], entry["reasoning_efforts"])
        for other in ("sn-kimi-k3", rc.IMAGE_MODEL_ID):
            missing = next(x for x in models["data"] if x["id"] == other)
            self.assertNotIn("reasoning_efforts", missing)
            self.assertNotIn("reasoning", missing)
            self.assertNotIn("reasoning_can_disable", missing)
            self.assertNotIn("reasoning_default_effort", missing)
        status, _h, _raw = H.call(self.base, "POST", "/v1/chat/completions",
                                  body=dict(CHAT, stream=True, reasoning_effort="medium"))
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body["raccoon_thinking_level"], "level_3")

    def test_health(self):
        status, _h, data = H.call_json(self.base, "GET", "/health")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["data_dir"], self.data_dir)

    def test_panel_served(self):
        status, _h, raw = H.call(self.base, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"raccoon2api-hub", raw)

    def test_cors_preflight(self):
        status, hdrs, _raw = H.call(self.base, "OPTIONS", "/v1/chat/completions")
        self.assertEqual(status, 204)
        allow = hdrs.get("Access-Control-Allow-Headers", "")
        self.assertIn("anthropic-version", allow)
        self.assertIn("X-Conversation-Id", allow)

    def test_models_list(self):
        status, _h, data = H.call_json(self.base, "GET", "/v1/models")
        self.assertEqual(status, 200)
        ids = [m["id"] for m in data["data"]]
        self.assertIn("raccoon-8c4485", ids)
        self.assertIn(rc.IMAGE_MODEL_ID, ids)

    def test_invalid_json_body(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/chat/completions",
                                       raw=b"{not json")
        self.assertEqual(status, 400)
        self.assertIn("error", data)


class ChatTest(GatewayBase):
    def test_nonstream(self):
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertEqual(data["usage"]["prompt_tokens"], 11)
        self.assertEqual(data["usage"]["completion_tokens"], 7)

    def test_stream(self):
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        frames = H.sse_frames(raw)
        self.assertEqual(H.stream_text(frames), self.state.chat_text)
        self.assertEqual(frames[-1], "[DONE]")

    def test_stream_carries_reasoning(self):
        _s, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                             body=dict(CHAT, stream=True))
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        reasoning = ""
        for frame in frames:
            for choice in frame.get("choices") or []:
                reasoning += (choice.get("delta") or {}).get("reasoning_content") or ""
        self.assertEqual(reasoning, self.state.chat_reasoning)

    def test_unknown_model_rejected(self):
        status, _h, data = self.chat(stream=False, model="gpt-4o-mini")
        self.assertEqual(status, 400)
        self.assertEqual(data["error"]["code"], "model_not_found")
        self.assertEqual(self.chat_requests(), [])

    def test_model_alias(self):
        rc.save_config(self.data_dir, {"model_aliases": {"gpt-4o": "raccoon-8c4485"}})
        status, _h, data = self.chat(stream=False, model="gpt-4o")
        self.assertEqual(status, 200)
        self.assertEqual(data["model"], "raccoon-8c4485")

    def test_session_headers(self):
        self.chat(stream=False)
        headers = {k.lower(): v for k, v in (self.state.last_chat_headers or {}).items()}
        self.assertIn("x-raccoon-session-id", headers)
        self.assertIn("x-raccoon-turn-id", headers)
        sid = headers["x-raccoon-session-id"]
        self.assertEqual(str(uuid.UUID(sid)), sid)
        self.assertRegex(sid, r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertEqual(headers["x-raccoon-turn-id"], "%s-turn-1" % sid)
        self.assertNotIn("x-raccoon-call-kind", headers)
        self.assertEqual(headers.get("x-raccoon-title"), "Box-Agent")

    def test_same_session_reuses_session_id(self):
        self.chat(stream=False)
        first_headers = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        first = first_headers.get("x-raccoon-session-id")
        first_turn = first_headers.get("x-raccoon-turn-id")
        self.assertEqual(first_turn, "%s-turn-1" % first)
        # 同一轮内工具步骤（user 消息数不变）共用 Turn-ID。
        self.chat(stream=False, messages=[
            {"role": "user", "content": "你好"},
            {"role": "assistant", "content": "中间步骤"},
            {"role": "user", "content": "继续"},
        ])
        second_headers = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        second = second_headers.get("x-raccoon-session-id")
        second_turn = second_headers.get("x-raccoon-turn-id")
        self.assertEqual(first, second)
        self.assertEqual(second_turn, "%s-turn-2" % first)

    def test_tool_steps_share_turn_id_in_gateway(self):
        msgs = [{"role": "user", "content": "first question"}]
        self.chat(stream=False, messages=msgs)
        h1 = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        # 同一 user 轮内追加 assistant 步骤（user 数不变）→ Turn-ID 不变。
        self.chat(stream=False, messages=msgs + [{"role": "assistant", "content": "step 1"}])
        h_same = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        self.assertEqual(h1["x-raccoon-turn-id"], h_same["x-raccoon-turn-id"])
        self.chat(stream=False, messages=msgs + [
            {"role": "assistant", "content": "step 1"},
            {"role": "user", "content": "second"},
        ])
        h2 = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        self.assertNotEqual(h1["x-raccoon-turn-id"], h2["x-raccoon-turn-id"])
        self.assertEqual(h2["x-raccoon-turn-id"], "%s-turn-2" % h2["x-raccoon-session-id"])
        self.assertEqual(h1["x-raccoon-title"], "first question")

    def test_title_header_sanitizes_non_ascii_and_caps_length(self):
        self.chat(stream=False, title="My 中文 Title\nLine2\t " + "x" * 40)
        hdrs = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        title = hdrs["x-raccoon-title"]
        self.assertLessEqual(len(title), 32)
        self.assertTrue(all(32 <= ord(ch) <= 126 for ch in title))
        self.assertNotIn("%", title)
        self.assertTrue(title.startswith("My Title Line2"))
        self.chat(stream=False, title="纯中文标题\r\n换行")
        hdrs2 = {k.lower(): v for k, v in self.state.last_chat_headers.items()}
        self.assertEqual(hdrs2.get("x-raccoon-title"), "Box-Agent")

    def test_max_tokens_range_is_clamped_and_retried(self):
        self.state.max_tokens_range_once = True
        status, _h, data = self.chat(stream=False, max_tokens=8192)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertGreaterEqual(len(self.chat_requests()), 2)

    def test_escalation_nonstream(self):
        self.state.empty_length_once = True
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertEqual(int(self.state.last_body["max_tokens"]), rc.ESCALATED_MAX_TOKENS)
        rows = [r for r in gw.read_usage(50) if r.get("kind") == "chat"]
        self.assertTrue(rows[-1].get("escalated"))

    def test_escalation_stream(self):
        self.state.empty_length_once = True
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        frames = H.sse_frames(raw)
        self.assertEqual(H.stream_text(frames), self.state.chat_text)

    def test_escalation_still_empty_returns_502(self):
        self.state.chat_text = ""
        self.state.chat_finish_reason = "length"
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 502)
        self.assertIn("额度", data["error"]["message"])

    def test_loop_guard_nonstream(self):
        self.state.chat_text = "这是一行足够长的重复内容用于触发复读守卫\n" * 12
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 502)
        self.assertIn("复读", data["error"]["message"])

    def test_loop_guard_stream(self):
        self.state.chat_text = "这是一行足够长的重复内容用于触发复读守卫\n" * 12
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        errors = [f for f in frames if isinstance(f.get("error"), dict)]
        self.assertTrue(errors)
        self.assertIn("复读", errors[0]["error"]["message"])

    def test_loop_guard_can_be_disabled(self):
        rc.save_config(self.data_dir, {"loop_guard": False})
        self.state.chat_text = "这是一行足够长的重复内容用于触发复读守卫\n" * 12
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertIn("重复内容", data["choices"][0]["message"]["content"])

    def test_restricted_account_is_parked(self):
        self.state.restricted_once = True
        status, _h, _data = self.chat(stream=False)
        self.assertGreaterEqual(status, 400)
        acct = self.pool().accounts[0]
        self.assertTrue(acct.view()["restricted"])
        self.assertFalse(acct.healthy())
        self.assertAlmostEqual(acct.restricted_until - time.time(), 4 * 3600, delta=5)

    def test_200108_gets_twelve_hour_park(self):
        self.state.chat_http_error = (429, {"code": 200108, "message": "存在异常调用"})
        status, _h, _data = self.chat(stream=False)
        self.assertEqual(status, 429)
        acct = self.pool().accounts[0]
        self.assertTrue(acct.view()["restricted"])
        self.assertAlmostEqual(acct.restricted_until - time.time(), 12 * 3600, delta=5)

    def test_200114_model_service_denied_parks_account(self):
        """403/200114「无权访问模型服务」：30m 软冷却（cool_until），不刷 token、不整号 restricted。"""
        self.state.chat_http_error = (403, {"code": 200114,
                                            "message": "当前请求无权访问模型服务"})
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 429)
        self.assertEqual((data.get("error") or {}).get("code"), "200114")
        acct = self.pool().accounts[0]
        view = acct.view()
        self.assertFalse(view["restricted"])
        self.assertTrue(view["cooling"])
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.restricted_until, 0.0)
        diff = acct.cool_until - time.time()
        self.assertGreaterEqual(diff, 30 * 60 - 5)
        self.assertLessEqual(diff, 30 * 60 + 5)
        self.assertEqual(len(self.chat_requests()), 1)

    def test_200114_stream_first_frame_parks_account(self):
        self.state.sse_first_frame_error = {"code": 200114,
                                            "message": "当前请求无权访问模型服务"}
        status, _h, _raw = self.chat(stream=True)
        self.assertEqual(status, 429)
        acct = self.pool().accounts[0]
        self.assertFalse(acct.view()["restricted"])
        self.assertTrue(acct.view()["cooling"])
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.restricted_until, 0.0)
        self.assertAlmostEqual(acct.cool_until - time.time(), 30 * 60, delta=5)
        self.assertEqual(len(self.chat_requests()), 1)

    def test_usage_recorded(self):
        self.chat(stream=False)
        rows = gw.read_usage(10)
        self.assertTrue(rows)
        last = rows[-1]
        self.assertEqual(last["kind"], "chat")
        self.assertEqual(last["model"], "raccoon-8c4485")
        self.assertEqual(last["account"], "10086")
        self.assertEqual(last["status"], 200)


class AnthropicTest(GatewayBase):
    def body(self, stream=False, **over):
        payload = {"model": "raccoon-8c4485", "max_tokens": 128,
                   "messages": [{"role": "user", "content": "你好"}],
                   "stream": stream}
        payload.update(over)
        return payload

    def test_nonstream(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        self.assertEqual(data["type"], "message")
        self.assertEqual(data["role"], "assistant")
        self.assertEqual(data["stop_reason"], "end_turn")
        texts = [b["text"] for b in data["content"] if b["type"] == "text"]
        self.assertEqual("".join(texts), self.state.chat_text)
        self.assertEqual(data["usage"]["input_tokens"], 11)
        self.assertEqual(data["usage"]["output_tokens"], 7)

    def test_stream(self):
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body(stream=True))
        self.assertEqual(status, 200)
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        types = [f.get("type") for f in frames]
        self.assertEqual(types[0], "message_start")
        self.assertEqual(types[-1], "message_stop")
        self.assertEqual(H.anthropic_text(frames), self.state.chat_text)

    def test_stream_tool_use(self):
        self.state.chat_tool_calls = [{"index": 0, "id": "c1", "type": "function",
                                       "function": {"name": "f", "arguments": "{}"}}]
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body(stream=True))
        self.assertEqual(status, 200)
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        starts = [f for f in frames if f.get("type") == "content_block_start"]
        tool_starts = [f for f in starts
                       if f["content_block"].get("type") == "tool_use"]
        self.assertTrue(tool_starts)
        self.assertEqual(tool_starts[0]["content_block"]["name"], "f")
        delta = [f for f in frames if f.get("type") == "message_delta"][0]
        self.assertEqual(delta["delta"]["stop_reason"], "tool_use")

    def test_nonstream_tool_use_with_stop_finish_reason(self):
        # 上游仍给 finish_reason=stop 但已带 tool_calls（niyou b6318da）：Claude 面应报 tool_use
        self.state.chat_tool_calls = [{"index": 0, "id": "c1", "type": "function",
                                       "function": {"name": "f", "arguments": "{}"}}]
        self.state.chat_tool_finish_reason = "stop"
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        blocks = [b for b in data["content"] if b["type"] == "tool_use"]
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["name"], "f")
        self.assertEqual(data["stop_reason"], "tool_use")

    def test_stream_tool_use_with_stop_finish_reason(self):
        self.state.chat_tool_calls = [{"index": 0, "id": "c1", "type": "function",
                                       "function": {"name": "f", "arguments": "{}"}}]
        self.state.chat_tool_finish_reason = "stop"
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body(stream=True))
        self.assertEqual(status, 200)
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        tool_starts = [f for f in frames if f.get("type") == "content_block_start"
                       and f["content_block"].get("type") == "tool_use"]
        self.assertEqual(len(tool_starts), 1)
        delta = [f for f in frames if f.get("type") == "message_delta"][0]
        self.assertEqual(delta["delta"]["stop_reason"], "tool_use")

    def test_count_tokens(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages/count_tokens",
                                       body=self.body())
        self.assertEqual(status, 200)
        self.assertGreaterEqual(data["input_tokens"], 1)

    def test_system_and_tools_are_translated(self):
        status, _h, _data = H.call_json(self.base, "POST", "/v1/messages", body=self.body(
            system="你是助手",
            tools=[{"name": "get_weather", "description": "天气",
                    "input_schema": {"type": "object", "properties": {}}}],
            tool_choice={"type": "any"}))
        self.assertEqual(status, 200)
        sent = self.state.last_body
        self.assertEqual(sent["messages"][0]["role"], "system")
        self.assertEqual(sent["tools"][0]["function"]["name"], "get_weather")
        self.assertEqual(sent["tool_choice"], "required")

    def test_unknown_model_rejected(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages",
                                       body=self.body(model="claude-3-opus"))
        self.assertEqual(status, 400)
        self.assertEqual(data["error"]["code"], "model_not_found")

    def test_missing_messages(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages",
                                       body={"model": "raccoon-8c4485"})
        self.assertEqual(status, 400)
        self.assertIn("messages", data["error"]["message"])

    def test_nonstream_escalates_when_thinking_eats_budget(self):
        self.state.empty_length_once = True
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body={
            "model": "raccoon-8c4485", "max_tokens": 128, "stream": False,
            "messages": [{"role": "user", "content": "你好"}]})
        self.assertEqual(status, 200)
        self.assertEqual(data["content"][0]["text"], self.state.chat_text)
        self.assertEqual(int(self.state.last_body["max_tokens"]),
                         rc.ESCALATED_MAX_TOKENS)
        self.assertEqual(len(self.chat_requests()), 2,
                         "空正文 + length 应抬额度重试一次")

    def test_nonstream_loop_guard_aborts(self):
        self.state.chat_text = "这是一行足够长的重复内容用于触发复读守卫\n" * 12
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body={
            "model": "raccoon-8c4485", "max_tokens": 128, "stream": False,
            "messages": [{"role": "user", "content": "你好"}]})
        self.assertEqual(status, 502)
        self.assertIn("复读", data["error"]["message"])

    def test_nonstream_escalation_still_empty_returns_502(self):
        self.state.chat_text = ""
        self.state.chat_finish_reason = "length"
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body={
            "model": "raccoon-8c4485", "max_tokens": 128, "stream": False,
            "messages": [{"role": "user", "content": "你好"}]})
        self.assertEqual(status, 502)
        self.assertIn("额度", data["error"]["message"])


class ImageTest(GatewayBase):
    def test_generation(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/generations",
                                       body={"prompt": "一只浣熊"})
        self.assertEqual(status, 200)
        self.assertTrue(data["data"][0]["b64_json"])

    def test_generation_with_alias(self):
        alias = rc.IMAGE_ALIASES[0]
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/generations",
                                       body={"model": alias, "prompt": "x"})
        self.assertEqual(status, 200)
        self.assertTrue(data["data"])

    def test_unknown_image_model(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/generations",
                                       body={"model": "not-a-model", "prompt": "x"})
        self.assertEqual(status, 400)
        self.assertIn("未知生图模型", data["error"]["message"])

    def test_images_disabled(self):
        rc.save_config(self.data_dir, {"images_enabled": False})
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/generations",
                                        body={"prompt": "x"})
        self.assertEqual(status, 400)
        self.assertIn("关闭", data["error"]["message"])

    def test_edit_json(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/edits",
                                       body={"prompt": "改成夜景",
                                             "image": "data:image/png;base64,iVBORw0KGgo="})
        self.assertEqual(status, 200)
        self.assertTrue(data["data"][0]["b64_json"])

    # ---- 预算预检 / 成本学习 -------------------------------------------

    def test_budget_guard_blocks_when_credit_short(self):
        H.seed_account(self.data_dir, credit=100)
        rc.save_config(self.data_dir, {"image_cost_points": 300})
        rc.invalidate_pool()
        before = len([r for r in self.state.requests if "/images/" in r[1]])
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/generations",
                                       body={"prompt": "一只浣熊"})
        self.assertEqual(status, 400)
        self.assertIn("不足以生图", data["error"]["message"])
        self.assertIn("300", data["error"]["message"])
        # 关键：被拦下时不该真的打到上游生图接口
        after = len([r for r in self.state.requests if "/images/" in r[1]])
        self.assertEqual(after, before)

    def test_budget_guard_passes_when_enough(self):
        H.seed_account(self.data_dir, credit=1000)
        rc.save_config(self.data_dir, {"image_cost_points": 300})
        rc.invalidate_pool()
        status, _h, data = H.call_json(self.base, "POST", "/v1/images/generations",
                                       body={"prompt": "一只浣熊"})
        self.assertEqual(status, 200)
        self.assertTrue(data["data"])

    def test_budget_guard_off_by_default(self):
        H.seed_account(self.data_dir, credit=1)
        rc.invalidate_pool()
        status, _h, _data = H.call_json(self.base, "POST", "/v1/images/generations",
                                        body={"prompt": "x"})
        self.assertEqual(status, 200)

    def test_image_cost_learned_from_balance_delta(self):
        H.seed_account(self.data_dir, credit=500)
        rc.invalidate_pool()
        self.state.available_points = 500.0
        self.state.image_spend_points = 120.0
        status, _h, _data = H.call_json(self.base, "POST", "/v1/images/generations",
                                        body={"prompt": "x"})
        self.assertEqual(status, 200)
        self.assertEqual(rc.load_config(self.data_dir)["image_cost_points"], 120.0)

    def test_learned_cost_does_not_override_explicit_setting(self):
        H.seed_account(self.data_dir, credit=500)
        rc.save_config(self.data_dir, {"image_cost_points": 80})
        rc.invalidate_pool()
        self.state.available_points = 500.0
        self.state.image_spend_points = 120.0
        status, _h, _data = H.call_json(self.base, "POST", "/v1/images/generations",
                                        body={"prompt": "x"})
        self.assertEqual(status, 200)
        self.assertEqual(rc.load_config(self.data_dir)["image_cost_points"], 80.0)


class AuthTest(GatewayBase):
    def test_api_key_required(self):
        gw.API_KEY = "sk-test"
        status, _h, _data = H.call_json(self.base, "GET", "/v1/models")
        self.assertEqual(status, 401)
        status, _h, _data = H.call_json(self.base, "GET", "/v1/models",
                                        headers={"Authorization": "Bearer sk-test"})
        self.assertEqual(status, 200)

    def test_api_key_via_x_api_key(self):
        gw.API_KEY = "sk-test"
        status, _h, _data = H.call_json(self.base, "GET", "/v1/models",
                                        headers={"X-API-Key": "sk-test"})
        self.assertEqual(status, 200)

    def test_api_key_wrong(self):
        gw.API_KEY = "sk-test"
        status, _h, _data = H.call_json(self.base, "GET", "/v1/models",
                                        headers={"Authorization": "Bearer nope"})
        self.assertEqual(status, 401)

    def test_admin_requires_password(self):
        gw.ADMIN_PASSWORD = "pw"
        status, _h, _data = H.call_json(self.base, "GET", "/admin/state")
        self.assertEqual(status, 401)
        status, _h, data = H.call_json(self.base, "GET", "/admin/state",
                                       headers={"Authorization": "Bearer pw"})
        self.assertEqual(status, 200)
        self.assertIn("raccoon", data)
        self.assertIn("proxy_slots", data)
        self.assertIn("model_reasoning_efforts", data)
        self.assertFalse(data["api_key_set"])

    def test_admin_login_cookie(self):
        gw.ADMIN_PASSWORD = "pw"
        status, hdrs, _data = H.call_json(self.base, "POST", "/admin/login",
                                          body={"password": "pw"})
        self.assertEqual(status, 200)
        cookie = hdrs.get("Set-Cookie", "")
        self.assertIn("rc_session=", cookie)
        token = cookie.split("rc_session=", 1)[1].split(";", 1)[0]
        status, _h, _data = H.call_json(self.base, "GET", "/admin/state",
                                        headers={"Cookie": "rc_session=%s" % token})
        self.assertEqual(status, 200)

    def test_admin_login_wrong_password(self):
        gw.ADMIN_PASSWORD = "pw"
        status, _h, _data = H.call_json(self.base, "POST", "/admin/login",
                                        body={"password": "bad"})
        self.assertEqual(status, 401)

    def test_non_ascii_credentials_return_401_not_500(self):
        # R-15：compare_digest 直接比非 ASCII str 会 TypeError → 500；encode 后比较只应 401
        gw.API_KEY = "sk-test"
        status, _h, _d = H.call_json(self.base, "GET", "/v1/models",
                                     headers={"Authorization": "Bearer \u00e9"})
        self.assertEqual(status, 401)
        gw.ADMIN_PASSWORD = "pw"
        status, _h, _d = H.call_json(self.base, "GET", "/admin/state",
                                     headers={"Authorization": "Bearer \u00e9"})
        self.assertEqual(status, 401)
        status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                     body={"password": "p\u00e4ssw\u00f6rd"})
        self.assertEqual(status, 401)


class AdminLoginRateLimitTest(GatewayBase):
    """R-12：/admin/login 失败限流（IP 桶 + 全局上限 + Retry-After）。"""

    def setUp(self):
        super().setUp()
        gw.ADMIN_PASSWORD = "pw"
        self._reset_limiter()
        self.addCleanup(self._reset_limiter)

    def _reset_limiter(self):
        with gw._LOGIN_LOCK:
            gw._LOGIN_FAILS.clear()
            gw._LOGIN_FAILS_GLOBAL[0] = 0.0
            gw._LOGIN_FAILS_GLOBAL[1] = 0

    def test_failures_per_ip_return_429_with_retry_after(self):
        hdr = {"X-Forwarded-For": "198.51.100.10, 203.0.113.9"}
        for _ in range(gw.LOGIN_FAIL_LIMIT):
            status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                         body={"password": "bad"}, headers=hdr)
            self.assertEqual(status, 401)
        status, hdrs, data = H.call_json(self.base, "POST", "/admin/login",
                                         body={"password": "pw"}, headers=hdr)
        self.assertEqual(status, 429)
        self.assertGreaterEqual(int(hdrs.get("Retry-After", "0")), 1)
        self.assertIn("过多", data["error"]["message"])
        # 其他来源 IP 不受影响（桶键取 XFF 末段）
        status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                     body={"password": "pw"},
                                     headers={"X-Forwarded-For": "203.0.113.10"})
        self.assertEqual(status, 200)

    def test_success_clears_ip_failures(self):
        hdr = {"X-Forwarded-For": "203.0.113.11"}
        for _ in range(gw.LOGIN_FAIL_LIMIT - 1):
            status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                         body={"password": "bad"}, headers=hdr)
            self.assertEqual(status, 401)
        status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                     body={"password": "pw"}, headers=hdr)
        self.assertEqual(status, 200)
        for _ in range(gw.LOGIN_FAIL_LIMIT - 1):
            status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                         body={"password": "bad"}, headers=hdr)
            self.assertEqual(status, 401)
        status, _h, _d = H.call_json(self.base, "POST", "/admin/login",
                                     body={"password": "pw"}, headers=hdr)
        self.assertEqual(status, 200, "成功后应清零该 IP 失败计数")

    def test_global_failure_cap(self):
        saved = gw.LOGIN_FAIL_GLOBAL_LIMIT
        gw.LOGIN_FAIL_GLOBAL_LIMIT = 3
        try:
            for i in range(3):
                status, _h, _d = H.call_json(
                    self.base, "POST", "/admin/login", body={"password": "bad"},
                    headers={"X-Forwarded-For": "192.0.2.%d" % (i + 1)})
                self.assertEqual(status, 401)
            status, hdrs, _data = H.call_json(
                self.base, "POST", "/admin/login", body={"password": "pw"},
                headers={"X-Forwarded-For": "192.0.2.99"})
            self.assertEqual(status, 429)
            self.assertIn("Retry-After", hdrs)
        finally:
            gw.LOGIN_FAIL_GLOBAL_LIMIT = saved


class HeartbeatGatewayTest(GatewayBase):
    """上游静默时网关必须下发 SSE 注释保活帧，且不破坏 data 帧。"""

    def test_comment_frames_are_forwarded_during_silence(self):
        H.enable(self.data_dir, stream_heartbeat_seconds=0.1)
        rc.invalidate_pool()
        self.state.silence_after_first = 0.4
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        lines = raw.split(b"\n")
        comments = [l for l in lines if l.startswith(b":")]
        self.assertGreaterEqual(len(comments), 1,
                                "静默期应有注释保活帧")
        self.assertEqual(comments[0].strip(), b": keep-alive")
        # data 帧完整、正文正确、DONE 收尾
        frames = H.sse_frames(raw)
        self.assertEqual(frames[-1], "[DONE]")
        self.assertEqual(H.stream_text(frames), self.state.chat_text)

    def test_heartbeat_can_be_disabled(self):
        H.enable(self.data_dir, stream_heartbeat_seconds=0)
        rc.invalidate_pool()
        self.state.silence_after_first = 0.3
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        self.assertEqual(len([l for l in raw.split(b"\n") if l.startswith(b":")]), 0)
        self.assertEqual(H.stream_text(H.sse_frames(raw)), self.state.chat_text)


class CheckinClaimTest(GatewayBase):
    """每日积分：上游改成 prepare + daily-claim（要验证码）后，
    网关只探出「待人工领取」，不再假装自动到账。"""

    def setUp(self):
        super().setUp()
        gw.ADMIN_PASSWORD = "pw"
        self.auth = {"Authorization": "Bearer pw"}
        self._settle = rc.DAILY_GRANT_SETTLE_SECONDS
        rc.DAILY_GRANT_SETTLE_SECONDS = 0.0   # 别让结算等待拖慢用例
        # 空 body 的批量签到受 08:00 时间窗约束（凌晨上游账单未同步），落在窗口里
        # 会直接 skipped 返回 results=[]，用例取 results[0] 就 IndexError。这两个
        # 用例测的是 claim token → 「待人工领取」语义，与钟点无关，把窗口关掉。
        # 时间窗本身由 test_units.CheckinTimeWindowTest 单独钉住。
        # checkin() 包装器已先设 _AUTO_CHECKIN_SUPPRESS，这里置 0 不会触发后台自动签到。
        self._earliest = rc.CHECKIN_EARLIEST_HOUR
        rc.CHECKIN_EARLIEST_HOUR = 0

    def tearDown(self):
        rc.DAILY_GRANT_SETTLE_SECONDS = self._settle
        rc.CHECKIN_EARLIEST_HOUR = self._earliest
        super().tearDown()

    def _checkin(self):
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/checkin",
                                       body={}, headers=self.auth)
        self.assertEqual(status, 200)
        return data

    def test_pending_points_surface_as_manual(self):
        self.state.claim_token = "fake-claim-token"
        self.state.claim_points = 300.0
        data = self._checkin()
        row = data["results"][0]
        self.assertEqual(row["status"], "manual")
        self.assertEqual(row["pending_points"], 300)
        self.assertIn("待人工领取", row["message"])
        self.assertEqual(data["manual"], 1)
        self.assertIn("待人工领取", data["message"])
        # 旧 grant 接口彻底不碰
        paths = [p for (m, p, *_rest) in self.state.requests if m == "POST"]
        self.assertNotIn("/api/web/desktop/v1/login/points/grant", paths)
        self.assertNotIn("/api/web/mobile/v1/login/points/grant", paths)
        self.assertIn("/api/web/points/v2/daily-claim/prepare", paths)
        # 账号行里也能看到状态与领取入口
        status, _h, overview = H.call_json(self.base, "GET", "/admin/accounts",
                                           headers=self.auth)
        self.assertEqual(status, 200)
        acct = overview["accounts"][0]
        self.assertEqual(acct["checkin"]["status"], "manual")
        self.assertTrue(acct["checkin"]["claim_url"])

    def test_no_token_means_already_settled(self):
        self.state.claim_token = ""
        data = self._checkin()
        self.assertEqual(data["manual"], 0)
        self.assertNotEqual(data["results"][0]["status"], "manual")


    def _bj_ms(self, day_shift=0):
        import datetime
        tz = datetime.timezone(datetime.timedelta(hours=8))
        day = datetime.datetime.now(tz).replace(hour=0, minute=0, second=0, microsecond=0)
        day += datetime.timedelta(days=day_shift)
        return int(day.timestamp() * 1000)

    def test_setting_info_claimed_today_marks_already_without_prepare(self):
        self.state.income_items = []
        self.state.setting_info_data = {"available_points": 1234.5, "daily_point_claim": {
            "enabled": True, "status": "claimed", "points": 300,
            "business_date_timestamp": self._bj_ms(0)}}
        data = self._checkin()
        row = data["results"][0]
        self.assertEqual(row["status"], "already")
        self.assertTrue(row["ok"])
        posts = [p for (m, p, *_r) in self.state.requests if m == "POST"]
        self.assertNotIn("/api/web/points/v2/daily-claim/prepare", posts)
        acct = self.pool().accounts[0]
        self.assertEqual(acct.auth.get("checked_in"), rc._beijing_today())

    def test_setting_info_claimable_today_manual_without_prepare(self):
        self.state.income_items = []
        self.state.setting_info_data = {"available_points": 1234.5, "daily_point_claim": {
            "enabled": True, "status": "claimable", "points": 300,
            "business_date_timestamp": self._bj_ms(0)}}
        data = self._checkin()
        row = data["results"][0]
        self.assertEqual(row["status"], "manual")
        self.assertEqual(row["pending_points"], 300.0)
        posts = [p for (m, p, *_r) in self.state.requests if m == "POST"]
        self.assertNotIn("/api/web/points/v2/daily-claim/prepare", posts)
        acct = self.pool().accounts[0]
        self.assertFalse(acct.checked_in_today())

    def test_setting_info_claimed_yesterday_is_pending(self):
        self.state.income_items = []
        self.state.setting_info_data = {"daily_point_claim": {
            "enabled": True, "status": "claimed", "points": 300,
            "business_date_timestamp": self._bj_ms(-1)}}
        data = self._checkin()
        row = data["results"][0]
        self.assertEqual(row["status"], "pending")
        self.assertIn("业务日", row["message"])
        self.assertEqual(data["manual"], 0)
        posts = [p for (m, p, *_r) in self.state.requests if m == "POST"]
        self.assertNotIn("/api/web/points/v2/daily-claim/prepare", posts)

    def test_bills_v1_error_falls_back_to_v2_and_marks_already(self):
        self.state.v1_bills_error = (403, {"code": 403, "message": "forbidden"})
        self.state.v2_income_items = [{
            "biz_type": "daily_grant", "points": 300,
            "created_at": rc._beijing_today() + "T08:05:00+08:00"}]
        data = self._checkin()
        row = data["results"][0]
        self.assertEqual(row["status"], "already")
        paths = [p for (m, p, *_r) in self.state.requests if m == "GET"]
        self.assertIn("/api/web/points/v1/bills?paging.limit=100&type=income", paths)
        self.assertTrue(any("/api/web/points/v2/bills" in p and "type=income" in p
                            for p in paths))


class AdminTest(GatewayBase):
    def setUp(self):
        super().setUp()
        gw.ADMIN_PASSWORD = "pw"
        self.auth = {"Authorization": "Bearer pw"}

    def test_usage_exposes_live_metrics(self):
        status, _h, data = H.call_json(self.base, "GET", "/admin/usage",
                                       headers=self.auth)
        self.assertEqual(status, 200)
        live = data["live"]
        self.assertEqual(live["active_chats"], 0)
        self.assertEqual(live["chat_limit"], gw.MAX_CONCURRENT_CHAT)
        base_rpm = live["rpm"]
        # 一次对话后应计入近 60 秒
        H.call_json(self.base, "POST", "/v1/chat/completions", body=CHAT)
        status, _h, data = H.call_json(self.base, "GET", "/admin/usage",
                                       headers=self.auth)
        self.assertEqual(status, 200)
        self.assertEqual(data["live"]["rpm"], base_rpm + 1)
        self.assertGreaterEqual(data["live"]["tpm"], 1)
        self.assertEqual(data["live"]["active_chats"], 0)

    def test_thinking_rule_precedence_via_settings_api(self):
        self.assertIs(self.httpd.RequestHandlerClass, gw.Handler)
        status, _h, _data = H.call_json(self.base, "POST", "/admin/settings", body={
            "model_reasoning_efforts": {"raccoon-8c4485": {"effort": "low", "override": False}},
        }, headers=self.auth)
        self.assertEqual(status, 200)
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True, reasoning_effort="high"))
        self.assertEqual(status, 200)
        self.assertEqual(H.stream_text(H.sse_frames(raw)), self.state.chat_text)
        self.assertEqual(self.state.last_body["raccoon_thinking_level"], "level_5")
        status, _h, _data = H.call_json(self.base, "POST", "/admin/settings", body={
            "model_reasoning_efforts": {"raccoon-8c4485": {"effort": "high", "override": True}},
        }, headers=self.auth)
        self.assertEqual(status, 200)
        status, _h, _data = self.chat(stream=False, reasoning_effort="low",
                                      extra_body={"thinking": {"type": "disabled"}, "keep": 1})
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body["raccoon_thinking_level"], "level_5")
        self.assertEqual(self.state.last_body["extra_body"], {"keep": 1})
        self.assertEqual(self.state.last_chat_path, "/api/web/llm/v1/chat/completions")
        self.assertEqual(len(self.chat_requests()), 2)

    def test_state_shape(self):
        status, _h, data = H.call_json(self.base, "GET", "/admin/state", headers=self.auth)
        self.assertEqual(status, 200)
        self.assertEqual(data["data_dir"], self.data_dir)
        self.assertTrue(data["admin_password_set"])
        self.assertIn("overview", data)
        self.assertEqual(data["default_model"], rc.DEFAULT_MODEL)
        self.assertEqual(data["scheduler"]["enabled"], False)

    def test_state_exposes_scheduler_status(self):
        class _FakeScheduler(object):
            def status(self):
                return {"enabled": True, "tasks": {"keepalive": {"interval": 1800.0}}}

        old = gw.SCHEDULER
        gw.SCHEDULER = _FakeScheduler()
        try:
            status, _h, data = H.call_json(self.base, "GET", "/admin/state",
                                           headers=self.auth)
        finally:
            gw.SCHEDULER = old
        self.assertEqual(status, 200)
        self.assertTrue(data["scheduler"]["enabled"])
        self.assertIn("keepalive", data["scheduler"]["tasks"])

    def test_admin_models_returns_full_catalog_fields(self):
        status, _h, data = H.call_json(self.base, "GET", "/admin/models",
                                       headers=self.auth)
        self.assertEqual(status, 200)
        by_id = {m["id"]: m for m in data["models"]}
        entry = by_id["raccoon-8c4485"]
        self.assertEqual(entry["context_window"], 131072)
        self.assertEqual(entry["max_tokens"], 8192)
        self.assertEqual(entry["credits"], "x1")
        self.assertTrue(entry["capabilities"]["reasoning"])
        free = by_id["sn-kimi-k3"]
        self.assertEqual(free["credits"], "x0")
        self.assertEqual(free["billing_status"], "limited_free")
        self.assertEqual(free["free_note"], "限免活动")
        self.assertFalse(free["visible"])
        self.assertIn("fetched_at", data["catalog"])
        self.assertEqual(data["default_model"], rc.DEFAULT_MODEL)
        self.assertEqual(data["image_model"], rc.IMAGE_MODEL_ID)
        acct = data["accounts"][0]
        self.assertEqual(acct["uid"], "10086")
        self.assertIn("raccoon-8c4485", acct["model_ids"])

    def test_settings_roundtrip(self):
        status, _h, _data = H.call_json(self.base, "POST", "/admin/settings",
                                        body={"raccoon": {"max_concurrent": 3,
                                                          "strict_models": False}},
                                        headers=self.auth)
        self.assertEqual(status, 200)
        cfg = rc.load_config(self.data_dir)
        self.assertEqual(cfg["max_concurrent"], 3)
        self.assertFalse(cfg["strict_models"])

    def test_settings_proxy_slots_and_efforts(self):
        status, _h, _data = H.call_json(self.base, "POST", "/admin/settings", body={
            "proxy_slots": [{"url": "http://127.0.0.1:1080", "enabled": True,
                             "max_accounts": 2}],
            "model_reasoning_efforts": {"sn-glm-5-3": {"effort": "high"}},
        }, headers=self.auth)
        self.assertEqual(status, 200)
        slots = raccoon_settings.proxy_slots(self.data_dir)
        self.assertEqual(len(slots), 1)
        self.assertEqual(slots[0]["url"], "http://127.0.0.1:1080")
        self.assertEqual(slots[0]["max_accounts"], 2)
        rules = raccoon_settings.model_reasoning_efforts(self.data_dir)
        self.assertEqual(rules["sn-glm-5-3"]["effort"], "high")

    def test_accounts_listing(self):
        status, _h, data = H.call_json(self.base, "GET", "/admin/accounts", headers=self.auth)
        self.assertEqual(status, 200)
        self.assertEqual(len(data["accounts"]), 1)
        self.assertEqual(data["accounts"][0]["uid"], "10086")

    def test_note_and_disable_enable(self):
        H.call_json(self.base, "POST", "/admin/accounts/note",
                    body={"uid": "10086", "note": "主号"}, headers=self.auth)
        H.call_json(self.base, "POST", "/admin/accounts/disable",
                    body={"uid": "10086"}, headers=self.auth)
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts", headers=self.auth)
        acct = data["accounts"][0]
        self.assertEqual(acct["note"], "主号")
        self.assertTrue(acct["disabled"])
        H.call_json(self.base, "POST", "/admin/accounts/enable",
                    body={"uid": "10086"}, headers=self.auth)
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts", headers=self.auth)
        self.assertFalse(data["accounts"][0]["disabled"])

    def test_set_all_and_delete(self):
        H.call_json(self.base, "POST", "/admin/accounts/set-all",
                    body={"enabled": False}, headers=self.auth)
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts", headers=self.auth)
        self.assertTrue(data["accounts"][0]["disabled"])
        H.call_json(self.base, "POST", "/admin/accounts/delete",
                    body={"uid": "10086"}, headers=self.auth)
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts", headers=self.auth)
        self.assertEqual(data["accounts"], [])

    def test_admin_uids_must_be_non_empty_array_or_omitted(self):
        paths = ("/admin/accounts/checkin", "/admin/keepalive",
                 "/admin/credits/refresh", "/admin/accounts/set-all")
        for path in paths:
            for bad in ([], "abc", {"uid": "10086"}, 1):
                status, _h, data = H.call_json(self.base, "POST", path,
                                               body={"uids": bad}, headers=self.auth)
                self.assertEqual(status, 400, (path, bad, data))
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts",
                                   headers=self.auth)
        self.assertFalse(data["accounts"][0]["disabled"])
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/set-all",
                                       body={"enabled": False, "uids": ["10086"]},
                                       headers=self.auth)
        self.assertEqual(status, 200)
        self.assertEqual(data.get("updated"), 1)
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts",
                                   headers=self.auth)
        self.assertTrue(data["accounts"][0]["disabled"])
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/set-all",
                                       body={"enabled": True}, headers=self.auth)
        self.assertEqual(status, 200)
        _s, _h, data = H.call_json(self.base, "GET", "/admin/accounts",
                                   headers=self.auth)
        self.assertFalse(data["accounts"][0]["disabled"])

    def test_usage_endpoint(self):
        self.chat(stream=False)
        status, _h, data = H.call_json(self.base, "GET", "/admin/usage?limit=50",
                                       headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data["rows"])
        self.assertGreaterEqual(data["summary"]["totals"]["requests"], 1)

    def test_usage_endpoint_tolerates_malformed_rows_and_caps_limit(self):
        with open(gw.usage_path(), "a", encoding="utf-8") as fh:
            fh.write("garbage\n")
            fh.write(json.dumps({"status": None, "model": "m",
                                 "usage": {"total_tokens": {"bad": 1}}}) + "\n")
            fh.write(json.dumps({"status": "500", "model": "m",
                                 "usage": {"total_tokens": "abc"}}) + "\n")
        status, _h, data = H.call_json(self.base, "GET",
                                       "/admin/usage?limit=999999999", headers=self.auth)
        self.assertEqual(status, 200)
        self.assertEqual(data["summary"]["totals"]["requests"], 2)
        self.assertEqual(data["summary"]["totals"]["errors"], 1)
        self.assertEqual(data["summary"]["totals"]["total_tokens"], 0)

    def test_credits_refresh(self):
        status, _h, data = H.call_json(self.base, "POST", "/admin/credits/refresh",
                                       body={}, headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data.get("ok", True))

    def test_models_refresh(self):
        status, _h, data = H.call_json(self.base, "POST", "/admin/models/refresh",
                                       body={}, headers=self.auth)
        self.assertEqual(status, 200)

    def test_claim_ticket_issues_single_use_exchange_token(self):
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                       body={"uid": "10086"}, headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        ticket = data["ticket"]
        self.assertTrue(ticket)
        self.assertEqual(data["url"], rc.CLAIM_PAGE + "#rc_ticket=" + ticket)
        self.assertGreater(data["expires_in"], 0)
        # Stay 脚本在官方页上下文调用：无管理鉴权也能用票据换 token，但 CORS 必须精确限官方页
        status, hdrs, got = H.call_json(self.base, "GET", "/claim/bm/" + ticket)
        self.assertEqual(status, 200)
        self.assertTrue(got["ok"])
        self.assertEqual(got["uid"], "10086")
        self.assertTrue(got["token"])
        self.assertEqual(hdrs.get("Access-Control-Allow-Origin"),
                         "https://xiaohuanxiong.com")
        self.assertIn("no-store", hdrs.get("Cache-Control", ""))
        # 单次消费：同一票据第二次失效，错误响应也带 CORS（脚本才能读到原因）
        status, hdrs, again = H.call_json(self.base, "GET", "/claim/bm/" + ticket)
        self.assertEqual(status, 404)
        self.assertFalse(again["ok"])
        self.assertEqual(hdrs.get("Access-Control-Allow-Origin"),
                         "https://xiaohuanxiong.com")
        self.assertIn("过期", again["error"])

    def test_stay_userscript_rendered_with_request_origin(self):
        status, hdrs, raw = H.call(self.base, "GET", "/claim/stay.user.js")
        self.assertEqual(status, 200)
        self.assertIn("javascript", hdrs.get("Content-Type", ""))
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")
        text = raw.decode("utf-8")
        for marker in ("// ==UserScript==", "@match        https://xiaohuanxiong.com/*",
                       "@run-at       document-start", "@grant        none", "@noframes"):
            self.assertIn(marker, text)
        self.assertIn("var GATEWAY = '" + self.base + "'", text)
        self.assertIn("/claim/bm/", text)
        self.assertNotIn("__GATEWAY_ORIGIN__", text)
        # 反代协议：X-Forwarded-Proto https → 脚本内网关地址用 https
        status, _h, raw2 = H.call(self.base, "GET", "/claim/stay.user.js",
                                  headers={"X-Forwarded-Proto": "https"})
        hostpart = self.base.split("://", 1)[1]
        self.assertIn("var GATEWAY = 'https://" + hostpart + "'", raw2.decode("utf-8"))

    def test_claim_ticket_expiry_and_auth(self):
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                       body={"uid": "10086"}, headers=self.auth)
        ticket = data["ticket"]
        gw._CLAIM_TICKETS[ticket]["exp"] = time.time() - 1
        status, hdrs, got = H.call_json(self.base, "GET", "/claim/bm/" + ticket)
        self.assertEqual(status, 404)
        self.assertEqual(hdrs.get("Access-Control-Allow-Origin"),
                         "https://xiaohuanxiong.com")
        # 无管理会话不能签发票据
        status, _h, _d = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                     body={"uid": "10086"})
        self.assertEqual(status, 401)
        # 不存在账号 → 404
        status, _h, _d = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                     body={"uid": "nope"}, headers=self.auth)
        self.assertEqual(status, 404)

    def test_test_endpoint(self):
        status, _h, data = H.call_json(self.base, "POST", "/admin/test",
                                       body={}, headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])

    def test_import_credentials(self):
        H.call_json(self.base, "POST", "/admin/accounts/delete",
                    body={"uid": "10086"}, headers=self.auth)
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/import", body={
            "text": json.dumps({"uid": "20086", "nickname": "导入号",
                                "access_token": H.fake.make_jwt("20086"),
                                "refresh_token": "rac-refresh-x"}),
        }, headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        _s, _h, listing = H.call_json(self.base, "GET", "/admin/accounts", headers=self.auth)
        self.assertIn("20086", [a["uid"] for a in listing["accounts"]])

    def test_import_callback_url(self):
        H.call_json(self.base, "POST", "/admin/accounts/delete",
                    body={"uid": "10086"}, headers=self.auth)
        status, _h, data = H.call_json(
            self.base, "POST", "/admin/accounts/import",
            body={"callback_url": "http://127.0.0.1:8788/auth/callback?code=good_code&state=x"},
            headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])

    def test_unknown_admin_endpoint(self):
        status, _h, _data = H.call_json(self.base, "GET", "/admin/nope", headers=self.auth)
        self.assertEqual(status, 404)


class RefreshUncertainGatewayTest(GatewayBase):
    """续期 5xx：保留旧 access token 继续服务，且不再重提同一 refresh_token。"""

    def _refresh_requests(self):
        return [r for r in self.state.requests
                if r[0] == "POST" and r[1].startswith("/api/web/auth/v1/refresh")]

    def test_5xx_refresh_keeps_old_token_and_blocks_replay(self):
        H.seed_account(self.data_dir, exp_offset=60,
                       refresh_token="rac-refresh-seed")
        rc.invalidate_pool()
        self.state.refresh_error = (502, {"message": "bad gateway"})
        for _ in range(2):
            status, _h, data = self.chat(stream=False)
            self.assertEqual(status, 200)
            self.assertEqual(data["choices"][0]["message"]["content"],
                             self.state.chat_text)
        self.assertEqual(len(self._refresh_requests()), 1)
        pool = self.pool()
        self.assertTrue(rc.refresh_uncertain(pool.accounts[0]))
        self.assertTrue(pool.accounts[0].view()["refresh_uncertain"])


class DesktopImportGateTest(GatewayBase):
    seed = False
    desktop_only = True

    def refresh_calls(self):
        return [r for r in self.state.requests
                if r[0] == "POST" and r[1].startswith("/api/web/auth/v1/refresh")]

    def test_desktop_account_is_not_refreshed_by_default(self):
        status, _h, _data = self.chat(stream=False)
        self.assertGreaterEqual(status, 400)
        self.assertEqual(self.refresh_calls(), [])

    def test_desktop_account_refreshes_when_allowed(self):
        rc.save_config(self.data_dir, {"refresh_desktop_imports": True})
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertTrue(self.refresh_calls())


if __name__ == "__main__":
    unittest.main(verbosity=2)


class BodyTimeoutRetryTest(GatewayBase):
    """正文超时（niyou #103）：首帧前静默先同账号重开一次，仍失败才换号。"""

    def test_stream_reopens_when_no_content_before_body_timeout(self):
        H.enable(self.data_dir, body_timeout_seconds=0.2, stream_heartbeat_seconds=0)
        rc.invalidate_pool()
        self.state.stall_before_first = 0.8
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        self.assertEqual(H.stream_text(H.sse_frames(raw)), self.state.chat_text)
        self.assertEqual(len(self.chat_requests()), 2,
                         "首帧超时后应同账号重开一次（第二次上游请求）")
        rows = []
        usage_path = os.path.join(self.data_dir, "usage.jsonl")
        if os.path.exists(usage_path):
            with open(usage_path, encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh if line.strip()]
        self.assertTrue(rows and rows[-1].get("auto_retry"), rows[-1] if rows else None)

    def test_nonstream_retries_within_body_budget(self):
        H.enable(self.data_dir, body_timeout_seconds=0.2)
        rc.invalidate_pool()
        self.state.stall_before_first = 0.8
        status, _h, data = H.call_json(self.base, "POST", "/v1/chat/completions",
                                       body=dict(CHAT, stream=False))
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)


class CompactGuardGatewayTest(GatewayBase):
    """伪压缩幻觉守卫端到端：OpenAI 流式/非流式 + Anthropic。"""

    HALL = ("<analysis>用户在写代码</analysis>\n"
            "<summary>## Primary Request and Intent\n写代码\n"
            "## Current Work: 修 bug\n</summary>")

    def setUp(self):
        super().setUp()
        self.state.chat_text = self.HALL

    def test_nonstream_strips_analysis(self):
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        message = data["choices"][0]["message"]
        self.assertNotIn("<analysis>", message["content"])
        self.assertNotIn("<summary>", message["content"])
        self.assertIn("Primary Request and Intent", message["content"])

    def test_stream_strips_analysis(self):
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        text = H.stream_text(H.sse_frames(raw))
        self.assertNotIn("<analysis>", text)
        self.assertIn("Primary Request and Intent", text)

    def test_anthropic_nonstream_strips_analysis(self):
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body={
            "model": "raccoon-8c4485", "max_tokens": 128,
            "messages": [{"role": "user", "content": "你好"}]})
        self.assertEqual(status, 200)
        texts = "".join(b["text"] for b in data["content"] if b["type"] == "text")
        self.assertNotIn("<analysis>", texts)
        self.assertIn("Primary Request and Intent", texts)

    def test_normal_answer_untouched(self):
        self.state.chat_text = "你好，我是小浣熊。"
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], "你好，我是小浣熊。")

    def test_guard_off_keeps_raw(self):
        rc.save_config(self.data_dir, {"compact_hallucination_guard": False})
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertIn("<analysis>", data["choices"][0]["message"]["content"])


class RejectedGatewayTest(GatewayBase):
    """内容/策略拒答：403 回客户端，账号不受任何惩罚，不重放。"""

    BODY = {"error": {"message": "content blocked by upstream moderation",
                      "code": "81011"}}

    def test_rejection_does_not_penalize_account(self):
        self.state.chat_http_error = (403, self.BODY)
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 403)
        self.assertNotIn("你好", json.dumps(data, ensure_ascii=False))
        acct = self.pool().accounts[0]
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.err_count, 0)
        self.assertEqual(acct.cool_until, 0.0)
        self.assertFalse(acct.needs_relogin)
        self.assertEqual(len(self.chat_requests()), 1)

    def test_rejection_on_anthropic_face(self):
        self.state.chat_http_error = (403, self.BODY)
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body={
            "model": "raccoon-8c4485", "max_tokens": 128,
            "messages": [{"role": "user", "content": "你好"}]})
        self.assertEqual(status, 403)
        self.assertEqual(len(self.chat_requests()), 1)


class ContextLimitGatewayTest(GatewayBase):
    """上下文超限：400 + context_length_exceeded，不换号、不罚号、不回显上游阈值。"""

    BODY = {"error": {"code": "400", "type": "invalid_request_error",
                      "message": "Input exceeds the context limit (1048568 tokens). "
                                 "Request id: 021797425498429b4e0bc"}}

    def _assert_untouched(self):
        acct = self.pool().accounts[0]
        self.assertEqual(acct.err_count, 0)
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.cool_until, 0.0)
        self.assertFalse(acct.needs_relogin)
        self.assertEqual(len(self.chat_requests()), 1)

    def test_openai_face(self):
        self.state.chat_http_error = (400, self.BODY)
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 400)
        err = data.get("error") or {}
        self.assertEqual(err.get("code"), "context_length_exceeded")
        dumped = json.dumps(data, ensure_ascii=False)
        self.assertNotIn("1048568", dumped)
        self.assertNotIn("021797425498429b4e0bc", dumped)
        self._assert_untouched()

    def test_anthropic_face(self):
        self.state.chat_http_error = (400, self.BODY)
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages", body={
            "model": "raccoon-8c4485", "max_tokens": 128,
            "messages": [{"role": "user", "content": "你好"}]})
        self.assertEqual(status, 400)
        self.assertNotIn("1048568", json.dumps(data, ensure_ascii=False))
        self._assert_untouched()


class ContentFilterGatewayTest(GatewayBase):
    """明确审核码（400）：按内容拒答回 403，账号不受罚、不重放、不回显被拒正文。"""

    BODY = {"biz_code": "COMMON_SENSITIVE_WORDS", "code": 100041,
            "message": "sensitive_words_error",
            "details": "content has sensitive words SECRET_PROMPT"}

    def test_audit_code_is_rejected_without_penalty(self):
        self.state.chat_http_error = (400, self.BODY)
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 403)
        self.assertNotIn("SECRET_PROMPT", json.dumps(data, ensure_ascii=False))
        acct = self.pool().accounts[0]
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.err_count, 0)
        self.assertEqual(acct.cool_until, 0.0)
        self.assertEqual(len(self.chat_requests()), 1)


class DesktopIdentityGatewayTest(GatewayBase):
    """对话请求的 #171 指纹：AsyncOpenAI SDK 头，chat 不带控制面设备 ID。"""

    def _chat_headers(self):
        status, _h, _d = self.chat(stream=True)
        self.assertEqual(status, 200)
        return {k.lower(): v for k, v in (self.state.last_chat_headers or {}).items()}

    def test_bound_account_chat_omits_device_id(self):
        acct = self.pool().accounts[0]
        acct.auth["device_bound"] = "bound"
        acct.auth["client_device_id"] = "dev-rac-001"
        hdrs = self._chat_headers()
        self.assertNotIn("x-client-device-id", hdrs)
        self.assertEqual(hdrs.get("x-client-version"), "v1.3.9")
        self.assertEqual(hdrs.get("user-agent"), "AsyncOpenAI/Python 2.8.0")

    def test_unbound_account_omits_device_id(self):
        hdrs = self._chat_headers()
        self.assertNotIn("x-client-device-id", hdrs)
        self.assertEqual(hdrs.get("x-client-version"), "v1.3.9")

    def test_sdk_fingerprint_headers(self):
        hdrs = self._chat_headers()
        self.assertEqual(hdrs.get("x-stainless-lang"), "python")
        self.assertEqual(hdrs.get("x-stainless-package-version"), "2.8.0")
        self.assertEqual(hdrs.get("x-stainless-os"), "Windows")
        self.assertEqual(hdrs.get("x-stainless-arch"), "other:amd64")
        self.assertEqual(hdrs.get("x-stainless-runtime"), "CPython")
        self.assertEqual(hdrs.get("x-stainless-runtime-version"), "3.12.13")
        self.assertEqual(hdrs.get("x-stainless-raw-response"), "true")
        self.assertEqual(hdrs.get("x-stainless-read-timeout"), "1200.0")
        self.assertEqual(hdrs.get("x-client-os-version"), "10.0.26100")
        self.assertEqual(hdrs.get("accept"), "application/json")
        self.assertNotIn("x-raccoon-call-kind", hdrs)
        self.assertRegex(hdrs.get("x-raccoon-session-id", ""),
                         r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
        self.assertTrue(hdrs.get("x-raccoon-turn-id", "").endswith("-turn-1"))
        self.assertEqual(hdrs.get("x-raccoon-title"), "Box-Agent")

    def test_chat_client_version_is_separate_from_control_version(self):
        rc.save_config(self.data_dir, {"client_version": "v1.3.4", "chat_client_version": "1.3.10"})
        hdrs = self._chat_headers()
        self.assertEqual(hdrs.get("x-client-version"), "v1.3.10")
        self.assertEqual(rc._client_headers(rc.load_config(self.data_dir))["x-client-version"], "v1.3.4")

    def test_explicit_control_client_version_does_not_override_chat_default(self):
        rc.save_config(self.data_dir, {"client_version": "v1.3.4"})
        hdrs = self._chat_headers()
        self.assertEqual(hdrs.get("x-client-version"), "v1.3.9")
        self.assertEqual(rc._client_headers(rc.load_config(self.data_dir))["x-client-version"], "v1.3.4")


class HourlyBudgetGatewayTest(GatewayBase):
    def test_budget_returns_429_without_second_upstream_call(self):
        rc.save_config(self.data_dir, {"hourly_limit": 1})
        status, _h, _data = self.chat(stream=False)
        self.assertEqual(status, 200)
        before = len(self.chat_requests())
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 429)
        self.assertIn("hourly_limit=1", json.dumps(data, ensure_ascii=False))
        self.assertEqual(len(self.chat_requests()), before)


class StreamTerminatorTest(GatewayBase):
    """P0-1：终止帧必须扣到最后发，抬额度重试的正文不能被 [DONE] 截掉。"""

    def test_single_done_after_escalated_content(self):
        self.state.empty_length_once = True
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        self.assertEqual(raw.count(b"data: [DONE]"), 1, "整段响应只能有一个终止帧")
        self.assertTrue(raw.rstrip().endswith(b"data: [DONE]"))
        self.assertLess(raw.index(self.state.chat_text.encode("utf-8")),
                        raw.index(b"data: [DONE]"),
                        "重试正文必须出现在 [DONE] 之前")
        self.assertEqual(H.stream_text(H.sse_frames(raw)), self.state.chat_text)

    def test_normal_stream_ends_with_single_done(self):
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True))
        self.assertEqual(status, 200)
        self.assertEqual(raw.count(b"data: [DONE]"), 1)
        self.assertEqual(H.sse_frames(raw)[-1], "[DONE]")


class AnthropicStreamHardeningTest(GatewayBase):
    """P0-3：Anthropic 面也要 loop guard / 正文超时重开 / 抬额度 / 保活帧透传。"""

    def body(self, stream=True, **over):
        payload = {"model": "raccoon-8c4485", "max_tokens": 128,
                   "messages": [{"role": "user", "content": "你好"}],
                   "stream": stream}
        payload.update(over)
        return payload

    def _frames(self, raw):
        return [f for f in H.sse_frames(raw) if isinstance(f, dict)]

    def test_keepalive_frames_reach_anthropic_client(self):
        H.enable(self.data_dir, stream_heartbeat_seconds=0.1)
        rc.invalidate_pool()
        self.state.silence_after_first = 0.4
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        comments = [line for line in raw.split(b"\n") if line.startswith(b":")]
        self.assertGreaterEqual(len(comments), 1, "静默期 Anthropic 面也要有保活帧")
        frames = self._frames(raw)
        self.assertEqual(frames[-1]["type"], "message_stop")
        self.assertEqual(H.anthropic_text(frames), self.state.chat_text)

    def test_escalation_continues_same_message(self):
        self.state.empty_length_once = True
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        frames = self._frames(raw)
        types = [f["type"] for f in frames]
        self.assertEqual(types.count("message_start"), 1, "重试不能重发 message_start")
        self.assertEqual(types.count("message_stop"), 1)
        self.assertEqual(types[-1], "message_stop")
        self.assertEqual(H.anthropic_text(frames), self.state.chat_text)
        starts = [f["index"] for f in frames if f["type"] == "content_block_start"]
        self.assertEqual(len(starts), len(set(starts)), "块序号不能重复")
        self.assertEqual(int(self.state.last_body["max_tokens"]), rc.ESCALATED_MAX_TOKENS)

    def test_loop_guard_aborts_anthropic_stream(self):
        self.state.chat_text = "这是一行足够长的重复内容用于触发复读守卫\n" * 12
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        frames = self._frames(raw)
        errors = [f for f in frames if f["type"] == "error"]
        self.assertTrue(errors, "复读必须在 Anthropic 面被中止")
        self.assertIn("复读", errors[0]["error"]["message"])
        self.assertEqual(frames[-1]["type"], "message_stop")

    def test_escalation_still_empty_emits_single_message_stop(self):
        # 两次（首轮 + 抬额度重试）都空正文 + length：错误必须可见且终止事件只有一个
        self.state.chat_text = ""
        self.state.chat_finish_reason = "length"
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        frames = self._frames(raw)
        types = [f["type"] for f in frames]
        self.assertEqual(types.count("message_stop"), 1,
                         "错误路径不能再先发 retry 的 message_stop 再发 error")
        self.assertEqual(types[-1], "message_stop")
        self.assertIn("error", types)
        self.assertLess(types.index("error"), types.index("message_stop"),
                        "error 事件必须在 message_stop 之前")
        self.assertNotIn("message_delta", types, "作废的 retry tail 不得下发")
        errors = [f for f in frames if f["type"] == "error"]
        self.assertIn("额度", errors[0]["error"]["message"])
        self.assertEqual(int(self.state.last_body["max_tokens"]),
                         rc.ESCALATED_MAX_TOKENS)

    def test_body_timeout_reopens_before_first_event(self):
        H.enable(self.data_dir, body_timeout_seconds=0.2, stream_heartbeat_seconds=0)
        rc.invalidate_pool()
        self.state.stall_before_first = 0.8
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=self.body())
        self.assertEqual(status, 200)
        frames = self._frames(raw)
        self.assertEqual(H.anthropic_text(frames), self.state.chat_text)
        self.assertEqual(len(self.chat_requests()), 2, "首帧超时后应重开一次")


class ClaimTicketHardeningTest(GatewayBase):
    def setUp(self):
        super().setUp()
        gw.ADMIN_PASSWORD = "pw"
        self.auth = {"Authorization": "Bearer pw"}

    def test_public_origin_env_override_and_host_shape(self):
        saved = os.environ.get("RACCOON_PUBLIC_ORIGIN")
        try:
            os.environ["RACCOON_PUBLIC_ORIGIN"] = "https://gw.example.com/"
            status, _h, raw = H.call(self.base, "GET", "/claim/stay.user.js")
            self.assertEqual(status, 200)
            self.assertIn("var GATEWAY = 'https://gw.example.com'", raw.decode("utf-8"))
            # 非法 env 值忽略，回落到 Host 推导
            os.environ["RACCOON_PUBLIC_ORIGIN"] = "https://bad host/x"
            status, _h, raw = H.call(self.base, "GET", "/claim/stay.user.js")
            self.assertIn("var GATEWAY = '" + self.base + "'", raw.decode("utf-8"))
            # 畸形 Host 回落本机监听地址，不落进脚本
            del os.environ["RACCOON_PUBLIC_ORIGIN"]
            hostpart = self.base.split("://", 1)[1]
            conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1],
                                              timeout=10)
            try:
                conn.request("GET", "/claim/stay.user.js", headers={"Host": "evil;x=1"})
                resp = conn.getresponse()
                text = resp.read().decode("utf-8")
            finally:
                conn.close()
            self.assertEqual(resp.status, 200)
            self.assertIn("var GATEWAY = 'http://" + hostpart + "'", text)
            self.assertNotIn("evil", text)
        finally:
            if saved is None:
                os.environ.pop("RACCOON_PUBLIC_ORIGIN", None)
            else:
                os.environ["RACCOON_PUBLIC_ORIGIN"] = saved
        # 面板不再把票据写进 window.name
        with open(os.path.join(H.ROOT, "panel.html"), encoding="utf-8") as fh:
            panel = fh.read()
        self.assertNotIn("w.name = 'rc_ticket_'", panel)

    def test_disabled_or_restricted_account_cannot_issue_claim_ticket(self):
        before = len(gw._CLAIM_TICKETS)
        status, _h, _d = H.call_json(self.base, "POST", "/admin/accounts/disable",
                                     body={"uid": "10086", "reason": "test"},
                                     headers=self.auth)
        self.assertEqual(status, 200)
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                       body={"uid": "10086"}, headers=self.auth)
        self.assertEqual(status, 409, data)
        self.assertEqual(len(gw._CLAIM_TICKETS), before)
        status, _h, _d = H.call_json(self.base, "POST", "/admin/accounts/enable",
                                     body={"uid": "10086"}, headers=self.auth)
        self.assertEqual(status, 200)
        pool = rc.pool_for(self.data_dir, trigger_auto=False)
        pool.note_restriction(pool.get("10086"), "risk control", ttl=3600)
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                       body={"uid": "10086"}, headers=self.auth)
        self.assertEqual(status, 409, data)
        self.assertEqual(len(gw._CLAIM_TICKETS), before)


class RouteTableTest(GatewayBase):
    """R-20：共享对话初始化 + 管理面 POST 字典路由的行为回归。"""

    def setUp(self):
        super().setUp()
        gw.ADMIN_PASSWORD = "pw"
        self.auth = {"Authorization": "Bearer pw"}

    def test_admin_post_route_table_matches_endpoints(self):
        handler = gw.Handler.__new__(gw.Handler)
        routes = handler._admin_post_routes()
        expected = {
            "/admin/settings", "/admin/test", "/admin/desktop/import",
            "/admin/accounts/import", "/admin/accounts/oauth/start",
            "/admin/accounts/oauth/poll", "/admin/accounts/oauth/callback",
            "/admin/keepalive", "/admin/models/refresh", "/admin/credits/refresh",
            "/admin/accounts/checkin", "/admin/accounts/claim-ticket",
            "/admin/accounts/set-all", "/admin/accounts/credits",
            "/admin/accounts/bind-device", "/admin/accounts/proxy",
            "/admin/accounts/note", "/admin/accounts/group", "/admin/accounts/weight",
            "/admin/accounts/reserve-credits", "/admin/accounts/disabled-models",
            "/admin/accounts/tasks", "/admin/accounts/test", "/admin/accounts/enable",
            "/admin/accounts/disable", "/admin/accounts/delete",
            "/admin/accounts/clear-cooldown",
        }
        self.assertEqual(set(routes), expected)
        self.assertEqual(set(gw._ADMIN_OPEN_PATHS),
                         {"/admin/test", "/admin/desktop/import", "/admin/accounts/import",
                          "/admin/accounts/oauth/start", "/admin/accounts/oauth/poll",
                          "/admin/accounts/oauth/callback", "/admin/settings"})
        status, _h, data = H.call_json(self.base, "POST", "/admin/nope", body={},
                                       headers=self.auth)
        self.assertEqual(status, 404)
        self.assertIn("unknown admin endpoint", data["error"]["message"])
        # 未启用时：未知端点和非开放端点 503，开放端点（设置/测试）仍可用
        H.enable(self.data_dir, enabled=False)
        status, _h, data = H.call_json(self.base, "POST", "/admin/nope", body={},
                                       headers=self.auth)
        self.assertEqual(status, 503)
        status, _h, _d = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                     body={"uid": "10086"}, headers=self.auth)
        self.assertEqual(status, 503)
        status, _h, data = H.call_json(self.base, "POST", "/admin/settings",
                                       body={"raccoon": {"enabled": True}}, headers=self.auth)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        # 路由前统一校验 uids
        status, _h, _d = H.call_json(self.base, "POST", "/admin/settings",
                                     body={"uids": []}, headers=self.auth)
        self.assertEqual(status, 400)
        # claim-ticket 参数校验
        status, _h, data = H.call_json(self.base, "POST", "/admin/accounts/claim-ticket",
                                       body={}, headers=self.auth)
        self.assertEqual(status, 400)
        self.assertEqual(data["error"]["message"], "uid required")

    def test_chat_and_messages_share_init_validation(self):
        # 非对象请求体
        for path in ("/v1/chat/completions", "/v1/messages"):
            status, _h, raw = H.call(self.base, "POST", path, body=[],
                                     headers={"Content-Type": "application/json"})
            self.assertEqual(status, 400, path)
            self.assertIn("JSON 对象", raw.decode("utf-8"))
        # 未知模型（两面同一套 resolve_model 错误）
        status, _h, data = H.call_json(self.base, "POST", "/v1/chat/completions",
                                       body=dict(CHAT, model="no-such-model"))
        self.assertEqual(status, 400)
        self.assertEqual(data["error"].get("code"), "model_not_found")
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages",
                                       body={"model": "no-such-model", "max_tokens": 10,
                                             "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(status, 400)
        self.assertEqual(data["error"].get("code"), "model_not_found")
        # Anthropic 翻译层 ValueError → 400
        status, _h, data = H.call_json(self.base, "POST", "/v1/messages",
                                       body={"model": "raccoon-8c4485", "messages": []})
        self.assertEqual(status, 400)
        # 未启用 → 503（两面一致）
        H.enable(self.data_dir, enabled=False)
        for path, body in (("/v1/chat/completions", CHAT),
                           ("/v1/messages", {"model": "raccoon-8c4485", "max_tokens": 10,
                                             "messages": [{"role": "user", "content": "hi"}]})):
            status, _h, data = H.call_json(self.base, "POST", path, body=body)
            self.assertEqual(status, 503, path)
            self.assertIn("未启用", data["error"]["message"])


class AdminHardeningTest(GatewayBase):
    """P0-5：带代理转发头就不认环回；管理面写操作要 JSON + 自定义头。"""

    def test_proxy_headers_disable_loopback_bypass(self):
        for header in ("X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP"):
            status, _h, _data = H.call_json(self.base, "GET", "/admin/state",
                                            headers={header: "1.2.3.4"})
            self.assertEqual(status, 401, header)
        status, _h, _data = H.call_json(self.base, "GET", "/admin/state")
        self.assertEqual(status, 200, "纯本机直连仍放行")

    def test_admin_login_rejects_proxied_loopback(self):
        status, _h, _data = H.call_json(self.base, "POST", "/admin/login", body={},
                                        headers={"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(status, 403)

    def test_write_rejects_non_json_content_type(self):
        status, _h, _raw = H.call(self.base, "POST", "/admin/accounts/delete",
                                  raw=b'{"uid":"10086"}', content_type="text/plain",
                                  admin_csrf=False)
        self.assertEqual(status, 415)
        status, _h, data = H.call_json(self.base, "GET", "/admin/accounts")
        self.assertEqual(len(data["accounts"]), 1, "跨站表单不得删号")

    def test_write_rejects_missing_custom_header(self):
        status, _h, _raw = H.call_json(self.base, "POST", "/admin/accounts/delete",
                                       body={"uid": "10086"}, admin_csrf=False)
        self.assertEqual(status, 403)
        status, _h, data = H.call_json(self.base, "GET", "/admin/accounts")
        self.assertEqual(len(data["accounts"]), 1)

    def test_write_with_header_succeeds(self):
        status, _h, _data = H.call_json(self.base, "POST", "/admin/accounts/note",
                                        body={"uid": "10086", "note": "ok"})
        self.assertEqual(status, 200)

    def test_escape_hatch_restores_old_behavior(self):
        os.environ["RACCOON_ALLOW_INSECURE"] = "1"
        self.addCleanup(os.environ.pop, "RACCOON_ALLOW_INSECURE", None)
        status, _h, _data = H.call_json(self.base, "GET", "/admin/state",
                                        headers={"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(status, 200)
        status, _h, _data = H.call_json(self.base, "POST", "/admin/accounts/note",
                                        body={"uid": "10086", "note": "x"},
                                        admin_csrf=False)
        self.assertEqual(status, 200)


class AdminProxyMaskingTest(GatewayBase):
    """P0-8：/admin/state 不回明文代理口令；回填脱敏地址不覆盖落盘明文。"""

    def test_state_masks_and_round_trip_preserves_plaintext(self):
        raccoon_settings.set_proxy_slots(self.data_dir, [
            {"url": "http://user:secret@proxy.example:8080", "name": "出口"}])
        status, _h, data = H.call_json(self.base, "GET", "/admin/state")
        self.assertEqual(status, 200)
        slot = data["proxy_slots"][0]
        self.assertEqual(slot["url"], "http://user:***@proxy.example:8080")
        self.assertNotIn("secret", json.dumps(data, ensure_ascii=False))

        status, _h, _data = H.call_json(self.base, "POST", "/admin/settings",
                                        body={"proxy_slots": [slot]})
        self.assertEqual(status, 200)
        self.assertEqual(raccoon_settings.proxy_slots(self.data_dir)[0]["url"],
                         "http://user:secret@proxy.example:8080",
                         "面板原样回填脱敏地址时不得覆盖落盘明文")

        status, _h, _data = H.call_json(
            self.base, "POST", "/admin/settings",
            body={"proxy_slots": [dict(slot, url="http://user:new@proxy.example:8080")]})
        self.assertEqual(status, 200)
        self.assertEqual(raccoon_settings.proxy_slots(self.data_dir)[0]["url"],
                         "http://user:new@proxy.example:8080",
                         "用户重新输入完整地址时必须覆盖")

    def test_edited_but_still_masked_url_is_rejected(self):
        raccoon_settings.set_proxy_slots(self.data_dir, [
            {"url": "http://user:secret@proxy.example:8080"}])
        status, _h, _data = H.call_json(
            self.base, "POST", "/admin/settings",
            body={"proxy_slots": [{"id": "slot-1",
                                   "url": "http://user:***@other.example:8080"}]})
        self.assertEqual(status, 400, "改了地址却留着脱敏口令必须报错，不能静默丢弃")
        self.assertEqual(raccoon_settings.proxy_slots(self.data_dir)[0]["url"],
                         "http://user:secret@proxy.example:8080")

    def test_slot_max_accounts_bind_cap_returns_400(self):
        H.seed_account(self.data_dir, uid="10087")
        rc.invalidate_pool()
        raccoon_settings.set_proxy_slots(self.data_dir, [
            {"url": "http://127.0.0.1:1080", "max_accounts": 1}])
        slot_id = raccoon_settings.proxy_slots(self.data_dir)[0]["id"]
        status, _h, _data = H.call_json(
            self.base, "POST", "/admin/accounts/proxy",
            body={"uid": "10086", "slot_id": slot_id})
        self.assertEqual(status, 200)
        status, _h, data = H.call_json(
            self.base, "POST", "/admin/accounts/proxy",
            body={"uid": "10087", "slot_id": slot_id})
        self.assertEqual(status, 400)
        self.assertIn("is full", data["error"]["message"])


# ---------------------------------------------------------------------------
# 请求级 deadline 贯穿流式正文（不再只覆盖 open_chat 拿到流之前）
# ---------------------------------------------------------------------------

class StreamBodyDeadlineTest(GatewayBase):
    """CHAT_DEADLINE_SECONDS 到点后，正文阶段也必须 RaccoonTimeout 收尾。"""

    def setUp(self):
        super().setUp()
        self._saved_deadline = gw.CHAT_DEADLINE_SECONDS
        self.addCleanup(lambda: setattr(gw, "CHAT_DEADLINE_SECONDS",
                                        self._saved_deadline))

    def _arm(self, seconds=0.3):
        gw.CHAT_DEADLINE_SECONDS = seconds
        H.enable(self.data_dir, body_timeout_seconds=30, stream_timeout_seconds=30,
                 stream_heartbeat_seconds=0.2)
        rc.invalidate_pool()
        self.state.silence_after_first = 3.0

    def test_openai_stream_body_deadline_writes_error_frame(self):
        self._arm()
        started = time.time()
        status, _h, raw = H.call(self.base, "POST", "/v1/chat/completions",
                                 body=dict(CHAT, stream=True), timeout=20)
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertLess(elapsed, 2.5, "到 deadline 就该收尾，不应等上游 3s 静默结束")
        frames = H.sse_frames(raw)
        errors = [f for f in frames if isinstance(f, dict)
                  and isinstance(f.get("error"), dict)]
        self.assertTrue(errors, "deadline 超时必须写 SSE 错误帧，不能静默截断")
        self.assertIn("总预算", errors[0]["error"]["message"])
        self.assertEqual(frames[-1], "[DONE]")
        rows = []
        usage_path = os.path.join(self.data_dir, "usage.jsonl")
        if os.path.exists(usage_path):
            with open(usage_path, encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh if line.strip()]
        self.assertTrue(rows, "到点收尾也要记 usage")
        self.assertEqual(rows[-1].get("status"), 504)
        self.assertIn("总预算", rows[-1].get("error") or "")

    def test_anthropic_stream_body_deadline_writes_error_event(self):
        self._arm()
        body = {"model": "raccoon-8c4485", "max_tokens": 128, "stream": True,
                "messages": [{"role": "user", "content": "你好"}]}
        started = time.time()
        status, _h, raw = H.call(self.base, "POST", "/v1/messages", body=body,
                                 timeout=20)
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertLess(elapsed, 2.5)
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        errors = [f for f in frames if f.get("type") == "error"]
        self.assertTrue(errors, "Anthropic 面 deadline 超时也要写 error 事件")
        self.assertIn("总预算", errors[0]["error"]["message"])
        self.assertEqual(frames[-1].get("type"), "message_stop")

    def test_pre_first_byte_stall_respects_deadline(self):
        # R-06：总预算必须约束建连+首帧预读；上游首字节前静默超过 deadline 时按 504 收尾
        gw.CHAT_DEADLINE_SECONDS = 0.25
        H.enable(self.data_dir, body_timeout_seconds=30, stream_timeout_seconds=30,
                 stream_heartbeat_seconds=0)
        rc.invalidate_pool()
        self.state.stall_before_first = 3.0
        started = time.time()
        status, _h, data = H.call_json(self.base, "POST", "/v1/chat/completions",
                                       body=dict(CHAT, stream=True), timeout=20)
        elapsed = time.time() - started
        self.assertEqual(status, 504)
        self.assertLess(elapsed, 1.5, "deadline 0.25s 却等了 %.2fs 才返回" % elapsed)
        self.assertIn("总预算", data["error"]["message"])
        self.assertEqual(len(self.chat_requests()), 1, "超过总预算后不得再换号重试")


class KeepAliveRejectTest(GatewayBase):
    """R-01：未读 body 就提前返回必须关连接；keep-alive 下不能把残留 body 当下一请求行。"""

    def _conn(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1],
                                          timeout=10)
        self.addCleanup(conn.close)
        return conn

    def _request(self, conn, method, path, body=None, headers=None):
        data = None
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        hdrs = dict(headers or {})
        if data is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, payload

    def _assert_next_get_ok(self, conn):
        status, _hdrs, raw = self._request(conn, "GET", "/health")
        self.assertEqual(status, 200, raw[:200])

    def test_unauth_chat_reject_closes_connection(self):
        gw.API_KEY = "sk-test"
        conn = self._conn()
        status, hdrs, _raw = self._request(conn, "POST", "/v1/chat/completions",
                                           body=dict(CHAT, stream=False))
        self.assertEqual(status, 401)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")
        self._assert_next_get_ok(conn)

    def test_admin_logout_consumes_body(self):
        conn = self._conn()
        status, hdrs, _raw = self._request(conn, "POST", "/admin/logout", body={},
                                           headers={"X-Raccoon-Admin": "1"})
        self.assertEqual(status, 200)
        self.assertNotEqual(hdrs.get("connection", "").lower(), "close")
        self._assert_next_get_ok(conn)

    def test_admin_unauth_post_closes_connection(self):
        gw.ADMIN_PASSWORD = "pw"
        conn = self._conn()
        status, hdrs, _raw = self._request(conn, "POST", "/admin/accounts/note",
                                           body={"uid": "10086", "note": "x"},
                                           headers={"X-Raccoon-Admin": "1"})
        self.assertEqual(status, 401)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")
        self._assert_next_get_ok(conn)

    def test_unknown_post_closes_connection(self):
        conn = self._conn()
        status, hdrs, _raw = self._request(conn, "POST", "/no-such-endpoint",
                                           body={"a": 1})
        self.assertEqual(status, 404)
        self.assertEqual(hdrs.get("connection", "").lower(), "close")
        self._assert_next_get_ok(conn)


class SecurityHeadersTest(GatewayBase):
    """R-24/R-16：管理 JSON no-store+nosniff；面板安全头且不设会误伤内联脚本的 CSP。"""

    def test_admin_json_no_store_and_nosniff(self):
        status, hdrs, _data = H.call_json(self.base, "GET", "/admin/state")
        self.assertEqual(status, 200)
        self.assertIn("no-store", hdrs.get("Cache-Control", ""))
        self.assertEqual(hdrs.get("X-Content-Type-Options", "").lower(), "nosniff")

    def test_panel_security_headers_do_not_block_inline_script(self):
        status, hdrs, raw = H.call(self.base, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("no-store", hdrs.get("Cache-Control", ""))
        self.assertEqual(hdrs.get("X-Frame-Options", "").upper(), "DENY")
        self.assertEqual(hdrs.get("X-Content-Type-Options", "").lower(), "nosniff")
        self.assertIn("frame-ancestors 'none'", hdrs.get("Content-Security-Policy", ""))
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertNotIn("default-src", csp)
        self.assertNotIn("script-src", csp)
        self.assertIn(b"<script", raw)

    def test_callback_page_has_nosniff_and_csp(self):
        status, hdrs, _raw = H.call(self.base, "GET", "/auth/callback")
        self.assertEqual(status, 400)
        self.assertEqual(hdrs.get("X-Content-Type-Options", "").lower(), "nosniff")
        self.assertIn("default-src 'none'", hdrs.get("Content-Security-Policy", ""))


class HandlerBoundTest(GatewayBase):
    """R-03：backlog 放大 + 连接信号量封顶（超限 503）+ 未鉴权路径 Connection: close。"""

    def test_request_queue_size(self):
        self.assertEqual(self.httpd.request_queue_size, 128)

    def test_unauth_paths_close_connection(self):
        for path in ("/health", "/", "/claim/stay.user.js", "/claim/bm/nope"):
            status, hdrs, _body = H.call(self.base, "GET", path)
            self.assertIn(status, (200, 404), path)
            self.assertEqual(hdrs.get("Connection", "").lower(), "close", path)

    def test_over_limit_returns_503(self):
        saved = gw.MAX_HANDLERS
        gw.MAX_HANDLERS = 1
        srv = None
        slow = None
        try:
            srv = gw.ThreadingHTTPServer(("127.0.0.1", 0), gw.Handler)
            thread = threading.Thread(target=srv.serve_forever, daemon=True,
                                      kwargs={"poll_interval": 0.02})
            thread.start()
            port = srv.server_address[1]
            slow = socket.create_connection(("127.0.0.1", port), timeout=5)
            # 只发头不发 body：handler 读请求体时占住唯一名额
            slow.sendall(b"POST /v1/chat/completions HTTP/1.1\r\n"
                         b"Host: 127.0.0.1\r\nContent-Type: application/json\r\n"
                         b"Content-Length: 100\r\n\r\n")
            time.sleep(0.1)
            probe = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                probe.sendall(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                data = probe.recv(4096)
            finally:
                probe.close()
            self.assertTrue(data.startswith(b"HTTP/1.1 503"), data[:80])
            self.assertIn(b"Connection: close", data)
        finally:
            if slow is not None:
                slow.close()
            if srv is not None:
                srv.shutdown()
                srv.server_close()
            gw.MAX_HANDLERS = saved


class RoundHardeningGatewayTest(GatewayBase):
    """2026-12-28 批次：chat 200901 原地 confirm 重放 / 空 403 WAF 短冷却 / -p 模型改写。"""

    def test_chat_200901_confirms_iam_and_replays_same_token(self):
        self.state.chat_iam_confirm_required = True
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertTrue(self.state.iam_confirmed)
        self.assertEqual(len(self.chat_requests()), 2, "confirm 后应原地重放一次 chat")
        paths = [p for (m, p, *_r) in self.state.requests]
        self.assertIn("/api/web/auth/v1/iam/confirm", paths)
        confirm_at = paths.index("/api/web/auth/v1/iam/confirm")
        self.assertNotIn("/api/web/auth/v1/refresh", paths[confirm_at + 1:],
                         "confirm 后的重放不得强刷 refresh")
        acct = self.pool().accounts[0]
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.cool_until, 0.0)
        self.assertFalse(acct.view()["cooling"])

    def test_empty_403_edge_denied_soft_cooldown_not_auth_penalty(self):
        self.state.chat_edge_denied_once = True
        status, _h, data = self.chat(stream=False)
        self.assertEqual(status, 429)
        msg = str((data.get("error") or {}).get("message") or "")
        self.assertIn("X-TT-System-Error: 3", msg)
        acct = self.pool().accounts[0]
        view = acct.view()
        self.assertTrue(view["cooling"])
        self.assertFalse(view["restricted"])
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.restricted_until, 0.0)
        self.assertAlmostEqual(acct.cool_until - time.time(), 60.0, delta=5)
        self.assertEqual(len(self.chat_requests()), 1)

    def test_chat_rewrites_paid_suffix_for_account_catalog(self):
        acct = self.pool().accounts[0]
        acct.models = [{"id": "sn-x-p", "name": "X Paid"}]
        acct.models_fetched_at = time.time()
        self.pool().version += 1
        status, _h, _data = self.chat(stream=False, model="sn-x")
        self.assertEqual(status, 200)
        self.assertEqual(self.state.last_body.get("model"), "sn-x-p")


class CyclicToolRefGatewayTest(GatewayBase):
    """循环 $ref 工具 schema：同号原地重放一次、成功后同模型预截断。"""

    _PART_REF = "#/$defs/GmailMessagePartRequest"

    def setUp(self):
        super().setUp()
        import raccoon_msg_norm as rmn
        rmn._clear_cyclic_ref_models()

    def tearDown(self):
        import raccoon_msg_norm as rmn
        rmn._clear_cyclic_ref_models()
        super().tearDown()

    def _draft_schema(self):
        part = self._PART_REF
        return {
            "type": "object",
            "required": ["draft_id"],
            "properties": {
                "draft_id": {"type": "string"},
                "payload": {"anyOf": [{"$ref": part}, {"type": "null"}]},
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

    def _tools(self):
        return [
            {"type": "function", "function": {
                "name": "read_file",
                "parameters": {
                    "type": "object",
                    "properties": {"path": {"$ref": "#/$defs/Path"}},
                    "$defs": {"Path": {"type": "string"}},
                },
            }},
            {"type": "function", "function": {
                "name": "update_draft",
                "parameters": self._draft_schema(),
            }},
        ]

    def _anthropic_tools(self):
        return [
            {"name": "update_draft", "description": "d",
             "input_schema": self._draft_schema()},
            {"name": "read_file", "description": "r", "input_schema": {
                "type": "object", "properties": {"path": {"type": "string"}}}},
        ]

    def _anthropic_body(self, stream=False, **over):
        payload = {"model": "raccoon-8c4485", "max_tokens": 128,
                   "messages": [{"role": "user", "content": "你好"}],
                   "tools": self._anthropic_tools(), "stream": stream}
        payload.update(over)
        return payload

    def test_nonstream_cyclic_ref_retried_on_same_account_with_same_params(self):
        self.state.chat_reject_cyclic_tools = True
        status, _h, data = self.chat(
            stream=False, tools=self._tools(), max_tokens=3000,
            raccoon_thinking_level="level_3")
        self.assertEqual(status, 200, data)
        self.assertEqual(data["choices"][0]["message"]["content"], self.state.chat_text)
        self.assertEqual(len(self.chat_requests()), 2)
        b0, b1 = self.state.chat_bodies
        self.assertIn("$ref", json.dumps(b0["tools"]))
        self.assertNotIn("$ref", json.dumps(b1["tools"][1]["function"]["parameters"]))
        self.assertEqual(b1["tools"][0], b0["tools"][0], "非循环工具不得被改写")
        for key in ("model", "max_tokens", "raccoon_thinking_level", "stream"):
            self.assertEqual(b0[key], b1[key], key)
        self.assertFalse(b1["stream"])
        self.assertTrue(all(r[1].startswith("/api/web/llm/v1/")
                            for r in self.chat_requests()))
        acct = self.pool().accounts[0]
        view = acct.view()
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.cool_until, 0.0)
        self.assertFalse(view["cooling"])
        self.assertFalse(view["restricted"])
        self.assertFalse(acct.disabled)
        rows = [r for r in gw.read_usage(20) if r.get("kind") == "chat"]
        self.assertEqual(len(rows), 1, "内部重试只记最终一条 chat 用量")
        self.assertEqual(rows[0]["status"], 200)

    def test_precut_next_request_avoids_failed_roundtrip(self):
        self.state.chat_reject_cyclic_tools = True
        status, _h, _d = self.chat(stream=False, tools=self._tools())
        self.assertEqual(status, 200)
        self.assertEqual(len(self.chat_requests()), 2)
        self.state.requests.clear()
        self.state.chat_bodies.clear()
        status, _h, data = self.chat(stream=False, tools=self._tools())
        self.assertEqual(status, 200, data)
        self.assertEqual(len(self.chat_requests()), 1, "同模型后续请求应直接预截断")
        self.assertEqual(len(self.state.chat_bodies), 1)
        params = self.state.chat_bodies[0]["tools"][1]["function"]["parameters"]
        self.assertNotIn("$ref", json.dumps(params))

    def test_stream_cyclic_ref_retries_before_first_byte(self):
        self.state.chat_reject_cyclic_tools = True
        status, _h, raw = H.call(
            self.base, "POST", "/v1/chat/completions",
            body=dict(CHAT, stream=True, tools=self._tools(),
                      max_tokens=4096, raccoon_thinking_level="level_5"))
        self.assertEqual(status, 200)
        self.assertEqual(H.stream_text(H.sse_frames(raw)), self.state.chat_text)
        self.assertEqual(len(self.chat_requests()), 2)
        self.assertTrue(all(r[1].startswith("/api/web/llm/v2/")
                            for r in self.chat_requests()))
        b0, b1 = self.state.chat_bodies
        self.assertIn("$ref", json.dumps(b0["tools"]))
        self.assertNotIn("$ref", json.dumps(b1["tools"][1]["function"]["parameters"]))
        for key in ("model", "max_tokens", "raccoon_thinking_level", "stream"):
            self.assertEqual(b0[key], b1[key], key)
        self.assertEqual(self.pool().accounts[0].auth_err_count, 0)

    def test_anthropic_nonstream_cyclic_input_schema_recovers(self):
        self.state.chat_reject_cyclic_tools = True
        status, _h, data = H.call_json(
            self.base, "POST", "/v1/messages", body=self._anthropic_body())
        self.assertEqual(status, 200, data)
        self.assertEqual(data["type"], "message")
        self.assertEqual(len(self.chat_requests()), 2)
        b0, b1 = self.state.chat_bodies
        self.assertIn("$ref", json.dumps(b0["tools"]))
        self.assertNotIn("$ref", json.dumps(b1["tools"]))
        self.assertEqual(b0["max_tokens"], b1["max_tokens"])

    def test_anthropic_stream_cyclic_input_schema_recovers(self):
        self.state.chat_reject_cyclic_tools = True
        status, _h, raw = H.call(
            self.base, "POST", "/v1/messages",
            body=self._anthropic_body(stream=True))
        self.assertEqual(status, 200)
        frames = [f for f in H.sse_frames(raw) if isinstance(f, dict)]
        self.assertEqual(frames[-1].get("type"), "message_stop")
        self.assertEqual(H.anthropic_text(frames), self.state.chat_text)
        self.assertEqual(len(self.chat_requests()), 2)
        b1 = self.state.chat_bodies[-1]
        self.assertNotIn("$ref", json.dumps(b1["tools"]))

    def test_cyclic_retry_is_bounded_to_one_attempt_on_persistent_400(self):
        self.state.chat_force_cyclic_400 = True
        status, _h, data = self.chat(stream=False, tools=self._tools())
        self.assertEqual(status, 400, data)
        self.assertIn("cyclic $ref", json.dumps(data, ensure_ascii=False))
        self.assertEqual(len(self.chat_requests()), 2,
                         "首次截断重放后仍 400：截断后无环可再截，必须立即停手")
        acct = self.pool().accounts[0]
        self.assertEqual(acct.auth_err_count, 0)
        self.assertEqual(acct.cool_until, 0.0)

    def test_non_cyclic_400_is_not_retried(self):
        self.state.chat_http_error = (400, {"error": {
            "message": "unsupported parameter foo", "type": "invalid_request_error"}})
        status, _h, _data = self.chat(stream=False, tools=self._tools())
        self.assertEqual(status, 400)
        self.assertEqual(len(self.chat_requests()), 1)
        import raccoon_msg_norm as rmn
        self.assertFalse(rmn.cyclic_ref_model_known("raccoon-8c4485"))
