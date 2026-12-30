# -*- coding: utf-8 -*-
"""侧车/滑块：录播响应与 DOM 几何 fixture 离线回放（不联网、不启 Playwright）。

覆盖协议判定最脆的几处：
  * claim_sidecar.probe_from_responses / classify_probe / probe_account
  * claim_slider._parse_claim_response / _terminal_claim / _decide_claim_outcome
  * claim_slider._slider_drag_plan / drag_slider（假 page 记录鼠标事件）
"""

import json
import os
import random
import sys
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for path in (ROOT, os.path.join(ROOT, "sidecar", "claim"),
             os.path.join(ROOT, "tools", "claim_slider")):
    if path not in sys.path:
        sys.path.insert(0, path)

import claim_sidecar as cs  # noqa: E402
import raccoon_claim_slider as slider  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures", "claim")


def _load(name):
    with open(os.path.join(FIXTURES, name), "r", encoding="utf-8") as fh:
        return json.load(fh)


class _FakeResponse(object):
    def __init__(self, url, status, payload=None, raises=False):
        self.url = url
        self.status = status
        self._payload = payload
        self._raises = raises

    def json(self):
        if self._raises:
            raise ValueError("no json body")
        return self._payload


class SidecarReplayTest(unittest.TestCase):
    def setUp(self):
        self.fixture = _load("sidecar_replay.json")
        self.today = self.fixture["today"]

    def test_probe_from_recorded_responses_and_classify(self):
        for name, case in self.fixture["scenarios"].items():
            with self.subTest(scenario=name):
                out = cs.probe_from_responses(
                    case["setting_info"], case["bills"], self.today)
                exp = case["expect"]
                for key in ("http", "error", "enabled", "status", "points",
                            "available_points", "bill_points_today"):
                    self.assertEqual(out.get(key), exp[key], key)
                verdict, credit, message = cs.classify_probe(out)
                self.assertEqual(verdict, exp["verdict"])
                self.assertEqual(credit, exp["credit"])
                if verdict != "claimable":
                    self.assertTrue(message)
                else:
                    self.assertEqual(message, "")

    def test_probe_account_replays_http_fixture_paths(self):
        for name, case in self.fixture["scenarios"].items():
            with self.subTest(scenario=name):
                calls = []
                mapping = {
                    "/api/web/office/v3/setting_info": case["setting_info"],
                    cs.INCOME_BILLS_PATH: case["bills"],
                    cs.INCOME_BILLS_V2_PATH: case["bills"],
                }

                def fake_get(doc, path, timeout=15):
                    calls.append(path)
                    return mapping[path]

                with mock.patch.object(cs, "_api_get", side_effect=fake_get):
                    out = cs.probe_account({"access_token": "fixture-token"},
                                           self.today)
                expected_calls = ["/api/web/office/v3/setting_info",
                                  cs.INCOME_BILLS_PATH]
                if case["bills"].get("http") != 200:
                    expected_calls.append(cs.INCOME_BILLS_V2_PATH)
                self.assertEqual(calls, expected_calls)
                own = cs.probe_from_responses(
                    case["setting_info"], case["bills"], self.today)
                self.assertEqual(out, own)


class SliderReplayTest(unittest.TestCase):
    def setUp(self):
        self.fixture = _load("slider_replay.json")
        self.dom = _load("slider_dom_geometry.json")
        self._saved_log = slider.log
        slider.log = lambda message: None
        self.addCleanup(lambda: setattr(slider, "log", self._saved_log))

    def test_parse_and_terminal_replay_recorded_responses(self):
        run = slider.ClaimRun(
            types.SimpleNamespace(origin=slider.DEFAULT_ORIGIN), "tok", "1001")
        for row in self.fixture["recorded_responses"]:
            run.on_response(_FakeResponse(row["url"], row["status"], row["payload"]))
        recs = run.responses
        self.assertEqual([r["kind"] for r in recs],
                         ["prepare", "claim", "claim"])
        self.assertEqual(recs[0]["code"], 0)
        self.assertEqual(recs[0]["data"]["status"], "ready")
        self.assertEqual(recs[0]["data"]["available_points"], 1234.5)
        self.assertEqual(recs[1]["code"], 1000201)
        self.assertEqual(recs[1]["biz"], "CAPTCHA")
        self.assertEqual(recs[1]["message"], "验证码验证失败")
        self.assertEqual(len(run.claim_responses()), 2)
        # 1000201 不是终止帧；1000205 才是
        self.assertEqual(run.terminal_claim()["code"], 1000205)
        # 非 daily-claim 响应被忽略
        run.on_response(_FakeResponse(
            "https://xiaohuanxiong.com/api/web/points/v1/bills", 200, {"code": 0}))
        self.assertEqual(len(run.responses), 3)
        # 畸形/不可解析响应退化为空记录而不是抛异常
        run.on_response(_FakeResponse(
            "https://xiaohuanxiong.com/api/web/points/v2/daily-claim?t=9",
            200, ["not", "a", "dict"]))
        run.on_response(_FakeResponse(
            "https://xiaohuanxiong.com/api/web/points/v2/daily-claim?t=10",
            502, raises=True))
        self.assertEqual(run.responses[-2]["code"], None)
        self.assertEqual(run.responses[-2]["message"], "")
        self.assertEqual(run.responses[-1]["http"], 502)
        self.assertIsNone(run.responses[-1].get("data"))

    def test_terminal_claim_prefers_first_terminal_and_ignores_prepare(self):
        responses = [
            {"kind": "prepare", "code": 0},
            {"kind": "claim", "code": 1000201},
            {"kind": "claim", "code": 1000204},
            {"kind": "claim", "code": 1000205},
        ]
        self.assertEqual(slider._terminal_claim(responses)["code"], 1000204)
        self.assertIsNone(slider._terminal_claim([
            {"kind": "prepare", "code": 0},
            {"kind": "claim", "code": 1000201},
            {"kind": "claim", "code": 1000206},
            "garbage", None,
        ]))
        self.assertIsNone(slider._terminal_claim(None))

    def test_outcome_replay_all_recorded_scenarios(self):
        for name, case in self.fixture["outcomes"].items():
            with self.subTest(scenario=name):
                decision = slider._decide_claim_outcome(
                    case["claims"], case["after"], case["bills_after"],
                    fallback_points=case["fallback_points"], today=self.fixture["today"])
                self.assertEqual(decision, case["expect"])
        # prepare 记录不参与最终 claim 判定
        decision = slider._decide_claim_outcome(
            [{"kind": "prepare", "code": 0}], {}, {"grant_points_today": 0},
            fallback_points=0)
        self.assertEqual(decision["outcome"], "failed")

    def test_dom_geometry_replay_plan(self):
        for name, case in self.dom["scenarios"].items():
            with self.subTest(scenario=name):
                geom = case["geom"]
                viewport = case["viewport"]
                plan = slider._slider_drag_plan(
                    geom, viewport, rng=random.Random(1234))
                if case["expect"].get("skipped"):
                    self.assertIsNone(plan)
                    continue
                self.assertIsNotNone(plan)
                self.assertEqual(plan["basis"], case["expect"]["basis"])
                s = geom["slider"]
                start_x = plan["start_x"]
                self.assertGreaterEqual(start_x, s["x"] + s["w"] * 0.50 - 1e-9)
                self.assertLessEqual(start_x, s["x"] + s["w"] * 0.58 + 1e-9)
                if plan["basis"] == "wrapper":
                    raw_end = geom["wrapper"]["right"] - s["w"] * 0.50
                elif plan["basis"] == "track":
                    raw_end = min(geom["track"]["right"] + 8.0,
                                  viewport["width"] - 3)
                else:
                    raw_end = start_x
                expected_end = max(start_x + 30.0,
                                   min(raw_end, viewport["width"] - 3))
                self.assertAlmostEqual(plan["end_x"], expected_end, places=6)

    def test_drag_slider_replays_with_fake_page_no_playwright(self):
        class _Mouse(object):
            def __init__(self):
                self.events = []

            def move(self, x, y, steps=1):
                self.events.append(("move", x, y, steps))

            def down(self):
                self.events.append(("down",))

            def up(self):
                self.events.append(("up",))

        class _Page(object):
            def __init__(self, viewport):
                self.viewport_size = viewport
                self.mouse = _Mouse()

        layout = self.dom["scenarios"]["wrapper_layout"]
        page = _Page(layout["viewport"])
        with mock.patch.object(slider.time, "sleep", lambda _s: None):
            result = slider.drag_slider(
                page, layout["geom"], rng=random.Random(7))
        kinds = [e[0] for e in page.mouse.events]
        self.assertEqual(kinds.count("down"), 1)
        self.assertEqual(kinds.count("up"), 1)
        self.assertEqual(kinds[-1], "up")
        self.assertTrue(kinds[0] == "move")
        self.assertGreater(kinds.count("move"), result["steps"])
        self.assertGreaterEqual(result["steps"], 56)
        self.assertLessEqual(result["steps"], 68)
        self.assertGreater(result["distance"], 0.0)
        self.assertEqual(result["start_x"], round(result["end_x"] - result["distance"], 1))
        # 隐藏滑块：不产生任何鼠标动作
        hidden = self.dom["scenarios"]["hidden"]
        page2 = _Page(hidden["viewport"])
        with mock.patch.object(slider.time, "sleep", lambda _s: None):
            skipped = slider.drag_slider(page2, hidden["geom"],
                                         rng=random.Random(7))
        self.assertTrue(skipped.get("skipped"))
        self.assertEqual(page2.mouse.events, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)


class ClaimBusyCodeTest(unittest.TestCase):
    """1000208：领取服务繁忙/暂不可用 → retryable，不是验证码或票据过期。"""

    def test_1000208_outcome_is_retryable_and_not_terminal(self):
        claim = {"kind": "claim", "code": 1000208,
                 "message": "领取服务繁忙，请稍后再试"}
        self.assertIsNone(slider._terminal_claim([claim]))
        out = slider._decide_claim_outcome([claim], {}, {"grant_points_today": 0})
        self.assertEqual(out["outcome"], "retryable")
        self.assertIn("1000208", out["message"])
        self.assertIn("领取服务繁忙", out["message"])
        self.assertFalse(out.get("ok"))
        # 账单已实到账时仍优先判已到账（原优先级不变）
        settled = slider._decide_claim_outcome(
            [claim], {}, {"grant_points_today": 300})
        self.assertEqual(settled["outcome"], "claimed")
        self.assertEqual(settled["credit"], 300)
        # 1000202/1000206 原有可重试口径不变
        for code in (1000202, 1000206):
            got = slider._decide_claim_outcome([{"kind": "claim", "code": code}], {}, {})
            self.assertEqual(got["outcome"], "retryable", code)
