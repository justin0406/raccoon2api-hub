# -*- coding: utf-8 -*-
"""claim_slider 纯函数单测（不联网、不起浏览器）。

覆盖 tools/claim_slider/raccoon_claim_slider.py 里决定「今天领到没有」的
两个纯函数：_bill_day（北京时间账单日）与 _grant_total（当日 daily_grant 合计）。
"""

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for path in (ROOT, os.path.join(ROOT, "tools", "claim_slider")):
    if path not in sys.path:
        sys.path.insert(0, path)

import raccoon_claim_slider as slider  # noqa: E402


class BillDayTests(unittest.TestCase):
    def test_utc_iso_convert_to_beijing(self):
        # UTC 16:30 = 北京时间次日 00:30 → 账单日算次日
        self.assertEqual(slider._bill_day({"created_at": "2026-12-22T16:30:00Z"}), "2026-12-23")
        self.assertEqual(slider._bill_day({"created_at": "2026-12-22T15:59:59Z"}), "2026-12-22")

    def test_offset_iso_convert(self):
        self.assertEqual(slider._bill_day({"created_at": "2026-12-23T00:30:00+08:00"}), "2026-12-23")

    def test_grant_at_fallback(self):
        self.assertEqual(slider._bill_day({"grant_at": "2026-12-23 09:00:00"}), "2026-12-23")

    def test_missing_and_invalid(self):
        self.assertEqual(slider._bill_day({}), "")
        self.assertEqual(slider._bill_day({"created_at": None}), "")
        self.assertEqual(slider._bill_day({"created_at": 12345}), "")
        # 解析失败退回前 10 个字符（不抛异常）
        self.assertEqual(slider._bill_day({"created_at": "not-a-date"}), "not-a-date")

    def test_beijing_today_shape(self):
        self.assertRegex(slider.beijing_today(), r"^\d{4}-\d{2}-\d{2}$")


class GrantTotalTests(unittest.TestCase):
    TODAY = "2026-12-23"

    def test_sums_only_today_positive_daily_grant(self):
        items = [
            {"biz_type": "daily_grant", "points": 300, "created_at": "2026-12-23T00:05:00Z"},
            {"biz_type": "daily_grant", "points": 100, "created_at": "2026-12-23T10:00:00Z"},
            {"biz_type": "daily_grant", "points": 300, "created_at": "2026-12-22T00:05:00Z"},  # 昨天
            {"biz_type": "chat", "points": 300, "created_at": "2026-12-23T00:06:00Z"},        # 非发放
            {"biz_type": "daily_grant", "points": 0, "created_at": "2026-12-23T00:07:00Z"},   # 非正
            {"biz_type": "daily_grant", "points": -50, "created_at": "2026-12-23T00:08:00Z"},
            "garbage", None,
            {"biz_type": "daily_grant", "points": "bad", "created_at": "2026-12-23T00:09:00Z"},
        ]
        total, rows = slider._grant_total(items, self.TODAY)
        self.assertEqual(total, 400)
        self.assertEqual(len(rows), 2)
        self.assertEqual(sorted(r["points"] for r in rows), [100, 300])

    def test_event_name_fallback_when_biz_type_missing(self):
        items = [
            {"event_name": "每日积分发放", "points": 300, "created_at": "2026-12-23T01:00:00Z"},
            {"event_name": "其它事件", "points": 300, "created_at": "2026-12-23T01:00:00Z"},
        ]
        total, rows = slider._grant_total(items, self.TODAY)
        self.assertEqual(total, 300)
        self.assertEqual(len(rows), 1)

    def test_event_name_not_used_when_biz_type_present(self):
        items = [{"biz_type": "other", "event_name": "每日积分发放", "points": 300,
                  "created_at": "2026-12-23T01:00:00Z"}]
        total, rows = slider._grant_total(items, self.TODAY)
        self.assertEqual(total, 0)
        self.assertEqual(rows, [])

    def test_empty_and_none(self):
        self.assertEqual(slider._grant_total(None, self.TODAY), (0, []))
        self.assertEqual(slider._grant_total([], self.TODAY), (0, []))

    def test_timezone_boundary_counts_into_beijing_day(self):
        # UTC 12-22 16:30 → 北京 12-23 00:30，应计入 12-23
        items = [{"biz_type": "daily_grant", "points": 300,
                  "created_at": "2026-12-22T16:30:00Z"}]
        total, _ = slider._grant_total(items, self.TODAY)
        self.assertEqual(total, 300)


class ClaimBusinessDayAndCookieTests(unittest.TestCase):
    def test_claim_business_day_ms_and_seconds(self):
        import datetime
        tz = datetime.timezone(datetime.timedelta(hours=8))
        ms = int(datetime.datetime(2026, 12, 23, tzinfo=tz).timestamp() * 1000)
        self.assertEqual(slider._claim_business_day({"business_date_timestamp": ms}), "2026-12-23")
        self.assertEqual(slider._claim_business_day({"business_date_timestamp": ms // 1000}), "2026-12-23")
        self.assertEqual(slider._claim_business_day({"business_date": "2026-12-23T00:00:00+08:00"}), "2026-12-23")
        self.assertEqual(slider._claim_business_day({}), "")

    def test_build_context_cookies_personal_has_office_identity(self):
        cookies = slider.build_context_cookies("tok")
        by = {c["name"]: c["value"] for c in cookies}
        self.assertEqual(by, {"xhx_token": "tok", "raccoon_token": "tok",
                              "office_identity": "personal"})
        self.assertTrue(all(c["domain"] == ".xiaohuanxiong.com" for c in cookies))

    def test_build_context_cookies_org_keeps_raccoon_org(self):
        by = {c["name"]: c["value"] for c in slider.build_context_cookies("tok", "acme")}
        self.assertEqual(by.get("raccoon_org"), "acme")
        self.assertNotIn("office_identity", by)

    def test_needs_terms_page(self):
        self.assertTrue(slider.needs_terms_page("https://xiaohuanxiong.com/agreement"))
        self.assertTrue(slider.needs_terms_page("https://xiaohuanxiong.com/work/home", True))
        self.assertFalse(slider.needs_terms_page("https://xiaohuanxiong.com/work/home", False))


if __name__ == "__main__":
    unittest.main(verbosity=2)
