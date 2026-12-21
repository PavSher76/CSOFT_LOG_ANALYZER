"""Регрессии отчётной аналитики TODO2: периоды, классы отказов, агрегаты и LLM."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyzer.analytics import analytics, ranking_page
from analyzer.deep_advice import fact_pack, validate_report
from analyzer.demo_data import write_demo
from analyzer.flexcodes import classify_denial
from analyzer.insights import denial_report, lifecycle_report, pools_report
from analyzer.periods import resolve_period
from analyzer.service import query_from_values
from tests.support import load_demo, prepare_db, write_log, ingest_logs


class PeriodTests(unittest.TestCase):
    def test_month_and_quarter_bounds_are_inclusive(self):
        month = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(month["from_day"], "2026-11-09")
        self.assertEqual(month["to_day"], "2026-12-08")
        self.assertEqual(month["days"], 30)
        self.assertTrue(month["incomplete_last_day"])
        quarter = resolve_period(
            period="quarter", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(quarter["from_day"], "2026-09-10")
        self.assertEqual(quarter["days"], 90)
        all_period = resolve_period(
            period="all", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(all_period["from_day"], "2024-12-23")
        self.assertEqual(all_period["granularity"], "month")

    def test_short_history_and_missing_previous(self):
        short = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2026-12-01T00:00:00+03:00", last_msk="2026-12-08T11:00:00+03:00",
        )
        self.assertEqual(short["from_day"], "2026-12-01")
        self.assertTrue(short["short_history"])
        self.assertFalse(short["previous"]["available"])

    def test_leap_day_and_empty(self):
        leap = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2024-02-01T00:00:00+03:00", last_msk="2024-03-01T10:00:00+03:00",
        )
        self.assertEqual(leap["from_day"], "2024-02-01")
        empty = resolve_period(period="month", from_=None, to=None, first_msk=None, last_msk=None)
        self.assertTrue(empty["empty"])


class DenialClassTests(unittest.TestCase):
    def test_known_codes_and_ambiguous_text(self):
        self.assertEqual(classify_denial("Licensed number of users already reached", "-4")["class"], "capacity")
        self.assertEqual(classify_denial("All licenses are reserved for others.", "-101")["class"], "reserved")
        self.assertEqual(classify_denial("User/host on EXCLUDE list for feature.", "-38")["class"], "access")
        self.assertEqual(classify_denial("License server system does not support this version of this feature.", "-25")["class"], "version")
        ambiguous = classify_denial("User/host on EXCLUDE list for feature.", "-4")
        self.assertEqual(ambiguous["class"], "unknown")
        self.assertTrue(ambiguous["ambiguous"])
        self.assertEqual(classify_denial("", "")["class"], "unknown")


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_classes_sum_and_period_default_api(self):
        write_demo(self.logs)
        load_demo(self.logs)
        report = analytics(None, query_from_values())
        self.assertEqual(report["totals"]["attempts"], 16)
        self.assertEqual(report["totals"]["denials"], 4)
        classes = denial_report(None, query_from_values())
        self.assertTrue(classes["class_sum_matches"])
        self.assertEqual(classes["class_sum"], classes["denials"])
        self.assertGreaterEqual({row["class"] for row in classes["classes"]}, {"capacity"})
        month = analytics(None, query_from_values(period="month"))
        self.assertEqual(month["period"]["period"], "month")
        self.assertEqual(month["totals"]["attempts"], 16)
        filtered = analytics(None, query_from_values(denial_class="capacity"))
        self.assertEqual(filtered["totals"]["attempts"], 15)
        self.assertEqual(filtered["totals"]["denials"], 3)
        self.assertEqual(filtered["totals"]["checkouts"], 11)
        self.assertEqual(filtered["totals"]["denial_rate_scope"], "class_of_attempts")

    def test_lifecycle_separates_events_and_sessions(self):
        write_demo(self.logs)
        load_demo(self.logs)
        life = lifecycle_report(None, query_from_values())
        self.assertIn("checkouts", life["events"])
        self.assertIn("closed", life["sessions"])
        self.assertNotEqual(life["events"]["checkouts"], life["sessions"]["closed"])

    def test_unknown_capacity_is_not_peak(self):
        write_demo(self.logs)
        load_demo(self.logs)
        pools = pools_report(None, query_from_values())
        self.assertTrue(pools["pools"])
        self.assertTrue(all(item["capacity_known"] is False for item in pools["pools"]))
        self.assertTrue(all("пик" in item["observed_peak_note"] for item in pools["pools"]))

    def test_partial_returns_are_marked(self):
        prepare_db()
        write_log(self.logs / "s.log", [
            '10:00:00 (csoft) OUT: "F" u@h (2 licenses)',
            '11:00:00 (csoft) IN: "F" u@h (1 license)',
        ], header=True)
        ingest_logs(self.logs)
        life = lifecycle_report(None, query_from_values())
        self.assertEqual(life["events"]["issued"], 2)
        self.assertEqual(life["events"]["returned"], 1)

    def test_ranking_page_sorts_by_denial_rate(self):
        write_demo(self.logs)
        load_demo(self.logs)
        page = ranking_page(None, query_from_values(), kind="features", sort="rate", limit=10)
        self.assertGreaterEqual(page["total"], 1)
        rates = [row["denial_rate"] for row in page["rows"]]
        self.assertEqual(rates, sorted(rates, reverse=True))


class LlmValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)
        write_demo(self.logs)
        load_demo(self.logs)
        self.pack = fact_pack(None, query_from_values())

    def tearDown(self):
        self.tmp.cleanup()

    def test_invented_number_and_access_purchase_are_rejected(self):
        bad = {
            "summary": "Отказов 999999",
            "denials": "текст",
            "pools": "текст",
            "lifecycle": "текст",
            "management": "текст",
            "recommendations": [{
                "priority": "high",
                "server": "lic-vld-03",
                "feature": "MSCS_Cable",
                "reason_class": "access",
                "fact_ids": ["kpi.denials"],
                "action": "Нужно купить ещё лицензии",
                "expected_effect": "снижение отказов",
                "applicability": "всегда",
                "metric": "отказы",
            }],
            "action_plan": {"days_7": [], "days_30": [], "days_90": [], "hypotheses": [], "roles": []},
            "confidence": "гипотеза",
        }
        checked = validate_report(bad, self.pack)
        self.assertFalse(checked["ok"])
        self.assertTrue(checked["issues"])
        dated = dict(bad)
        dated["summary"] = "Период 2026-11-09 — 2026-12-08, отказов 4"
        dated["recommendations"] = []
        allowed = validate_report(dated, self.pack)
        self.assertNotIn("Неподтверждённое число 2026", allowed["issues"])

    def test_missing_model_keeps_facts(self):
        from analyzer.deep_advice import latest_report

        with patch("analyzer.deep_advice.status", return_value={"ok": False, "error": "нет модели", "model": None, "host": "http://127.0.0.1"}):
            payload = latest_report(None, query_from_values())
        self.assertTrue(payload["facts_available"])
        self.assertFalse(payload["llm"]["ok"])
        self.assertTrue(self.pack["facts"])


if __name__ == "__main__":
    unittest.main()
