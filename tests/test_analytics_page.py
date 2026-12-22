"""Проверки агрегатов новой страницы аналитики на тестовой PostgreSQL."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi import HTTPException

from analyzer.analytics import analytics
from analyzer.demo_data import write_demo
from analyzer.service import query_from_values
from analyzer.web import analytics_page, api_analytics, index
from tests.support import ingest_logs, load_demo, prepare_db, write_log


class AnalyticsPageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_aggregates_and_filters(self):
        write_demo(self.logs)
        load_demo(self.logs)
        report = analytics(None, query_from_values())
        self.assertEqual(report["totals"]["attempts"], 16)
        self.assertEqual(report["totals"]["issued"], 11)
        self.assertEqual(report["totals"]["denials"], 4)
        self.assertEqual(report["totals"]["users"], 9)
        self.assertEqual(sum(row["attempts"] for row in report["trend"]), 16)
        self.assertEqual(sum(row["attempts"] for row in report["heatmap"]), 16)
        self.assertEqual(sum(row["denials"] for row in report["servers"]), 4)
        self.assertEqual({row["code"]: row["count"] for row in report["denial_codes"]}, {"-4": 3, "-39": 1})
        filtered = analytics(None, query_from_values(servers="lic-vld-03", feature="MSCS_Cable"))
        self.assertEqual(filtered["totals"]["attempts"], 4)
        self.assertEqual([row["id"] for row in filtered["servers"]], ["lic-vld-03"])
        self.assertEqual([row["id"] for row in filtered["features"]], ["MSCS_Cable"])
        self.assertEqual(analytics(None, query_from_values(servers="-"))["totals"]["attempts"], 0)
        # Поиск соответствует существующему фильтру по подстроке: orlov и orlova.
        self.assertEqual(analytics(None, query_from_values(user="ORLOV"))["totals"]["attempts"], 3)
        self.assertEqual(analytics(None, query_from_values(exact="ORLOV"))["totals"]["attempts"], 2)

    def test_license_hours_use_clipped_interval_and_quantity(self):
        prepare_db()
        write_log(self.logs / "s.log", [
            '10:00:00 (csoft) OUT: "F" u@h (2 licenses)',
            '12:00:00 (csoft) IN: "F" u@h (2 licenses)',
        ], header=True)
        ingest_logs(self.logs)
        window = query_from_values(from_="2026-12-09T10:30:00+03:00", to="2026-12-09T11:30:00+03:00")
        self.assertEqual(analytics(None, window)["sessions"]["license_hours"], 2)
        self.assertEqual(analytics(None, window)["sessions"]["closed"], 0)
        full = analytics(None, query_from_values())
        self.assertEqual(full["sessions"]["license_hours"], 4)
        self.assertEqual(full["sessions"]["closed"], 1)
        self.assertEqual(full["sessions"]["duration"][2]["count"], 1)

    def test_page_and_api_contract(self):
        write_demo(self.logs)
        load_demo(self.logs)
        page = Path(analytics_page().path)
        html = page.read_text(encoding="utf-8")
        self.assertIn("Аналитика данных", html)
        self.assertNotIn("Сводка обращений", html)
        start = Path(index().path).read_text(encoding="utf-8")
        self.assertEqual(Path(index().path), page)
        self.assertIn("Аналитика данных", start)
        self.assertNotIn("Сводка обращений", start)
        self.assertTrue((page.parent / "analytics.js").is_file())
        self.assertTrue((page.parent / "analytics.css").is_file())
        with self.assertRaises(HTTPException) as error:
            api_analytics(from_="invalid")
        self.assertEqual(error.exception.status_code, 422)
        self.assertEqual(api_analytics(from_=None, servers="-")["trend"], [])
        self.assertEqual(api_analytics(from_=None, exact="orlov")["totals"]["attempts"], 2)
        self.assertEqual(api_analytics(from_="2026-12-08", to="2026-12-10")["totals"]["attempts"], 16)


if __name__ == "__main__":
    unittest.main()
