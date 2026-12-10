"""Сводка нескольких серверов на одной шкале МСК."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from analyzer.demo_data import write_demo
from analyzer.service import ingest, query_from_values, summary, users
from tests.support import load_demo


class DemoReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logs = self.root / "log_data"
        self.db = None
        write_demo(self.logs)
        load_demo(self.logs)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unified_msk_summary(self):
        report = summary(self.db, query_from_values())
        self.assertEqual(report["checkouts"], 11)
        self.assertEqual(report["denials"], 4)
        self.assertEqual(report["queued"], 1)
        self.assertEqual(report["attempts"], 16)
        self.assertEqual(report["users"], 9)
        self.assertEqual(report["hosts"], 12)
        self.assertEqual(report["peak_concurrent"], 3)
        self.assertEqual(report["peak_at"], "2026-12-09T09:06:40+03:00")
        self.assertEqual(report["interrupted_sessions"], 1)
        self.assertEqual(report["open_sessions"], 0)
        self.assertAlmostEqual(report["denial_rate"], 0.25)

    def test_same_person_on_three_servers(self):
        payload = users(self.db, query_from_values())
        ivanov = next(item for item in payload["users"] if item["username"] == "ivanov")
        self.assertEqual(ivanov["checkouts"], 4)
        self.assertEqual(ivanov["denials"], 0)
        self.assertCountEqual(ivanov["servers"], ["lic-ekb-02", "lic-msk-01", "lic-vld-03"])
        self.assertEqual(ivanov["last_status"], "in")

        kim = next(item for item in payload["users"] if item["username"] == "kim")
        self.assertEqual(kim["last_status"], "interrupted")

        orlov = next(item for item in payload["users"] if item["username"] == "orlov")
        self.assertEqual(orlov["last_status"], "queued")

    def test_second_ingest_does_not_duplicate(self):
        asyncio.run(ingest(self.logs))
        report = summary(self.db, query_from_values())
        self.assertEqual(report["checkouts"], 11)
        self.assertEqual(report["attempts"], 16)

    def test_server_filter_keeps_only_that_clock(self):
        report = summary(self.db, query_from_values(servers="lic-vld-03"))
        self.assertEqual(report["checkouts"], 3)
        self.assertEqual(report["denials"], 1)
        self.assertEqual(report["queued"], 1)


if __name__ == "__main__":
    unittest.main()
