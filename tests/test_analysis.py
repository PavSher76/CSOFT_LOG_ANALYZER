"""Сводка нескольких серверов на одной шкале МСК."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

from analyzer.demo_data import write_demo
from analyzer.service import concurrency, ingest, query_from_values, summary, users
from tests.support import ingest_logs, load_demo, prepare_db, write_log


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


class ConcurrencyChartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)
        prepare_db()

    def tearDown(self):
        self.tmp.cleanup()

    def test_checkout_and_return_in_same_second_end_at_zero(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:01:00 (csoft) IN: "F" a@h',
                "10:02:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        ingest_logs(self.logs)
        payload = concurrency(None, query_from_values())
        self.assertEqual(payload["peak"], 1)
        self.assertEqual(payload["points"][-1]["total"], 0)
        later = [point for point in payload["points"] if point["t"] > "2026-12-09T10:01:00+03:00"]
        self.assertTrue(all(point["total"] == 0 for point in later))

    def test_session_still_held_at_window_end(self):
        write_log(
            self.logs / "s.log",
            [
                '10:00:00 (csoft) OUT: "F" a@h',
                '12:00:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        payload = concurrency(
            None,
            query_from_values(from_="2026-12-09T10:00:00+03:00", to="2026-12-09T11:00:00+03:00"),
        )
        at_end = [point for point in payload["points"] if point["t"] == "2026-12-09T11:00:00+03:00"]
        self.assertTrue(at_end)
        self.assertEqual(at_end[-1]["total"], 1)
        self.assertEqual(payload["peak"], 1)

    def test_window_edges_and_covering_session(self):
        write_log(
            self.logs / "s.log",
            [
                '10:00:00 (csoft) OUT: "F" a@h',
                '10:30:00 (csoft) OUT: "F" b@h2',
                '11:00:00 (csoft) IN: "F" b@h2',
                '12:00:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        payload = concurrency(
            None,
            query_from_values(from_="2026-12-09T10:30:00+03:00", to="2026-12-09T11:00:00+03:00"),
        )
        self.assertEqual(payload["peak"], 2)
        start = next(point for point in payload["points"] if point["t"] == "2026-12-09T10:30:00+03:00")
        end = [point for point in payload["points"] if point["t"] == "2026-12-09T11:00:00+03:00"][-1]
        self.assertEqual(start["total"], 2)
        self.assertEqual(end["total"], 1)

    def test_simultaneous_features_do_not_go_negative(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:01:00 (csoft) OUT: "G" b@h2',
                '10:01:00 (csoft) IN: "F" a@h',
                '10:02:00 (csoft) IN: "G" b@h2',
            ],
        )
        ingest_logs(self.logs)
        payload = concurrency(None, query_from_values())
        self.assertTrue(all(point["total"] >= 0 for point in payload["points"]))
        self.assertGreaterEqual(payload["peak"], 1)


if __name__ == "__main__":
    unittest.main()

