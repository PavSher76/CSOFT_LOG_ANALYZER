"""Нагрузочные и потоковые проверки отчёта."""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from analyzer.capacity import assess
from analyzer.service import concurrency, export_csv, query_from_values, summary, user_events
from analyzer.store import connect
from tests.support import ingest_logs, prepare_db, write_log


def _rss_kb() -> int:
    output = subprocess.check_output(["ps", "-o", "rss=", "-p", str(os.getpid())], text=True)
    return int(output.strip())


def _clock(index: int) -> str:
    day = 9 + index // 86400
    rest = index % 86400
    hour, rem = divmod(rest, 3600)
    minute, second = divmod(rem, 60)
    return f"{hour:02d}:{minute:02d}:{second:02d}", day


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name) / "log_data"
        self.logs.mkdir()
        prepare_db()

    def tearDown(self):
        self.tmp.cleanup()

    def test_generated_set_matches_known_peak_and_capacity(self):
        lines = [
            "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
            "10:00:01 (lmgrd) FlexNet Licensing (v11.19) started on HOST (IBM PC) (12/9/2026)",
        ]
        users = 200
        rounds = 300
        stamp = 10 * 3600
        for round_no in range(rounds):
            clock, day = _clock(stamp)
            if round_no and stamp % 86400 == 0:
                lines.append(f"{clock} (csoft) TIMESTAMP 12/{day}/2026")
            for user in range(users):
                lines.append(f'{clock} (csoft) OUT: "F" u{user}@h{user}')
            stamp += 1
            clock, day = _clock(stamp)
            if stamp % 86400 == 0:
                lines.append(f"{clock} (csoft) TIMESTAMP 12/{day}/2026")
            for user in range(users):
                lines.append(f'{clock} (csoft) IN: "F" u{user}@h{user}')
            stamp += 1
        for extra in range(30001):
            clock, day = _clock(stamp)
            if stamp % 86400 == 0:
                lines.append(f"{clock} (csoft) TIMESTAMP 12/{day}/2026")
            lines.append(
                f'{clock} (csoft) DENIED: "F" d{extra}@hd (Licensed number of users already reached. (-4,342))'
            )
            stamp += 1
        path = self.logs / "s.log"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        started = time.perf_counter()
        ingest_logs(self.logs)
        ingest_sec = time.perf_counter() - started
        connection = connect()
        try:
            events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            sessions = int(connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
        finally:
            connection.close()
        self.assertGreaterEqual(events, 150_000)
        self.assertGreaterEqual(sessions, 60_000)
        query = query_from_values()
        started = time.perf_counter()
        report = summary(None, query)
        chart = concurrency(None, query)
        facts = assess(None, query)
        report_sec = time.perf_counter() - started
        self.assertEqual(report["peak_concurrent"], 200)
        self.assertEqual(chart["peak"], 200)
        feature = next(item for item in facts["features"] if item["feature"] == "F")
        self.assertEqual(feature["peak"], 200)
        self.assertGreaterEqual(feature["capacity_denials"], 30001)
        self.assertGreater(feature["extra"], 0)
        print(f"load ingest {ingest_sec:.1f}s report {report_sec:.1f}s events {events} sessions {sessions}")

    def test_many_denials_group_without_quadratic_blowup(self):
        lines = [
            '10:01:00 (csoft) OUT: "F" holder@h',
            "10:01:01 (csoft) TIMESTAMP 12/9/2026",
        ]
        for index in range(8000):
            second = index % 60
            minute = 2 + index // 60
            hour = 10 + minute // 60
            minute = minute % 60
            lines.append(
                f'{hour:02d}:{minute:02d}:{second:02d} (csoft) DENIED: "F" u{index}@h{index} '
                "(Licensed number of users already reached. (-4,342))"
            )
        write_log(self.logs / "s.log", lines)
        ingest_logs(self.logs)
        started = time.perf_counter()
        facts = assess(None, query_from_values())
        elapsed = time.perf_counter() - started
        feature = next(item for item in facts["features"] if item["feature"] == "F")
        self.assertEqual(feature["capacity_denials"], 8000)
        self.assertGreater(feature["extra"], 1)
        self.assertLess(elapsed, 8)

    def test_csv_export_keeps_order_columns_and_moscow_time(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" ivanov@h1',
                '10:02:00 (csoft) IN: "F" ivanov@h1',
            ],
        )
        ingest_logs(self.logs)
        payload = "".join(export_csv(None, query_from_values()))
        rows = [line for line in payload.splitlines() if line]
        self.assertTrue(rows[0].lstrip("\ufeff").startswith("ts_msk,ts_local,offset,server,user,host,kind,feature,count"))
        body = rows[1:]
        self.assertGreaterEqual(len(body), 2)
        self.assertIn("2026-12-09T10:01:00+03:00", body[0])
        self.assertIn("ivanov", body[0])
        self.assertLess(body[0], body[1])

    def test_user_events_are_paginated(self):
        lines = [f'10:01:{index:02d} (csoft) OUT: "F" ivanov@h' for index in range(12)]
        write_log(self.logs / "s.log", lines)
        ingest_logs(self.logs)
        page = user_events(None, query_from_values(exact="ivanov"), limit=5, offset=0)
        self.assertEqual(page["total"], 12)
        self.assertEqual(len(page["events"]), 5)
        self.assertTrue(page["truncated"])
        rest = user_events(None, query_from_values(exact="ivanov"), limit=20, offset=5)
        self.assertEqual(len(rest["events"]), 7)
        self.assertFalse(rest["truncated"])

    def test_parallel_reports_finish_during_background_read(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" ivanov@h1',
                '10:02:00 (csoft) IN: "F" ivanov@h1',
            ],
        )
        ingest_logs(self.logs)
        query = query_from_values()
        errors: list[str] = []

        def read_report() -> None:
            try:
                summary(None, query)
                concurrency(None, query)
                assess(None, query)
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))

        worker = threading.Thread(target=ingest_logs, args=(self.logs,))
        worker.start()
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(lambda _: read_report(), range(8)))
        worker.join(timeout=30)
        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])

    def test_ingest_does_not_load_full_history_and_keeps_memory_bounded(self):
        lines = []
        for index in range(40000):
            second = index % 60
            minute = (index // 60) % 60
            hour = 10 + (index // 3600)
            lines.append(f'{hour:02d}:{minute:02d}:{second:02d} (csoft) OUT: "F" u{index}@h{index}')
            lines.append(f'{hour:02d}:{minute:02d}:{second:02d} (csoft) IN: "F" u{index}@h{index}')
        write_log(self.logs / "s.log", lines)
        before = _rss_kb()
        with patch("analyzer.store.load_server_event_rows", side_effect=AssertionError("history fetchall")):
            ingest_logs(self.logs)
        after_first = _rss_kb()
        with patch("analyzer.service.open_log_stream", side_effect=AssertionError("reparse")):
            ingest_logs(self.logs)
        after_skip = _rss_kb()
        connection = connect()
        try:
            events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        finally:
            connection.close()
        self.assertGreaterEqual(events, 80000)
        self.assertLess(after_first - before, 250_000)
        self.assertLess(after_skip - before, 250_000)
        print(f"rss kb before {before} after ingest {after_first} after skip {after_skip} events {events}")


class RedecodeTests(unittest.TestCase):
    def test_redecode_restores_cyrillic_username(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        logs = Path(tmp.name) / "log_data"
        logs.mkdir()
        prepare_db()
        path = logs / "s.log"
        text = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                "10:00:01 (lmgrd) FlexNet Licensing (v11.19) started on HOST (IBM PC) (12/9/2026)",
                '10:01:00 (csoft) OUT: "F" иванов@h1',
                '10:02:00 (csoft) IN: "F" иванов@h1',
            ]
        ) + "\n"
        path.write_bytes(text.encode("cp1251"))
        ingest_logs(logs)
        connection = connect()
        try:
            connection.execute("UPDATE events SET username = %s, username_fold = %s WHERE kind = 'out'", ("broken", "broken"))
            connection.execute("UPDATE sessions SET username = %s, username_fold = %s", ("broken", "broken"))
        finally:
            connection.close()
        from analyzer.service import redecode_from_logs

        os.environ["LOG_DATA_DIR"] = str(logs)
        result = redecode_from_logs(logs)
        self.assertGreaterEqual(result["updated_events"], 1)
        connection = connect()
        try:
            names = {row[0] for row in connection.execute("SELECT username FROM events WHERE kind IN ('out', 'in')")}
            session_names = {row[0] for row in connection.execute("SELECT username FROM sessions")}
        finally:
            connection.close()
        self.assertEqual(names, {"иванов"})
        self.assertEqual(session_names, {"иванов"})
