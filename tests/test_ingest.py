"""Повторная загрузка, дописывание и ротация журналов."""

from __future__ import annotations

import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from analyzer.service import _overlap_user_count, ingest, query_from_values, session_rows, summary
from analyzer.store import connect
from tests.support import ingest_logs, prepare_db, write_log


class IngestHistoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)
        self.path = self.logs / "s.log"
        prepare_db()

    def tearDown(self):
        self.tmp.cleanup()

    def _counts(self) -> tuple[int, int]:
        connection = connect()
        try:
            events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            sessions = int(connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
            return events, sessions
        finally:
            connection.close()

    def _sessions(self) -> list[dict]:
        connection = connect()
        try:
            return [
                dict(row)
                for row in connection.execute(
                    "SELECT username, feature, status, count, start_msk, end_msk FROM sessions ORDER BY start_msk, username"
                )
            ]
        finally:
            connection.close()

    def test_reload_keeps_identical_records_and_counts(self):
        write_log(
            self.path,
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:02:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        first = self._counts()
        ingest_logs(self.logs)
        self.assertEqual(self._counts(), first)
        self.assertEqual(first[1], 2)
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 2)
        self.assertEqual(report["checkins"], 1)

    def test_append_adds_only_new_record_and_closes_session(self):
        write_log(self.path, ['10:01:00 (csoft) OUT: "F" a@h'])
        ingest_logs(self.logs)
        events_before, sessions_before = self._counts()
        self.assertEqual(sessions_before, 1)
        self.assertEqual(self._sessions()[0]["status"], "open")
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write('10:05:00 (csoft) IN: "F" a@h\n')
        ingest_logs(self.logs)
        events_after, sessions_after = self._counts()
        self.assertEqual(events_after, events_before + 1)
        self.assertEqual(sessions_after, 1)
        row = self._sessions()[0]
        self.assertEqual(row["status"], "closed")
        self.assertEqual(row["end_msk"], "2026-12-09T10:05:00+03:00")

    def test_rotation_closes_checkout_from_previous_file(self):
        write_log(
            self.path,
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:02:00 (csoft) OUT: "F" b@h2',
                '10:03:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        self.path.write_text(
            '2026-12-09T10:04:00+03:00 (csoft) IN: "F" b@h2\n',
            encoding="utf-8",
        )
        ingest_logs(self.logs)
        rows = self._sessions()
        self.assertEqual(len(rows), 2)
        by_user = {item["username"]: item for item in rows}
        self.assertEqual(by_user["a"]["status"], "closed")
        self.assertEqual(by_user["b"]["status"], "closed")
        self.assertEqual(by_user["b"]["end_msk"], "2026-12-09T10:04:00+03:00")
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 2)
        self.assertEqual(report["checkins"], 2)
        self.assertEqual(report["open_sessions"], 0)

    def test_rotation_overlap_skips_duplicates_and_keeps_twins(self):
        write_log(
            self.path,
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:02:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        self.path.write_text(
            "\n".join(
                [
                    '2026-12-09T10:01:00+03:00 (csoft) OUT: "F" a@h',
                    '2026-12-09T10:01:00+03:00 (csoft) OUT: "F" a@h',
                    '2026-12-09T10:02:00+03:00 (csoft) IN: "F" a@h',
                    '2026-12-09T10:03:00+03:00 (csoft) OUT: "F" b@h2',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ingest_logs(self.logs)
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 3)
        self.assertEqual(report["checkins"], 1)
        rows = self._sessions()
        self.assertEqual(sum(1 for item in rows if item["username"] == "a"), 2)
        self.assertEqual(sum(1 for item in rows if item["username"] == "b" and item["status"] == "open"), 1)

    def test_long_history_prefix_survives_short_overlap_window(self):
        lines = [f'10:01:{index:02d} (csoft) OUT: "F" u{index}@h{index}' for index in range(8)]
        write_log(self.path, lines)
        ingest_logs(self.logs)
        before_events, _before_sessions = self._counts()
        rewritten = [
            f'2026-12-09T10:01:{index:02d}+03:00 (csoft) OUT: "F" u{index}@h{index}' for index in range(8)
        ]
        rewritten.append('2026-12-09T10:02:00+03:00 (csoft) OUT: "F" fresh@host')
        self.path.write_text("\n".join(rewritten) + "\n", encoding="utf-8")
        with patch("analyzer.service._OVERLAP_WINDOW", 2):
            ingest_logs(self.logs)
        connection = connect()
        try:
            generations = [
                int(row[0])
                for row in connection.execute("SELECT DISTINCT generation FROM events ORDER BY 1")
            ]
            users = int(
                connection.execute(
                    "SELECT COUNT(*) FROM events WHERE kind IN ('out', 'in', 'denied')"
                ).fetchone()[0]
            )
        finally:
            connection.close()
        self.assertEqual(users, 9)
        self.assertEqual(generations, [0, 1])
        self.assertGreater(self._counts()[0], before_events)
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 9)
        self.assertEqual(report["open_sessions"], 9)

    def test_crash_after_event_batch_rebuilds_sessions_on_retry(self):
        lines = [f'10:01:{index:02d} (csoft) OUT: "F" u{index}@h{index}' for index in range(6)]
        write_log(self.path, lines)
        calls = {"n": 0}
        from analyzer import store

        original = store.copy_events

        async def flaky(connection, events, **_kwargs):
            calls["n"] += 1
            inserted = await original(connection, events)
            if calls["n"] == 1:
                await connection.commit()
                raise RuntimeError("simulated crash")
            return inserted

        with patch("analyzer.service.copy_events", side_effect=flaky), patch("analyzer.service._BATCH", 2):
            asyncio.run(ingest(self.logs))
        ingest_logs(self.logs)
        events, sessions = self._counts()
        self.assertEqual(sessions, 6)
        self.assertGreaterEqual(events, 6)
        self.assertEqual(session_rows(None, query_from_values())["total"], 6)
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 6)
        self.assertEqual(report["open_sessions"], 6)

    def test_concurrent_ingest_matches_sequential(self):
        write_log(
            self.path,
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:02:00 (csoft) IN: "F" a@h',
                '10:03:00 (csoft) OUT: "F" b@h2',
            ],
        )
        errors: list[BaseException] = []

        def run() -> None:
            try:
                ingest_logs(self.logs)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        sequential_events, sequential_sessions = self._counts()
        prepare_db()
        ingest_logs(self.logs)
        self.assertEqual(self._counts(), (sequential_events, sequential_sessions))
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 2)
        self.assertEqual(report["open_sessions"], 1)

    def test_unchanged_file_is_skipped_without_reparsing(self):
        write_log(self.path, ['10:01:00 (csoft) OUT: "F" a@h'])
        ingest_logs(self.logs)
        first = self._counts()
        with patch("analyzer.service.open_log_stream") as mocked:
            ingest_logs(self.logs)
            mocked.assert_not_called()
        self.assertEqual(self._counts(), first)
        connection = connect()
        try:
            row = connection.execute(
                "SELECT complete, content_hash, parser_version FROM ingest_state WHERE server_id = 's'"
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(row["complete"], 1)
        self.assertTrue(row["content_hash"])
        self.assertEqual(row["parser_version"], "4")

    def test_failed_session_publish_keeps_previous_sessions(self):
        write_log(self.path, ['10:01:00 (csoft) OUT: "F" a@h'])
        ingest_logs(self.logs)
        before = self._sessions()
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write('10:05:00 (csoft) IN: "F" a@h\n')

        async def boom(connection, server_id):
            raise RuntimeError("session publish failed")

        with patch("analyzer.service.publish_staged_sessions", side_effect=boom):
            ingest_logs(self.logs)
        self.assertEqual(self._sessions(), before)
        ingest_logs(self.logs)
        rows = self._sessions()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "closed")
        connection = connect()
        try:
            user_events = int(
                connection.execute("SELECT COUNT(*) FROM events WHERE kind IN ('out', 'in')").fetchone()[0]
            )
        finally:
            connection.close()
        self.assertEqual(user_events, 2)

    def test_reimport_without_ingest_state_does_not_duplicate(self):
        write_log(
            self.path,
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:02:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        before = self._counts()
        connection = connect()
        try:
            connection.execute("DELETE FROM ingest_state")
            connection.execute("UPDATE ingest_state SET parser_version = '1'")
        finally:
            connection.close()
        ingest_logs(self.logs)
        self.assertEqual(self._counts(), before)
        connection = connect()
        try:
            generations = [
                int(row[0])
                for row in connection.execute("SELECT DISTINCT generation FROM events ORDER BY 1")
            ]
            keys = int(connection.execute("SELECT COUNT(DISTINCT event_key) FROM events").fetchone()[0])
        finally:
            connection.close()
        self.assertEqual(generations, [0])
        self.assertEqual(keys, before[0])

    def test_stale_parser_version_skips_unchanged_file(self):
        write_log(self.path, ['10:01:00 (csoft) OUT: "F" a@h'])
        ingest_logs(self.logs)
        before = self._counts()
        connection = connect()
        try:
            connection.execute("UPDATE ingest_state SET parser_version = '1'")
        finally:
            connection.close()
        with patch("analyzer.service.open_log_stream", side_effect=AssertionError("reparse")):
            ingest_logs(self.logs)
        self.assertEqual(self._counts(), before)

    def test_glued_records_and_identical_checkouts_stay_distinct(self):
        self.path.write_text(
            "\n".join(
                [
                    "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                    '10:01:00 (csoft) OUT: "F" a@h 10:01:00 (csoft) OUT: "G" b@h2',
                    '10:01:00 (csoft) OUT: "F" a@h',
                    '10:01:00 (csoft) OUT: "F" a@h',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        ingest_logs(self.logs)
        connection = connect()
        try:
            rows = list(
                connection.execute(
                    """
                    SELECT line_no, record_no, feature, username
                    FROM events
                    WHERE kind = 'out'
                    ORDER BY line_no, record_no
                    """
                )
            )
        finally:
            connection.close()
        self.assertEqual(len(rows), 4)
        self.assertEqual([(row["line_no"], row["record_no"]) for row in rows[:2]], [(2, 0), (2, 1)])
        ingest_logs(self.logs)
        connection = connect()
        try:
            again = int(connection.execute("SELECT COUNT(*) FROM events WHERE kind = 'out'").fetchone()[0])
        finally:
            connection.close()
        self.assertEqual(again, 4)
        report = summary(None, query_from_values())
        self.assertEqual(report["checkouts"], 4)

    def test_overlap_count_is_linear_and_matches_suffix_prefix(self):
        stored = [("out", str(index)) for index in range(40)]
        incoming = stored[-7:] + [("in", "tail")]
        self.assertEqual(_overlap_user_count(stored, incoming), 7)
        self.assertEqual(_overlap_user_count(stored, stored + [("in", "more")]), 40)
        self.assertEqual(_overlap_user_count(stored, [("denied", "x")]), 0)
        long_stored = [("out", str(index)) for index in range(5000)]
        long_incoming = long_stored[-1200:] + [("in", "z")]
        self.assertEqual(_overlap_user_count(long_stored, long_incoming), 1200)


if __name__ == "__main__":
    unittest.main()
