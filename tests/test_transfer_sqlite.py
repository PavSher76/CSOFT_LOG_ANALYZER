"""Перенос сеансов SQLite → PostgreSQL без слияния одинаковых строк."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from analyzer.store import connect
from tests.support import TEST_URL, prepare_db


def _sqlite(path: Path, sessions: list[tuple]) -> None:
    connection = sqlite3.connect(path)
    connection.executescript(
        """
        CREATE TABLE events (
            id INTEGER PRIMARY KEY,
            server_id TEXT, line_no INTEGER, ts_utc TEXT, ts_msk TEXT, ts_local TEXT,
            offset_minutes INTEGER, tz_label TEXT, tz_source TEXT, daemon TEXT, kind TEXT,
            feature TEXT, username TEXT, username_fold TEXT, client_host TEXT, client_host_fold TEXT,
            count INTEGER, reason TEXT, error_code TEXT, raw TEXT
        );
        CREATE TABLE sessions (
            id INTEGER PRIMARY KEY,
            server_id TEXT, feature TEXT, username TEXT, username_fold TEXT,
            client_host TEXT, client_host_fold TEXT, count INTEGER,
            start_utc TEXT, end_utc TEXT, start_msk TEXT, end_msk TEXT,
            effective_end_msk TEXT, effective_end_utc TEXT, duration_sec INTEGER, status TEXT
        );
        CREATE TABLE servers (
            server_id TEXT PRIMARY KEY, source_file TEXT, hostname TEXT, tz_label TEXT,
            tz_source TEXT, offset_minutes INTEGER, warnings TEXT, user_events INTEGER,
            first_msk TEXT, last_msk TEXT
        );
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        """
    )
    connection.execute(
        """
        INSERT INTO servers VALUES ('s', 's.log', 'HOST', 'MSK', 'start-date', 180, '[]', 0, NULL, NULL)
        """
    )
    connection.executemany(
        """
        INSERT INTO sessions (
            id, server_id, feature, username, username_fold, client_host, client_host_fold,
            count, start_utc, end_utc, start_msk, end_msk, effective_end_msk, effective_end_utc,
            duration_sec, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        sessions,
    )
    connection.commit()
    connection.close()


def _session(session_id: int, username: str = "a") -> tuple:
    return (
        session_id,
        "s",
        "F",
        username,
        username,
        "h",
        "h",
        1,
        "2026-12-09T07:01:00+00:00",
        "2026-12-09T07:02:00+00:00",
        "2026-12-09T10:01:00+03:00",
        "2026-12-09T10:02:00+03:00",
        "2026-12-09T10:02:00+03:00",
        "2026-12-09T07:02:00+00:00",
        60,
        "closed",
    )


class TransferSqliteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "analyzer.sqlite"
        prepare_db()

    def tearDown(self):
        self.tmp.cleanup()

    def _pg_sessions(self) -> int:
        connection = connect(TEST_URL)
        try:
            return int(connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
        finally:
            connection.close()

    def test_identical_sessions_keep_distinct_sqlite_ids(self):
        from analyzer.transfer_sqlite import transfer

        _sqlite(self.source, [_session(1), _session(2)])
        transfer(self.source, TEST_URL)
        self.assertEqual(self._pg_sessions(), 2)

    def test_repeat_run_does_not_duplicate_sessions(self):
        from analyzer.transfer_sqlite import transfer

        _sqlite(self.source, [_session(1), _session(2)])
        transfer(self.source, TEST_URL)
        transfer(self.source, TEST_URL)
        self.assertEqual(self._pg_sessions(), 2)

    def test_resume_after_committed_batch_keeps_all_rows(self):
        from analyzer.transfer_sqlite import transfer

        rows = [_session(index, username=f"u{index}") for index in range(1, 6)]
        _sqlite(self.source, rows)
        transfer(self.source, TEST_URL, batch=2, stop_after_sessions=2)
        transfer(self.source, TEST_URL, batch=2)
        self.assertEqual(self._pg_sessions(), 5)

    def test_resume_between_incoming_and_publish(self):
        from analyzer.transfer_sqlite import transfer

        _sqlite(self.source, [_session(1), _session(2), _session(3)])
        transfer(self.source, TEST_URL, publish=False)
        self.assertEqual(self._pg_sessions(), 0)
        transfer(self.source, TEST_URL)
        self.assertEqual(self._pg_sessions(), 3)

    def test_indexes_and_autovacuum_restored_after_error(self):
        from analyzer.transfer_sqlite import transfer

        _sqlite(self.source, [_session(1)])
        with self.assertRaises(RuntimeError):
            transfer(self.source, TEST_URL, fail_after_prepare=True)
        connection = connect(TEST_URL)
        try:
            indexes = {
                row[0]
                for row in connection.execute(
                    "SELECT indexname FROM pg_indexes WHERE tablename IN ('events', 'sessions')"
                )
            }
            self.assertIn("idx_sessions_server", indexes)
            self.assertIn("idx_events_msk", indexes)
            autovacuum = connection.execute(
                "SELECT reloptions FROM pg_class WHERE relname = 'sessions'"
            ).fetchone()[0]
            self.assertTrue(autovacuum is None or "autovacuum_enabled=false" not in autovacuum)
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
