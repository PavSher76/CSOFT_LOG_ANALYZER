"""Веб-сервер отвечает по готовой базе, не дожидаясь импорта."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

from analyzer.store import connect
from tests.support import TEST_URL, ingest_logs, prepare_db, write_log


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class WebStartupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name) / "log_data"
        self.logs.mkdir()
        prepare_db()
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" a@h',
                '10:02:00 (csoft) IN: "F" a@h',
            ],
        )
        ingest_logs(self.logs)
        connection = connect()
        try:
            self.events_before = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        finally:
            connection.close()
        self.port = _free_port()
        env = os.environ.copy()
        env["DATABASE_URL"] = TEST_URL
        env["DATABASE_ADMIN_URL"] = "postgresql://analyzer:analyzer@127.0.0.1:5432/postgres"
        env["LOG_DATA_DIR"] = str(self.logs)
        env["ANALYZER_INGEST"] = "0"
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "analyzer", "serve", "--no-ingest", "--host", "127.0.0.1", "--port", str(self.port)],
            cwd=str(Path(__file__).resolve().parents[1]),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 8
        last_error = None
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/meta", timeout=1) as response:
                    if response.status == 200:
                        return
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                time.sleep(0.1)
        self.proc.kill()
        output = self.proc.stdout.read().decode("utf-8", "replace") if self.proc.stdout else ""
        raise AssertionError(f"сервер не ответил за 8 секунд: {last_error}\n{output}")

    def tearDown(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.tmp.cleanup()

    def _timed(self, path: str) -> float:
        started = time.perf_counter()
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=8) as response:
            self.assertEqual(response.status, 200)
            response.read()
        return time.perf_counter() - started

    def test_pages_answer_without_waiting_for_ingest(self):
        for path in ("/", "/analytics", "/api/meta"):
            elapsed = self._timed(path)
            self.assertLess(elapsed, 8, path)
        connection = connect()
        try:
            events = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        finally:
            connection.close()
        self.assertEqual(events, self.events_before)
        self.assertGreater(events, 0)
