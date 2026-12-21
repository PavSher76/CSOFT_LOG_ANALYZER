"""Общая подготовка тестовой базы PostgreSQL."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

TEST_URL = "postgresql://analyzer:analyzer@127.0.0.1:5432/analyzer_test"
ADMIN_URL = "postgresql://analyzer:analyzer@127.0.0.1:5432/postgres"

MSK_HEADER = [
    "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
    "10:00:01 (lmgrd) FlexNet Licensing (v11.19) started on HOST (IBM PC) (12/9/2026)",
]


def prepare_db() -> None:
    os.environ["DATABASE_URL"] = TEST_URL
    os.environ["DATABASE_ADMIN_URL"] = ADMIN_URL
    from analyzer.store import ensure_database, reset_database

    ensure_database("analyzer_test")
    reset_database()


def load_demo(log_directory: Path) -> None:
    prepare_db()
    from analyzer.service import ingest

    asyncio.run(ingest(log_directory))


def write_log(path: Path, lines: list[str], *, header: bool = True) -> None:
    body = (MSK_HEADER + lines) if header else lines
    path.write_text("\n".join(body) + "\n", encoding="utf-8")


def ingest_logs(log_directory: Path) -> None:
    os.environ["DATABASE_URL"] = TEST_URL
    os.environ["DATABASE_ADMIN_URL"] = ADMIN_URL
    from analyzer.service import ingest

    asyncio.run(ingest(log_directory))
