"""Общая подготовка тестовой базы PostgreSQL."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

TEST_URL = "postgresql://analyzer:analyzer@127.0.0.1:5432/analyzer_test"
ADMIN_URL = "postgresql://analyzer:analyzer@127.0.0.1:5432/analyzer"


def load_demo(log_directory: Path) -> None:
    os.environ["DATABASE_URL"] = TEST_URL
    os.environ["DATABASE_ADMIN_URL"] = ADMIN_URL
    from analyzer.service import ingest
    from analyzer.store import ensure_database, reset_database

    ensure_database("analyzer_test")
    reset_database()
    asyncio.run(ingest(log_directory))
