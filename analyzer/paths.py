"""Пути проекта: каталог журналов и база сводки."""

from __future__ import annotations

import os
from pathlib import Path


def project_root() -> Path:
    env = os.environ.get("ANALYZER_ROOT")
    if env:
        return Path(env)
    cwd = Path.cwd()
    if (cwd / "analyzer" / "__init__.py").exists():
        return cwd
    return Path(__file__).resolve().parents[1]


def log_dir() -> Path:
    env = os.environ.get("LOG_DATA_DIR")
    if env:
        return Path(env)
    return project_root() / "log_data"


def db_path() -> Path:
    env = os.environ.get("ANALYZER_DB")
    if env:
        return Path(env)
    return project_root() / "data" / "analyzer.sqlite"
