"""Чтение .env из корня проекта. Уже заданные переменные окружения не перезаписываются."""

from __future__ import annotations

import os
from pathlib import Path

from analyzer.paths import project_root

DEFAULT_PORT = 8765


def load_dotenv(path: Path | None = None) -> None:
    file = path or (project_root() / ".env")
    if not file.is_file():
        return
    for key, value in _parse(file.read_text(encoding="utf-8")):
        os.environ.setdefault(key, value)


def server_port() -> int:
    raw = os.environ.get("PORT", str(DEFAULT_PORT)).strip()
    try:
        port = int(raw)
    except ValueError as exc:
        raise SystemExit(f"PORT в .env должен быть числом, сейчас: {raw}") from exc
    if not 1 <= port <= 65535:
        raise SystemExit(f"PORT вне диапазона 1–65535: {port}")
    return port


def _parse(text: str) -> list[tuple[str, str]]:
    pairs = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        if key.lower().startswith("export "):
            key = key[7:].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if key:
            pairs.append((key, value))
    return pairs
