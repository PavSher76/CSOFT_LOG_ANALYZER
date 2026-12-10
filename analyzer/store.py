"""Локальная база сводки."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from analyzer.models import USER_KINDS, LogEvent, ServerParse, Session

SCHEMA = """
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS servers;
DROP TABLE IF EXISTS meta;
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE servers (
    server_id TEXT PRIMARY KEY,
    source_file TEXT NOT NULL,
    hostname TEXT,
    tz_label TEXT,
    tz_source TEXT,
    offset_minutes INTEGER,
    warnings TEXT NOT NULL,
    user_events INTEGER NOT NULL,
    first_msk TEXT,
    last_msk TEXT
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    server_id TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    ts_utc TEXT,
    ts_msk TEXT,
    ts_local TEXT,
    offset_minutes INTEGER,
    tz_label TEXT,
    tz_source TEXT,
    daemon TEXT,
    kind TEXT NOT NULL,
    feature TEXT,
    username TEXT,
    username_fold TEXT,
    client_host TEXT,
    client_host_fold TEXT,
    count INTEGER NOT NULL,
    reason TEXT,
    error_code TEXT,
    raw TEXT
);
CREATE INDEX idx_events_msk ON events(ts_msk);
CREATE INDEX idx_events_user ON events(username_fold);
CREATE INDEX idx_events_server ON events(server_id, ts_msk);
CREATE INDEX idx_events_kind ON events(kind, ts_msk);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    server_id TEXT NOT NULL,
    feature TEXT,
    username TEXT,
    username_fold TEXT,
    client_host TEXT,
    client_host_fold TEXT,
    count INTEGER NOT NULL,
    start_utc TEXT,
    end_utc TEXT,
    start_msk TEXT,
    end_msk TEXT,
    effective_end_msk TEXT,
    effective_end_utc TEXT,
    duration_sec INTEGER,
    status TEXT NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions(username_fold);
CREATE INDEX idx_sessions_start ON sessions(start_msk);
CREATE INDEX idx_sessions_feature ON sessions(server_id, feature);
"""


def connect(db_path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        uri = f"file:{db_path.as_posix()}?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=60)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(db_path, timeout=60)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout=60000")
    return connection


def write_database(
    db_path: Path,
    servers: list[ServerParse],
    sessions: list[Session],
    *,
    ingested_at: str,
    log_dir: str,
    warnings: list[str],
) -> None:
    connection = connect(db_path)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(SCHEMA)
        connection.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?)",
            [
                ("ingested_at", ingested_at),
                ("log_dir", log_dir),
                ("warnings", json.dumps(warnings, ensure_ascii=False)),
            ],
        )
        for server in servers:
            stamps = [event.ts_msk for event in server.events if event.ts_msk]
            connection.execute(
                """
                INSERT INTO servers(
                    server_id, source_file, hostname, tz_label, tz_source,
                    offset_minutes, warnings, user_events, first_msk, last_msk
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    server.server_id,
                    server.source_file,
                    server.hostname,
                    server.tz_label,
                    server.tz_source,
                    server.offset_minutes,
                    json.dumps(server.warnings, ensure_ascii=False),
                    sum(1 for event in server.events if event.kind in USER_KINDS),
                    min(stamps) if stamps else None,
                    max(stamps) if stamps else None,
                ),
            )
            connection.executemany(
                """
                INSERT INTO events(
                    server_id, line_no, ts_utc, ts_msk, ts_local, offset_minutes,
                    tz_label, tz_source, daemon, kind, feature, username, username_fold,
                    client_host, client_host_fold, count, reason, error_code, raw
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        event.server_id,
                        event.line_no,
                        event.ts_utc,
                        event.ts_msk,
                        event.ts_local,
                        event.offset_minutes,
                        event.tz_label,
                        event.tz_source,
                        event.daemon,
                        event.kind,
                        event.feature,
                        event.username,
                        (event.username or "").casefold(),
                        event.client_host,
                        (event.client_host or "").casefold(),
                        event.count,
                        event.reason,
                        event.error_code,
                        event.raw,
                    )
                    for event in server.events
                ],
            )
        connection.executemany(
            """
            INSERT INTO sessions(
                server_id, feature, username, username_fold, client_host, client_host_fold,
                count, start_utc, end_utc, start_msk, end_msk, effective_end_msk,
                effective_end_utc, duration_sec, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    session.server_id,
                    session.feature,
                    session.username,
                    session.username.casefold(),
                    session.client_host,
                    (session.client_host or "").casefold(),
                    session.count,
                    session.start_utc,
                    session.end_utc,
                    session.start_msk,
                    session.end_msk,
                    session.effective_end_msk,
                    session.effective_end_utc,
                    session.duration_sec,
                    session.status,
                )
                for session in sessions
            ],
        )
        connection.commit()
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        connection.close()


class DatabaseWriter:
    """Пишет сводку порциями, не держа весь журнал в памяти."""

    def __init__(self, db_path: Path, *, ingested_at: str, log_dir: str):
        self.db_path = db_path
        self.ingested_at = ingested_at
        self.log_dir = log_dir
        self.connection: sqlite3.Connection | None = None

    def __enter__(self) -> "DatabaseWriter":
        self.connection = connect(self.db_path)
        assert self.connection is not None
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.connection.executescript(SCHEMA)
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        connection = self.connection
        self.connection = None
        if connection is None:
            return
        try:
            if exc_type is None:
                connection.commit()
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            else:
                connection.rollback()
        finally:
            connection.close()

    def add_events(self, events: list[LogEvent]) -> None:
        if not events or self.connection is None:
            return
        self.connection.executemany(
            """
            INSERT INTO events(
                server_id, line_no, ts_utc, ts_msk, ts_local, offset_minutes,
                tz_label, tz_source, daemon, kind, feature, username, username_fold,
                client_host, client_host_fold, count, reason, error_code, raw
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [_event_row(event) for event in events],
        )

    def add_sessions(self, sessions: list[Session]) -> None:
        if not sessions or self.connection is None:
            return
        self.connection.executemany(
            """
            INSERT INTO sessions(
                server_id, feature, username, username_fold, client_host, client_host_fold,
                count, start_utc, end_utc, start_msk, end_msk, effective_end_msk,
                effective_end_utc, duration_sec, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [_session_row(session) for session in sessions],
        )

    def add_server(
        self,
        *,
        server_id: str,
        source_file: str,
        hostname: str | None,
        tz_label: str | None,
        tz_source: str | None,
        offset_minutes: int | None,
        warnings: list[str],
        user_events: int,
        first_msk: str | None,
        last_msk: str | None,
    ) -> None:
        if self.connection is None:
            return
        self.connection.execute(
            """
            INSERT INTO servers(
                server_id, source_file, hostname, tz_label, tz_source,
                offset_minutes, warnings, user_events, first_msk, last_msk
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                server_id,
                source_file,
                hostname,
                tz_label,
                tz_source,
                offset_minutes,
                json.dumps(warnings, ensure_ascii=False),
                user_events,
                first_msk,
                last_msk,
            ),
        )

    def finish(self, warnings: list[str]) -> None:
        if self.connection is None:
            return
        self.connection.executemany(
            "INSERT INTO meta(key, value) VALUES (?, ?)",
            [
                ("ingested_at", self.ingested_at),
                ("log_dir", self.log_dir),
                ("warnings", json.dumps(warnings, ensure_ascii=False)),
            ],
        )


def _event_row(event: LogEvent) -> tuple:
    raw = event.raw if event.kind in {"denied", "queued", "unsupported"} else ""
    return (
        event.server_id,
        event.line_no,
        event.ts_utc,
        event.ts_msk,
        event.ts_local,
        event.offset_minutes,
        event.tz_label,
        event.tz_source,
        event.daemon,
        event.kind,
        event.feature,
        event.username,
        (event.username or "").casefold(),
        event.client_host,
        (event.client_host or "").casefold(),
        event.count,
        event.reason,
        event.error_code,
        raw,
    )


def _session_row(session: Session) -> tuple:
    return (
        session.server_id,
        session.feature,
        session.username,
        session.username.casefold(),
        session.client_host,
        (session.client_host or "").casefold(),
        session.count,
        session.start_utc,
        session.end_utc,
        session.start_msk,
        session.end_msk,
        session.effective_end_msk,
        session.effective_end_utc,
        session.duration_sec,
        session.status,
    )
