"""Перенос уже разобранных журналов из SQLite в PostgreSQL без повторного чтения логов.

Повтор запуска продолжает с последнего записанного id. Событие с тем же ключом,
что и при разборе файла, пропускается.
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
from pathlib import Path

import psycopg

from analyzer.envfile import load_dotenv
from analyzer.indexes import CORE_INDEXES
from analyzer.models import USER_KINDS
from analyzer.paths import database_url, project_root
from analyzer.store import (
    STATEMENTS,
    _EVENT_COLUMNS,
    _INSERT_EVENTS,
    _STAGE,
    event_key_from_fields,
)

BATCH = 20000
EVENT_MARK = "transfer_event_id"
SESSION_MARK = "transfer_session_id"
SECONDARY_INDEXES = (
    "idx_events_msk",
    "idx_events_user",
    "idx_events_server",
    "idx_events_kind",
    "idx_sessions_user",
    "idx_sessions_start",
    "idx_sessions_feature",
    "idx_sessions_server",
) + tuple(item.name for item in CORE_INDEXES)
INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_events_msk ON events (ts_msk)",
    "CREATE INDEX IF NOT EXISTS idx_events_user ON events (username_fold)",
    "CREATE INDEX IF NOT EXISTS idx_events_server ON events (server_id, ts_msk)",
    "CREATE INDEX IF NOT EXISTS idx_events_kind ON events (kind, ts_msk)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (username_fold)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_start ON sessions (start_msk)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_feature ON sessions (server_id, feature)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_server ON sessions (server_id)",
) + tuple(item.statement() for item in CORE_INDEXES)

_SESSION_INCOMING = """
CREATE TABLE IF NOT EXISTS session_incoming (
    session_key TEXT PRIMARY KEY,
    server_id TEXT,
    feature TEXT,
    username TEXT,
    username_fold TEXT,
    client_host TEXT,
    client_host_fold TEXT,
    count INTEGER,
    start_utc TEXT,
    end_utc TEXT,
    start_msk TEXT,
    end_msk TEXT,
    effective_end_msk TEXT,
    effective_end_utc TEXT,
    duration_sec INTEGER,
    status TEXT
)
"""

_SESSION_STAGE = """
CREATE TEMP TABLE IF NOT EXISTS session_stage (
    session_key TEXT,
    server_id TEXT,
    feature TEXT,
    username TEXT,
    username_fold TEXT,
    client_host TEXT,
    client_host_fold TEXT,
    count INTEGER,
    start_utc TEXT,
    end_utc TEXT,
    start_msk TEXT,
    end_msk TEXT,
    effective_end_msk TEXT,
    effective_end_utc TEXT,
    duration_sec INTEGER,
    status TEXT
) ON COMMIT PRESERVE ROWS
"""

_INSERT_SESSION_KEYS = """
INSERT INTO session_incoming (
    session_key, server_id, feature, username, username_fold, client_host, client_host_fold,
    count, start_utc, end_utc, start_msk, end_msk, effective_end_msk, effective_end_utc,
    duration_sec, status
)
SELECT DISTINCT ON (session_key)
    session_key, server_id, feature, username, username_fold, client_host, client_host_fold,
    count, start_utc, end_utc, start_msk, end_msk, effective_end_msk, effective_end_utc,
    duration_sec, status
FROM session_stage
ORDER BY session_key
ON CONFLICT (session_key) DO NOTHING
"""


SOURCE_MARK = "transfer_source"
SESSION_KEY_MARK = "transfer_session_key"


def source_namespace(source: Path) -> str:
    stat = source.stat()
    raw = f"{source.resolve()}|{stat.st_size}|{int(stat.st_mtime)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def restore_maintenance(url: str | None = None) -> None:
    pg = psycopg.connect(url or database_url(), autocommit=True)
    try:
        pg.execute("SET maintenance_work_mem TO '512MB'")
        for statement in INDEX_SQL:
            pg.execute(statement)
        pg.execute("CREATE INDEX IF NOT EXISTS idx_events_server_order ON events (server_id, ts_utc, generation, line_no)")
        pg.execute("ALTER TABLE events SET (autovacuum_enabled = true)")
        pg.execute("ALTER TABLE sessions SET (autovacuum_enabled = true)")
    finally:
        pg.close()


def transfer(
    source: Path | None = None,
    url: str | None = None,
    *,
    batch: int = BATCH,
    stop_after_sessions: int | None = None,
    publish: bool = True,
    fail_after_prepare: bool = False,
) -> dict:
    source = Path(source) if source else project_root() / "data" / "analyzer.sqlite"
    if not source.is_file():
        raise FileNotFoundError(f"Нет файла {source}")
    target = url or database_url()
    started = time.time()
    pg = psycopg.connect(target)
    pg.autocommit = True
    try:
        for statement in STATEMENTS:
            if "CREATE INDEX" in statement:
                continue
            pg.execute(statement)
        pg.execute("ALTER TABLE events ADD COLUMN IF NOT EXISTS generation INTEGER NOT NULL DEFAULT 0")
        for name in SECONDARY_INDEXES:
            pg.execute(f"DROP INDEX IF EXISTS {name}")
        pg.execute("ALTER TABLE events SET (autovacuum_enabled = false)")
        pg.execute("ALTER TABLE sessions SET (autovacuum_enabled = false)")
        pg.execute(_STAGE)
        pg.execute(_SESSION_STAGE)
        pg.execute(_SESSION_INCOMING)
        pg.execute("ALTER TABLE session_incoming SET LOGGED")
        pg.execute("SET synchronous_commit TO off")
        if fail_after_prepare:
            raise RuntimeError("simulated transfer failure")
        pg.autocommit = False
        sqlite_file = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
        sqlite_file.execute("PRAGMA query_only=ON")
        sqlite_file.execute("PRAGMA busy_timeout=60000")
        try:
            namespace = source_namespace(source)
            previous = _mark(pg, SOURCE_MARK)
            if previous and previous != namespace:
                _set_mark(pg, EVENT_MARK, "0")
                _set_mark(pg, SESSION_MARK, "0")
                pg.execute("TRUNCATE session_incoming")
                pg.commit()
            if _mark(pg, SESSION_KEY_MARK) != "sqlite-id":
                pg.execute("TRUNCATE session_incoming")
                _set_mark(pg, SESSION_MARK, "0")
                _set_mark(pg, SESSION_KEY_MARK, "sqlite-id")
                pg.commit()
            _set_mark(pg, SOURCE_MARK, namespace)
            pg.commit()
            read_events, inserted_events = _events(sqlite_file, pg, batch=batch)
            read_sessions, inserted_sessions = _sessions(
                sqlite_file,
                pg,
                namespace=namespace,
                batch=batch,
                stop_after=stop_after_sessions,
                publish=publish,
            )
            if publish and stop_after_sessions is None:
                _servers(sqlite_file, pg)
                _meta(sqlite_file, pg)
                pg.commit()
        finally:
            sqlite_file.close()
    finally:
        pg.close()
        restore_maintenance(target)
    spent = int(time.time() - started)
    pg = psycopg.connect(target, autocommit=True)
    try:
        counts = pg.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM events),
                (SELECT COUNT(*) FROM sessions),
                (SELECT COUNT(*) FROM servers)
            """
        ).fetchone()
    finally:
        pg.close()
    result = {
        "read_events": read_events if "read_events" in locals() else 0,
        "inserted_events": inserted_events if "inserted_events" in locals() else 0,
        "read_sessions": read_sessions if "read_sessions" in locals() else 0,
        "inserted_sessions": inserted_sessions if "inserted_sessions" in locals() else 0,
        "events": counts[0],
        "sessions": counts[1],
        "servers": counts[2],
        "seconds": spent,
    }
    return result


def recover_sessions(source: Path, url: str | None = None) -> dict:
    """Дописывает сеансы, потерянные из-за прежнего ключа без исходного id."""
    return transfer(source, url, publish=True)


def main() -> None:
    load_dotenv()
    source = project_root() / "data" / "analyzer.sqlite"
    if not source.is_file():
        raise SystemExit(f"Нет файла {source}")
    target = database_url().rsplit("/", 1)[-1]
    print(f"Перенос в базу {target}", flush=True)
    result = transfer(source, database_url())
    print(
        f"Готово за {result['seconds'] // 60} мин {result['seconds'] % 60} с. "
        f"Прочитано событий {result['read_events']}, новых {result['inserted_events']}. "
        f"Сеансов прочитано {result['read_sessions']}, новых ключей {result['inserted_sessions']}. "
        f"В PostgreSQL: событий {result['events']}, сеансов {result['sessions']}, серверов {result['servers']}.",
        flush=True,
    )


def _events(sqlite_file: sqlite3.Connection, pg: psycopg.Connection, batch: int = BATCH) -> tuple[int, int]:
    last = int(_mark(pg, EVENT_MARK) or 0)
    total = sqlite_file.execute("SELECT MAX(id) FROM events").fetchone()[0] or 0
    cursor = sqlite_file.execute(
        """
        SELECT id, server_id, line_no, ts_utc, ts_msk, ts_local, offset_minutes,
               tz_label, tz_source, daemon, kind, feature, username, username_fold,
               client_host, client_host_fold, count, reason, error_code, raw
        FROM events
        WHERE id > ?
        ORDER BY id
        """,
        (last,),
    )
    read = 0
    inserted = 0
    while True:
        rows = cursor.fetchmany(batch)
        if not rows:
            break
        payload = [_event_row(row) for row in rows]
        with pg.cursor() as writer:
            with writer.copy(f"COPY event_stage ({_EVENT_COLUMNS}) FROM STDIN") as copy:
                for item in payload:
                    copy.write_row(item)
            writer.execute(_INSERT_EVENTS)
            inserted += writer.rowcount or 0
            writer.execute("DELETE FROM event_stage")
        last = rows[-1][0]
        _set_mark(pg, EVENT_MARK, str(last))
        pg.commit()
        read += len(rows)
        if read % 1_000_000 == 0:
            _checkpoint(pg)
        if read <= batch or read % (batch * 10) == 0 or len(rows) < batch:
            print(f"События: id {last} из {total}, в этом запуске прочитано {read}, новых {inserted}", flush=True)
    return read, inserted


def _sessions(
    sqlite_file: sqlite3.Connection,
    pg: psycopg.Connection,
    *,
    namespace: str,
    batch: int = BATCH,
    stop_after: int | None = None,
    publish: bool = True,
) -> tuple[int, int]:
    last = int(_mark(pg, SESSION_MARK) or 0)
    total = sqlite_file.execute("SELECT MAX(id) FROM sessions").fetchone()[0] or 0
    cursor = sqlite_file.execute(
        """
        SELECT id, server_id, feature, username, username_fold, client_host, client_host_fold,
               count, start_utc, end_utc, start_msk, end_msk, effective_end_msk, effective_end_utc,
               duration_sec, status
        FROM sessions
        WHERE id > ?
        ORDER BY id
        """,
        (last,),
    )
    read = 0
    inserted = 0
    while True:
        rows = cursor.fetchmany(batch)
        if not rows:
            break
        with pg.cursor() as writer:
            with writer.copy(
                """
                COPY session_stage (
                    session_key, server_id, feature, username, username_fold, client_host,
                    client_host_fold, count, start_utc, end_utc, start_msk, end_msk,
                    effective_end_msk, effective_end_utc, duration_sec, status
                ) FROM STDIN
                """
            ) as copy:
                for row in rows:
                    copy.write_row(_session_row(row, namespace))
            writer.execute(_INSERT_SESSION_KEYS)
            inserted += writer.rowcount or 0
            writer.execute("DELETE FROM session_stage")
        last = rows[-1][0]
        _set_mark(pg, SESSION_MARK, str(last))
        pg.commit()
        read += len(rows)
        if read % 1_000_000 == 0:
            _checkpoint(pg)
        if read % (batch * 10) == 0 or len(rows) < batch:
            print(f"Сеансы: id {last} из {total}, в этом запуске прочитано {read}, новых {inserted}", flush=True)
        if stop_after is not None and read >= stop_after:
            return read, inserted
    if not publish:
        return read, inserted
    with pg.cursor() as writer:
        writer.execute("TRUNCATE sessions RESTART IDENTITY")
        writer.execute(
            """
            INSERT INTO sessions (
                server_id, feature, username, username_fold, client_host, client_host_fold,
                count, start_utc, end_utc, start_msk, end_msk, effective_end_msk,
                effective_end_utc, duration_sec, status
            )
            SELECT
                server_id, feature, username, username_fold, client_host, client_host_fold,
                count, start_utc, end_utc, start_msk, end_msk, effective_end_msk,
                effective_end_utc, duration_sec, status
            FROM session_incoming
            """
        )
    pg.commit()
    return read, inserted


def _servers(sqlite_file: sqlite3.Connection, pg: psycopg.Connection) -> None:
    rows = sqlite_file.execute(
        """
        SELECT server_id, source_file, hostname, tz_label, tz_source, offset_minutes,
               warnings, user_events, first_msk, last_msk
        FROM servers
        """
    ).fetchall()
    with pg.cursor() as writer:
        writer.executemany(
            """
            INSERT INTO servers (
                server_id, source_file, hostname, tz_label, tz_source,
                offset_minutes, warnings, user_events, first_msk, last_msk
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (server_id) DO UPDATE SET
                source_file = EXCLUDED.source_file,
                hostname = EXCLUDED.hostname,
                tz_label = EXCLUDED.tz_label,
                tz_source = EXCLUDED.tz_source,
                offset_minutes = EXCLUDED.offset_minutes,
                warnings = EXCLUDED.warnings,
                user_events = EXCLUDED.user_events,
                first_msk = EXCLUDED.first_msk,
                last_msk = EXCLUDED.last_msk
            """,
            rows,
        )
        writer.execute(
            """
            UPDATE servers AS saved SET
                user_events = fresh.n,
                first_msk = fresh.first_msk,
                last_msk = fresh.last_msk
            FROM (
                SELECT server_id,
                       COUNT(*) FILTER (WHERE kind = ANY(%s)) AS n,
                       MIN(ts_msk) FILTER (WHERE kind = ANY(%s)) AS first_msk,
                       MAX(ts_msk) FILTER (WHERE kind = ANY(%s)) AS last_msk
                FROM events
                GROUP BY server_id
            ) AS fresh
            WHERE saved.server_id = fresh.server_id
            """,
            (list(USER_KINDS), list(USER_KINDS), list(USER_KINDS)),
        )


def _meta(sqlite_file: sqlite3.Connection, pg: psycopg.Connection) -> None:
    rows = sqlite_file.execute(
        "SELECT key, value FROM meta WHERE key IN ('ingested_at', 'log_dir', 'warnings')"
    ).fetchall()
    with pg.cursor() as writer:
        writer.executemany(
            """
            INSERT INTO meta (key, value) VALUES (%s, %s)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
            """,
            rows,
        )


def _event_row(row: tuple) -> tuple:
    (
        _id,
        server_id,
        line_no,
        ts_utc,
        ts_msk,
        ts_local,
        offset_minutes,
        tz_label,
        tz_source,
        daemon,
        kind,
        feature,
        username,
        username_fold,
        client_host,
        client_host_fold,
        count,
        reason,
        error_code,
        raw,
    ) = row
    return (
        event_key_from_fields(
            server_id,
            line_no,
            kind,
            ts_utc,
            feature,
            username,
            client_host,
            count if count is not None else 0,
            error_code,
            reason,
        ),
        server_id,
        line_no,
        ts_utc,
        ts_msk,
        ts_local,
        offset_minutes,
        tz_label,
        tz_source,
        daemon,
        kind,
        feature,
        username,
        username_fold or (username or "").casefold(),
        client_host,
        client_host_fold or (client_host or "").casefold(),
        count if count is not None else 0,
        reason,
        error_code,
        raw or "",
        0,
    )


def _session_row(row: tuple, namespace: str) -> tuple:
    (
        sqlite_id,
        server_id,
        feature,
        username,
        username_fold,
        client_host,
        client_host_fold,
        count,
        start_utc,
        end_utc,
        start_msk,
        end_msk,
        effective_end_msk,
        effective_end_utc,
        duration_sec,
        status,
    ) = row
    key = f"{namespace}:{sqlite_id}"
    return (
        key,
        server_id,
        feature,
        username,
        username_fold or (username or "").casefold(),
        client_host,
        client_host_fold or (client_host or "").casefold(),
        count if count is not None else 0,
        start_utc,
        end_utc,
        start_msk,
        end_msk,
        effective_end_msk,
        effective_end_utc,
        duration_sec,
        status,
    )


def _checkpoint(pg: psycopg.Connection) -> None:
    pg.autocommit = True
    pg.execute("CHECKPOINT")
    pg.autocommit = False


def _mark(pg: psycopg.Connection, key: str) -> str | None:
    row = pg.execute("SELECT value FROM meta WHERE key = %s", (key,)).fetchone()
    return None if row is None else row[0]


def _set_mark(pg: psycopg.Connection, key: str, value: str) -> None:
    pg.execute(
        """
        INSERT INTO meta (key, value) VALUES (%s, %s)
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
        """,
        (key, value),
    )


if __name__ == "__main__":
    main()
