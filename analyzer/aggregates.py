"""Дневные и часовые агрегаты для отчётной аналитики без выгрузки первичных событий."""

from __future__ import annotations

import threading
from datetime import datetime

from analyzer.flexcodes import denial_class_sql
from analyzer.indexes import AGGREGATE_INDEXES
from analyzer.periods import CALC_VERSION
from analyzer.store import connect
from analyzer.timezones import MSK

_LOCK = threading.Lock()
_CLASS_SQL = denial_class_sql("error_code", "reason", escape=False)

AGGREGATE_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS event_daily (
        day DATE NOT NULL,
        server_id TEXT NOT NULL,
        feature TEXT NOT NULL,
        kind TEXT NOT NULL,
        error_code TEXT NOT NULL,
        denial_class TEXT NOT NULL,
        events INTEGER NOT NULL,
        licenses INTEGER NOT NULL,
        PRIMARY KEY (day, server_id, feature, kind, error_code, denial_class)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS event_hourly (
        day DATE NOT NULL,
        hour SMALLINT NOT NULL,
        weekday SMALLINT NOT NULL,
        server_id TEXT NOT NULL,
        feature TEXT NOT NULL,
        kind TEXT NOT NULL,
        denial_class TEXT NOT NULL,
        events INTEGER NOT NULL,
        licenses INTEGER NOT NULL,
        PRIMARY KEY (day, hour, server_id, feature, kind, denial_class)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_daily (
        day DATE NOT NULL,
        server_id TEXT NOT NULL,
        feature TEXT NOT NULL,
        username_fold TEXT NOT NULL,
        username TEXT,
        client_host_fold TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        checkouts INTEGER NOT NULL,
        checkins INTEGER NOT NULL,
        denials INTEGER NOT NULL,
        queued INTEGER NOT NULL,
        unsupported INTEGER NOT NULL,
        issued INTEGER NOT NULL,
        returned INTEGER NOT NULL,
        PRIMARY KEY (day, server_id, feature, username_fold, client_host_fold)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS session_daily (
        day DATE NOT NULL,
        server_id TEXT NOT NULL,
        feature TEXT NOT NULL,
        started INTEGER NOT NULL,
        closed INTEGER NOT NULL,
        interrupted INTEGER NOT NULL,
        opened INTEGER NOT NULL,
        license_seconds DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (day, server_id, feature)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_event_daily_day ON event_daily (day)",
    "CREATE INDEX IF NOT EXISTS idx_event_hourly_day ON event_hourly (day, hour)",
    "CREATE INDEX IF NOT EXISTS idx_user_daily_day ON user_daily (day)",
    "CREATE INDEX IF NOT EXISTS idx_user_daily_user ON user_daily (username_fold)",
    "CREATE INDEX IF NOT EXISTS idx_session_daily_day ON session_daily (day)",
    """
    CREATE TABLE IF NOT EXISTS llm_reports (
        report_id TEXT PRIMARY KEY,
        cache_key TEXT NOT NULL,
        created_at TEXT NOT NULL,
        status TEXT NOT NULL,
        payload TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_llm_reports_key ON llm_reports (cache_key, created_at)",
    "ALTER TABLE llm_reports ADD COLUMN IF NOT EXISTS scope_key TEXT",
    "CREATE INDEX IF NOT EXISTS idx_llm_reports_scope ON llm_reports (scope_key, created_at)",
] + [item.statement() for item in AGGREGATE_INDEXES]


def ensure_aggregate_schema(connection) -> None:
    for statement in AGGREGATE_STATEMENTS:
        connection.execute(statement)


def aggregates_ready(connection) -> bool:
    row = connection.execute(
        "SELECT value FROM meta WHERE key = 'aggregates_version'"
    ).fetchone()
    ingested = connection.execute(
        "SELECT value FROM meta WHERE key = 'ingested_at'"
    ).fetchone()
    if not row or not ingested:
        return False
    return row["value"] == f"{CALC_VERSION}:{ingested['value']}"


def data_version(connection) -> str:
    ingested = connection.execute("SELECT value FROM meta WHERE key = 'ingested_at'").fetchone()
    aggregates = connection.execute("SELECT value FROM meta WHERE key = 'aggregates_built_at'").fetchone()
    return f"{CALC_VERSION}:{ingested['value'] if ingested else ''}:{aggregates['value'] if aggregates else ''}"


def ensure_aggregates(database=None, *, force: bool = False) -> dict:
    with _LOCK:
        connection = connect(database)
        try:
            ensure_aggregate_schema(connection)
            if not force and aggregates_ready(connection):
                return {"built": False, "ready": True}
            return rebuild_aggregates(connection)
        finally:
            connection.close()


def rebuild_aggregates(connection) -> dict:
    started = datetime.now(MSK)
    ensure_aggregate_schema(connection)
    connection.execute("SET statement_timeout = 0")
    connection.execute("TRUNCATE event_daily, event_hourly, user_daily, session_daily")
    connection.execute(
        f"""
        INSERT INTO event_daily (day, server_id, feature, kind, error_code, denial_class, events, licenses)
        SELECT LEFT(ts_msk, 10)::date,
               server_id,
               COALESCE(feature, ''),
               kind,
               COALESCE(error_code, ''),
               CASE WHEN kind = 'denied' THEN {_CLASS_SQL} ELSE '' END,
               COUNT(*)::int,
               COALESCE(SUM(count), 0)::int
        FROM events
        WHERE kind IN ('out', 'in', 'denied', 'queued', 'unsupported')
          AND ts_msk IS NOT NULL AND ts_msk <> ''
        GROUP BY 1, 2, 3, 4, 5, 6
        """
    )
    connection.execute(
        f"""
        INSERT INTO event_hourly (day, hour, weekday, server_id, feature, kind, denial_class, events, licenses)
        SELECT LEFT(ts_msk, 10)::date,
               EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp)::smallint,
               EXTRACT(ISODOW FROM LEFT(ts_msk, 19)::timestamp)::smallint,
               server_id,
               COALESCE(feature, ''),
               kind,
               CASE WHEN kind = 'denied' THEN {_CLASS_SQL} ELSE '' END,
               COUNT(*)::int,
               COALESCE(SUM(count), 0)::int
        FROM events
        WHERE kind IN ('out', 'in', 'denied', 'queued', 'unsupported')
          AND ts_msk IS NOT NULL AND ts_msk <> ''
        GROUP BY 1, 2, 3, 4, 5, 6, 7
        """
    )
    connection.execute(
        """
        INSERT INTO user_daily (
            day, server_id, feature, username_fold, username, client_host_fold,
            attempts, checkouts, checkins, denials, queued, unsupported, issued, returned
        )
        SELECT LEFT(ts_msk, 10)::date,
               server_id,
               COALESCE(feature, ''),
               COALESCE(username_fold, ''),
               MIN(username),
               COALESCE(client_host_fold, ''),
               COUNT(*) FILTER (WHERE kind IN ('out', 'denied', 'queued'))::int,
               COUNT(*) FILTER (WHERE kind = 'out')::int,
               COUNT(*) FILTER (WHERE kind = 'in')::int,
               COUNT(*) FILTER (WHERE kind = 'denied')::int,
               COUNT(*) FILTER (WHERE kind = 'queued')::int,
               COUNT(*) FILTER (WHERE kind = 'unsupported')::int,
               COALESCE(SUM(count) FILTER (WHERE kind = 'out'), 0)::int,
               COALESCE(SUM(count) FILTER (WHERE kind = 'in'), 0)::int
        FROM events
        WHERE kind IN ('out', 'in', 'denied', 'queued', 'unsupported')
          AND ts_msk IS NOT NULL AND ts_msk <> ''
        GROUP BY 1, 2, 3, 4, 6
        """
    )
    connection.execute(
        """
        INSERT INTO session_daily (day, server_id, feature, started, closed, interrupted, opened, license_seconds)
        SELECT LEFT(start_msk, 10)::date,
               server_id,
               COALESCE(feature, ''),
               COUNT(*)::int,
               COUNT(*) FILTER (WHERE status = 'closed')::int,
               COUNT(*) FILTER (WHERE status = 'interrupted')::int,
               COUNT(*) FILTER (WHERE status = 'open')::int,
               COALESCE(SUM(
                   CASE WHEN duration_sec IS NOT NULL THEN duration_sec * count ELSE 0 END
               ), 0)
        FROM sessions
        WHERE start_msk IS NOT NULL AND start_msk <> ''
        GROUP BY 1, 2, 3
        """
    )
    finished = datetime.now(MSK)
    ingested = connection.execute("SELECT value FROM meta WHERE key = 'ingested_at'").fetchone()
    stamp = finished.isoformat(timespec="seconds")
    version = f"{CALC_VERSION}:{ingested['value'] if ingested else stamp}"
    for key, value in (
        ("aggregates_version", version),
        ("aggregates_built_at", stamp),
        ("aggregates_seconds", f"{(finished - started).total_seconds():.3f}"),
    ):
        connection.execute(
            """
            INSERT INTO meta (key, value) VALUES (%s, %s)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
            """,
            (key, value),
        )
    _store_standard_peaks(connection)
    counts = {
        "event_daily": connection.execute("SELECT COUNT(*) FROM event_daily").fetchone()[0],
        "event_hourly": connection.execute("SELECT COUNT(*) FROM event_hourly").fetchone()[0],
        "user_daily": connection.execute("SELECT COUNT(*) FROM user_daily").fetchone()[0],
        "session_daily": connection.execute("SELECT COUNT(*) FROM session_daily").fetchone()[0],
        "seconds": (datetime.now(MSK) - started).total_seconds(),
        "built": True,
        "ready": True,
    }
    return counts


def _store_standard_peaks(connection) -> None:
    import json

    from analyzer.periods import resolve_period
    from analyzer.service import Query, stream_concurrency

    bounds = connection.execute(
        "SELECT MIN(first_msk), MAX(last_msk) FROM servers WHERE first_msk IS NOT NULL AND last_msk IS NOT NULL"
    ).fetchone()
    if not bounds or not bounds[0]:
        return
    for name in ("month", "quarter", "all"):
        resolved = resolve_period(
            period=name, from_=None, to=None, first_msk=bounds[0], last_msk=bounds[1],
        )
        peak = stream_concurrency(None, Query(start=resolved["from"], end=resolved["to"]))
        connection.execute(
            """
            INSERT INTO meta (key, value) VALUES (%s, %s)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
            """,
            (f"peak_{name}", json.dumps({"peak": peak.get("peak") or 0, "peak_at": peak.get("peak_at")}, ensure_ascii=False)),
        )


def daily_where(query, *, table: str = "event_daily") -> tuple[str, list]:
    clauses = ["1 = 1"]
    args: list = []
    if query.start:
        clauses.append("day >= %s")
        args.append(query.start[:10])
    if query.end:
        clauses.append("day <= %s")
        args.append(query.end[:10])
    if query.servers is not None:
        if not query.servers:
            clauses.append("0")
        else:
            marks = ",".join(["%s"] * len(query.servers))
            clauses.append(f"server_id IN ({marks})")
            args.extend(sorted(query.servers))
    if query.feature:
        clauses.append("feature = %s")
        args.append(query.feature)
    denial_class = getattr(query, "denial_class", None)
    if denial_class and table in {"event_daily", "event_hourly"}:
        clauses.append(f"(kind <> 'denied' OR denial_class = %s)")
        args.append(denial_class)
    user = getattr(query, "exact", None) or getattr(query, "user", None)
    if user and table == "user_daily":
        if getattr(query, "exact", None):
            clauses.append("username_fold = %s")
            args.append(query.exact.casefold())
        else:
            clauses.append("strpos(username_fold || ' ' || COALESCE(client_host_fold, ''), %s) > 0")
            args.append(query.user.casefold())
    return " AND ".join(clauses), args
