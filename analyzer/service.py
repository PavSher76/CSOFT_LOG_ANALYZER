"""Загрузка журналов и срезы для отчёта."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import queue
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.flexcodes import reason_ru
from analyzer.models import USER_KINDS
from analyzer.parser import iter_log_files, open_log_stream
from analyzer.paths import log_dir
from analyzer.sessions import SessionBuilder
from analyzer.store import (
    async_connect,
    connect,
    copy_events,
    copy_session_rows,
    replace_server_sessions,
    server_bounds,
    upsert_meta,
    upsert_server,
)
from analyzer.timezones import MSK, format_offset, msk_relation

_LOCK = threading.Lock()
_BATCH = 8000
_loading = False
_ingest_guard: asyncio.Lock | None = None
_guard_loop: asyncio.AbstractEventLoop | None = None


def is_loading() -> bool:
    return _loading

USER_SQL = ("out", "in", "denied", "queued", "unsupported")
ATTEMPT_KINDS = ("out", "denied", "queued")

SOURCE_RU = {
    "iso": "смещение в строке лога",
    "start-date": "строка Start-Date",
    "header": "заголовок файла",
    "time-zone-line": "строка Time zone",
    "override": "timezone_overrides.json",
}


@dataclass
class Query:
    start: str | None = None
    end: str | None = None
    servers: set[str] | None = None
    feature: str | None = None
    user: str | None = None
    exact: str | None = None


async def ingest(log_directory: Path | None = None) -> dict:
    """Читает журналы в фоне относительно запросов и пишет события без дублей."""
    global _loading, _ingest_guard, _guard_loop
    loop = asyncio.get_running_loop()
    if _ingest_guard is None or _guard_loop is not loop:
        _ingest_guard = asyncio.Lock()
        _guard_loop = loop
    async with _ingest_guard:
        _loading = True
        try:
            return await _ingest(log_directory)
        finally:
            _loading = False


def start_ingest(log_directory: Path | None = None) -> None:
    """Ставит загрузку в цикл сервера и сразу возвращает управление."""
    task = asyncio.current_task()
    for job in asyncio.all_tasks():
        if job is not task and getattr(job, "_analyzer_ingest", False) and not job.done():
            return
    created = asyncio.create_task(ingest(log_directory))
    created._analyzer_ingest = True  # type: ignore[attr-defined]


async def _ingest(log_directory: Path | None) -> dict:
    log_directory = log_directory or log_dir()
    log_directory.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []
    overrides, override_warnings = _load_overrides(log_directory)
    warnings.extend(override_warnings)
    files = iter_log_files(log_directory)
    if not files:
        warnings.append(
            "В каталоге журналов нет файлов. Положите сюда flex.log каждого сервера: один файл — один сервер."
        )
    connection = await async_connect()
    try:
        for path in files:
            try:
                print(f"Читаю {path.name}…", flush=True)
                await _ingest_file(connection, path, overrides.get(path.name))
            except Exception as exc:  # noqa: BLE001 — один битый файл не должен гасить остальные
                await connection.rollback()
                warnings.append(f"{path.name}: файл не разобран ({exc}).")
                print(f"{path.name}: {exc}", flush=True)
        now = datetime.now(MSK).isoformat(timespec="seconds")
        await upsert_meta(
            connection,
            [
                ("ingested_at", now),
                ("log_dir", str(log_directory)),
                ("warnings", json.dumps(warnings, ensure_ascii=False)),
            ],
        )
        await connection.commit()
    finally:
        await connection.close()
    return meta()


async def _ingest_file(connection, path: Path, override: str | None) -> None:
    batches: queue.Queue = queue.Queue(maxsize=3)
    stop = threading.Event()

    def push(kind: str, payload) -> bool:
        while not stop.is_set():
            try:
                batches.put((kind, payload), timeout=0.2)
                return True
            except queue.Full:
                continue
        return False

    def produce() -> None:
        running, events = open_log_stream(path, override)
        builder = SessionBuilder(collect=False)
        event_batch: list = []
        session_batch: list = []
        try:
            for event in events:
                event_batch.append(event)
                session_batch.extend(builder.add(event))
                if len(event_batch) >= _BATCH:
                    if not push("events", event_batch):
                        return
                    event_batch = []
                if len(session_batch) >= _BATCH:
                    if not push("sessions", session_batch):
                        return
                    session_batch = []
            session_batch.extend(builder.finish())
            if event_batch and not push("events", event_batch):
                return
            if session_batch and not push("sessions", session_batch):
                return
            notes = list(running.warnings)
            if builder.orphans:
                notes.append(f"{builder.orphans} возвратов не удалось связать с выдачей.")
            push("end", (running, notes))
        except Exception as exc:  # noqa: BLE001 — отдаём ошибку в цикл сервера
            push("error", exc)

    producer = asyncio.create_task(asyncio.to_thread(produce))
    inserted = 0
    try:
        while True:
            kind, payload = await asyncio.to_thread(batches.get)
            if kind == "error":
                raise payload
            if kind == "events":
                inserted += await copy_events(connection, payload)
                await connection.commit()
            elif kind == "sessions":
                await copy_session_rows(connection, payload)
                await connection.commit()
            elif kind == "end":
                running, notes = payload
                await replace_server_sessions(connection, path.stem)
                user_events, first_msk, last_msk = await server_bounds(connection, path.stem)
                await upsert_server(
                    connection,
                    (
                        path.stem,
                        path.name,
                        running.hostname,
                        running.tz_label,
                        running.tz_source,
                        running.offset_minutes,
                        json.dumps(notes, ensure_ascii=False),
                        user_events,
                        first_msk,
                        last_msk,
                    ),
                )
                await connection.commit()
                print(f"{path.name}: в базе {user_events} обращений, новых строк {inserted}", flush=True)
                break
    finally:
        stop.set()
        await producer


def meta(database: Path | str | None = None) -> dict:
    empty = {
        "ingested_at": None,
        "log_dir": str(log_dir()),
        "warnings": ["Сводка ещё не собрана."],
        "servers": [],
        "features": [],
        "range": None,
        "loading": is_loading(),
    }
    try:
        connection = connect(database)
    except Exception:
        return empty
    with _LOCK:
        try:
            meta_rows = {row["key"]: row["value"] for row in connection.execute("SELECT key, value FROM meta")}
            servers = [dict(row) for row in connection.execute("SELECT * FROM servers ORDER BY server_id")]
            features = [
                row[0]
                for row in connection.execute(
                    "SELECT DISTINCT feature FROM events WHERE feature IS NOT NULL AND feature != '' ORDER BY feature"
                )
            ]
            bounds = connection.execute(
                "SELECT MIN(ts_msk), MAX(ts_msk) FROM events WHERE kind IN ('out','in','denied','queued','unsupported')"
            ).fetchone()
        finally:
            connection.close()
    warnings = json.loads(meta_rows.get("warnings") or "[]")
    server_payload = []
    for server in servers:
        server_warnings = json.loads(server["warnings"] or "[]")
        offset = server["offset_minutes"]
        server_payload.append(
            {
                "server_id": server["server_id"],
                "source_file": server["source_file"],
                "hostname": server["hostname"],
                "title": server["hostname"] or server["server_id"],
                "tz_label": server["tz_label"],
                "tz_source": server["tz_source"],
                "tz_source_ru": SOURCE_RU.get(server["tz_source"] or "", "не извлечён"),
                "offset_minutes": offset,
                "offset_label": format_offset(offset) if offset is not None else None,
                "msk_relation": msk_relation(offset) if offset is not None else "пояс не извлечён",
                "warnings": server_warnings,
                "user_events": server["user_events"],
                "first_msk": server["first_msk"],
                "last_msk": server["last_msk"],
            }
        )
        for item in server_warnings:
            warnings.append(f"{server['source_file']}: {item}")
    span = None
    if bounds and bounds[0] and bounds[1]:
        span = {"from": bounds[0], "to": bounds[1]}
    if is_loading():
        warnings.insert(0, "Журналы читаются в PostgreSQL. Сводка обновится, когда загрузка закончится.")
    if not meta_rows.get("ingested_at") and not is_loading() and not server_payload:
        warnings.insert(0, "Сводка ещё не собрана.")
    return {
        "ingested_at": meta_rows.get("ingested_at"),
        "log_dir": meta_rows.get("log_dir") or str(log_dir()),
        "warnings": warnings,
        "servers": server_payload,
        "features": features,
        "range": span,
        "loading": is_loading(),
    }


def summary(database: Path, query: Query) -> dict:
    empty = {
        "attempts": 0,
        "checkouts": 0,
        "denials": 0,
        "queued": 0,
        "checkins": 0,
        "denial_rate": 0,
        "users": 0,
        "hosts": 0,
        "sessions": 0,
        "open_sessions": 0,
        "interrupted_sessions": 0,
        "peak_concurrent": 0,
        "peak_at": None,
        "avg_duration_sec": None,
        "median_duration_sec": None,
    }
    if query.servers is not None and not query.servers:
        return empty
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            counts = connection.execute(
                f"""
                SELECT
                    COUNT(*) FILTER (WHERE kind = 'out'),
                    COUNT(*) FILTER (WHERE kind = 'denied'),
                    COUNT(*) FILTER (WHERE kind = 'queued'),
                    COUNT(*) FILTER (WHERE kind = 'in'),
                    COUNT(*) FILTER (WHERE kind IN ('out', 'denied', 'queued')),
                    COUNT(DISTINCT CASE WHEN username_fold != '' THEN username_fold END),
                    COUNT(DISTINCT CASE WHEN client_host_fold != '' THEN client_host_fold END)
                FROM events
                WHERE {where}
                """,
                args,
            ).fetchone()
            sessions = connection.execute(
                f"""
                SELECT
                    COUNT(*),
                    COUNT(*) FILTER (WHERE status = 'open'),
                    COUNT(*) FILTER (WHERE status = 'interrupted'),
                    COALESCE(SUM(CASE WHEN status = 'closed' THEN COALESCE(duration_sec, 0) ELSE 0 END), 0),
                    COUNT(*) FILTER (WHERE status = 'closed')
                FROM sessions
                WHERE {session_where}
                """,
                session_args,
            ).fetchone()
            closed_count = int(sessions[4] or 0)
            median = _median_sql(connection, session_where, session_args, closed_count)
        finally:
            connection.close()
    peak_payload = concurrency(database, query)
    checkouts, denials, queued, checkins, attempts, users, hosts = (int(item or 0) for item in counts)
    avg = int(round(int(sessions[3]) / closed_count)) if closed_count else None
    return {
        "attempts": attempts,
        "checkouts": checkouts,
        "denials": denials,
        "queued": queued,
        "checkins": checkins,
        "denial_rate": (denials / attempts) if attempts else 0,
        "users": users,
        "hosts": hosts,
        "sessions": int(sessions[0] or 0),
        "open_sessions": int(sessions[1] or 0),
        "interrupted_sessions": int(sessions[2] or 0),
        "peak_concurrent": peak_payload["peak"],
        "peak_at": peak_payload["peak_at"],
        "avg_duration_sec": avg,
        "median_duration_sec": median,
    }


def timeline(database: Path, query: Query) -> dict:
    if query.servers is not None and not query.servers:
        return {"step_seconds": 3600, "points": []}
    where, args = _event_where(query)
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            bounds = connection.execute(
                f"SELECT MIN(ts_msk), MAX(ts_msk) FROM events WHERE {where} AND ts_msk IS NOT NULL",
                args,
            ).fetchone()
            if bounds is None or bounds[0] is None:
                return {"step_seconds": 3600, "points": []}
            start = datetime.fromisoformat(query.start) if query.start else datetime.fromisoformat(bounds[0])
            end = datetime.fromisoformat(query.end) if query.end else datetime.fromisoformat(bounds[1])
            step = _step(end - start)
            if step >= timedelta(days=1):
                bucket = "substr(ts_msk, 1, 10) || 'T00:00:00' || substr(ts_msk, 20)"
            else:
                bucket = "substr(ts_msk, 1, 13) || ':00:00' || substr(ts_msk, 20)"
            rows = connection.execute(
                f"""
                SELECT {bucket} AS bucket, kind, COUNT(*)
                FROM events
                WHERE {where} AND ts_msk IS NOT NULL
                GROUP BY bucket, kind
                """,
                args,
            ).fetchall()
        finally:
            connection.close()
    buckets: dict[str, Counter] = defaultdict(Counter)
    for bucket_key, kind, count in rows:
        moment = datetime.fromisoformat(bucket_key)
        key = _floor(moment, step).isoformat(timespec="seconds")
        buckets[key][kind] += int(count)
    points = []
    cursor = _floor(start, step)
    last = _floor(end, step)
    while cursor <= last:
        key = cursor.isoformat(timespec="seconds")
        counts = buckets.get(key, Counter())
        points.append(
            {
                "t": key,
                "out": counts["out"],
                "denied": counts["denied"],
                "queued": counts["queued"],
                "in": counts["in"],
            }
        )
        cursor += step
        if len(points) > 400:
            break
    return {"step_seconds": int(step.total_seconds()), "points": points}


def concurrency(database: Path, query: Query) -> dict:
    if query.servers is not None and not query.servers:
        return {"peak": 0, "peak_at": None, "features": [], "points": []}
    session_where, session_args = _session_where(query)
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            count = connection.execute(
                f"SELECT COUNT(*) FROM sessions WHERE {session_where}",
                session_args,
            ).fetchone()[0]
            if count <= 60_000:
                sessions = [
                    dict(row)
                    for row in connection.execute(
                        f"""
                        SELECT start_msk, effective_end_msk, count, feature
                        FROM sessions
                        WHERE {session_where}
                        """,
                        session_args,
                    )
                ]
            else:
                sessions = None
                return _concurrency_stream(connection, session_where, session_args, query, int(count))
        finally:
            connection.close()
    return _concurrency_payload(sessions, query)


def users(database: Path, query: Query) -> dict:
    if query.servers is not None and not query.servers:
        return {"users": []}
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            payload = _users_sql(connection, where, args, session_where, session_args)
        finally:
            connection.close()
    payload.sort(key=lambda item: (-item["denials"], -item["checkouts"], item["username"].casefold()))
    return {"users": payload}


def user_events(database: Path, query: Query) -> dict:
    if query.servers is not None and not query.servers:
        return {"events": []}
    where, args = _event_where(query)
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            rows = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT ts_msk, ts_local, offset_minutes, server_id, kind, feature,
                           username, client_host, count, reason, error_code, line_no
                    FROM events
                    WHERE {where}
                    ORDER BY ts_msk, line_no
                    """,
                    args,
                )
            ]
        finally:
            connection.close()
    return {"events": [_event_payload(row) for row in rows]}


def denials(database: Path, query: Query, limit: int = 500) -> dict:
    if query.servers is not None and not query.servers:
        return {"total": 0, "truncated": False, "denials": []}
    where, args = _event_where(query)
    denied = f"{where} AND kind = 'denied'"
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            total = int(
                connection.execute(f"SELECT COUNT(*) FROM events WHERE {denied}", args).fetchone()[0]
            )
            rows = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT ts_msk, ts_local, offset_minutes, server_id, kind, feature,
                           username, client_host, count, reason, error_code, line_no
                    FROM events
                    WHERE {denied}
                    ORDER BY ts_msk DESC, line_no DESC
                    LIMIT %s
                    """,
                    [*args, limit],
                )
            ]
        finally:
            connection.close()
    return {
        "total": total,
        "truncated": total > limit,
        "denials": [_event_payload(row) for row in rows],
    }


def session_rows(database: Path, query: Query, limit: int = 500) -> dict:
    if query.servers is not None and not query.servers:
        return {"total": 0, "truncated": False, "sessions": []}
    session_where, session_args = _session_where(query)
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            total = int(
                connection.execute(
                    f"SELECT COUNT(*) FROM sessions WHERE {session_where}",
                    session_args,
                ).fetchone()[0]
            )
            rows = connection.execute(
                f"""
                SELECT server_id, feature, username, client_host, count,
                       start_msk, end_msk, duration_sec, status
                FROM sessions
                WHERE {session_where}
                ORDER BY start_msk DESC
                LIMIT %s
                """,
                [*session_args, limit],
            ).fetchall()
        finally:
            connection.close()
    return {
        "total": total,
        "truncated": total > limit,
        "sessions": [dict(row) for row in rows],
    }


def export_csv(database: Path, query: Query):
    where, args = _event_where(query)

    def generate():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "ts_msk",
                "ts_local",
                "offset",
                "server",
                "user",
                "host",
                "kind",
                "feature",
                "count",
                "reason_ru",
                "reason",
                "error_code",
            ]
        )
        yield "\ufeff" + buffer.getvalue()
        if query.servers is not None and not query.servers:
            return
        connection = connect(database, readonly=True)
        try:
            cursor = connection.execute(
                f"""
                SELECT ts_msk, ts_local, offset_minutes, server_id, username, client_host,
                       kind, feature, count, reason, error_code
                FROM events
                WHERE {where}
                ORDER BY ts_msk, line_no
                """,
                args,
            )
            for row in cursor:
                buffer = io.StringIO()
                writer = csv.writer(buffer)
                writer.writerow(
                    [
                        row["ts_msk"],
                        row["ts_local"],
                        format_offset(row["offset_minutes"]) if row["offset_minutes"] is not None else "",
                        row["server_id"],
                        row["username"] or "",
                        row["client_host"] or "",
                        row["kind"],
                        row["feature"] or "",
                        row["count"],
                        reason_ru(row["reason"], row["error_code"]) or "",
                        row["reason"] or "",
                        row["error_code"] or "",
                    ]
                )
                yield buffer.getvalue()
        finally:
            connection.close()

    return generate()


def query_from_values(
    *,
    from_: str | None = None,
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
) -> Query:
    start = _bound(from_, is_end=False) if from_ else None
    end = _bound(to, is_end=True) if to else None
    if start and end and start > end:
        start, end = end, start
    chosen = None
    if servers is not None and servers.strip() != "":
        chosen = set() if servers.strip() == "-" else {item for item in servers.split(",") if item}
    return Query(
        start=start,
        end=end,
        servers=chosen,
        feature=feature or None,
        user=user or None,
        exact=exact or None,
    )


def format_duration(seconds: int | None) -> str:
    if seconds is None:
        return "—"
    value = max(0, int(seconds))
    hours, remainder = divmod(value, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours and minutes:
        return f"{hours} ч {minutes} мин"
    if hours:
        return f"{hours} ч"
    if minutes:
        return f"{minutes} мин"
    return f"{secs} с"


def _event_where(query: Query) -> tuple[str, list]:
    clauses = ["kind IN ('out','in','denied','queued','unsupported')"]
    args: list = []
    if query.start:
        clauses.append("ts_msk >= %s")
        args.append(query.start)
    if query.end:
        clauses.append("ts_msk <= %s")
        args.append(query.end)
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
    if query.exact:
        clauses.append("username_fold = %s")
        args.append(query.exact.casefold())
    elif query.user:
        clauses.append("strpos(username_fold || ' ' || COALESCE(client_host_fold, ''), %s) > 0")
        args.append(query.user.casefold())
    return " AND ".join(clauses), args


def _session_where(query: Query) -> tuple[str, list]:
    clauses = ["1 = 1"]
    args: list = []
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
    if query.exact:
        clauses.append("username_fold = %s")
        args.append(query.exact.casefold())
    elif query.user:
        clauses.append("strpos(username_fold || ' ' || COALESCE(client_host_fold, ''), %s) > 0")
        args.append(query.user.casefold())
    if query.start:
        clauses.append("(effective_end_msk IS NULL OR effective_end_msk = '' OR effective_end_msk >= %s)")
        args.append(query.start)
    if query.end:
        clauses.append("(start_msk IS NULL OR start_msk = '' OR start_msk <= %s)")
        args.append(query.end)
    return " AND ".join(clauses), args


def _median_sql(connection, session_where: str, session_args: list, closed_count: int) -> int | None:
    if not closed_count:
        return None
    if closed_count % 2:
        row = connection.execute(
            f"""
            SELECT COALESCE(duration_sec, 0)
            FROM sessions
            WHERE {session_where} AND status = 'closed'
            ORDER BY COALESCE(duration_sec, 0)
            LIMIT 1 OFFSET %s
            """,
            [*session_args, closed_count // 2],
        ).fetchone()
        return int(row[0]) if row else None
    pair = connection.execute(
        f"""
        SELECT COALESCE(duration_sec, 0)
        FROM sessions
        WHERE {session_where} AND status = 'closed'
        ORDER BY COALESCE(duration_sec, 0)
        LIMIT 2 OFFSET %s
        """,
        [*session_args, closed_count // 2 - 1],
    ).fetchall()
    if len(pair) < 2:
        return int(pair[0][0]) if pair else None
    return int(round((pair[0][0] + pair[1][0]) / 2))


def _users_sql(connection, where: str, args: list, session_where: str, session_args: list) -> list[dict]:
    counts = {
        row["username_fold"]: row
        for row in connection.execute(
            f"""
            SELECT username_fold,
                   COUNT(*) FILTER (WHERE kind = 'out') AS checkouts,
                   COUNT(*) FILTER (WHERE kind = 'denied') AS denials,
                   COUNT(*) FILTER (WHERE kind = 'queued') AS queued
            FROM events
            WHERE {where} AND username_fold != ''
            GROUP BY username_fold
            """,
            args,
        )
    }
    if not counts:
        return []
    spellings: dict[str, tuple[int, str]] = {}
    for row in connection.execute(
        f"""
        SELECT username_fold, username, COUNT(*) AS n
        FROM events
        WHERE {where} AND username IS NOT NULL AND username != ''
        GROUP BY username_fold, username
        """,
        args,
    ):
        current = spellings.get(row["username_fold"])
        if current is None or row["n"] > current[0]:
            spellings[row["username_fold"]] = (row["n"], row["username"])
    hosts: dict[str, set[str]] = defaultdict(set)
    servers: dict[str, set[str]] = defaultdict(set)
    features: dict[str, set[str]] = defaultdict(set)
    for row in connection.execute(
        f"""
        SELECT DISTINCT username_fold, client_host, server_id, feature
        FROM events
        WHERE {where} AND username_fold != ''
        """,
        args,
    ):
        fold = row["username_fold"]
        if row["client_host"]:
            hosts[fold].add(row["client_host"])
        if row["server_id"]:
            servers[fold].add(row["server_id"])
        if row["feature"]:
            features[fold].add(row["feature"])
    holds = {
        row["username_fold"]: row
        for row in connection.execute(
            f"""
            SELECT username_fold,
                   COALESCE(SUM(COALESCE(duration_sec, 0)), 0) AS hold_sec,
                   COUNT(*) FILTER (WHERE status = 'open') AS opens
            FROM sessions
            WHERE {session_where} AND username_fold != ''
            GROUP BY username_fold
            """,
            session_args,
        )
    }
    last_rows = {
        row["username_fold"]: row
        for row in connection.execute(
            f"""
            SELECT username_fold, username, server_id, feature, client_host, ts_msk, line_no,
                   kind, reason, error_code
            FROM (
                SELECT username_fold, username, server_id, feature, client_host, ts_msk, line_no,
                       kind, reason, error_code,
                       ROW_NUMBER() OVER (
                           PARTITION BY username_fold
                           ORDER BY ts_msk DESC, line_no DESC
                       ) AS rn
                FROM events
                WHERE {where} AND username_fold != '' AND kind IN ('out', 'denied', 'queued')
            ) AS ranked
            WHERE rn = 1
            """,
            args,
        )
    }
    payload = []
    for fold, row in counts.items():
        last = last_rows.get(fold)
        status = "in"
        last_msk = None
        last_feature = None
        last_server = None
        last_reason = None
        if last is not None:
            last_msk = last["ts_msk"]
            last_feature = last["feature"]
            last_server = last["server_id"]
            last_reason = reason_ru(last["reason"], last["error_code"])
            status = _sql_status(connection, last)
        hold = holds.get(fold)
        spelling = spellings.get(fold, (0, fold))[1]
        payload.append(
            {
                "username": spelling,
                "username_fold": fold,
                "hosts": sorted(hosts.get(fold, ()), key=str.casefold),
                "servers": sorted(servers.get(fold, ()), key=str.casefold),
                "features": sorted(features.get(fold, ()), key=str.casefold),
                "checkouts": int(row["checkouts"] or 0),
                "denials": int(row["denials"] or 0),
                "queued": int(row["queued"] or 0),
                "hold_sec": int(hold["hold_sec"]) if hold else 0,
                "hold_estimated": bool(hold and hold["opens"]),
                "last_status": status,
                "last_msk": last_msk,
                "last_feature": last_feature,
                "last_server": last_server,
                "last_reason": last_reason,
            }
        )
    return payload


def _sql_status(connection, last) -> str:
    if last["kind"] != "out":
        return last["kind"]
    found = connection.execute(
        """
        SELECT status FROM sessions
        WHERE server_id = %s
          AND COALESCE(feature, '') = %s
          AND username = %s
          AND COALESCE(client_host, '') = %s
          AND start_msk = %s
        ORDER BY id DESC
        LIMIT 1
        """,
        (
            last["server_id"],
            last["feature"] or "",
            last["username"],
            last["client_host"] or "",
            last["ts_msk"],
        ),
    ).fetchone()
    if found is None or found["status"] == "open":
        return "out"
    if found["status"] == "interrupted":
        return "interrupted"
    return "in"


def _concurrency_stream(connection, session_where: str, session_args: list, query: Query, count: int) -> dict:
    stride = max(1, (count * 2) // 360)
    edges = connection.execute(
        f"""
        SELECT t, marker, cnt, feature FROM (
            SELECT start_msk AS t, 1 AS marker, count AS cnt, feature
            FROM sessions
            WHERE {session_where} AND start_msk IS NOT NULL AND start_msk != ''
            UNION ALL
            SELECT effective_end_msk, 0, count, feature
            FROM sessions
            WHERE {session_where} AND effective_end_msk IS NOT NULL AND effective_end_msk != ''
        ) AS edges
        ORDER BY t, marker
        """,
        [*session_args, *session_args],
    )
    start = query.start
    end = query.end
    running = 0
    by_feature: Counter = Counter()
    feature_peak: Counter = Counter()
    peak = 0
    peak_at = None
    raw_points = []
    seen = 0

    def remember(stamp: str) -> None:
        nonlocal peak, peak_at
        if start and stamp < start:
            return
        if end and stamp > end:
            return
        if running > peak:
            peak = running
            peak_at = stamp
        for name, value in by_feature.items():
            if value > feature_peak[name]:
                feature_peak[name] = value

    first_stamp = None
    last_stamp = None
    opened = start is None
    for stamp, marker, cnt, feature in edges:
        if first_stamp is None:
            first_stamp = stamp
        if not opened and stamp >= start:
            remember(start)
            raw_points.append((start, running, dict(by_feature)))
            opened = True
        last_stamp = stamp
        amount = cnt or 1
        name = feature or ""
        if marker == 1:
            by_feature[name] += amount
        else:
            by_feature[name] -= amount
            if by_feature[name] <= 0:
                by_feature.pop(name, None)
        running = sum(by_feature.values())
        if start and stamp < start:
            continue
        if end and stamp > end:
            break
        remember(stamp)
        if seen % stride == 0:
            raw_points.append((stamp, running, dict(by_feature)))
        seen += 1
    if start and not opened:
        remember(start)
        raw_points.append((start, running, dict(by_feature)))
    bound_end = end or last_stamp
    if bound_end and (not raw_points or raw_points[-1][0] != bound_end):
        raw_points.append((bound_end, running, dict(by_feature)))
    if not start and first_stamp and not raw_points:
        raw_points.append((first_stamp, running, dict(by_feature)))
    ranked = [name for name, _value in feature_peak.most_common(5)]
    points = []
    for stamp, total, parts in raw_points:
        visible = {name: parts.get(name, 0) for name in ranked}
        other = total - sum(visible.values())
        if other:
            visible["прочие"] = other
        points.append({"t": stamp, "total": total, "features": visible})
    features = ranked + (["прочие"] if any(point["features"].get("прочие") for point in points) else [])
    if not edges and count == 0:
        return {"peak": 0, "peak_at": None, "features": [], "points": []}
    return {"peak": peak, "peak_at": peak_at, "features": features, "points": _thin(points)}


def _load(database: Path, query: Query) -> tuple[list[dict], list[dict]]:
    if query.servers is not None and not query.servers:
        return [], []
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    connection = connect(database)
    try:
        events = [
            dict(row)
            for row in connection.execute(
                f"SELECT * FROM events WHERE {where} AND kind = ANY(%s) ORDER BY ts_msk, line_no",
                [*args, list(USER_SQL)],
            )
        ]
        sessions = [
            dict(row)
            for row in connection.execute(f"SELECT * FROM sessions WHERE {session_where}", session_args)
        ]
    finally:
        connection.close()
    events = [row for row in events if row["kind"] in USER_SQL and _match(row, query, when="ts_msk")]
    sessions = [row for row in sessions if _match_session(row, query)]
    events.sort(key=lambda row: (row["ts_msk"] or "", row["line_no"]))
    return events, sessions


def _match(row: dict, query: Query, *, when: str) -> bool:
    stamp = row.get(when)
    if query.start and (not stamp or stamp < query.start):
        return False
    if query.end and (not stamp or stamp > query.end):
        return False
    if query.servers is not None and row["server_id"] not in query.servers:
        return False
    if query.feature and row.get("feature") != query.feature:
        return False
    if query.exact:
        return (row.get("username_fold") or "") == query.exact.casefold()
    if query.user:
        needle = query.user.casefold()
        hay = f"{row.get('username_fold') or ''} {row.get('client_host_fold') or ''}"
        if needle not in hay:
            return False
    return True


def _match_session(row: dict, query: Query) -> bool:
    if query.servers is not None and row["server_id"] not in query.servers:
        return False
    if query.feature and row.get("feature") != query.feature:
        return False
    if query.exact and (row.get("username_fold") or "") != query.exact.casefold():
        return False
    if query.user and not query.exact:
        needle = query.user.casefold()
        hay = f"{row.get('username_fold') or ''} {row.get('client_host_fold') or ''}"
        if needle not in hay:
            return False
    if query.start and row.get("effective_end_msk") and row["effective_end_msk"] < query.start:
        return False
    if query.end and row.get("start_msk") and row["start_msk"] > query.end:
        return False
    return True


def _user_row(username: str, fold: str, rows: list[dict], sessions: list[dict]) -> dict:
    attempts = [row for row in rows if row["kind"] in ATTEMPT_KINDS]
    last = max(attempts, key=lambda row: (row["ts_msk"] or "", row["line_no"])) if attempts else None
    status = _status_of(last, sessions) if last else "in"
    hold = sum(row["duration_sec"] or 0 for row in sessions)
    return {
        "username": username,
        "username_fold": fold,
        "hosts": _unique(row["client_host"] for row in rows),
        "servers": _unique(row["server_id"] for row in rows),
        "features": _unique(row["feature"] for row in rows),
        "checkouts": sum(1 for row in rows if row["kind"] == "out"),
        "denials": sum(1 for row in rows if row["kind"] == "denied"),
        "queued": sum(1 for row in rows if row["kind"] == "queued"),
        "hold_sec": hold,
        "hold_estimated": any(row["status"] == "open" for row in sessions),
        "last_status": status,
        "last_msk": last["ts_msk"] if last else None,
        "last_feature": last["feature"] if last else None,
        "last_server": last["server_id"] if last else None,
        "last_reason": reason_ru(last["reason"], last["error_code"]) if last else None,
    }


def _status_of(event: dict, sessions: list[dict]) -> str:
    if event["kind"] == "denied":
        return "denied"
    if event["kind"] == "queued":
        return "queued"
    if event["kind"] == "unsupported":
        return "unsupported"
    if event["kind"] != "out":
        return event["kind"]
    matched = [
        row
        for row in sessions
        if row["server_id"] == event["server_id"]
        and row["feature"] == event["feature"]
        and row["username"] == event["username"]
        and (row["client_host"] or None) == (event["client_host"] or None)
        and row["start_msk"] == event["ts_msk"]
    ]
    if not matched:
        return "out"
    state = matched[-1]["status"]
    if state == "open":
        return "out"
    if state == "interrupted":
        return "interrupted"
    return "in"


def _event_payload(row: dict) -> dict:
    offset = row["offset_minutes"]
    return {
        "ts_msk": row["ts_msk"],
        "ts_local": row["ts_local"],
        "offset_label": format_offset(offset) if offset is not None else None,
        "server_id": row["server_id"],
        "kind": row["kind"],
        "feature": row["feature"],
        "username": row["username"],
        "client_host": row["client_host"],
        "count": row["count"],
        "reason": row["reason"],
        "reason_ru": reason_ru(row["reason"], row["error_code"]),
        "error_code": row["error_code"],
    }


def _peak(sessions: list[dict], query: Query) -> tuple[int, str | None]:
    payload = _concurrency_payload(sessions, query)
    return payload["peak"], payload["peak_at"]


def _concurrency_payload(sessions: list[dict], query: Query) -> dict:
    edges = []
    for row in sessions:
        count = row["count"] or 1
        feature = row["feature"] or ""
        if row["start_msk"]:
            edges.append((row["start_msk"], 1, count, feature))
        if row["effective_end_msk"]:
            edges.append((row["effective_end_msk"], 0, count, feature))
    edges.sort(key=lambda item: (item[0], item[1]))
    if not edges and not sessions:
        return {"peak": 0, "peak_at": None, "features": [], "points": []}

    start = query.start or (edges[0][0] if edges else None)
    end = query.end or (edges[-1][0] if edges else None)
    running = 0
    by_feature: Counter = Counter()
    feature_peak: Counter = Counter()
    peak = 0
    peak_at = None
    raw_points = []

    def remember(stamp: str) -> None:
        nonlocal peak, peak_at
        if start and stamp < start:
            return
        if end and stamp > end:
            return
        if running > peak:
            peak = running
            peak_at = stamp
        for name, value in by_feature.items():
            if value > feature_peak[name]:
                feature_peak[name] = value
        raw_points.append((stamp, running, dict(by_feature)))

    index = 0
    while index < len(edges) and start and edges[index][0] < start:
        _apply_edge(edges[index], by_feature)
        running = sum(by_feature.values())
        index += 1
    if start:
        remember(start)
    while index < len(edges):
        stamp = edges[index][0]
        if end and stamp > end:
            break
        _apply_edge(edges[index], by_feature)
        running = sum(by_feature.values())
        remember(stamp)
        index += 1
    if end and (not raw_points or raw_points[-1][0] != end):
        remember(end)

    ranked = [name for name, _value in feature_peak.most_common(5)]
    points = []
    for stamp, total, parts in raw_points:
        visible = {name: parts.get(name, 0) for name in ranked}
        other = total - sum(visible.values())
        if other:
            visible["прочие"] = other
        points.append({"t": stamp, "total": total, "features": visible})
    features = ranked + (["прочие"] if any(point["features"].get("прочие") for point in points) else [])
    return {"peak": peak, "peak_at": peak_at, "features": features, "points": _thin(points)}


def _apply_edge(edge, by_feature: Counter) -> None:
    _stamp, marker, count, feature = edge
    if marker == 1:
        by_feature[feature] += count
    else:
        by_feature[feature] -= count
        if by_feature[feature] <= 0:
            by_feature.pop(feature, None)


def _thin(points: list[dict], limit: int = 360) -> list[dict]:
    if len(points) <= limit:
        return points
    step = len(points) / limit
    kept = []
    for index in range(limit):
        kept.append(points[min(len(points) - 1, int(index * step))])
    if kept[-1] is not points[-1]:
        kept.append(points[-1])
    return kept


def _unique(values) -> list[str]:
    found = []
    seen = set()
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        found.append(value)
    return sorted(found, key=str.casefold)


def _median(values: list[int]) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return int(round((ordered[mid - 1] + ordered[mid]) / 2))


def _step(span: timedelta) -> timedelta:
    if span <= timedelta(days=10):
        return timedelta(hours=1)
    if span <= timedelta(days=120):
        return timedelta(days=1)
    return timedelta(days=7)


def _floor(moment: datetime, step: timedelta) -> datetime:
    moment = moment.astimezone(MSK)
    if step >= timedelta(days=7):
        midnight = moment.replace(hour=0, minute=0, second=0, microsecond=0)
        return midnight - timedelta(days=midnight.weekday())
    if step >= timedelta(days=1):
        return moment.replace(hour=0, minute=0, second=0, microsecond=0)
    return moment.replace(minute=0, second=0, microsecond=0)


def _bound(value: str, *, is_end: bool) -> str:
    raw = value.strip()
    if len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
        clock = "23:59:59" if is_end else "00:00:00"
        moment = datetime.fromisoformat(f"{raw}T{clock}").replace(tzinfo=MSK)
        return moment.isoformat(timespec="seconds")
    moment = datetime.fromisoformat(raw)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=MSK)
    else:
        moment = moment.astimezone(MSK)
    return moment.isoformat(timespec="seconds")


def _load_overrides(log_directory: Path) -> tuple[dict[str, str], list[str]]:
    path = log_directory / "timezone_overrides.json"
    if not path.exists():
        return {}, []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return {}, [f"timezone_overrides.json не разобран: {exc}."]
    if not isinstance(data, dict):
        return {}, ["timezone_overrides.json должен быть объектом «имя файла»: «пояс»."]
    clean = {str(key): str(value) for key, value in data.items()}
    return clean, []
