"""Загрузка журналов и срезы для отчёта."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import io
import json
import os
import queue
import subprocess
import sys
import threading
from array import array
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.features import feature_descriptions
from analyzer.flexcodes import reason_ru
from analyzer.models import USER_KINDS, LogEvent
from analyzer.parser import iter_log_files, open_log_stream
from analyzer.paths import log_dir, project_root
from analyzer.sessions import SessionBuilder
from analyzer.store import (
    async_connect,
    connect,
    copy_events,
    count_server_events,
    event_from_row,
    event_signature,
    ingest_lock_held,
    iter_server_event_rows,
    iter_server_user_records,
    iter_server_user_signatures,
    load_ingest_state,
    lock_server,
    publish_staged_sessions,
    save_ingest_state,
    server_bounds,
    unlock_server,
    upsert_meta,
    upsert_server,
)
from analyzer.timezones import MSK, format_offset, msk_relation

_LOCK = threading.RLock()
_BATCH = 8000
_OVERLAP_WINDOW = 200_000
_PARSER_VERSION = "4"
_loading = False
_ingest_guard: asyncio.Lock | None = None
_guard_loop: asyncio.AbstractEventLoop | None = None
_INGEST_PROC: subprocess.Popen | None = None
_PROGRESS: dict = {}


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
    denial_class: str | None = None
    period: str | None = None
    detail: str | None = None


async def ingest(log_directory: Path | None = None) -> dict:
    """Читает журналы в фоне относительно запросов и пишет события без дублей."""
    global _loading, _ingest_guard, _guard_loop
    loop = asyncio.get_running_loop()
    if _ingest_guard is None or _guard_loop is not loop:
        _ingest_guard = asyncio.Lock()
        _guard_loop = loop
    async with _ingest_guard:
        _loading = True
        import psycopg

        from analyzer.paths import database_url

        schema = await async_connect()
        await schema.close()
        connection = await psycopg.AsyncConnection.connect(database_url(), autocommit=True)
        try:
            await connection.execute("SELECT pg_advisory_lock(872014, 1)")
            await _write_progress(
                {
                    "active": True,
                    "file": None,
                    "stage": "start",
                    "records": 0,
                    "bytes": 0,
                    "files_done": 0,
                    "files_total": 0,
                    "started_at": datetime.now(MSK).isoformat(timespec="seconds"),
                    "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
                    "error": None,
                }
            )
            return await _ingest(log_directory)
        except Exception as exc:
            await _write_progress(
                {
                    **_PROGRESS,
                    "active": False,
                    "stage": "error",
                    "error": str(exc),
                    "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
                }
            )
            raise
        finally:
            try:
                await connection.execute("SELECT pg_advisory_unlock(872014, 1)")
            finally:
                await connection.close()
                _loading = False
                if _PROGRESS.get("active"):
                    await _write_progress(
                        {
                            **_PROGRESS,
                            "active": False,
                            "stage": _PROGRESS.get("stage") or "done",
                            "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
                        }
                    )


def rebuild_all_sessions(database: Path | str | None = None) -> dict:
    """Пересобирает сеансы всех серверов из полной истории событий."""
    from analyzer.store import event_from_row, iter_server_event_rows_sync

    connection = connect(database)
    reader = connect(database, schema=False)
    rebuilt = {}
    try:
        servers = [row["server_id"] for row in connection.execute("SELECT server_id FROM servers ORDER BY server_id")]
        if not servers:
            servers = [row[0] for row in connection.execute("SELECT DISTINCT server_id FROM events")]
        for server_id in servers:
            builder = SessionBuilder(collect=False)
            events = 0
            written = 0
            last_utc = last_msk = None
            connection.execute("DELETE FROM sessions WHERE server_id = %s", (server_id,))
            with connection.cursor() as cursor:
                with cursor.copy(
                    """
                    COPY sessions (
                        server_id, feature, username, username_fold, client_host, client_host_fold,
                        count, start_utc, end_utc, start_msk, end_msk, effective_end_msk,
                        effective_end_utc, duration_sec, status
                    ) FROM STDIN
                    """
                ) as copy:
                    for row in iter_server_event_rows_sync(reader, server_id):
                        event = event_from_row(row, f"{server_id}.log")
                        events += 1
                        if event.ts_utc and event.ts_msk and (last_utc is None or event.ts_utc > last_utc):
                            last_utc, last_msk = event.ts_utc, event.ts_msk
                        for session in builder.add(event):
                            copy.write_row(_session_copy_row(session))
                            written += 1
                    for session in builder.finish(last_utc, last_msk):
                        copy.write_row(_session_copy_row(session))
                        written += 1
            rebuilt[server_id] = {"sessions": written, "orphans": builder.orphans, "events": events}
    finally:
        reader.close()
        connection.close()
    from analyzer.aggregates import ensure_aggregates
    from analyzer.report import invalidate_cache

    ensure_aggregates(database, force=True)
    invalidate_cache()
    return rebuilt


def _session_copy_row(session) -> tuple:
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


def redecode_from_logs(log_directory: Path | None = None) -> dict:
    """Перечитывает исходные журналы и обновляет текстовые поля уже сохранённых событий.

    Ключ события не меняется. После правки сеансы пересобираются из истории.
    Старые поколения, которых уже нет в текущем файле, остаются как были.
    """
    from analyzer.parser import iter_log_files, open_log_stream
    log_directory = log_directory or log_dir()
    overrides, _warnings = _load_overrides(log_directory)
    updated = 0
    connection = connect()
    try:
        for path in iter_log_files(log_directory):
            server_id = path.stem
            running, stream = open_log_stream(path, overrides.get(path.name))
            parsed = list(stream)
            running.finish()
            state_row = connection.execute(
                "SELECT generation FROM ingest_state WHERE server_id = %s",
                (server_id,),
            ).fetchone()
            generation = int(state_row[0] or 0) if state_row else 0
            by_line = {event.line_no: event for event in parsed}
            rows = connection.execute(
                """
                SELECT event_key, line_no, generation, kind, feature, username, client_host, reason, raw
                FROM events
                WHERE server_id = %s AND generation = %s
                """,
                (server_id, generation),
            ).fetchall()
            for row in rows:
                event = by_line.get(row["line_no"])
                if event is None:
                    continue
                if (
                    (row["feature"] or None) == (event.feature or None)
                    and (row["username"] or None) == (event.username or None)
                    and (row["client_host"] or None) == (event.client_host or None)
                    and (row["reason"] or None) == (event.reason or None)
                ):
                    continue
                connection.execute(
                    """
                    UPDATE events
                    SET feature = %s, username = %s, username_fold = %s,
                        client_host = %s, client_host_fold = %s, reason = %s, raw = %s
                    WHERE event_key = %s
                    """,
                    (
                        event.feature,
                        event.username,
                        (event.username or "").casefold(),
                        event.client_host,
                        (event.client_host or "").casefold(),
                        event.reason,
                        event.raw if event.kind in {"denied", "queued", "unsupported"} else "",
                        row["event_key"],
                    ),
                )
                updated += 1
    finally:
        connection.close()
    rebuilt = rebuild_all_sessions()
    return {"updated_events": updated, "servers": rebuilt}


def start_ingest(log_directory: Path | None = None) -> None:
    """Запускает импорт отдельным процессом и сразу возвращает управление."""
    global _INGEST_PROC
    if _INGEST_PROC is not None and _INGEST_PROC.poll() is None:
        return
    env = os.environ.copy()
    if log_directory is not None:
        env["LOG_DATA_DIR"] = str(log_directory)
    _INGEST_PROC = subprocess.Popen(
        [sys.executable, "-m", "analyzer", "ingest"],
        cwd=str(project_root()),
        env=env,
    )


def stop_ingest() -> None:
    """Останавливает фоновый процесс импорта, если он ещё работает."""
    proc = _INGEST_PROC
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=4)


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
    started_at = datetime.now(MSK).isoformat(timespec="seconds")
    connection = await async_connect()
    try:
        for index, path in enumerate(files):
            try:
                print(f"Читаю {path.name}…", flush=True)
                await _write_progress(
                    {
                        "active": True,
                        "file": path.name,
                        "stage": "read",
                        "records": 0,
                        "bytes": 0,
                        "file_size": path.stat().st_size,
                        "files_done": index,
                        "files_total": len(files),
                        "started_at": started_at,
                        "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
                        "error": None,
                    }
                )
                await _ingest_file(connection, path, overrides.get(path.name))
            except Exception as exc:  # noqa: BLE001 — один битый файл не должен гасить остальные
                await connection.rollback()
                warnings.append(f"{path.name}: файл не разобран ({exc}).")
                print(f"{path.name}: {exc}", flush=True)
                await _write_progress(
                    {
                        **_PROGRESS,
                        "active": True,
                        "file": path.name,
                        "stage": "error",
                        "error": str(exc),
                        "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
                    }
                )
        now = datetime.now(MSK).isoformat(timespec="seconds")
        features = [
            row[0]
            for row in await _feature_names(connection)
        ]
        await upsert_meta(
            connection,
            [
                ("ingested_at", now),
                ("log_dir", str(log_directory)),
                ("warnings", json.dumps(warnings, ensure_ascii=False)),
                ("features", json.dumps(features, ensure_ascii=False)),
            ],
        )
        await connection.commit()
        try:
            from analyzer.aggregates import ensure_aggregates
            from analyzer.report import invalidate_cache

            ensure_aggregates(force=True)
            invalidate_cache()
        except Exception as exc:  # noqa: BLE001 — отчёт пересоберёт агрегаты при первом запросе
            warnings.append(f"Агрегаты аналитики не собраны ({exc}).")
        await _write_progress(
            {
                "active": False,
                "file": None,
                "stage": "done",
                "records": _PROGRESS.get("records") or 0,
                "bytes": _PROGRESS.get("bytes") or 0,
                "files_done": len(files),
                "files_total": len(files),
                "started_at": started_at,
                "updated_at": now,
                "error": None,
            }
        )
    finally:
        await connection.close()
    return meta()


async def _feature_names(connection) -> list:
    cursor = await connection.execute(
        "SELECT DISTINCT feature FROM events WHERE feature IS NOT NULL AND feature != '' ORDER BY feature"
    )
    return await cursor.fetchall()


async def _write_progress(payload: dict) -> None:
    import psycopg

    from analyzer.paths import database_url

    _PROGRESS.clear()
    _PROGRESS.update(payload)
    connection = await psycopg.AsyncConnection.connect(database_url(), autocommit=True)
    try:
        await connection.execute(
            """
            INSERT INTO meta (key, value) VALUES ('ingest_progress', %s)
            ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
            """,
            (json.dumps(payload, ensure_ascii=False),),
        )
    finally:
        await connection.close()


def _file_head_hash(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.sha256(handle.read(65536)).hexdigest()


def _file_digest(path: Path, limit: int | None = None) -> str:
    digest = hashlib.sha256()
    remaining = limit
    with path.open("rb") as handle:
        while True:
            size = 1024 * 1024 if remaining is None else min(1024 * 1024, remaining)
            if size <= 0:
                break
            chunk = handle.read(size)
            if not chunk:
                break
            digest.update(chunk)
            if remaining is not None:
                remaining -= len(chunk)
    return digest.hexdigest()


def _sig_hash(signature: tuple) -> int:
    raw = "\0".join(str(part) for part in signature).encode("utf-8")
    return int.from_bytes(hashlib.blake2b(raw, digest_size=8).digest(), "little")


def _overlap_user_count(stored: list, incoming: list) -> int:
    """Длина наибольшего суффикса stored, совпадающего с префиксом incoming. Линейный KMP."""
    if not stored or not incoming:
        return 0
    pattern = incoming
    size = len(pattern)
    lps = [0] * size
    length = 0
    index = 1
    while index < size:
        if pattern[index] == pattern[length]:
            length += 1
            lps[index] = length
            index += 1
        elif length:
            length = lps[length - 1]
        else:
            lps[index] = 0
            index += 1
    matched = 0
    for item in stored:
        while matched and (matched == size or item != pattern[matched]):
            matched = lps[matched - 1]
        if matched < size and item == pattern[matched]:
            matched += 1
    return matched


def _can_skip(state: dict | None, head: str, size: int, digest: str) -> bool:
    if os.environ.get("ANALYZER_REPARSE") == "1" or not state:
        return False
    # Совпадение содержимого важнее версии парсера: повтор не создаёт новые записи.
    return (
        int(state.get("complete") or 0) == 1
        and state.get("head_hash") == head
        and int(state.get("file_size") or 0) == size
        and state.get("content_hash") == digest
    )


def _append_point(state: dict | None, path: Path, head: str, size: int) -> int | None:
    if os.environ.get("ANALYZER_REPARSE") == "1" or not state:
        return None
    old_size = int(state.get("file_size") or 0)
    if int(state.get("complete") or 0) != 1:
        return None
    # У файла короче 64 КБ отпечаток начала меняется вместе с хвостом, поэтому дописывание проверяется префиксом.
    if old_size <= 0 or size <= old_size:
        return None
    if not state.get("content_hash"):
        return None
    if (state.get("parser_version") or "") != _PARSER_VERSION:
        return None
    if _file_digest(path, limit=old_size) != state.get("content_hash"):
        return None
    return int(state.get("last_line_no") or 0)


async def _stored_generation(connection, server_id: str) -> int:
    cursor = await connection.execute(
        "SELECT COALESCE(MAX(generation), 0) FROM events WHERE server_id = %s",
        (server_id,),
    )
    row = await cursor.fetchone()
    return int(row[0] or 0) if row else 0


async def _incoming_continues_history(
    path: Path,
    override: str | None,
    server_id: str,
    stored_users: int,
) -> tuple[bool, bool]:
    if stored_users <= 0:
        return False, False
    reader = await async_connect(schema=False)
    matched = 0
    positions_stable = True
    try:
        stored_iter = iter_server_user_records(reader, server_id)
        running, stream = open_log_stream(path, override)
        try:
            for event in stream:
                if event.kind not in USER_KINDS:
                    continue
                try:
                    stored_next = await stored_iter.__anext__()
                except StopAsyncIteration:
                    return matched == stored_users, positions_stable
                signature, line_no, record_no = stored_next
                if event_signature(event) != signature:
                    return False, False
                if (event.line_no, event.record_no) != (line_no, record_no):
                    positions_stable = False
                matched += 1
                if matched == stored_users:
                    return True, positions_stable
        finally:
            stream.close()
            running.finish()
    finally:
        await reader.close()
    return matched == stored_users, positions_stable


async def _foreign_content_owner(connection, server_id: str, digest: str) -> str | None:
    cursor = await connection.execute(
        """
        SELECT server_id FROM ingest_state
        WHERE content_hash = %s AND server_id <> %s AND complete = 1
        LIMIT 1
        """,
        (digest, server_id),
    )
    row = await cursor.fetchone()
    if row is None:
        return None
    return str(row[0])


async def _plan_generation_stream(
    connection,
    state: dict | None,
    path: Path,
    override: str | None,
    head: str,
    size: int,
) -> tuple[int, int]:
    server_id = path.stem
    stored_events, stored_users = await count_server_events(connection, server_id)
    if stored_events == 0:
        return 0, 0
    if (
        state
        and int(state.get("complete") or 0) == 0
        and state.get("head_hash") == head
        and state.get("content_hash") == _file_digest(path)
    ):
        return int(state.get("generation") or 0), 0
    if state is None:
        generation = await _stored_generation(connection, server_id)
        continued, positions_stable = await _incoming_continues_history(path, override, server_id, stored_users)
        if continued and positions_stable:
            return generation, stored_users
        if continued:
            return generation + 1, stored_users
        raise RuntimeError(
            f"{path.name}: нет отметки загрузки, соответствие уже сохранённой истории не подтверждено"
        )

    reader = await async_connect(schema=False)
    incoming_prefix: array = array("Q")
    stored_tail: array = array("Q")
    prefix_equal = True
    positions_stable = True
    seen_stored = 0
    incoming_users = 0
    try:
        stored_iter = iter_server_user_records(reader, server_id)
        try:
            stored_row = await stored_iter.__anext__()
        except StopAsyncIteration:
            stored_row = None
        running, stream = open_log_stream(path, override)

        def remember_stored(signature: tuple) -> None:
            stored_tail.append(_sig_hash(signature))
            if len(stored_tail) > _OVERLAP_WINDOW:
                del stored_tail[: len(stored_tail) - _OVERLAP_WINDOW]

        try:
            for event in stream:
                if event.kind not in USER_KINDS:
                    continue
                signature = event_signature(event)
                incoming_users += 1
                if len(incoming_prefix) < _OVERLAP_WINDOW:
                    incoming_prefix.append(_sig_hash(signature))
                if prefix_equal:
                    # Конец сохранённой истории не обрывает префикс: дальше в журнале могут идти новые строки.
                    if stored_row is None:
                        pass
                    elif signature != stored_row[0]:
                        prefix_equal = False
                    else:
                        if (event.line_no, event.record_no) != (stored_row[1], stored_row[2]):
                            positions_stable = False
                        seen_stored += 1
                        remember_stored(stored_row[0])
                        try:
                            stored_row = await stored_iter.__anext__()
                        except StopAsyncIteration:
                            stored_row = None
                if not prefix_equal and len(incoming_prefix) >= _OVERLAP_WINDOW:
                    break
        finally:
            stream.close()
        running.finish()
        while stored_row is not None:
            prefix_equal = False
            seen_stored += 1
            remember_stored(stored_row[0])
            try:
                stored_row = await stored_iter.__anext__()
            except StopAsyncIteration:
                stored_row = None
    finally:
        await reader.close()

    if prefix_equal and seen_stored and incoming_users >= seen_stored:
        overlap = seen_stored
    else:
        overlap = _overlap_user_count(stored_tail, incoming_prefix)
    if state and state.get("head_hash") == head and int(state.get("file_size") or 0) <= size:
        return int(state.get("generation") or 0), overlap
    if stored_users and prefix_equal and incoming_users >= stored_users:
        generation = int((state or {}).get("generation") or 0)
        if not positions_stable:
            generation += 1
        return generation, stored_users
    if overlap:
        generation = int((state or {}).get("generation") or 0) + 1
        if stored_events == 0:
            generation = 0
        return generation, overlap
    if state and state.get("head_hash") == head:
        return int(state.get("generation") or 0), overlap
    return int((state or {}).get("generation") or 0) + 1, 0


async def _ingest_file(connection, path: Path, override: str | None) -> None:
    server_id = path.stem
    await lock_server(connection, server_id)
    try:
        await _ingest_file_locked(connection, path, override)
        await connection.commit()
    except Exception:
        await connection.rollback()
        raise
    finally:
        await unlock_server(connection, server_id)
        await connection.commit()


async def _ingest_file_locked(connection, path: Path, override: str | None) -> None:
    server_id = path.stem
    head = _file_head_hash(path)
    size = path.stat().st_size
    digest = _file_digest(path)
    state = await load_ingest_state(connection, server_id)
    owner = await _foreign_content_owner(connection, server_id, digest)
    if owner and state is None:
        stored_here, _users = await count_server_events(connection, server_id)
        if stored_here == 0:
            raise RuntimeError(
                f"{path.name}: содержимое уже загружено как {owner}, новый сервер без подтверждённого соответствия не создаётся"
            )
    if (
        os.environ.get("ANALYZER_REPARSE") == "1"
        and state
        and state.get("content_hash") == digest
        and int(state.get("file_size") or 0) == size
    ):
        generation, overlap = int(state.get("generation") or 0), 0
        append_after = None
        reparse_same = True
    elif _can_skip(state, head, size, digest):
        print(f"{path.name}: файл не изменился, пропуск", flush=True)
        await _write_progress(
            {
                **_PROGRESS,
                "file": path.name,
                "stage": "skip",
                "bytes": size,
                "file_size": size,
                "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
            }
        )
        return
    else:
        reparse_same = False
        append_after = _append_point(state, path, head, size)
        if append_after is not None:
            generation, overlap = int(state.get("generation") or 0), 0
        else:
            generation, overlap = await _plan_generation_stream(connection, state, path, override, head, size)

    await save_ingest_state(
        connection,
        {
            "server_id": server_id,
            "generation": generation,
            "head_hash": head,
            "file_size": size,
            "last_line_no": int((state or {}).get("last_line_no") or 0),
            "complete": 0,
            "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
            "content_hash": digest,
            "parser_version": _PARSER_VERSION,
            "source_path": str(path.resolve()),
        },
    )
    await connection.commit()

    running, stream = open_log_stream(path, override)
    batch: list[LogEvent] = []
    inserted = 0
    records = 0
    last_line_no = 0
    skipped_users = 0
    started = overlap == 0 or append_after is not None
    for event in stream:
        records += 1
        last_line_no = event.line_no
        if append_after is not None and event.line_no <= append_after:
            continue
        if append_after is None and not started:
            if event.kind in USER_KINDS:
                skipped_users += 1
                if skipped_users >= overlap:
                    started = True
            continue
        batch.append(replace(event, generation=generation))
        if len(batch) >= _BATCH:
            inserted += await copy_events(connection, batch, replace=reparse_same)
            await connection.commit()
            batch = []
            await _write_progress(
                {
                    **_PROGRESS,
                    "file": path.name,
                    "stage": "write",
                    "records": records,
                    "bytes": size,
                    "file_size": size,
                    "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
                }
            )
    if batch:
        inserted += await copy_events(connection, batch, replace=reparse_same)
        await connection.commit()
    running.finish()

    await _write_progress(
        {
            **_PROGRESS,
            "file": path.name,
            "stage": "sessions",
            "records": records,
            "bytes": size,
            "file_size": size,
            "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
        }
    )
    builder = SessionBuilder(collect=False)
    last_utc = last_msk = None
    await connection.execute("DELETE FROM session_stage")
    reader = await async_connect(schema=False)
    try:
        async with connection.cursor() as cursor:
            async with cursor.copy(
                """
                COPY session_stage (
                    server_id, feature, username, username_fold, client_host, client_host_fold,
                    count, start_utc, end_utc, start_msk, end_msk, effective_end_msk,
                    effective_end_utc, duration_sec, status
                ) FROM STDIN
                """
            ) as copy:
                async for row in iter_server_event_rows(reader, server_id):
                    event = event_from_row(row, path.name)
                    if event.ts_utc and event.ts_msk and (last_utc is None or event.ts_utc > last_utc):
                        last_utc, last_msk = event.ts_utc, event.ts_msk
                    for session in builder.add(event):
                        await copy.write_row(_session_copy_row(session))
                for session in builder.finish(last_utc, last_msk):
                    await copy.write_row(_session_copy_row(session))
    finally:
        await reader.close()
    await publish_staged_sessions(connection, server_id)
    await connection.commit()
    orphans = builder.orphans
    notes = list(running.warnings)
    if orphans:
        notes.append(f"{orphans} возвратов не удалось связать с выдачей.")
    user_events, first_msk, last_msk = await server_bounds(connection, server_id)
    await upsert_server(
        connection,
        (
            server_id,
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
    await save_ingest_state(
        connection,
        {
            "server_id": server_id,
            "generation": generation,
            "head_hash": head,
            "file_size": size,
            "last_line_no": last_line_no,
            "complete": 1,
            "updated_at": datetime.now(MSK).isoformat(timespec="seconds"),
            "content_hash": digest,
            "parser_version": _PARSER_VERSION,
            "source_path": str(path.resolve()),
        },
    )
    print(f"{path.name}: в базе {user_events} обращений, новых строк {inserted}", flush=True)


def meta(database: Path | str | None = None) -> dict:
    empty = {
        "ingested_at": None,
        "log_dir": str(log_dir()),
        "warnings": ["Сводка ещё не собрана."],
        "servers": [],
        "features": [],
        "feature_descriptions": {},
        "range": None,
        "loading": is_loading(),
        "progress": None,
    }
    try:
        connection = connect(database)
    except Exception:
        return empty
    try:
        meta_rows = {row["key"]: row["value"] for row in connection.execute("SELECT key, value FROM meta")}
        servers = [dict(row) for row in connection.execute("SELECT * FROM servers ORDER BY server_id")]
        cached_features = meta_rows.get("features")
        if cached_features:
            features = json.loads(cached_features)
        else:
            features = [
                row[0]
                for row in connection.execute(
                    "SELECT DISTINCT feature FROM events WHERE feature IS NOT NULL AND feature != '' ORDER BY feature"
                )
            ]
            if features:
                connection.execute(
                    """
                    INSERT INTO meta (key, value) VALUES ('features', %s)
                    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value
                    """,
                    (json.dumps(features, ensure_ascii=False),),
                )
        bounds = connection.execute(
            "SELECT MIN(first_msk), MAX(last_msk) FROM servers WHERE first_msk IS NOT NULL AND last_msk IS NOT NULL"
        ).fetchone()
        if not bounds or not bounds[0] or not bounds[1]:
            bounds = connection.execute(
                "SELECT MIN(ts_msk), MAX(ts_msk) FROM events WHERE kind IN ('out','in','denied','queued','unsupported')"
            ).fetchone()
        loading = ingest_lock_held(connection) or is_loading()
    finally:
        connection.close()
    warnings = json.loads(meta_rows.get("warnings") or "[]")
    progress = None
    raw_progress = meta_rows.get("ingest_progress")
    if raw_progress:
        try:
            progress = json.loads(raw_progress)
        except json.JSONDecodeError:
            progress = None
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
    if loading:
        detail = "Журналы читаются в PostgreSQL. Сводка обновится, когда загрузка закончится."
        if progress:
            parts = [detail]
            if progress.get("file"):
                parts.append(f"Файл {progress['file']}.")
            if progress.get("stage"):
                parts.append(f"Этап: {progress['stage']}.")
            if progress.get("records"):
                parts.append(f"Записей: {progress['records']}.")
            if progress.get("bytes") and progress.get("file_size"):
                parts.append(f"Байт: {progress['bytes']} из {progress['file_size']}.")
            if progress.get("started_at"):
                parts.append(f"Начало: {progress['started_at']}.")
            if progress.get("error"):
                parts.append(f"Ошибка: {progress['error']}.")
            detail = " ".join(parts)
        warnings.insert(0, detail)
    if not meta_rows.get("ingested_at") and not loading and not server_payload:
        warnings.insert(0, "Сводка ещё не собрана.")
    return {
        "ingested_at": meta_rows.get("ingested_at"),
        "log_dir": meta_rows.get("log_dir") or str(log_dir()),
        "warnings": warnings,
        "servers": server_payload,
        "features": features,
        "feature_descriptions": feature_descriptions(features),
        "range": span,
        "loading": loading,
        "progress": progress,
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
    from analyzer.report import cached_concurrency

    return cached_concurrency(database, query)


def stream_concurrency(database: Path, query: Query) -> dict:
    """Считает пик и точки графика потоком рёбер сеансов, без списка всех сеансов."""
    session_where, session_args = _session_where(query)
    start = query.start
    end = query.end
    running = 0
    by_feature: Counter = Counter()
    feature_peak: Counter = Counter()
    peak = 0
    peak_at = None
    raw_points: list[tuple[str, int, dict]] = []
    current = None
    starts: list[tuple[int, str]] = []
    ends: list[tuple[int, str]] = []
    open_ends: list[tuple[int, str]] = []

    def apply(items: list[tuple[int, str]], sign: int) -> None:
        nonlocal running
        for count, feature in items:
            by_feature[feature] += sign * count
            if by_feature[feature] <= 0:
                by_feature.pop(feature, None)
        running = sum(by_feature.values())

    def note_peak(stamp: str) -> None:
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

    def remember(stamp: str) -> None:
        if start and stamp < start:
            return
        if end and stamp > end:
            return
        raw_points.append((stamp, running, dict(by_feature)))
        if len(raw_points) > 2400:
            kept = _thin(
                [{"t": item[0], "total": item[1], "features": item[2]} for item in raw_points],
                360,
            )
            raw_points[:] = [(item["t"], item["total"], item["features"]) for item in kept]

    def flush(stamp: str | None) -> None:
        if stamp is None:
            return
        if start and stamp < start:
            apply(starts, 1)
            apply(ends, -1)
            apply(open_ends, -1)
            return
        if end and stamp > end:
            return
        apply(starts, 1)
        note_peak(stamp)
        apply(ends, -1)
        remember(stamp)
        apply(open_ends, -1)

    connection = connect(database, readonly=True)
    connection.autocommit = False
    seen = False
    try:
        cursor = connection.cursor(name="concurrency_edges")
        cursor.itersize = 8000
        cursor.execute(
            f"""
            SELECT ts, kind, count, feature FROM (
                SELECT start_msk AS ts, 0 AS kind, count, COALESCE(feature, '') AS feature
                FROM sessions WHERE {session_where}
                UNION ALL
                SELECT CASE WHEN status = 'open' THEN effective_end_msk
                            ELSE COALESCE(NULLIF(end_msk, ''), effective_end_msk) END,
                       CASE WHEN status = 'open' THEN 2 ELSE 1 END,
                       count, COALESCE(feature, '')
                FROM sessions WHERE {session_where}
            ) edges
            WHERE ts IS NOT NULL AND ts <> ''
            ORDER BY ts, kind
            """,
            [*session_args, *session_args],
        )
        for row in cursor:
            stamp = row["ts"]
            if current is None:
                current = stamp
            if stamp != current:
                flush(current)
                if end and current > end:
                    break
                starts, ends, open_ends = [], [], []
                current = stamp
            item = (int(row["count"] or 1), row["feature"] or "")
            if row["kind"] == 0:
                starts.append(item)
            elif row["kind"] == 2:
                open_ends.append(item)
            else:
                ends.append(item)
            seen = True
        if seen:
            flush(current)
        cursor.close()
        connection.rollback()
    finally:
        connection.close()
    if not seen:
        return {"peak": 0, "peak_at": None, "features": [], "points": []}
    if start and (not raw_points or raw_points[0][0] != start):
        raw_points.insert(0, (start, running, dict(by_feature)))
        note_peak(start)
    if end and (not raw_points or raw_points[-1][0] != end):
        remember(end)
        note_peak(end)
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


def users(database: Path, query: Query) -> dict:
    if query.servers is not None and not query.servers:
        return {"users": []}
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    connection = connect(database, readonly=True)
    try:
        payload = _users_sql(connection, where, args, session_where, session_args)
    finally:
        connection.close()
    payload.sort(key=lambda item: (-item["denials"], -item["checkouts"], item["username"].casefold()))
    return {"users": payload}


def user_events(database: Path, query: Query, limit: int = 500, offset: int = 0) -> dict:
    if query.servers is not None and not query.servers:
        return {"events": [], "total": 0, "truncated": False}
    where, args = _event_where(query)
    limit = max(1, min(int(limit), 2000))
    offset = max(0, int(offset))
    connection = connect(database, readonly=True)
    try:
        total = int(connection.execute(f"SELECT COUNT(*) FROM events WHERE {where}", args).fetchone()[0])
        rows = [
            dict(row)
            for row in connection.execute(
                f"""
                SELECT ts_msk, ts_local, offset_minutes, server_id, kind, feature,
                       username, client_host, count, reason, error_code, line_no
                FROM events
                WHERE {where}
                ORDER BY ts_msk, line_no
                LIMIT %s OFFSET %s
                """,
                [*args, limit, offset],
            )
        ]
    finally:
        connection.close()
    return {
        "events": [_event_payload(row) for row in rows],
        "total": total,
        "truncated": offset + len(rows) < total,
    }


def iter_sql(database: Path | None, sql: str, args: list, *, name: str):
    connection = connect(database, readonly=True)
    connection.autocommit = False
    try:
        cursor = connection.cursor(name=name)
        cursor.itersize = 4000
        cursor.execute(sql, args)
        for row in cursor:
            yield dict(row)
        cursor.close()
        connection.rollback()
    finally:
        connection.close()


def denials(database: Path, query: Query, limit: int = 500) -> dict:
    if query.servers is not None and not query.servers:
        return {"total": 0, "truncated": False, "denials": []}
    where, args = _event_where(query)
    denied = f"{where} AND kind = 'denied'"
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
        connection.autocommit = False
        try:
            cursor = connection.cursor(name="export_events")
            cursor.itersize = 2000
            try:
                cursor.execute(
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
                cursor.close()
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
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
) -> Query:
    start = _bound(from_, is_end=False) if from_ else None
    end = _bound(to, is_end=True) if to else None
    if start and end and start > end:
        start, end = end, start
    chosen = None
    if servers is not None and servers.strip() != "":
        chosen = set() if servers.strip() == "-" else {item for item in servers.split(",") if item}
    klass = (denial_class or "").strip() or None
    return Query(
        start=start,
        end=end,
        servers=chosen,
        feature=feature or None,
        user=user or None,
        exact=exact or None,
        denial_class=klass,
        period=period or None,
        detail=detail or None,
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
    if query.denial_class:
        from analyzer.flexcodes import denial_class_sql

        clauses.append(f"(kind <> 'denied' OR ({denial_class_sql()}) = %s)")
        args.append(query.denial_class)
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


def sweep_concurrency(sessions: list[dict], query: Query) -> dict:
    grouped: dict[str, dict[str, list[tuple[int, str]]]] = {}
    for row in sessions:
        count = int(row.get("count") or 1)
        feature = row.get("feature") or ""
        start = row.get("start_msk")
        status = row.get("status")
        end = row.get("effective_end_msk") if status == "open" else (row.get("end_msk") or row.get("effective_end_msk"))
        if start:
            grouped.setdefault(start, {"start": [], "end": [], "open_end": []})
            grouped[start]["start"].append((count, feature))
        if end:
            grouped.setdefault(end, {"start": [], "end": [], "open_end": []})
            if status == "open":
                grouped[end]["open_end"].append((count, feature))
            else:
                grouped[end]["end"].append((count, feature))
    return _sweep_grouped(grouped, query)


def _sweep_grouped(grouped: dict, query: Query) -> dict:
    if not grouped:
        return {"peak": 0, "peak_at": None, "features": [], "points": []}

    stamps = sorted(grouped)
    start = query.start or stamps[0]
    end = query.end or stamps[-1]
    running = 0
    by_feature: Counter = Counter()
    feature_peak: Counter = Counter()
    peak = 0
    peak_at = None
    raw_points: list[tuple[str, int, dict]] = []

    def apply(items: list[tuple[int, str]], sign: int) -> None:
        nonlocal running
        for count, feature in items:
            by_feature[feature] += sign * count
            if by_feature[feature] <= 0:
                by_feature.pop(feature, None)
        running = sum(by_feature.values())

    def note_peak(stamp: str) -> None:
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

    def remember(stamp: str) -> None:
        if start and stamp < start:
            return
        if end and stamp > end:
            return
        raw_points.append((stamp, running, dict(by_feature)))

    for stamp in stamps:
        bucket = grouped[stamp]
        if start and stamp < start:
            apply(bucket["start"], 1)
            apply(bucket["end"], -1)
            apply(bucket["open_end"], -1)
            continue
        if end and stamp > end:
            break
        apply(bucket["start"], 1)
        note_peak(stamp)
        apply(bucket["end"], -1)
        remember(stamp)
        apply(bucket["open_end"], -1)
    if start and (not raw_points or raw_points[0][0] != start):
        raw_points.insert(0, (start, running, dict(by_feature)))
        note_peak(start)
    if end and (not raw_points or raw_points[-1][0] != end):
        remember(end)
        note_peak(end)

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


def _concurrency_payload(sessions: list[dict], query: Query) -> dict:
    return sweep_concurrency(sessions, query)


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
    peak_index = max(range(len(points)), key=lambda index: points[index]["total"])
    step = len(points) / limit
    kept = []
    seen = set()
    for index in [0, peak_index, *[min(len(points) - 1, int(item * step)) for item in range(limit)], len(points) - 1]:
        if index in seen:
            continue
        seen.add(index)
        kept.append(points[index])
    kept.sort(key=lambda item: item["t"])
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
