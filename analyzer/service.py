"""Загрузка журналов и срезы для отчёта."""

from __future__ import annotations

import csv
import io
import json
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from analyzer.flexcodes import reason_ru
from analyzer.models import USER_KINDS
from analyzer.parser import iter_log_files, parse_log_file
from analyzer.paths import db_path, log_dir
from analyzer.sessions import build_sessions
from analyzer.store import connect, write_database
from analyzer.timezones import MSK, format_offset, msk_relation

_LOCK = threading.Lock()
# Отчёт держит все обращения в памяти. Два самых больших журнала (сотни мегабайт
# и миллионы строк) целиком сюда не читаем.
MAX_LOG_BYTES = 400 * 1024 * 1024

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


def ingest(log_directory: Path | None = None, database: Path | None = None) -> dict:
    log_directory = log_directory or log_dir()
    database = database or db_path()
    log_directory.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []
    overrides, override_warnings = _load_overrides(log_directory)
    warnings.extend(override_warnings)
    files = iter_log_files(log_directory)
    if not files:
        warnings.append(
            "В каталоге журналов нет файлов. Положите сюда flex.log каждого сервера: один файл — один сервер."
        )
    parsed = []
    for path in files:
        size = path.stat().st_size
        if size > MAX_LOG_BYTES:
            megabytes = size / (1024 * 1024)
            warnings.append(
                f"{path.name}: {megabytes:.0f} МБ, файл не разобран целиком. "
                "Сводка пока хранит каждое обращение в памяти и не тянет журналы больше 400 МБ."
            )
            continue
        try:
            parsed.append(parse_log_file(path, override=overrides.get(path.name)))
        except Exception as exc:  # noqa: BLE001 — один битый файл не должен гасить остальные
            warnings.append(f"{path.name}: файл не разобран ({exc}).")
    events = [event for server in parsed for event in server.events]
    sessions, orphans = build_sessions(events)
    for server in parsed:
        missed = orphans.get(server.server_id, 0)
        if missed:
            server.warnings.append(
                f"{missed} возвратов без предшествующей выдачи: журнал, скорее всего, начинается с середины сеанса."
            )
    now = datetime.now(MSK).isoformat(timespec="seconds")
    with _LOCK:
        write_database(
            database,
            parsed,
            sessions,
            ingested_at=now,
            log_dir=str(log_directory),
            warnings=warnings,
        )
    return meta(database)


def meta(database: Path | None = None) -> dict:
    database = database or db_path()
    if not database.exists():
        return {
            "ingested_at": None,
            "log_dir": str(log_dir()),
            "warnings": ["Сводка ещё не собрана."],
            "servers": [],
            "features": [],
            "range": None,
        }
    with _LOCK:
        connection = connect(database, readonly=True)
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
    return {
        "ingested_at": meta_rows.get("ingested_at"),
        "log_dir": meta_rows.get("log_dir"),
        "warnings": warnings,
        "servers": server_payload,
        "features": features,
        "range": span,
    }


def summary(database: Path, query: Query) -> dict:
    events, sessions = _load(database, query)
    attempts = [row for row in events if row["kind"] in ATTEMPT_KINDS]
    checkouts = sum(1 for row in events if row["kind"] == "out")
    denials = sum(1 for row in events if row["kind"] == "denied")
    queued = sum(1 for row in events if row["kind"] == "queued")
    users = {row["username_fold"] for row in events if row["username_fold"]}
    hosts = {row["client_host_fold"] for row in events if row["client_host_fold"]}
    closed = [row["duration_sec"] or 0 for row in sessions if row["status"] == "closed"]
    peak, peak_at = _peak(sessions, query)
    return {
        "attempts": len(attempts),
        "checkouts": checkouts,
        "denials": denials,
        "queued": queued,
        "checkins": sum(1 for row in events if row["kind"] == "in"),
        "denial_rate": (denials / len(attempts)) if attempts else 0,
        "users": len(users),
        "hosts": len(hosts),
        "sessions": len(sessions),
        "open_sessions": sum(1 for row in sessions if row["status"] == "open"),
        "interrupted_sessions": sum(1 for row in sessions if row["status"] == "interrupted"),
        "peak_concurrent": peak,
        "peak_at": peak_at,
        "avg_duration_sec": int(round(sum(closed) / len(closed))) if closed else None,
        "median_duration_sec": _median(closed),
    }


def timeline(database: Path, query: Query) -> dict:
    events, _sessions = _load(database, query)
    stamped = [row for row in events if row["ts_msk"]]
    if not stamped:
        return {"step_seconds": 3600, "points": []}
    start = datetime.fromisoformat(query.start) if query.start else datetime.fromisoformat(min(row["ts_msk"] for row in stamped))
    end = datetime.fromisoformat(query.end) if query.end else datetime.fromisoformat(max(row["ts_msk"] for row in stamped))
    step = _step(end - start)
    buckets: dict[str, Counter] = defaultdict(Counter)
    for row in stamped:
        moment = datetime.fromisoformat(row["ts_msk"])
        key = _floor(moment, step).isoformat(timespec="seconds")
        buckets[key][row["kind"]] += 1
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
    _events, sessions = _load(database, query)
    return _concurrency_payload(sessions, query)


def users(database: Path, query: Query) -> dict:
    events, sessions = _load(database, query)
    grouped: dict[str, list[dict]] = defaultdict(list)
    for row in events:
        if row["username_fold"]:
            grouped[row["username_fold"]].append(row)
    session_groups: dict[str, list[dict]] = defaultdict(list)
    for row in sessions:
        if row["username_fold"]:
            session_groups[row["username_fold"]].append(row)
    payload = []
    for fold, rows in grouped.items():
        spelling = Counter(row["username"] for row in rows if row["username"]).most_common(1)[0][0]
        user_sessions = session_groups.get(fold, [])
        payload.append(_user_row(spelling, fold, rows, user_sessions))
    payload.sort(key=lambda item: (-item["denials"], -item["checkouts"], item["username"].casefold()))
    return {"users": payload}


def user_events(database: Path, query: Query) -> dict:
    events, _sessions = _load(database, query)
    return {"events": [_event_payload(row) for row in events]}


def denials(database: Path, query: Query, limit: int = 500) -> dict:
    events, _sessions = _load(database, query)
    rows = [row for row in events if row["kind"] == "denied"]
    rows.sort(key=lambda row: (row["ts_msk"] or "", row["line_no"]), reverse=True)
    trimmed = rows[:limit]
    return {
        "total": len(rows),
        "truncated": len(rows) > limit,
        "denials": [_event_payload(row) for row in trimmed],
    }


def session_rows(database: Path, query: Query, limit: int = 500) -> dict:
    _events, sessions = _load(database, query)
    ordered = sorted(sessions, key=lambda row: row["start_msk"] or "", reverse=True)
    trimmed = ordered[:limit]
    return {
        "total": len(ordered),
        "truncated": len(ordered) > limit,
        "sessions": [
            {
                "server_id": row["server_id"],
                "feature": row["feature"],
                "username": row["username"],
                "client_host": row["client_host"],
                "count": row["count"],
                "start_msk": row["start_msk"],
                "end_msk": row["end_msk"],
                "duration_sec": row["duration_sec"],
                "status": row["status"],
            }
            for row in trimmed
        ],
    }


def export_csv(database: Path, query: Query):
    events, _sessions = _load(database, query)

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
        for row in events:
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


def _load(database: Path, query: Query) -> tuple[list[dict], list[dict]]:
    if not database.exists():
        return [], []
    if query.servers is not None and not query.servers:
        return [], []
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            events = [dict(row) for row in connection.execute("SELECT * FROM events")]
            sessions = [dict(row) for row in connection.execute("SELECT * FROM sessions")]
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
