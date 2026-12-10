"""Достаточность лицензий и высвобождение мест по уже разобранному журналу.

Число мест в файле лицензии debug-лог обычно не пишет. Пул виден только в момент
реального отказа «исчерпано»: столько лицензий было занято, когда пришёл код -4.
Отказ по списку доступа новым местом не лечится.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from analyzer.flexcodes import reason_ru
from analyzer.service import Query, _LOCK, _event_where, _load, _session_where, format_duration
from analyzer.store import connect

LONG_SEC = 4 * 3600
WORKDAY_SEC = 8 * 3600
CLUSTER = timedelta(minutes=15)
QUEUE_SAME_REQUEST = timedelta(seconds=120)


def assess(database: Path, query: Query) -> dict:
    if _event_count(database) > 150_000:
        return _assess_bounded(database, query)
    events, sessions = _load(database, query)
    names = _hostnames(database)
    denied = [row for row in events if row["kind"] == "denied"]
    queued = [row for row in events if row["kind"] == "queued"]
    capacity = [row for row in denied if _is_capacity(row)]
    access = [row for row in denied if _is_access(row)]
    other = [row for row in denied if not _is_capacity(row) and not _is_access(row)]
    capacity_keys = {_when_key(row) for row in capacity}

    groups: dict[tuple[str, str], dict] = {}
    for row in events:
        if row["kind"] not in {"out", "in", "denied", "queued"} or not row.get("feature"):
            continue
        key = (row["server_id"], row["feature"])
        groups.setdefault(key, {"events": [], "sessions": []})
        groups[key]["events"].append(row)
    for row in sessions:
        if not row.get("feature"):
            continue
        key = (row["server_id"], row["feature"])
        groups.setdefault(key, {"events": [], "sessions": []})
        groups[key]["sessions"].append(row)

    features = []
    for (server_id, feature), bucket in groups.items():
        features.append(
            _feature_row(
                server_id,
                feature,
                names.get(server_id) or server_id,
                bucket["events"],
                bucket["sessions"],
                capacity_keys,
            )
        )
    features.sort(key=lambda item: (-item["extra"], -item["capacity_denials"], item["server"], item["feature"].casefold()))

    release = _release(events, sessions, names)
    return {
        "real_denials": len(capacity),
        "access_denials": len(access),
        "other_denials": len(other),
        "queued": len(queued),
        "add_total": sum(item["extra"] for item in features),
        "features": features,
        "denial_examples": [_example(row) for row in (capacity + access + other)[:30]],
        "release": release,
        "rules": (
            "Реальный отказ — код -4 или текст про исчерпание числа лицензий. "
            "Очередь того же пользователя в пределах двух минут после такого отказа — то же обращение, не второе место. "
            "Сколько добавить: сколько разных пользователей не получили лицензию в одном 15-минутном окне, "
            "пока пул был занят. Отказ по INCLUDE/EXCLUDE (код -39 и -38) покупкой лицензий не снимается. "
            "Если реальных отказов нет, увеличивать количество по этому журналу не нужно: "
            "в файле лицензии итоговое число мест не указано, виден только пик использования."
        ),
    }


def _event_count(database: Path) -> int:
    if not database.exists():
        return 0
    connection = connect(database, readonly=True)
    try:
        row = connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'events'"
        ).fetchone()
        if row is None or row[0] == 0:
            return 0
        return int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
    except Exception:
        return 0
    finally:
        connection.close()


def _assess_bounded(database: Path, query: Query) -> dict:
    """Отказы и сеансы по одной фиче: сводка не читает каждую выдачу."""
    names = _hostnames(database)
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    denied_where = f"{where} AND kind IN ('denied', 'queued')"
    with _LOCK:
        connection = connect(database, readonly=True)
        try:
            denied = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT ts_msk, server_id, feature, username, username_fold, client_host,
                           client_host_fold, kind, error_code, reason, line_no
                    FROM events
                    WHERE {denied_where}
                    ORDER BY ts_msk, line_no
                    """,
                    args,
                )
            ]
            totals_row = connection.execute(
                f"""
                SELECT COALESCE(SUM(kind = 'out'), 0), COALESCE(SUM(kind = 'in'), 0)
                FROM events
                WHERE {where}
                """,
                args,
            ).fetchone()
            checkouts = int(totals_row[0] or 0)
            checkins = int(totals_row[1] or 0)
            cursor = connection.execute(
                f"""
                SELECT server_id, feature, username, username_fold, count, duration_sec, status,
                       start_msk, end_msk, effective_end_msk
                FROM sessions
                WHERE {session_where}
                ORDER BY server_id, feature, start_msk
                """,
                session_args,
            )
            denial_groups: dict[tuple[str, str], list[dict]] = {}
            for row in denied:
                if not row.get("feature"):
                    continue
                denial_groups.setdefault((row["server_id"], row["feature"]), []).append(row)
            capacity = [row for row in denied if row["kind"] == "denied" and _is_capacity(row)]
            access = [row for row in denied if row["kind"] == "denied" and _is_access(row)]
            other = [
                row
                for row in denied
                if row["kind"] == "denied" and not _is_capacity(row) and not _is_access(row)
            ]
            queued = [row for row in denied if row["kind"] == "queued"]
            capacity_keys = {_when_key(row) for row in capacity}
            features = []
            rollup = _ReleaseRollup()
            current: tuple[str, str] | None = None
            bucket: list[dict] = []

            def emit() -> None:
                nonlocal current, bucket
                if current is None:
                    return
                rows = denial_groups.pop(current, [])
                features.append(
                    _feature_row(
                        current[0],
                        current[1],
                        names.get(current[0]) or current[0],
                        rows,
                        bucket,
                        capacity_keys,
                    )
                )
                for item in bucket:
                    rollup.add(item, names)
                bucket = []

            for row in cursor:
                key = (row["server_id"], row["feature"] or "")
                if not key[1]:
                    rollup.add(dict(row), names)
                    continue
                if key != current:
                    emit()
                    current = key
                bucket.append(dict(row))
            emit()
            for (server_id, feature), rows in denial_groups.items():
                features.append(
                    _feature_row(
                        server_id,
                        feature,
                        names.get(server_id) or server_id,
                        rows,
                        [],
                        capacity_keys,
                    )
                )
        finally:
            connection.close()
    features.sort(key=lambda item: (-item["extra"], -item["capacity_denials"], item["server"], item["feature"].casefold()))
    return {
        "real_denials": len(capacity),
        "access_denials": len(access),
        "other_denials": len(other),
        "queued": len(queued),
        "add_total": sum(item["extra"] for item in features),
        "features": features,
        "denial_examples": [_example(row) for row in (capacity + access + other)[:30]],
        "release": rollup.payload(checkouts, checkins, names),
        "rules": (
            "Реальный отказ — код -4 или текст про исчерпание числа лицензий. "
            "Очередь того же пользователя в пределах двух минут после такого отказа — то же обращение, не второе место. "
            "Сколько добавить: сколько разных пользователей не получили лицензию в одном 15-минутном окне, "
            "пока пул был занят. Отказ по INCLUDE/EXCLUDE (код -39 и -38) покупкой лицензий не снимается. "
            "Если реальных отказов нет, увеличивать количество по этому журналу не нужно: "
            "в файле лицензии итоговое число мест не указано, виден только пик использования."
        ),
    }


class _ReleaseRollup:
    def __init__(self) -> None:
        self.by_user: dict[str, dict] = {}
        self.long_sessions = 0
        self.workday_sessions = 0
        self.interrupted: list[dict] = []
        self.closed = 0
        self.opened = 0

    def add(self, row: dict, names: dict[str, str]) -> None:
        duration = int(row.get("duration_sec") or 0) * int(row.get("count") or 1)
        if duration >= LONG_SEC:
            self.long_sessions += 1
        if duration >= WORKDAY_SEC:
            self.workday_sessions += 1
        fold = row.get("username_fold") or ""
        bucket = self.by_user.setdefault(
            fold,
            {
                "username": row.get("username") or fold,
                "hold_sec": 0,
                "sessions": 0,
                "closed": 0,
                "open": 0,
                "interrupted": 0,
                "max_hold_sec": 0,
                "longest": None,
                "features": [],
                "servers": [],
            },
        )
        if row.get("username"):
            bucket["username"] = row["username"]
        bucket["hold_sec"] += duration
        bucket["sessions"] += 1
        status = row.get("status")
        if status in {"closed", "open", "interrupted"}:
            bucket[status] += 1
        _remember(bucket["features"], row.get("feature"))
        _remember(bucket["servers"], names.get(row["server_id"]) or row["server_id"])
        if duration >= bucket["max_hold_sec"]:
            bucket["max_hold_sec"] = duration
            bucket["longest"] = {
                "feature": row.get("feature"),
                "server": names.get(row["server_id"]) or row["server_id"],
                "duration_sec": duration,
                "status": status,
                "start_msk": row.get("start_msk"),
                "end_msk": row.get("end_msk"),
            }
        if status == "closed":
            self.closed += 1
        elif status == "open":
            self.opened += 1
        elif status == "interrupted" and len(self.interrupted) < 10:
            self.interrupted.append(
                {
                    "username": row.get("username"),
                    "feature": row.get("feature"),
                    "server": names.get(row["server_id"]) or row["server_id"],
                    "duration_sec": row.get("duration_sec"),
                    "duration": format_duration(row.get("duration_sec")),
                    "start_msk": row.get("start_msk"),
                    "end_msk": row.get("end_msk"),
                }
            )

    def payload(self, checkouts: int, checkins: int, names: dict[str, str]) -> dict:
        holders = sorted(self.by_user.values(), key=lambda item: (-item["hold_sec"], item["username"].casefold()))
        for item in holders:
            item["hold"] = format_duration(item["hold_sec"])
            item["max_hold"] = format_duration(item["max_hold_sec"])
        summary = _release_summary(
            checkouts,
            checkins,
            self.closed,
            self.opened,
            self.interrupted,
            holders,
            self.workday_sessions,
        )
        return {
            "checkouts": checkouts,
            "checkins": checkins,
            "closed_sessions": self.closed,
            "open_sessions": self.opened,
            "interrupted_sessions": sum(item["interrupted"] for item in self.by_user.values()),
            "long_sessions": self.long_sessions,
            "workday_sessions": self.workday_sessions,
            "holders": holders[:10],
            "interrupted": self.interrupted,
            "summary": summary,
        }


def _feature_row(server_id: str, feature: str, server: str, events: list[dict], sessions: list[dict], capacity_keys: set) -> dict:
    capacity = [row for row in events if row["kind"] == "denied" and _is_capacity(row)]
    access = [row for row in events if row["kind"] == "denied" and _is_access(row)]
    queued = [row for row in events if row["kind"] == "queued"]
    fresh_queue = [row for row in queued if _when_key(row) not in capacity_keys and not _follows_denial(row, capacity)]
    unmet = [_unmet(row, "denied") for row in capacity] + [_unmet(row, "queued") for row in fresh_queue]
    stamps = [row["ts_msk"] for row in capacity + fresh_queue if row.get("ts_msk")]
    pools = _pools_at(sessions, stamps)
    pool_marks = [pools[stamp] for stamp in stamps]
    inferred = max(pool_marks) if pool_marks else None
    extra = _peak_unmet(unmet)
    peak, peak_at = _peak(sessions)
    denied_users = _names(row["username"] for row in capacity)
    if extra and inferred is not None:
        note = (
            f"В момент отказа занято {inferred}. "
            f"Одновременно не хватило мест: {extra}. Добавить {extra}, до {inferred + extra}."
        )
    elif extra:
        note = f"Нехватка на {extra} мест. Сколько лицензий было в файле, журнал не показал."
    elif access and not capacity:
        note = "Отказ по списку доступа. Новые лицензии его не снимут."
    else:
        note = f"Нехватки нет. Наблюдаемый пик {peak}. Итог в файле лицензии журнал не пишет."
    return {
        "server_id": server_id,
        "server": server,
        "feature": feature,
        "peak": peak,
        "peak_at": peak_at,
        "inferred_pool": inferred,
        "capacity_denials": len(capacity),
        "access_denials": len(access),
        "queued": len(queued),
        "extra": extra,
        "recommended_total": (inferred + extra) if inferred is not None and extra else None,
        "denied_users": denied_users,
        "note": note,
    }


def _release(events: list[dict], sessions: list[dict], names: dict[str, str]) -> dict:
    by_user: dict[str, dict] = {}
    long_sessions = 0
    workday_sessions = 0
    for row in sessions:
        duration = int(row["duration_sec"] or 0) * int(row["count"] or 1)
        if duration >= LONG_SEC:
            long_sessions += 1
        if duration >= WORKDAY_SEC:
            workday_sessions += 1
        fold = row["username_fold"] or ""
        bucket = by_user.setdefault(
            fold,
            {
                "username": row["username"] or fold,
                "hold_sec": 0,
                "sessions": 0,
                "closed": 0,
                "open": 0,
                "interrupted": 0,
                "max_hold_sec": 0,
                "longest": None,
                "features": [],
                "servers": [],
            },
        )
        if row["username"]:
            bucket["username"] = row["username"]
        bucket["hold_sec"] += duration
        bucket["sessions"] += 1
        status = row["status"]
        if status in {"closed", "open", "interrupted"}:
            bucket[status] += 1
        _remember(bucket["features"], row.get("feature"))
        _remember(bucket["servers"], names.get(row["server_id"]) or row["server_id"])
        if duration >= bucket["max_hold_sec"]:
            bucket["max_hold_sec"] = duration
            bucket["longest"] = {
                "feature": row.get("feature"),
                "server": names.get(row["server_id"]) or row["server_id"],
                "duration_sec": duration,
                "status": status,
                "start_msk": row.get("start_msk"),
                "end_msk": row.get("end_msk"),
            }
    holders = sorted(by_user.values(), key=lambda item: (-item["hold_sec"], item["username"].casefold()))
    for item in holders:
        item["hold"] = format_duration(item["hold_sec"])
        item["max_hold"] = format_duration(item["max_hold_sec"])
    interrupted = [
        {
            "username": row["username"],
            "feature": row.get("feature"),
            "server": names.get(row["server_id"]) or row["server_id"],
            "duration_sec": row.get("duration_sec"),
            "duration": format_duration(row.get("duration_sec")),
            "start_msk": row.get("start_msk"),
            "end_msk": row.get("end_msk"),
        }
        for row in sessions
        if row["status"] == "interrupted"
    ]
    closed = sum(1 for row in sessions if row["status"] == "closed")
    opened = sum(1 for row in sessions if row["status"] == "open")
    checkouts = sum(1 for row in events if row["kind"] == "out")
    checkins = sum(1 for row in events if row["kind"] == "in")
    summary = _release_summary(checkouts, checkins, closed, opened, interrupted, holders, workday_sessions)
    return {
        "checkouts": checkouts,
        "checkins": checkins,
        "closed_sessions": closed,
        "open_sessions": opened,
        "interrupted_sessions": len(interrupted),
        "long_sessions": long_sessions,
        "workday_sessions": workday_sessions,
        "holders": holders[:10],
        "interrupted": interrupted[:10],
        "summary": summary,
    }


def _release_summary(checkouts, checkins, closed, opened, interrupted, holders, workday_sessions) -> str:
    parts = [f"Пользователи вернули {checkins} из {checkouts} выдач. Закрытых сеансов {closed}."]
    if opened:
        parts.append(f"К концу журнала не возвращено: {opened}.")
    if interrupted:
        who = ", ".join(f"{item['username']} ({item['feature']})" for item in interrupted[:4])
        parts.append(f"Перезапуск сервера забрал лицензию не у пользователя: {who}.")
    long = []
    for item in holders:
        longest = item.get("longest") or {}
        if (longest.get("duration_sec") or 0) >= WORKDAY_SEC:
            long.append(f"{item['username']} — {item['max_hold']} ({longest.get('feature')})")
    if long:
        parts.append("Держали дольше рабочего дня и этим блокировали место: " + "; ".join(long) + ".")
    elif workday_sessions == 0:
        parts.append("Сеансов длиннее рабочего дня нет.")
    return " ".join(parts)


def _unmet(row: dict, kind: str) -> dict:
    stamp = row.get("ts_msk")
    return {
        "ts": datetime.fromisoformat(stamp) if stamp else None,
        "who": (row.get("username_fold") or "", row.get("client_host_fold") or ""),
        "kind": kind,
    }


def _peak_unmet(events: list[dict]) -> int:
    ordered = [item for item in events if item["ts"] is not None]
    ordered.sort(key=lambda item: item["ts"])
    best = 0
    for index, item in enumerate(ordered):
        limit = item["ts"] + CLUSTER
        people = set()
        for other in ordered[index:]:
            if other["ts"] > limit:
                break
            people.add(other["who"])
        best = max(best, len(people))
    return best


def _follows_denial(queued: dict, denials: list[dict]) -> bool:
    stamp = queued.get("ts_msk")
    if not stamp:
        return False
    moment = datetime.fromisoformat(stamp)
    who = (queued.get("username_fold"), queued.get("client_host_fold"), queued.get("server_id"), queued.get("feature"))
    for denied in denials:
        if (denied.get("username_fold"), denied.get("client_host_fold"), denied.get("server_id"), denied.get("feature")) != who:
            continue
        other = denied.get("ts_msk")
        if not other:
            continue
        if abs(datetime.fromisoformat(other) - moment) <= QUEUE_SAME_REQUEST:
            return True
    return False


def _when_key(row: dict) -> tuple:
    return (
        row.get("server_id"),
        row.get("feature"),
        row.get("username_fold"),
        row.get("client_host_fold"),
        row.get("ts_msk"),
    )


def _pools_at(sessions: list[dict], stamps: list[str]) -> dict[str, int]:
    if not stamps:
        return {}
    edges = []
    for row in sessions:
        count = int(row.get("count") or 1)
        start = row.get("start_msk")
        end = row.get("effective_end_msk")
        if start:
            edges.append((start, count))
        if end:
            edges.append((end, -count))
    edges.sort()
    result: dict[str, int] = {}
    running = 0
    index = 0
    for stamp in sorted(set(stamps)):
        while index < len(edges) and edges[index][0] <= stamp:
            running += edges[index][1]
            index += 1
        result[stamp] = running
    return result


def _in_use(sessions: list[dict], stamp: str) -> int:
    total = 0
    for row in sessions:
        start = row.get("start_msk")
        end = row.get("effective_end_msk")
        if not start or start > stamp:
            continue
        if end and end <= stamp:
            continue
        total += int(row.get("count") or 1)
    return total


def _peak(sessions: list[dict]) -> tuple[int, str | None]:
    edges = []
    for row in sessions:
        count = int(row.get("count") or 1)
        if row.get("start_msk"):
            edges.append((row["start_msk"], 1, count))
        if row.get("effective_end_msk"):
            edges.append((row["effective_end_msk"], 0, count))
    edges.sort()
    running = 0
    peak = 0
    peak_at = None
    for stamp, marker, count in edges:
        running += count if marker else -count
        if running > peak:
            peak = running
            peak_at = stamp
    return peak, peak_at


def _is_capacity(row: dict) -> bool:
    code = (row.get("error_code") or "").strip()
    text = (row.get("reason") or "").lower()
    if code == "-4":
        return True
    return any(needle in text for needle in ("users already reached", "licensed number of users", "all licenses are in use"))


def _is_access(row: dict) -> bool:
    code = (row.get("error_code") or "").strip()
    text = (row.get("reason") or "").lower()
    if code in {"-38", "-39"}:
        return True
    return any(needle in text for needle in ("include list", "exclude list", "on the exclude", "excluded"))


def _example(row: dict) -> dict:
    return {
        "ts_msk": row.get("ts_msk"),
        "server_id": row.get("server_id"),
        "feature": row.get("feature"),
        "username": row.get("username"),
        "client_host": row.get("client_host"),
        "error_code": row.get("error_code"),
        "reason_ru": reason_ru(row.get("reason"), row.get("error_code")),
        "class": "capacity" if _is_capacity(row) else "access" if _is_access(row) else "other",
    }


def _names(values) -> list[str]:
    found = []
    seen = set()
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        found.append(value)
    return found


def _remember(bucket: list[str], value: str | None) -> None:
    if value and value not in bucket:
        bucket.append(value)


def _hostnames(database: Path) -> dict[str, str]:
    if not database.exists():
        return {}
    connection = connect(database, readonly=True)
    try:
        return {
            row["server_id"]: row["hostname"] or row["server_id"]
            for row in connection.execute("SELECT server_id, hostname FROM servers")
        }
    finally:
        connection.close()
