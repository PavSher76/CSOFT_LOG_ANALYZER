"""Достаточность лицензий и высвобождение мест по уже разобранному журналу.

Число мест в файле лицензии debug-лог обычно не пишет. Пул виден только в момент
реального отказа «исчерпано»: столько лицензий было занято, когда пришёл код -4.
Отказ по списку доступа новым местом не лечится.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from dataclasses import replace

from analyzer.flexcodes import reason_ru
from analyzer.service import Query, _event_where, _load, _session_where, format_duration, iter_sql
from analyzer.store import connect

LONG_SEC = 4 * 3600
WORKDAY_SEC = 8 * 3600
CLUSTER = timedelta(minutes=15)
QUEUE_SAME_REQUEST = timedelta(seconds=120)


def _pool_query(query: Query) -> Query:
    return replace(query, user=None, exact=None)


def assess(database: Path, query: Query) -> dict:
    return _assess_bounded(database, query)


def _assess_full(database: Path, query: Query) -> dict:
    pool_query = _pool_query(query)
    events, sessions = _load(database, query)
    pool_events, pool_sessions = _load(database, pool_query)
    names = _hostnames(database)
    denied = [row for row in events if row["kind"] == "denied"]
    queued = [row for row in events if row["kind"] == "queued"]
    pool_denied = [row for row in pool_events if row["kind"] == "denied"]
    capacity = [row for row in pool_denied if _is_capacity(row)]
    access = [row for row in pool_denied if _is_access(row)]
    other = [row for row in pool_denied if not _is_capacity(row) and not _is_access(row)]
    capacity_keys = {_when_key(row) for row in capacity}
    personal = bool(query.user or query.exact)

    groups: dict[tuple[str, str], dict] = {}
    for row in pool_events:
        if row["kind"] not in {"out", "in", "denied", "queued"} or not row.get("feature"):
            continue
        key = (row["server_id"], row["feature"])
        groups.setdefault(key, {"events": [], "sessions": [], "personal_events": []})
        groups[key]["events"].append(row)
    for row in pool_sessions:
        if not row.get("feature"):
            continue
        key = (row["server_id"], row["feature"])
        groups.setdefault(key, {"events": [], "sessions": [], "personal_events": []})
        groups[key]["sessions"].append(row)
    for row in events:
        if row["kind"] not in {"out", "in", "denied", "queued"} or not row.get("feature"):
            continue
        key = (row["server_id"], row["feature"])
        groups.setdefault(key, {"events": [], "sessions": [], "personal_events": []})
        groups[key]["personal_events"].append(row)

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
                personal_events=bucket["personal_events"] if personal else None,
            )
        )
    features.sort(key=lambda item: (-item["extra"], -item["capacity_denials"], item["server"], item["feature"].casefold()))

    release = _release(events, sessions, names)
    personal_capacity = [row for row in denied if _is_capacity(row)]
    personal_access = [row for row in denied if _is_access(row)]
    return {
        "real_denials": len(personal_capacity) if personal else len(capacity),
        "access_denials": len(personal_access) if personal else len(access),
        "other_denials": len([row for row in denied if not _is_capacity(row) and not _is_access(row)]) if personal else len(other),
        "queued": len(queued),
        "pool_real_denials": len(capacity),
        "pool_access_denials": len(access),
        "add_total": sum(item["extra"] for item in features),
        "features": features,
        "denial_examples": [_example(row) for row in ((personal_capacity + personal_access) if personal else (capacity + access + other))[:30]],
        "release": release,
        "scope": "personal" if personal else "pool",
        "rules": (
            "Реальный отказ — код -4 или текст про исчерпание числа лицензий. "
            "Очередь того же пользователя в пределах двух минут после такого отказа — то же обращение, не второе место. "
            "Сколько добавить: сколько разных пользователей не получили лицензию в одном 15-минутном окне, "
            "пока пул был занят. Занятость и рекомендация о закупке считаются по общему пулу сервера и фичи. "
            "Отказ по INCLUDE/EXCLUDE (код -39 и -38) покупкой лицензий не снимается. "
            "Если реальных отказов нет, увеличивать количество по этому журналу не нужно: "
            "в файле лицензии итоговое число мест не указано, виден только пик использования."
        ),
    }


def _assess_bounded(database: Path, query: Query) -> dict:
    """Считает пул по потоку сеансов одной фичи и сохраняет персональный фильтр."""
    names = _hostnames(database)
    pool_query = _pool_query(query)
    where, args = _event_where(pool_query)
    personal_where, personal_args = _event_where(query)
    session_where, session_args = _session_where(pool_query)
    personal_session_where, personal_session_args = _session_where(query)
    personal = bool(query.user or query.exact)
    denied_sql = """
        SELECT ts_msk, server_id, feature, username, username_fold, client_host,
               client_host_fold, kind, error_code, reason, line_no
        FROM events
        WHERE {where} AND kind IN ('denied', 'queued')
        ORDER BY server_id, feature, ts_msk, line_no
    """
    session_sql = """
        SELECT server_id, feature, username, username_fold, count, duration_sec, status,
               start_msk, end_msk, effective_end_msk
        FROM sessions
        WHERE {where}
        ORDER BY server_id, feature, start_msk
    """
    pool_denied = list(iter_sql(database, denied_sql.format(where=where), args, name="pool_denied"))
    personal_denied = (
        list(iter_sql(database, denied_sql.format(where=personal_where), personal_args, name="personal_denied"))
        if personal
        else pool_denied
    )
    connection = connect(database, readonly=True)
    try:
        totals_row = connection.execute(
            f"""
            SELECT COUNT(*) FILTER (WHERE kind = 'out'), COUNT(*) FILTER (WHERE kind = 'in')
            FROM events
            WHERE {personal_where}
            """,
            personal_args,
        ).fetchone()
    finally:
        connection.close()
    checkouts = int(totals_row[0] or 0)
    checkins = int(totals_row[1] or 0)
    pool_groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    personal_groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in pool_denied:
        if row.get("feature"):
            pool_groups[(row["server_id"], row["feature"])].append(row)
    for row in personal_denied:
        if row.get("feature"):
            personal_groups[(row["server_id"], row["feature"])].append(row)
    capacity = [row for row in pool_denied if row["kind"] == "denied" and _is_capacity(row)]
    access = [row for row in pool_denied if row["kind"] == "denied" and _is_access(row)]
    other = [
        row
        for row in pool_denied
        if row["kind"] == "denied" and not _is_capacity(row) and not _is_access(row)
    ]
    queued = [row for row in personal_denied if row["kind"] == "queued"]
    personal_capacity = [row for row in personal_denied if row["kind"] == "denied" and _is_capacity(row)]
    personal_access = [row for row in personal_denied if row["kind"] == "denied" and _is_access(row)]
    personal_other = [
        row
        for row in personal_denied
        if row["kind"] == "denied" and not _is_capacity(row) and not _is_access(row)
    ]
    capacity_keys = {_when_key(row) for row in capacity}
    features = []
    seen: set[tuple[str, str]] = set()
    current: tuple[str, str] | None = None
    bucket: list[dict] = []

    def emit() -> None:
        nonlocal current, bucket
        if current is None:
            return
        seen.add(current)
        features.append(
            _feature_row(
                current[0],
                current[1],
                names.get(current[0]) or current[0],
                pool_groups.get(current, []),
                bucket,
                capacity_keys,
                personal_events=personal_groups.get(current, []) if personal else None,
            )
        )
        bucket = []

    for row in iter_sql(database, session_sql.format(where=session_where), session_args, name="pool_sessions"):
        key = (row["server_id"], row["feature"] or "")
        if not key[1]:
            continue
        if key != current:
            emit()
            current = key
        bucket.append(row)
    emit()
    for key in set(pool_groups) | set(personal_groups):
        if key in seen:
            continue
        features.append(
            _feature_row(
                key[0],
                key[1],
                names.get(key[0]) or key[0],
                pool_groups.get(key, []),
                [],
                capacity_keys,
                personal_events=personal_groups.get(key, []) if personal else None,
            )
        )
    features.sort(key=lambda item: (-item["extra"], -item["capacity_denials"], item["server"], item["feature"].casefold()))
    rollup = _ReleaseRollup()
    release_where = personal_session_where if personal else session_where
    release_args = personal_session_args if personal else session_args
    for row in iter_sql(database, session_sql.format(where=release_where), release_args, name="release_sessions"):
        rollup.add(row, names)
    shown_capacity = personal_capacity if personal else capacity
    shown_access = personal_access if personal else access
    shown_other = personal_other if personal else other
    return {
        "real_denials": len(shown_capacity),
        "access_denials": len(shown_access),
        "other_denials": len(shown_other),
        "queued": len(queued),
        "pool_real_denials": len(capacity),
        "pool_access_denials": len(access),
        "add_total": sum(item["extra"] for item in features),
        "features": features,
        "denial_examples": [_example(row) for row in (shown_capacity + shown_access + shown_other)[:30]],
        "release": rollup.payload(checkouts, checkins, names),
        "scope": "personal" if personal else "pool",
        "rules": (
            "Реальный отказ — код -4 или текст про исчерпание числа лицензий. "
            "Очередь того же пользователя в пределах двух минут после такого отказа — то же обращение, не второе место. "
            "Сколько добавить: сколько разных пользователей не получили лицензию в одном 15-минутном окне, "
            "пока пул был занят. Занятость и рекомендация о закупке считаются по общему пулу сервера и фичи. "
            "Отказ по INCLUDE/EXCLUDE (код -39 и -38) покупкой лицензий не снимается. "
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


def _feature_row(
    server_id: str,
    feature: str,
    server: str,
    events: list[dict],
    sessions: list[dict],
    capacity_keys: set,
    personal_events: list[dict] | None = None,
) -> dict:
    capacity = [row for row in events if row["kind"] == "denied" and _is_capacity(row)]
    access = [row for row in events if row["kind"] == "denied" and _is_access(row)]
    queued = [row for row in events if row["kind"] == "queued"]
    denial_index = _denial_index(capacity)
    fresh_queue = [
        row
        for row in queued
        if _when_key(row) not in capacity_keys and not _follows_denial(row, denial_index)
    ]
    unmet = [_unmet(row, "denied") for row in capacity] + [_unmet(row, "queued") for row in fresh_queue]
    stamps = [row["ts_msk"] for row in capacity + fresh_queue if row.get("ts_msk")]
    pools = _pools_at(sessions, stamps)
    pool_marks = [pools[stamp] for stamp in stamps]
    observed = max(pool_marks) if pool_marks else None
    uncertain = bool(capacity) and (observed is None or observed <= 0)
    inferred = None if uncertain else observed
    extra = _peak_unmet(unmet)
    peak, peak_at = _peak(sessions)
    shown = personal_events if personal_events is not None else events
    shown_capacity = [row for row in shown if row["kind"] == "denied" and _is_capacity(row)]
    shown_access = [row for row in shown if row["kind"] == "denied" and _is_access(row)]
    shown_queued = [row for row in shown if row["kind"] == "queued"]
    denied_users = _names(row["username"] for row in shown_capacity)
    if extra and inferred is not None:
        note = (
            f"Общий пул: в момент отказа занято {inferred}. "
            f"Одновременно не хватило мест: {extra}. Добавить {extra}, до {inferred + extra}."
        )
    elif extra and uncertain:
        note = (
            f"Нехватка на {extra} мест. Наблюдаемая занятость {observed or 0}, "
            "фактический размер пула неизвестен: история неполная или ёмкость не подтверждена."
        )
    elif extra:
        note = f"Нехватка на {extra} мест. Сколько лицензий было в файле, журнал не показал."
    elif shown_access and not shown_capacity:
        note = "Отказ по списку доступа. Новые лицензии его не снимут."
    else:
        note = f"Нехватки нет. Наблюдаемый пик {peak}. Итог в файле лицензии журнал не пишет."
    if personal_events is not None:
        note = "Персональные обращения при общем пуле. " + note
    return {
        "server_id": server_id,
        "server": server,
        "feature": feature,
        "peak": peak,
        "peak_at": peak_at,
        "inferred_pool": inferred,
        "pool_uncertain": uncertain,
        "observed_held": observed,
        "capacity_denials": len(shown_capacity),
        "access_denials": len(shown_access),
        "queued": len(shown_queued),
        "pool_capacity_denials": len(capacity),
        "extra": extra,
        "recommended_total": (inferred + extra) if inferred is not None and extra else None,
        "denied_users": denied_users,
        "scope": "personal" if personal_events is not None else "pool",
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
    right = 0
    counts: Counter = Counter()
    for left, item in enumerate(ordered):
        while right < len(ordered) and ordered[right]["ts"] <= item["ts"] + CLUSTER:
            counts[ordered[right]["who"]] += 1
            right += 1
        best = max(best, len(counts))
        counts[item["who"]] -= 1
        if counts[item["who"]] <= 0:
            del counts[item["who"]]
        if right <= left:
            right = left + 1
    return best


def _denial_index(denials: list[dict]) -> dict[tuple, list[datetime]]:
    index: dict[tuple, list[datetime]] = defaultdict(list)
    for denied in denials:
        stamp = denied.get("ts_msk")
        if not stamp:
            continue
        key = (
            denied.get("username_fold"),
            denied.get("client_host_fold"),
            denied.get("server_id"),
            denied.get("feature"),
        )
        index[key].append(datetime.fromisoformat(stamp))
    for stamps in index.values():
        stamps.sort()
    return index


def _follows_denial(queued: dict, denials: dict[tuple, list[datetime]] | list[dict]) -> bool:
    stamp = queued.get("ts_msk")
    if not stamp:
        return False
    moment = datetime.fromisoformat(stamp)
    who = (queued.get("username_fold"), queued.get("client_host_fold"), queued.get("server_id"), queued.get("feature"))
    index = denials if isinstance(denials, dict) else _denial_index(denials)
    stamps = index.get(who) or []
    if not stamps:
        return False
    left = bisect_left(stamps, moment - QUEUE_SAME_REQUEST)
    right = bisect_right(stamps, moment + QUEUE_SAME_REQUEST)
    return left < right


def _when_key(row: dict) -> tuple:
    return (
        row.get("server_id"),
        row.get("feature"),
        row.get("username_fold"),
        row.get("client_host_fold"),
        row.get("ts_msk"),
    )


def _session_holds(row: dict, stamp: str) -> bool:
    start = row.get("start_msk")
    if not start or start > stamp:
        return False
    status = row.get("status")
    if status == "open":
        end = row.get("effective_end_msk")
        return not end or stamp <= end
    end = row.get("end_msk") or row.get("effective_end_msk")
    return not end or stamp < end


def _pools_at(sessions: list[dict], stamps: list[str]) -> dict[str, int]:
    if not stamps:
        return {}
    wanted = set(stamps)
    marks: list[tuple[str, int, int]] = []
    for row in sessions:
        count = int(row.get("count") or 1)
        start = row.get("start_msk")
        if start:
            marks.append((start, 0, count))
        if row.get("status") == "open":
            end = row.get("effective_end_msk")
            if end:
                marks.append((end, 2, -count))
        else:
            end = row.get("end_msk") or row.get("effective_end_msk")
            if end:
                marks.append((end, 1, -count))
    marks.sort()
    running = 0
    found: dict[str, int] = {}
    index = 0
    for stamp in sorted(wanted):
        while index < len(marks) and (marks[index][0] < stamp or (marks[index][0] == stamp and marks[index][1] <= 1)):
            running += marks[index][2]
            index += 1
        found[stamp] = running
        while index < len(marks) and marks[index][0] == stamp:
            running += marks[index][2]
            index += 1
    return found


def _peak(sessions: list[dict]) -> tuple[int, str | None]:
    from analyzer.service import sweep_concurrency

    payload = sweep_concurrency(sessions, Query())
    return payload["peak"], payload["peak_at"]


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
    try:
        connection = connect(database)
    except Exception:
        return {}
    try:
        return {
            row["server_id"]: row["hostname"] or row["server_id"]
            for row in connection.execute("SELECT server_id, hostname FROM servers")
        }
    finally:
        connection.close()
