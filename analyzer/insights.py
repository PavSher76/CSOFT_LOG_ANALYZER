"""Причины отказов, жизненный цикл сеансов и оценка пулов для отчётного дашборда."""

from __future__ import annotations

import heapq
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

from analyzer.aggregates import daily_where, ensure_aggregates
from analyzer.flexcodes import CLASS_RU, class_ru, classify_denial, denial_class_sql, reason_ru
from analyzer.periods import compare_values
from analyzer.report import apply_period, cache_get, cache_put, current_version, query_key, run_heavy
from analyzer.service import Query, _event_where, _session_where, stream_concurrency
from analyzer.store import connect
from analyzer.timezones import MSK

INCIDENT_MINUTES = int(os.environ.get("ANALYZER_INCIDENT_MINUTES", "15"))
LONG_HOLD_HOURS = float(os.environ.get("ANALYZER_LONG_HOLD_HOURS", "8"))
WORK_START = int(os.environ.get("ANALYZER_WORK_START", "9"))
WORK_END = int(os.environ.get("ANALYZER_WORK_END", "18"))
HIGH_OCCUPANCY_RATIO = 0.8
OCCUPANCY_BANDS = (
    (0.0, 0.0, "0"),
    (0.0, 0.25, "1–25%"),
    (0.25, 0.50, "26–50%"),
    (0.50, 0.75, "51–75%"),
    (0.75, 1.01, "76–100%"),
)


def denial_report(database, query: Query) -> dict:
    query, period = apply_period(query)
    ensure_aggregates(database)
    key = query_key(query, current_version(database), "denials")
    hit = cache_get(key)
    if hit is not None:
        return hit
    payload = run_heavy(_denial_report, database, query, period)
    cache_put(key, payload)
    return payload


def _lifecycle_settings(
    long_hold_hours: float | None = None,
    work_start: int | None = None,
    work_end: int | None = None,
    night_start: int | None = None,
) -> dict:
    hours = float(LONG_HOLD_HOURS if long_hold_hours is None else long_hold_hours)
    start = int(WORK_START if work_start is None else work_start)
    end = int(WORK_END if work_end is None else work_end)
    night = int(23 if night_start is None else night_start)
    hours = min(72.0, max(0.25, hours))
    start = min(23, max(0, start))
    end = min(24, max(start + 1, end))
    night = min(23, max(end, night))
    return {
        "long_hold_hours": hours,
        "work_start": start,
        "work_end": end,
        "night_start": night,
    }


def lifecycle_report(
    database,
    query: Query,
    *,
    long_hold_hours: float | None = None,
    work_start: int | None = None,
    work_end: int | None = None,
    night_start: int | None = None,
) -> dict:
    query, period = apply_period(query)
    ensure_aggregates(database)
    settings = _lifecycle_settings(long_hold_hours, work_start, work_end, night_start)
    stamp = (
        f"{settings['long_hold_hours']}:{settings['work_start']}:"
        f"{settings['work_end']}:{settings['night_start']}"
    )
    key = query_key(query, current_version(database), "lifecycle:" + stamp)
    hit = cache_get(key)
    if hit is not None:
        return hit
    payload = run_heavy(_lifecycle_report, database, query, period, settings)
    cache_put(key, payload)
    return payload


def pools_report(database, query: Query) -> dict:
    query, period = apply_period(query)
    ensure_aggregates(database)
    key = query_key(query, current_version(database), "pools")
    hit = cache_get(key)
    if hit is not None:
        return hit
    payload = run_heavy(_pools_report, database, query, period)
    cache_put(key, payload)
    return payload


def event_page(
    database,
    query: Query,
    *,
    kind: str | None = None,
    limit: int = 50,
    offset: int = 0,
    weekday: int | None = None,
    hour: int | None = None,
) -> dict:
    query, period = apply_period(query)
    where, args = _event_where(query)
    if kind:
        where += " AND kind = %s"
        args = [*args, kind]
    if weekday:
        where += " AND EXTRACT(ISODOW FROM LEFT(ts_msk, 19)::timestamp) = %s"
        args = [*args, int(weekday)]
    if hour is not None and hour != "":
        where += " AND EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) = %s"
        args = [*args, int(hour)]
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    connection = connect(database, readonly=True)
    try:
        total = int(connection.execute(f"SELECT COUNT(*) FROM events WHERE {where}", args).fetchone()[0])
        rows = []
        for row in connection.execute(
            f"""
            SELECT event_key, ts_msk, server_id, feature, username, client_host, kind,
                   count, reason, error_code, line_no, generation, record_no
            FROM events WHERE {where}
            ORDER BY ts_msk DESC, line_no DESC
            LIMIT %s OFFSET %s
            """,
            [*args, limit, offset],
        ):
            item = dict(row)
            classified = classify_denial(item.get("reason"), item.get("error_code")) if item["kind"] == "denied" else None
            item["reason_ru"] = (classified or {}).get("reason_ru") or reason_ru(item.get("reason"), item.get("error_code"))
            item["denial_class"] = (classified or {}).get("class")
            item["denial_class_ru"] = (classified or {}).get("class_ru")
            item["source"] = {
                "event_key": item["event_key"],
                "server_id": item["server_id"],
                "line_no": item["line_no"],
                "generation": item["generation"],
                "record_no": item["record_no"],
            }
            rows.append(item)
        return {"period": period, "total": total, "offset": offset, "limit": limit, "events": rows}
    finally:
        connection.close()


def _denial_report(database, query: Query, period: dict) -> dict:
    where, args = _event_where(query)
    pool_query = Query(
        start=query.start, end=query.end, servers=query.servers, feature=query.feature,
        denial_class=query.denial_class,
    )
    pool_where, pool_args = _event_where(pool_query)
    connection = connect(database, readonly=True)
    try:
        connection.execute("SET statement_timeout = '120s'")
        class_sql = denial_class_sql()
        classes = []
        use_daily = not query.user and not query.exact
        daily_sql, daily_args = daily_where(query, table="event_daily")
        if use_daily:
            totals = connection.execute(
                f"""
                SELECT COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
                       COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
                       COALESCE(SUM(events) FILTER (WHERE kind = 'unsupported'), 0) AS unsupported,
                       COALESCE(SUM(events) FILTER (WHERE kind = 'queued'), 0) AS queued
                FROM event_daily WHERE {daily_sql}
                """,
                daily_args,
            ).fetchone()
            class_rows = [
                {**dict(row), "users": None}
                for row in connection.execute(
                    f"""
                    SELECT denial_class AS class,
                           COALESCE(SUM(events), 0) AS events,
                           COUNT(DISTINCT server_id) AS servers,
                           COUNT(DISTINCT NULLIF(feature, '')) AS features
                    FROM event_daily WHERE {daily_sql} AND kind = 'denied'
                    GROUP BY 1 ORDER BY events DESC, class
                    """,
                    daily_args,
                )
            ]
            class_users = {
                row["class"]: row["users"]
                for row in connection.execute(
                    f"""
                    SELECT {class_sql} AS class, COUNT(DISTINCT NULLIF(username_fold, '')) AS users
                    FROM events WHERE {where} AND kind = 'denied'
                    GROUP BY 1
                    """,
                    args,
                )
            }
            class_rows = [{**row, "users": class_users.get(row["class"], 0)} for row in class_rows]
        else:
            totals = connection.execute(
                f"""
                SELECT COUNT(*) FILTER (WHERE kind IN ('out', 'denied', 'queued')) AS attempts,
                       COUNT(*) FILTER (WHERE kind = 'denied') AS denials,
                       COUNT(*) FILTER (WHERE kind = 'unsupported') AS unsupported,
                       COUNT(*) FILTER (WHERE kind = 'queued') AS queued
                FROM events WHERE {where}
                """,
                args,
            ).fetchone()
            class_rows = list(connection.execute(
                f"""
                SELECT {class_sql} AS class,
                       COUNT(*) AS events,
                       COUNT(DISTINCT NULLIF(username_fold, '')) AS users,
                       COUNT(DISTINCT server_id) AS servers,
                       COUNT(DISTINCT NULLIF(feature, '')) AS features
                FROM events WHERE {where} AND kind = 'denied'
                GROUP BY 1 ORDER BY events DESC, class
                """,
                args,
            ))
        denial_total = int(totals["denials"] or 0)
        attempts = int(totals["attempts"] or 0)
        for row in class_rows:
            classes.append({
                "class": row["class"],
                "label": class_ru(row["class"]),
                "events": row["events"],
                "share_of_denials": row["events"] / denial_total if denial_total else 0,
                "share_of_attempts": row["events"] / attempts if attempts else 0,
                "users": row["users"],
                "servers": row["servers"],
                "features": row["features"],
            })
        class_sum = sum(item["events"] for item in classes)
        codes = []
        if use_daily:
            code_rows = connection.execute(
                f"""
                SELECT error_code AS code, denial_class AS class, COALESCE(SUM(events), 0) AS events
                FROM event_daily WHERE {daily_sql} AND kind = 'denied'
                GROUP BY 1, 2 ORDER BY events DESC, code
                """,
                daily_args,
            )
        else:
            code_rows = connection.execute(
                f"""
                SELECT COALESCE(NULLIF(error_code, ''), '') AS code,
                       {class_sql} AS class,
                       COUNT(*) AS events,
                       MIN(reason) AS sample_reason
                FROM events WHERE {where} AND kind = 'denied'
                GROUP BY 1, 2 ORDER BY events DESC, code
                """,
                args,
            )
        for row in code_rows:
            item = dict(row)
            classified = classify_denial(item.get("sample_reason"), item["code"])
            codes.append({
                "code": item["code"],
                "class": item["class"],
                "label": classified["reason_ru"] or reason_ru(item.get("sample_reason"), item["code"]) or "Код отсутствует",
                "events": item["events"],
                "sample_reason": item.get("sample_reason"),
            })
        unsupported = _unsupported_reasons(connection, where, args)
        queue = _queue_report(connection, query, where, args)
        if use_daily:
            matrix = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT server_id, feature,
                           COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
                           COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
                           COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts,
                           NULL AS denied_users
                    FROM event_daily WHERE {daily_sql}
                    GROUP BY 1, 2
                    HAVING COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) > 0
                    ORDER BY denials DESC, server_id, feature
                    LIMIT 80
                    """,
                    daily_args,
                )
            ]
            trend = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT day::text AS day, denial_class AS class, COALESCE(SUM(events), 0) AS events
                    FROM event_daily WHERE {daily_sql} AND kind = 'denied'
                    GROUP BY 1, 2 ORDER BY 1, 2
                    """,
                    daily_args,
                )
            ]
        else:
            matrix = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT server_id, COALESCE(feature, '') AS feature,
                           COUNT(*) FILTER (WHERE kind IN ('out', 'denied', 'queued')) AS attempts,
                           COUNT(*) FILTER (WHERE kind = 'denied') AS denials,
                           COUNT(*) FILTER (WHERE kind = 'out') AS checkouts,
                           COUNT(DISTINCT NULLIF(username_fold, '')) FILTER (WHERE kind = 'denied') AS denied_users
                    FROM events WHERE {pool_where}
                    GROUP BY 1, 2
                    HAVING COUNT(*) FILTER (WHERE kind = 'denied') > 0
                    ORDER BY denials DESC, server_id, feature
                    LIMIT 80
                    """,
                    pool_args,
                )
            ]
            trend = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT LEFT(ts_msk, 10) AS day, {class_sql} AS class, COUNT(*) AS events
                    FROM events WHERE {where} AND kind = 'denied' AND ts_msk IS NOT NULL
                    GROUP BY 1, 2 ORDER BY 1, 2
                    """,
                    args,
                )
            ]
        incidents = _incidents(connection, where, args)
        examples = event_page(database, query, kind="denied", limit=20, offset=0)["events"]
        matrix = _enrich_denial_matrix(connection, query, matrix, period, use_daily)
        correlations = _correlations(connection, query, where, args, period, matrix, denial_total)
        ambiguous = _ambiguous_denials(connection, where, args)
        classes = _class_changes(connection, query, period, classes, trend, use_daily)
        return {
            "period": period,
            "attempts": attempts,
            "denials": denial_total,
            "unsupported": int(totals["unsupported"] or 0),
            "queued": int(totals["queued"] or 0),
            "classes": classes,
            "class_sum": class_sum,
            "class_sum_matches": class_sum == denial_total,
            "codes": codes,
            "unsupported_reasons": unsupported,
            "unsupported_note": "UNSUPPORTED учитывается отдельно от DENIED и не входит в сумму классов отказов.",
            "queue": queue,
            "ambiguous": ambiguous,
            "matrix": matrix,
            "trend": trend,
            "incidents": incidents,
            "examples": examples,
            "correlations": correlations,
            "queue_note": queue["note"],
            "classes_catalog": CLASS_RU,
            "filter_note": (
                "Выбран класс отказа: доля считается среди обращений того же периода; знаменатель обращений сохраняет выдачи и очередь."
                if query.denial_class else
                "Доля отказов считается как DENIED / обращения выбранного периода."
            ),
        }
    finally:
        connection.close()


UNSUPPORTED_LINK = {
    "-5": "Фича не найдена на сервере: возможна недоступность продукта или неверное имя фичи.",
    "-10": "Срок действия фичи истёк: доступность лицензии ограничена сроком. Это не отказ DENIED.",
    "-21": "Версия продукта не поддерживается лицензией.",
    "-25": "Лицензия не подходит для этой версии продукта.",
    "-42": "Некорректный параметр запроса. Связь с версией или доступностью продукта не подтверждена.",
}


def _unsupported_reason_text(reason: str | None, code: str | None) -> str:
    text = (reason or "").strip()
    text = re.sub(r"\s*\(-?\d+,\d+\)\s*\)?\s*$", "", text).strip().rstrip(")")
    marker = text.rfind(" (")
    if marker >= 0:
        text = text[marker + 2:].strip().rstrip(")")
    return text or reason_ru(reason, code) or "Причина не указана"


def _unsupported_reasons(connection, where: str, args: list) -> list[dict]:
    rows = []
    for row in connection.execute(
        f"""
        SELECT COALESCE(NULLIF(feature, ''), '') AS feature,
               COALESCE(NULLIF(error_code, ''), '') AS code,
               MIN(reason) AS sample_reason,
               COUNT(*) AS events,
               COUNT(DISTINCT COALESCE(
                   NULLIF(username_fold, ''),
                   LOWER(substring(COALESCE(reason, '') from '([^[:space:]()]+@[^[:space:]()]+)'))
               )) AS users,
               COUNT(DISTINCT server_id) AS servers
        FROM events
        WHERE {where} AND kind = 'unsupported'
        GROUP BY 1, 2
        ORDER BY events DESC, feature, code
        LIMIT 30
        """,
        args,
    ):
        code = row["code"]
        rows.append({
            "feature": row["feature"],
            "code": code,
            "reason": _unsupported_reason_text(row["sample_reason"], code),
            "label": reason_ru(row["sample_reason"], code) or _unsupported_reason_text(row["sample_reason"], code),
            "events": int(row["events"] or 0),
            "users": int(row["users"] or 0),
            "servers": int(row["servers"] or 0),
            "link": UNSUPPORTED_LINK.get(code) or "Связь с версией или доступностью продукта по этому коду не подтверждена.",
        })
    return rows


def _queue_report(connection, query: Query, where: str, args: list) -> dict:
    totals = connection.execute(
        f"""
        SELECT COUNT(*) AS events,
               COUNT(DISTINCT NULLIF(username_fold, '')) AS users,
               COUNT(DISTINCT server_id) AS servers,
               COUNT(DISTINCT NULLIF(feature, '')) AS features
        FROM events
        WHERE {where} AND kind = 'queued'
        """,
        args,
    ).fetchone()
    events = int(totals["events"] or 0)
    waits = []
    linked = 0
    if events:
        pending: dict[tuple, list] = {}
        for row in connection.execute(
            f"""
            SELECT server_id, feature, username_fold, client_host_fold, kind, ts_msk
            FROM events
            WHERE {where} AND kind IN ('queued', 'out') AND ts_msk IS NOT NULL AND ts_msk <> ''
            ORDER BY server_id, COALESCE(feature, ''), COALESCE(username_fold, ''),
                     COALESCE(client_host_fold, ''), ts_msk, kind
            """,
            args,
        ):
            key = (
                row["server_id"],
                row["feature"] or "",
                row["username_fold"] or "",
                row["client_host_fold"] or "",
            )
            moment = _parse_stamp(row["ts_msk"])
            if moment is None:
                continue
            if row["kind"] == "queued":
                pending.setdefault(key, []).append(moment)
                continue
            queue_times = pending.get(key) or []
            kept = []
            for started in queue_times:
                if moment > started:
                    waits.append((moment - started).total_seconds())
                    linked += 1
                else:
                    kept.append(started)
            pending[key] = kept
    waits.sort()
    median_wait = None
    if waits:
        mid = len(waits) // 2
        median_wait = waits[mid] if len(waits) % 2 else (waits[mid - 1] + waits[mid]) / 2
    if not events:
        note = "Очередь — состояние обращения, не отказ. В выбранном периоде событий QUEUED нет."
    elif linked:
        note = (
            f"Очередь показана отдельно от отказов. Для {linked} из {events} постановок "
            "прослежена последующая выдача тому же пользователю, компьютеру, фиче и серверу."
        )
    else:
        note = (
            "Очередь — состояние обращения, не отказ. Последующая выдача по тем же "
            "пользователю, компьютеру, фиче и серверу не прослеживается, интервал не считается."
        )
    return {
        "events": events,
        "users": int(totals["users"] or 0),
        "servers": int(totals["servers"] or 0),
        "features": int(totals["features"] or 0),
        "linked": linked,
        "unlinked": max(0, events - linked),
        "median_seconds": None if median_wait is None else round(median_wait),
        "min_seconds": None if not waits else round(waits[0]),
        "max_seconds": None if not waits else round(waits[-1]),
        "note": note,
    }


def _ambiguous_denials(connection, where: str, args: list) -> dict:
    class_sql = denial_class_sql()
    unknown = int(connection.execute(
        f"""
        SELECT COUNT(*) FROM events
        WHERE {where} AND kind = 'denied' AND ({class_sql}) = 'unknown'
        """,
        args,
    ).fetchone()[0] or 0)
    return {
        "events": unknown,
        "class": "unknown",
        "note": (
            "Неоднозначные записи, где код и текст указывают на разные классы, "
            "и записи без надёжной причины входят в класс «Неизвестная или неоднозначная причина». "
            f"Таких отказов: {unknown}."
        ),
    }


def _class_changes(connection, query: Query, period: dict, classes: list[dict], trend: list[dict], use_daily: bool) -> list[dict]:
    by_class: dict[str, list[dict]] = defaultdict(list)
    for row in trend:
        by_class[row["class"]].append(row)
    previous = period.get("previous") or {}
    previous_counts = {}
    if use_daily and previous.get("mode") == "previous" and previous.get("available") and previous.get("from_day"):
        prev_query = Query(
            start=previous.get("from"),
            end=previous.get("to"),
            servers=query.servers,
            feature=query.feature,
            denial_class=query.denial_class,
        )
        prev_sql, prev_args = daily_where(prev_query, table="event_daily")
        previous_counts = {
            row["class"]: int(row["events"] or 0)
            for row in connection.execute(
                f"""
                SELECT denial_class AS class, COALESCE(SUM(events), 0) AS events
                FROM event_daily
                WHERE {prev_sql} AND kind = 'denied'
                GROUP BY 1
                """,
                prev_args,
            )
        }
    enriched = []
    for item in classes:
        points = by_class.get(item["class"]) or []
        peak = max(points, key=lambda row: row["events"]) if points else None
        previous_events = previous_counts.get(item["class"]) if previous_counts else None
        delta = None if previous_events is None else int(item["events"] or 0) - previous_events
        enriched.append({
            **item,
            "trend": points,
            "peak_day": None if peak is None else peak["day"],
            "peak_events": None if peak is None else peak["events"],
            "previous_events": previous_events,
            "delta": delta,
            "change_note": (
                "нет предыдущего периода" if previous_events is None
                else f"{delta:+d} к предыдущему периоду"
            ),
        })
    return enriched


def _incidents(connection, where: str, args: list) -> dict:
    row = connection.execute(
        f"""
        WITH ordered AS (
            SELECT username_fold,
                   ts_msk,
                   LAG(ts_msk) OVER (
                       PARTITION BY username_fold, client_host_fold, server_id, feature
                       ORDER BY ts_msk
                   ) AS prev
            FROM events
            WHERE {where} AND kind = 'denied' AND ts_msk IS NOT NULL AND ts_msk <> ''
        )
        SELECT COUNT(*) AS events,
               COUNT(*) FILTER (
                   WHERE prev IS NULL
                      OR LEFT(ts_msk, 19)::timestamp - LEFT(prev, 19)::timestamp > (%s || ' minutes')::interval
               ) AS incidents,
               COUNT(DISTINCT NULLIF(username_fold, '')) AS users
        FROM ordered
        """,
        [*args, str(INCIDENT_MINUTES)],
    ).fetchone()
    return {
        "window_minutes": INCIDENT_MINUTES,
        "events": int(row["events"] or 0),
        "incidents": int(row["incidents"] or 0),
        "users": int(row["users"] or 0),
        "note": "Инцидент — серия отказов одного пользователя, компьютера, фичи и сервера внутри окна группировки.",
    }


FOLLOW_WINDOW = timedelta(minutes=15)
FOLLOW_WINDOW_LABEL = "15 минут"


def _parse_stamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _enrich_denial_matrix(connection, query: Query, matrix: list[dict], period: dict, use_daily: bool) -> list[dict]:
    if not matrix:
        return matrix
    pairs = [(row["server_id"], row["feature"] or "") for row in matrix]
    pair_sql, pair_args = _pair_clause(pairs)
    classes: dict[tuple[str, str], list[dict]] = defaultdict(list)
    users: dict[tuple[str, str], dict] = {}
    days: dict[tuple[str, str], int] = {}
    peak_hours: dict[tuple[str, str], dict] = {}
    if use_daily:
        daily_sql, daily_args = daily_where(query, table="event_daily")
        for row in connection.execute(
            f"""
            SELECT server_id, feature, denial_class AS class, COALESCE(SUM(events), 0) AS events
            FROM event_daily
            WHERE {daily_sql} AND kind = 'denied' AND {pair_sql}
            GROUP BY 1, 2, 3
            """,
            [*daily_args, *pair_args],
        ):
            classes[(row["server_id"], row["feature"])].append({
                "class": row["class"],
                "label": class_ru(row["class"]),
                "events": int(row["events"] or 0),
            })
        user_sql, user_args = daily_where(
            Query(start=query.start, end=query.end, servers=query.servers, feature=query.feature),
            table="user_daily",
        )
        for row in connection.execute(
            f"""
            SELECT server_id, feature,
                   COUNT(*) FILTER (WHERE denials > 0) AS denied_users,
                   COUNT(*) FILTER (WHERE denials > 1) AS repeat_users
            FROM (
                SELECT server_id, feature, username_fold, SUM(denials) AS denials
                FROM user_daily
                WHERE {user_sql} AND {pair_sql} AND username_fold <> ''
                GROUP BY 1, 2, 3
            ) counted
            GROUP BY 1, 2
            """,
            [*user_args, *pair_args],
        ):
            users[(row["server_id"], row["feature"])] = {
                "denied_users": int(row["denied_users"] or 0),
                "repeat_users": int(row["repeat_users"] or 0),
            }
        for row in connection.execute(
            f"""
            SELECT server_id, feature, COUNT(DISTINCT day) AS days
            FROM event_daily
            WHERE {daily_sql} AND kind = 'denied' AND events > 0 AND {pair_sql}
            GROUP BY 1, 2
            """,
            [*daily_args, *pair_args],
        ):
            days[(row["server_id"], row["feature"])] = int(row["days"] or 0)
        hourly_sql, hourly_args = daily_where(query, table="event_hourly")
        hour_rows = connection.execute(
            f"""
            SELECT server_id, feature, hour, COALESCE(SUM(events), 0) AS events
            FROM event_hourly
            WHERE {hourly_sql} AND kind = 'denied' AND {pair_sql}
            GROUP BY 1, 2, 3
            """,
            [*hourly_args, *pair_args],
        )
    else:
        where, args = _event_where(query)
        class_sql = denial_class_sql()
        for row in connection.execute(
            f"""
            SELECT server_id, COALESCE(feature, '') AS feature, {class_sql} AS class, COUNT(*) AS events
            FROM events
            WHERE {where} AND kind = 'denied' AND {pair_sql}
            GROUP BY 1, 2, 3
            """,
            [*args, *pair_args],
        ):
            classes[(row["server_id"], row["feature"])].append({
                "class": row["class"],
                "label": class_ru(row["class"]),
                "events": int(row["events"] or 0),
            })
        for row in connection.execute(
            f"""
            SELECT server_id, COALESCE(feature, '') AS feature,
                   COUNT(DISTINCT NULLIF(username_fold, '')) AS denied_users,
                   COUNT(DISTINCT NULLIF(username_fold, '')) FILTER (WHERE hits > 1) AS repeat_users,
                   COUNT(DISTINCT LEFT(ts_msk, 10)) AS days
            FROM (
                SELECT server_id, feature, username_fold, ts_msk, COUNT(*) OVER (
                    PARTITION BY server_id, COALESCE(feature, ''), username_fold
                ) AS hits
                FROM events
                WHERE {where} AND kind = 'denied' AND {pair_sql}
            ) counted
            GROUP BY 1, 2
            """,
            [*args, *pair_args],
        ):
            key = (row["server_id"], row["feature"])
            users[key] = {
                "denied_users": int(row["denied_users"] or 0),
                "repeat_users": int(row["repeat_users"] or 0),
            }
            days[key] = int(row["days"] or 0)
        hour_rows = connection.execute(
            f"""
            SELECT server_id, COALESCE(feature, '') AS feature,
                   EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp)::int AS hour,
                   COUNT(*) AS events
            FROM events
            WHERE {where} AND kind = 'denied' AND ts_msk IS NOT NULL AND {pair_sql}
            GROUP BY 1, 2, 3
            """,
            [*args, *pair_args],
        )
    for row in hour_rows:
        key = (row["server_id"], row["feature"])
        current = peak_hours.get(key)
        events = int(row["events"] or 0)
        if current is None or events > current["events"]:
            peak_hours[key] = {"hour": int(row["hour"]), "events": events}
    occupancy = _denial_occupancy(connection, query, pairs, period)
    period_days = max(1, int(period.get("days") or 1))
    enriched = []
    for row in matrix:
        item = dict(row)
        key = (item["server_id"], item["feature"] or "")
        attempts = int(item.get("attempts") or 0)
        denials = int(item.get("denials") or 0)
        class_rows = sorted(classes.get(key) or [], key=lambda entry: (-entry["events"], entry["class"]))
        for entry in class_rows:
            entry["share"] = entry["events"] / denials if denials else 0
        user_info = users.get(key) or {}
        seen = occupancy.get(key) or {}
        denial_days = days.get(key) or 0
        hour = peak_hours.get(key)
        item.update({
            "denial_rate": (denials / attempts) if attempts else 0,
            "classes": class_rows,
            "denied_users": user_info.get("denied_users", item.get("denied_users") or 0),
            "repeat_users": user_info.get("repeat_users") or 0,
            "occupancy_at_denial_median": seen.get("median"),
            "occupancy_at_denial_max": seen.get("max"),
            "denials_at_peak": seen.get("at_peak") or 0,
            "denials_with_occupancy": seen.get("denials") or 0,
            "observed_peak": seen.get("peak") or 0,
            "peak_intervals": seen.get("intervals") or [],
            "peak_interval_count": seen.get("interval_count") or 0,
            "peak_hour": None if hour is None else hour["hour"],
            "peak_hour_denials": 0 if hour is None else hour["events"],
            "recurrence_days": denial_days,
            "recurrence_share": denial_days / period_days,
            "recurrence_note": (
                f"Отказы были в {denial_days} из {period_days} дней периода; "
                f"повторно отказывали {user_info.get('repeat_users') or 0} пользователям."
            ),
        })
        enriched.append(item)
    return enriched


def _denial_occupancy(connection, query: Query, pairs: list[tuple[str, str]], period: dict) -> dict[tuple[str, str], dict]:
    pool_query = Query(start=query.start, end=query.end, servers=query.servers, feature=query.feature)
    session_where, session_args = _session_where(pool_query)
    denial_where, denial_args = _event_where(query)
    result = {}
    for server_id, feature in pairs:
        sessions = list(connection.execute(
            f"""
            SELECT start_msk,
                   COALESCE(NULLIF(effective_end_msk, ''), NULLIF(end_msk, ''), start_msk) AS end_msk,
                   COALESCE(count, 1) AS count
            FROM sessions
            WHERE {session_where} AND server_id = %s AND feature = %s
              AND start_msk IS NOT NULL AND start_msk <> ''
            ORDER BY start_msk
            """,
            [*session_args, server_id, feature],
        ))
        denials = [
            row["ts_msk"]
            for row in connection.execute(
                f"""
                SELECT ts_msk FROM events
                WHERE {denial_where} AND kind = 'denied'
                  AND server_id = %s AND COALESCE(feature, '') = %s
                  AND ts_msk IS NOT NULL AND ts_msk <> ''
                ORDER BY ts_msk
                """,
                [*denial_args, server_id, feature],
            )
        ]
        result[(server_id, feature)] = _occupancy_at_denials(sessions, denials, period)
    return result


def _occupancy_at_denials(sessions, denials: list[str], period: dict) -> dict:
    active: list[tuple[str, int]] = []
    running = 0
    peak = 0
    changes: list[tuple[str, int]] = []
    index = 0
    observed = []

    def release_until(limit: str, inclusive: bool) -> None:
        nonlocal running
        while active and (active[0][0] < limit or (inclusive and active[0][0] == limit)):
            finish, count = heapq.heappop(active)
            running -= count
            changes.append((finish, max(0, running)))

    def start_until(limit: str, inclusive: bool) -> None:
        nonlocal running, peak, index
        while index < len(sessions):
            start = sessions[index]["start_msk"]
            if start > limit or (start == limit and not inclusive):
                break
            release_until(start, False)
            count = int(sessions[index]["count"] or 1)
            running += count
            finish = sessions[index]["end_msk"] or start
            heapq.heappush(active, (finish, count))
            if running > peak:
                peak = running
            changes.append((start, running))
            index += 1

    for stamp in denials:
        start_until(stamp, True)
        release_until(stamp, True)
        observed.append(max(0, running))
    start_until("9999", True)
    release_until("9999", True)
    at_peak = sum(1 for value in observed if peak and value >= peak)
    intervals = _peak_intervals(changes, peak, period.get("from"), period.get("to"))
    return {
        "peak": peak,
        "median": None if not observed else float(median(observed)),
        "max": max(observed) if observed else None,
        "at_peak": at_peak,
        "denials": len(observed),
        "intervals": intervals[:5],
        "interval_count": len(intervals),
    }


def _peak_intervals(changes: list[tuple[str, int]], peak: int, start: str | None, end: str | None) -> list[dict]:
    if peak <= 0 or not changes:
        return []
    intervals = []
    opened = None
    level = 0
    for stamp, level in changes:
        if level >= peak and opened is None:
            opened = stamp
        elif level < peak and opened is not None:
            intervals.append((opened, stamp))
            opened = None
    if opened is not None:
        intervals.append((opened, end or changes[-1][0]))
    clipped = []
    for left, right in intervals:
        if start and right <= start:
            continue
        if end and left >= end:
            continue
        if start and left < start:
            left = start
        if end and right > end:
            right = end
        if right > left:
            clipped.append({"from": left, "to": right, "occupancy": peak})
    clipped.sort(key=lambda item: item["from"])
    return clipped


def _follow_counts(connection, query: Query, follow_kind: str, *, same_user: bool) -> tuple[int, int]:
    where, args = _event_where(query)
    denials = 0
    followed = 0
    if same_user:
        order = "server_id, COALESCE(feature, ''), COALESCE(username_fold, ''), ts_msk, kind"
        key_of = lambda row: (row["server_id"], row["feature"] or "", row["username_fold"] or "")
    else:
        order = "server_id, COALESCE(feature, ''), ts_msk, kind"
        key_of = lambda row: (row["server_id"], row["feature"] or "")
    previous = None
    pending: list[datetime] = []
    for row in connection.execute(
        f"""
        SELECT server_id, feature, username_fold, kind, ts_msk
        FROM events
        WHERE {where} AND kind IN ('denied', %s) AND ts_msk IS NOT NULL AND ts_msk <> ''
        ORDER BY {order}
        """,
        [*args, follow_kind],
    ):
        key = key_of(row)
        if key != previous:
            previous = key
            pending = []
        moment = _parse_stamp(row["ts_msk"])
        if moment is None:
            continue
        if row["kind"] == "denied":
            denials += 1
            pending.append(moment)
            continue
        kept = []
        for item in pending:
            if moment > item and moment <= item + FOLLOW_WINDOW:
                followed += 1
            elif moment <= item + FOLLOW_WINDOW:
                kept.append(item)
        pending = kept
    return denials, followed


def _restart_follow_counts(connection, query: Query) -> tuple[int, int, int]:
    where, args = _event_where(query)
    restarts = list(connection.execute(
        """
        SELECT server_id, ts_msk
        FROM events
        WHERE kind IN ('started', 'shutdown')
          AND ts_msk IS NOT NULL AND ts_msk <> ''
          AND (%s::text IS NULL OR ts_msk >= %s)
          AND (%s::text IS NULL OR ts_msk <= %s)
        ORDER BY server_id, ts_msk
        """,
        (query.start, query.start, query.end, query.end),
    ))
    denial_rows = connection.execute(
        f"""
        SELECT server_id, ts_msk
        FROM events
        WHERE {where} AND kind = 'denied' AND ts_msk IS NOT NULL AND ts_msk <> ''
        ORDER BY server_id, ts_msk
        """,
        args,
    )
    by_server: dict[str, list[datetime]] = defaultdict(list)
    for row in restarts:
        moment = _parse_stamp(row["ts_msk"])
        if moment is not None:
            by_server[row["server_id"]].append(moment)
    denials = 0
    near = 0
    cursor = {}
    for row in denial_rows:
        denials += 1
        moment = _parse_stamp(row["ts_msk"])
        stamps = by_server.get(row["server_id"]) or []
        if moment is None or not stamps:
            continue
        index = cursor.get(row["server_id"], 0)
        while index < len(stamps) and stamps[index] + FOLLOW_WINDOW < moment:
            index += 1
        cursor[row["server_id"]] = index
        if index < len(stamps) and stamps[index] <= moment <= stamps[index] + FOLLOW_WINDOW:
            near += 1
        elif index > 0 and stamps[index - 1] <= moment <= stamps[index - 1] + FOLLOW_WINDOW:
            near += 1
    return len(restarts), denials, near


def _correlation(item_id: str, window: str, observations: int, base: int, hypothesis: str) -> dict:
    return {
        "id": item_id,
        "window": window,
        "observations": observations,
        "base": base,
        "share": (observations / base) if base else 0,
        "limited": False,
        "hypothesis": hypothesis,
        "causal": False,
    }


def _correlations(connection, query: Query, where: str, args: list, period: dict, matrix: list[dict], denial_total: int) -> list[dict]:
    use_daily = not query.user and not query.exact
    if use_daily:
        hourly_sql, hourly_args = daily_where(query, table="event_hourly")
        work = connection.execute(
            f"""
            SELECT COALESCE(SUM(events), 0) AS events
            FROM event_hourly
            WHERE {hourly_sql} AND kind = 'denied' AND hour >= %s AND hour < %s
            """,
            [*hourly_args, WORK_START, WORK_END],
        ).fetchone()
        work_denials = int(work["events"] or 0)
        daily_sql, daily_args = daily_where(query, table="event_daily")
        unavailable = connection.execute(
            f"""
            SELECT COALESCE(SUM(events), 0) AS events
            FROM event_daily
            WHERE {daily_sql} AND kind = 'denied' AND denial_class = 'unavailable'
            """,
            daily_args,
        ).fetchone()
        unavailable_denials = int(unavailable["events"] or 0)
    else:
        work_denials = int(connection.execute(
            f"""
            SELECT COUNT(*) FROM events
            WHERE {where} AND kind = 'denied' AND ts_msk IS NOT NULL
              AND EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) >= %s
              AND EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) < %s
            """,
            [*args, WORK_START, WORK_END],
        ).fetchone()[0] or 0)
        class_sql = denial_class_sql()
        unavailable_denials = int(connection.execute(
            f"""
            SELECT COUNT(*) FROM events
            WHERE {where} AND kind = 'denied' AND ({class_sql}) = 'unavailable'
            """,
            args,
        ).fetchone()[0] or 0)
    out_base, out_followed = _follow_counts(connection, query, "out", same_user=True)
    in_base, in_followed = _follow_counts(connection, query, "in", same_user=False)
    restart_events, restart_base, restart_near = _restart_follow_counts(connection, query)
    peak_denials = sum(int(row.get("denials_at_peak") or 0) for row in matrix)
    peak_base = sum(int(row.get("denials_with_occupancy") or 0) for row in matrix)
    hours = f"{WORK_START:02d}:00–{WORK_END:02d}:00 МСК"
    return [
        _correlation(
            "denial_then_out",
            FOLLOW_WINDOW_LABEL,
            out_followed,
            out_base or denial_total,
            "Часть отказов могла быть кратковременной: после отказа тому же пользователю выдавали лицензию.",
        ),
        _correlation(
            "denial_then_in",
            FOLLOW_WINDOW_LABEL,
            in_followed,
            in_base or denial_total,
            "После отказа на том же сервере и фиче могла вернуться лицензия. Это совпадение по времени, не доказанная причина отказа.",
        ),
        _correlation(
            "denial_at_peak",
            "момент отказа, пары матрицы",
            peak_denials,
            peak_base,
            "Отказ совпал с наблюдаемым пиком занятости этой пары сервер × фича. Пик не равен размеру пула.",
        ),
        _correlation(
            "denial_work_hours",
            hours,
            work_denials,
            denial_total,
            "Отказы внутри рабочих часов могут совпадать с обычным спросом, а не с отдельной аварией.",
        ),
        _correlation(
            "unavailable",
            "весь период",
            unavailable_denials,
            denial_total,
            "Отказы класса недоступности сервера или службы. Связь с конкретной аварией остаётся гипотезой.",
        ),
        _correlation(
            "restart_then_denial",
            FOLLOW_WINDOW_LABEL,
            restart_near,
            restart_base or denial_total,
            f"После запуска или остановки сервера ({restart_events} событий) отказ мог последовать из-за перезапуска. Причина не доказана.",
        ),
    ]


def _cohort_where(query: Query) -> tuple[str, list]:
    clauses = ["start_msk IS NOT NULL", "start_msk <> ''"]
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
        clauses.append("start_msk >= %s")
        args.append(query.start)
    if query.end:
        clauses.append("start_msk <= %s")
        args.append(query.end)
    return " AND ".join(clauses), args


def _quality_of(outs: int, inns: int) -> str:
    ratio = inns / outs if outs else None
    if outs and (ratio or 0) < 0.05:
        return "poor"
    if outs and (ratio or 0) < 0.5:
        return "partial"
    return "ok"


def _hold_rank(connection, session_where: str, session_args: list, column: str, threshold: int) -> list[dict]:
    label = "MIN(username)" if column == "username_fold" else column
    rows = connection.execute(
        f"""
        SELECT {column} AS id, {label} AS name,
               COUNT(*) FILTER (WHERE COALESCE(duration_sec, 0) >= %s) AS long_holds,
               COUNT(*) FILTER (WHERE status <> 'closed') AS unclosed,
               COUNT(*) AS sessions
        FROM sessions
        WHERE {session_where} AND {column} IS NOT NULL AND {column} <> ''
        GROUP BY {column}
        HAVING COUNT(*) FILTER (WHERE COALESCE(duration_sec, 0) >= %s) > 0
            OR COUNT(*) FILTER (WHERE status <> 'closed') > 0
        ORDER BY long_holds DESC, unclosed DESC, {column}
        LIMIT 15
        """,
        [threshold, *session_args, threshold],
    )
    return [
        {
            "id": row["id"],
            "name": row["name"] or row["id"],
            "long_holds": int(row["long_holds"] or 0),
            "unclosed": int(row["unclosed"] or 0),
            "sessions": int(row["sessions"] or 0),
        }
        for row in rows
    ]


def _lifecycle_report(database, query: Query, period: dict, settings: dict) -> dict:
    from analyzer.analytics import _session_metrics

    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    cohort_where, cohort_args = _cohort_where(query)
    hold_seconds = int(float(settings["long_hold_hours"]) * 3600)
    connection = connect(database, readonly=True)
    try:
        connection.execute("SET statement_timeout = '180s'")
        events = connection.execute(
            f"""
            SELECT COUNT(*) FILTER (WHERE kind = 'out') AS checkouts,
                   COUNT(*) FILTER (WHERE kind = 'in') AS checkins,
                   COALESCE(SUM(count) FILTER (WHERE kind = 'out'), 0) AS issued,
                   COALESCE(SUM(count) FILTER (WHERE kind = 'in'), 0) AS returned
            FROM events WHERE {where}
            """,
            args,
        ).fetchone()
        measured = _session_metrics(connection, session_where, session_args, query)
        source_rows = {
            row["server_id"]: dict(row)
            for row in connection.execute("SELECT server_id, source_file, first_msk, last_msk FROM servers")
        }
        daily_where_sql, daily_args = daily_where(query, table="event_daily")
        quality_by_server = {}
        servers = []
        interrupted_by_server = {
            row["server_id"]: int(row["interrupted"] or 0)
            for row in connection.execute(
                f"""
                SELECT server_id, COUNT(*) FILTER (WHERE status = 'interrupted') AS interrupted
                FROM sessions WHERE {session_where}
                GROUP BY server_id
                """,
                session_args,
            )
        }
        for row in connection.execute(
            f"""
            SELECT server_id,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS outs,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS inns,
                   MIN(day)::text AS first_msk,
                   MAX(day)::text AS last_msk,
                   COUNT(DISTINCT day) AS days
            FROM event_daily
            WHERE {daily_where_sql} AND kind IN ('out', 'in')
            GROUP BY server_id ORDER BY server_id
            """,
            daily_args,
        ):
            outs = int(row["outs"] or 0)
            inns = int(row["inns"] or 0)
            ratio = inns / outs if outs else None
            quality = _quality_of(outs, inns)
            source = source_rows.get(row["server_id"]) or {}
            source_file = source.get("source_file") or ""
            note = ""
            if source_file == "csoft_flex.log" or (outs >= 1000 and inns <= 100 and (ratio or 0) < 0.05):
                note = (
                    f"{source_file or row['server_id']}: {outs} OUT и {inns} IN. "
                    "Журнал жизненного цикла неполный, выводы о фактической длительности удержания ограничены."
                )
            item = {
                "server_id": row["server_id"],
                "source_file": source_file,
                "outs": outs,
                "inns": inns,
                "in_out_ratio": ratio,
                "interrupted": interrupted_by_server.get(row["server_id"], 0),
                "first_msk": row["first_msk"],
                "last_msk": row["last_msk"],
                "coverage_days": int(row["days"] or 0),
                "quality": quality,
                "hold_conclusions_allowed": quality == "ok",
                "note": note,
            }
            servers.append(item)
            quality_by_server[row["server_id"]] = quality
        poor_servers = [server_id for server_id, quality in quality_by_server.items() if quality != "ok"]
        sessions = connection.execute(
            f"""
            SELECT COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE status = 'closed') AS closed,
                   COUNT(*) FILTER (WHERE status = 'open') AS opened,
                   COUNT(*) FILTER (WHERE status = 'interrupted') AS interrupted,
                   COUNT(*) FILTER (WHERE status = 'closed' AND end_msk > %s) AS returned_after_period,
                   PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY duration_sec) FILTER (WHERE status = 'closed') AS median_seconds,
                   PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY duration_sec) FILTER (WHERE status = 'closed') AS p90_seconds,
                   PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_sec) FILTER (WHERE status = 'closed') AS p95_seconds,
                   COUNT(*) FILTER (WHERE COALESCE(duration_sec, 0) >= %s) AS long_holds
            FROM sessions WHERE {session_where}
            """,
            [query.end or "9999", hold_seconds, *session_args],
        ).fetchone()
        unconfirmed = 0
        if poor_servers:
            marks = ",".join(["%s"] * len(poor_servers))
            unconfirmed = int(connection.execute(
                f"""
                SELECT COUNT(*) FROM sessions
                WHERE {session_where} AND status = 'open' AND server_id IN ({marks})
                """,
                [*session_args, *poor_servers],
            ).fetchone()[0] or 0)
        opened = int(sessions["opened"] or 0)
        confirmed_open = max(0, opened - unconfirmed)
        cohort = connection.execute(
            f"""
            SELECT COUNT(*) AS started,
                   COUNT(*) FILTER (WHERE status = 'closed') AS returned,
                   COUNT(*) FILTER (WHERE status = 'closed' AND end_msk > %s) AS returned_after_period,
                   COUNT(*) FILTER (WHERE status <> 'closed') AS incomplete
            FROM sessions WHERE {cohort_where}
            """,
            [query.end or "9999", *cohort_args],
        ).fetchone()
        started_before = 0
        if query.start:
            started_before = int(connection.execute(
                f"""
                SELECT COUNT(*) FROM sessions
                WHERE {session_where} AND start_msk IS NOT NULL AND start_msk <> '' AND start_msk < %s
                """,
                [*session_args, query.start],
            ).fetchone()[0] or 0)
        partial_returns = int(connection.execute(
            f"""
            SELECT COUNT(*) FROM (
                SELECT server_id, COALESCE(feature, ''), COALESCE(username_fold, ''),
                       COALESCE(client_host_fold, ''), start_msk
                FROM sessions WHERE {cohort_where}
                GROUP BY 1, 2, 3, 4, 5
                HAVING COUNT(*) > 1
            ) split
            """,
            cohort_args,
        ).fetchone()[0] or 0)
        restart_clauses = ["kind IN ('started', 'shutdown')"]
        restart_args: list = []
        if query.start:
            restart_clauses.append("ts_msk >= %s")
            restart_args.append(query.start)
        if query.end:
            restart_clauses.append("ts_msk <= %s")
            restart_args.append(query.end)
        if query.servers is not None:
            if not query.servers:
                restart_clauses.append("0")
            else:
                marks = ",".join(["%s"] * len(query.servers))
                restart_clauses.append(f"server_id IN ({marks})")
                restart_args.extend(sorted(query.servers))
        restarts = int(connection.execute(
            f"SELECT COUNT(*) FROM events WHERE {' AND '.join(restart_clauses)}",
            restart_args,
        ).fetchone()[0] or 0)
        holders = [
            dict(row)
            for row in connection.execute(
                f"""
                SELECT server_id, feature, username, status, duration_sec, count, start_msk, end_msk,
                       effective_end_msk
                FROM sessions
                WHERE {session_where}
                  AND (status <> 'closed' OR COALESCE(duration_sec, 0) >= %s)
                ORDER BY COALESCE(duration_sec, 0) DESC, start_msk DESC
                LIMIT 30
                """,
                [*session_args, hold_seconds],
            )
        ]
        for item in holders:
            quality = quality_by_server.get(item["server_id"], "partial")
            item["incomplete_observation"] = item["status"] != "closed" and quality != "ok"
            item["long_hold"] = (item.get("duration_sec") or 0) >= hold_seconds
            item["end_rule"] = (
                "end_msk подтверждённого IN"
                if item["status"] == "closed"
                else "effective_end_msk: перезапуск или конец наблюдения"
            )
        offhours = connection.execute(
            f"""
            SELECT COUNT(*) FILTER (WHERE EXTRACT(ISODOW FROM LEFT(ts_msk, 19)::timestamp) >= 6) AS weekend,
                   COUNT(*) FILTER (WHERE EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) >= %s
                                      AND EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) < %s) AS evening,
                   COUNT(*) FILTER (WHERE EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) >= %s
                                      OR EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) < %s) AS night,
                   COUNT(*) FILTER (WHERE EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) < %s
                                      OR EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) >= %s) AS outside_work
            FROM events WHERE {where} AND kind = 'out' AND ts_msk IS NOT NULL
            """,
            [
                settings["work_end"], settings["night_start"],
                settings["night_start"], settings["work_start"],
                settings["work_start"], settings["work_end"],
                *args,
            ],
        ).fetchone()
        orphans = connection.execute(
            f"""
            SELECT COUNT(*) FROM events e
            WHERE {where} AND kind = 'in'
              AND NOT EXISTS (
                  SELECT 1 FROM sessions s
                  WHERE s.server_id = e.server_id
                    AND s.feature IS NOT DISTINCT FROM e.feature
                    AND s.username_fold = e.username_fold
                    AND s.end_msk = e.ts_msk
                    AND s.status = 'closed'
              )
            """,
            args,
        ).fetchone()[0]
        pair_rows = []
        invariants_ok = True
        for row in connection.execute(
            f"""
            SELECT server_id, COALESCE(feature, '') AS feature,
                   COUNT(*) AS sessions,
                   COUNT(*) FILTER (WHERE status = 'closed') AS closed,
                   COUNT(*) FILTER (WHERE status = 'open') AS opened,
                   COUNT(*) FILTER (WHERE status = 'interrupted') AS interrupted,
                   COALESCE(SUM(
                     CASE WHEN NULLIF(start_msk, '') IS NOT NULL AND NULLIF(effective_end_msk, '') IS NOT NULL THEN
                       GREATEST(0, EXTRACT(EPOCH FROM
                         LEAST(NULLIF(effective_end_msk, '')::timestamptz, COALESCE(%s::timestamptz, NULLIF(effective_end_msk, '')::timestamptz))
                         - GREATEST(NULLIF(start_msk, '')::timestamptz, COALESCE(%s::timestamptz, NULLIF(start_msk, '')::timestamptz))
                       )) * count
                     ELSE 0 END
                   ), 0) / 3600.0 AS license_hours
            FROM sessions WHERE {session_where}
            GROUP BY 1, 2
            ORDER BY 1, 2
            """,
            [query.end, query.start, *session_args],
        ):
            total = int(row["sessions"] or 0)
            parts = int(row["closed"] or 0) + int(row["opened"] or 0) + int(row["interrupted"] or 0)
            hours = float(row["license_hours"] or 0)
            ok = parts == total and hours >= 0
            invariants_ok = invariants_ok and ok
            pair_rows.append({
                "server_id": row["server_id"],
                "feature": row["feature"],
                "sessions": total,
                "closed": int(row["closed"] or 0),
                "open": int(row["opened"] or 0),
                "interrupted": int(row["interrupted"] or 0),
                "license_hours": round(hours, 2),
                "status_sum_matches": parts == total,
                "ok": ok,
            })
        peak = stream_concurrency(database, Query(
            start=query.start, end=query.end, servers=query.servers, feature=query.feature,
        ))
        checkouts = int(events["checkouts"] or 0)
        checkins = int(events["checkins"] or 0)
        closed = int(sessions["closed"] or 0)
        cohort_started = int(cohort["started"] or 0)
        cohort_returned = int(cohort["returned"] or 0)
        long_holds = int(sessions["long_holds"] or 0)
        closed_for_share = int(measured.get("closed") or 0)
        return {
            "period": period,
            "events": {
                "checkouts": checkouts,
                "checkins": checkins,
                "issued": int(events["issued"] or 0),
                "returned": int(events["returned"] or 0),
            },
            "sessions": {
                "total": int(sessions["total"] or 0),
                "closed": closed,
                "open": confirmed_open,
                "unconfirmed": unconfirmed,
                "interrupted": int(sessions["interrupted"] or 0),
                "returned_after_period": int(sessions["returned_after_period"] or 0),
                "median_seconds": measured.get("median_seconds", sessions["median_seconds"]),
                "p90_seconds": measured.get("p90_seconds", sessions["p90_seconds"]),
                "p95_seconds": measured.get("p95_seconds", sessions["p95_seconds"]),
                "long_holds": long_holds,
                "long_hold_share": (long_holds / int(sessions["total"])) if sessions["total"] else None,
                "license_hours": measured.get("license_hours"),
                "duration": measured.get("duration") or [],
                "peak_concurrent": peak.get("peak") or 0,
                "peak_at": peak.get("peak_at"),
            },
            "cohort": {
                "started": cohort_started,
                "returned": cohort_returned,
                "returned_after_period": int(cohort["returned_after_period"] or 0),
                "incomplete": int(cohort["incomplete"] or 0),
                "return_rate": (cohort_returned / cohort_started) if cohort_started else None,
            },
            "return_rate_events": (checkins / checkouts) if checkouts else None,
            "return_rate_sessions": (cohort_returned / cohort_started) if cohort_started else None,
            "cohort_note": (
                "OUT и IN считаются как события периода и отделены от связывания сеансов. "
                "Показатель возврата строится по когорте выдач, начатых в периоде, включая IN после границы периода. "
                "Незавершённое наблюдение учитывается отдельно."
            ),
            "started_before_period": started_before,
            "partial_returns": partial_returns,
            "restarts": restarts,
            "servers": servers,
            "holders": holders,
            "hold_rankings": {
                "servers": _hold_rank(connection, session_where, session_args, "server_id", hold_seconds),
                "features": _hold_rank(connection, session_where, session_args, "feature", hold_seconds),
                "users": _hold_rank(connection, session_where, session_args, "username_fold", hold_seconds),
            },
            "offhours": {
                "weekend_checkouts": int(offhours["weekend"] or 0),
                "evening_checkouts": int(offhours["evening"] or 0),
                "night_checkouts": int(offhours["night"] or 0),
                "outside_work_checkouts": int(offhours["outside_work"] or 0),
                "work_start": settings["work_start"],
                "work_end": settings["work_end"],
                "night_start": settings["night_start"],
            },
            "orphan_checkins": int(orphans or 0),
            "orphan_checkins_estimate": int(orphans or 0),
            "settings": settings,
            "end_note": (
                "Закрытый сеанс заканчивается временем IN. Открытый и прерванный сеанс используют effective_end_msk. "
                "Лицензие-часы обрезаются границами периода. Наблюдаемый пик — нижняя граница занятости, не размер пула."
            ),
            "invariants": {
                "ok": invariants_ok,
                "pairs": len(pair_rows),
                "failed": sum(1 for row in pair_rows if not row["ok"]),
                "peak_concurrent": peak.get("peak") or 0,
                "license_hours": measured.get("license_hours"),
                "note": "Для каждой пары сервер × фича сумма закрытых, открытых и прерванных сеансов равна числу сеансов, лицензие-часы неотрицательны.",
            },
            "invariant_pairs": pair_rows[:40],
            "quality_note": (
                "Автоматические выводы о фактической длительности удержания разрешены только при качестве журнала ok. "
                "Для источников с редкими IN открытые сеансы помечаются как неподтверждённые."
            ),
        }
    finally:
        connection.close()


def _load_capacity_config() -> dict:
    path = Path(os.environ.get("ANALYZER_CAPACITY_FILE", "log_data/capacity.json"))
    if not path.is_file():
        alt = Path(__file__).resolve().parents[1] / "log_data" / "capacity.json"
        path = alt if alt.is_file() else path
    if not path.is_file():
        return {"source": None, "dated": None, "pools": {}, "transfer_rights": False, "rules": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"source": str(path), "dated": None, "pools": {}, "transfer_rights": False, "rules": [], "error": "Файл ёмкости не разобран."}
    pools = {}
    for key, value in (data.get("pools") or {}).items():
        pools[key] = _normalize_pool_rule(value)
    return {
        "source": data.get("source") or str(path),
        "dated": data.get("dated"),
        "pools": pools,
        "transfer_rights": bool(data.get("transfer_rights")),
        "rules": data.get("rules") or [],
    }


def _normalize_pool_rule(value) -> dict:
    if isinstance(value, dict):
        capacity = value.get("capacity")
        return {
            "capacity": None if capacity is None else int(capacity),
            "transferable": bool(value.get("transferable")),
            "compatible_with": list(value.get("compatible_with") or []),
        }
    if value is None or value == "":
        return {"capacity": None, "transferable": False, "compatible_with": []}
    return {"capacity": int(value), "transferable": False, "compatible_with": []}


def _pool_rule(config: dict, server_id: str, feature: str) -> dict:
    pools = config.get("pools") or {}
    return pools.get(f"{server_id}|{feature}") or pools.get(feature) or {
        "capacity": None, "transferable": False, "compatible_with": [],
    }


def _period_seconds(period: dict) -> float:
    start = period.get("from")
    end = period.get("to")
    if not start or not end:
        return 0
    try:
        return max(0.0, (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds())
    except ValueError:
        return 0


def _pair_clause(pairs: list[tuple[str, str]]) -> tuple[str, list]:
    if not pairs:
        return "0", []
    marks = ",".join(["(%s, %s)"] * len(pairs))
    args: list = []
    for server_id, feature in pairs:
        args.extend([server_id, feature])
    return f"(server_id, feature) IN ({marks})", args


def _pool_session_stats(connection, pool_query: Query, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    session_where, session_args = _session_where(pool_query)
    pair_sql, pair_args = _pair_clause(pairs)
    hold_seconds = int(LONG_HOLD_HOURS * 3600)
    stats = {}
    for row in connection.execute(
        f"""
        SELECT server_id, feature,
               COUNT(*) AS sessions,
               COUNT(*) FILTER (WHERE status = 'closed') AS closed,
               COUNT(*) FILTER (WHERE status = 'interrupted') AS interrupted,
               COUNT(*) FILTER (WHERE COALESCE(duration_sec, 0) >= %s) AS long_holds,
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY duration_sec)
                   FILTER (WHERE status = 'closed') AS median_seconds,
               PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY duration_sec)
                   FILTER (WHERE status = 'closed') AS p90_seconds,
               COALESCE(SUM(
                   GREATEST(0, COALESCE(duration_sec, 0) - %s) * COALESCE(count, 1)
               ) FILTER (WHERE COALESCE(duration_sec, 0) >= %s), 0) / 3600.0 AS long_hold_extra_hours
        FROM sessions
        WHERE {session_where} AND {pair_sql}
        GROUP BY 1, 2
        """,
        [hold_seconds, hold_seconds, hold_seconds, *session_args, *pair_args],
    ):
        stats[(row["server_id"], row["feature"])] = dict(row)
    daily_sql, daily_args = daily_where(pool_query, table="session_daily")
    for row in connection.execute(
        f"""
        SELECT server_id, feature, COALESCE(SUM(license_seconds), 0) AS license_seconds
        FROM session_daily
        WHERE {daily_sql} AND {pair_sql}
        GROUP BY 1, 2
        """,
        [*daily_args, *pair_args],
    ):
        item = stats.setdefault((row["server_id"], row["feature"]), {})
        item["license_seconds"] = float(row["license_seconds"] or 0)
    return stats


def _stamp_seconds(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def _pool_occupancy(connection, pool_query: Query, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    """Пик и время на каждом уровне занятости за один проход по сеансам пула."""
    import heapq

    session_where, session_args = _session_where(pool_query)
    start = pool_query.start
    end = pool_query.end
    result = {}
    for server_id, feature in pairs:
        running = 0
        peak = 0
        previous = start
        active: list[tuple[str, int]] = []
        spent: dict[int, float] = defaultdict(float)

        def add(lo: str | None, hi: str | None, level: int) -> None:
            nonlocal peak
            if not lo or not hi or hi <= lo:
                return
            left, right = lo, hi
            if start and left < start:
                left = start
            if end and right > end:
                right = end
            if right <= left:
                return
            seconds = _stamp_seconds(right)
            origin = _stamp_seconds(left)
            if seconds is None or origin is None or seconds <= origin:
                return
            spent[max(0, level)] += seconds - origin
            if level > peak:
                peak = level

        for row in connection.execute(
            f"""
            SELECT start_msk, COALESCE(NULLIF(effective_end_msk, ''), NULLIF(end_msk, ''), start_msk) AS end_msk,
                   COALESCE(count, 1) AS count
            FROM sessions
            WHERE {session_where} AND server_id = %s AND feature = %s
              AND start_msk IS NOT NULL AND start_msk <> ''
            ORDER BY start_msk
            """,
            [*session_args, server_id, feature],
        ):
            stamp = row["start_msk"]
            while active and active[0][0] <= stamp:
                finish = active[0][0]
                add(previous, finish, running)
                running -= heapq.heappop(active)[1]
                previous = finish
            add(previous, stamp, running)
            count = int(row["count"] or 1)
            running += count
            finish = row["end_msk"] or stamp
            heapq.heappush(active, (finish, count))
            previous = stamp
        while active:
            finish = active[0][0]
            add(previous, finish, running)
            running -= heapq.heappop(active)[1]
            previous = finish
        if end:
            add(previous, end, running)
        result[(server_id, feature)] = {"peak": peak, "seconds_by_level": dict(spent)}
    return result


def _occupancy_view(seconds_by_level: dict[int, float], peak: int, capacity: int | None) -> dict:
    total = sum(seconds_by_level.values())
    reference = capacity if capacity else peak
    basis = "capacity" if capacity else "peak"
    bands = []
    for low, high, label in OCCUPANCY_BANDS:
        if reference <= 0:
            matched = 0.0
        elif label == "0":
            matched = float(seconds_by_level.get(0, 0))
        else:
            floor = reference * low
            ceiling = reference * high
            matched = sum(
                seconds for level, seconds in seconds_by_level.items()
                if level > 0 and floor < level <= ceiling
            )
        bands.append({
            "label": label,
            "seconds": round(matched, 1),
            "share": (matched / total) if total else 0,
        })
    threshold = reference * HIGH_OCCUPANCY_RATIO if reference else None
    high_seconds = 0.0
    if threshold:
        high_seconds = sum(seconds for level, seconds in seconds_by_level.items() if level >= threshold)
    return {
        "observed_peak": peak,
        "occupancy_reference": reference or None,
        "occupancy_basis": basis if reference else None,
        "occupancy_profile": bands,
        "high_occupancy_seconds": round(high_seconds, 1),
        "high_occupancy_share": (high_seconds / total) if total else 0,
        "high_occupancy_ratio": HIGH_OCCUPANCY_RATIO,
        "observed_seconds": round(total, 1),
    }


def _capacity_denial_timing(connection, pool_query: Query, pairs: list[tuple[str, str]], period: dict) -> dict[tuple[str, str], dict]:
    if not pairs:
        return {}
    hourly_sql, hourly_args = daily_where(pool_query, table="event_hourly")
    pair_sql, pair_args = _pair_clause(pairs)
    stats: dict[tuple[str, str], dict] = {}
    for row in connection.execute(
        f"""
        SELECT server_id, feature,
               MIN(day)::text AS first_day,
               MAX(day)::text AS last_day,
               COALESCE(SUM(events), 0) AS events,
               COUNT(DISTINCT day) AS active_days
        FROM event_hourly
        WHERE {hourly_sql} AND kind = 'denied' AND denial_class = 'capacity' AND {pair_sql}
        GROUP BY 1, 2
        """,
        [*hourly_args, *pair_args],
    ):
        stats[(row["server_id"], row["feature"])] = {
            "events": int(row["events"] or 0),
            "first_day": row["first_day"],
            "last_day": row["last_day"],
            "active_days": int(row["active_days"] or 0),
            "hours": [0] * 24,
        }
    for row in connection.execute(
        f"""
        SELECT server_id, feature, hour, COALESCE(SUM(events), 0) AS events
        FROM event_hourly
        WHERE {hourly_sql} AND kind = 'denied' AND denial_class = 'capacity' AND {pair_sql}
        GROUP BY 1, 2, 3
        """,
        [*hourly_args, *pair_args],
    ):
        item = stats.get((row["server_id"], row["feature"]))
        if item and 0 <= int(row["hour"]) <= 23:
            item["hours"][int(row["hour"])] = int(row["events"] or 0)
    days = max(1, int(period.get("days") or 1))
    for item in stats.values():
        item["per_day"] = item["events"] / days
        peak_hour = max(range(24), key=lambda hour: item["hours"][hour]) if item["events"] else None
        item["peak_hour"] = peak_hour
    return stats


def _pool_retry_stats(connection, pool_query: Query, pairs: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    daily_sql, daily_args = daily_where(pool_query, table="user_daily")
    pair_sql, pair_args = _pair_clause(pairs)
    stats = {}
    for row in connection.execute(
        f"""
        SELECT server_id, feature,
               COALESCE(SUM(denials), 0) AS denial_events,
               COUNT(DISTINCT NULLIF(username_fold, '')) FILTER (WHERE denials > 0) AS denied_users,
               COALESCE(SUM(checkins), 0) AS checkins,
               COALESCE(SUM(checkouts), 0) AS checkouts
        FROM user_daily
        WHERE {daily_sql} AND {pair_sql}
        GROUP BY 1, 2
        """,
        [*daily_args, *pair_args],
    ):
        events = int(row["denial_events"] or 0)
        users = int(row["denied_users"] or 0)
        stats[(row["server_id"], row["feature"])] = {
            "denied_users": users,
            "retry_events": max(0, events - users),
            "checkins": int(row["checkins"] or 0),
            "checkouts": int(row["checkouts"] or 0),
        }
    return stats


def _assess_pool(item: dict) -> None:
    confirmed = item.get("confirmed_capacity")
    peak = item.get("observed_peak") or 0
    quality = item.get("journal_quality") or "partial"
    high_demand = (item.get("attempts") or 0) > 0 and (
        (item.get("denial_rate") or 0) >= 0.1 or (item.get("capacity_denials") or 0) > 0
    )
    item["high_demand"] = high_demand
    item["possible_shortage"] = bool(item.get("capacity_denials"))
    item["possible_excess"] = bool(
        confirmed is not None and peak and peak <= max(1, int(confirmed * 0.5)) and not item.get("capacity_denials")
    )
    if confirmed is None:
        if item.get("capacity_denials"):
            item["assessment"] = "possible_shortage"
            item["assessment_ru"] = "Возможный дефицит: ёмкость неизвестна"
        elif item.get("reserved_denials") and not item.get("access_denials"):
            item["assessment"] = "reserved"
            item["assessment_ru"] = "Отказы из-за резервирования"
        elif item.get("access_denials") and not item.get("capacity_denials"):
            item["assessment"] = "access"
            item["assessment_ru"] = "Отказы доступа, не нехватка лицензий"
        else:
            item["assessment"] = "unknown_capacity"
            item["assessment_ru"] = "Ёмкость пула неизвестна"
        item["problem_status"] = "hypothesis"
    elif item.get("capacity_denials"):
        item["assessment"] = "confirmed_shortage"
        item["assessment_ru"] = "Подтверждённый дефицит при известной ёмкости"
        item["problem_status"] = "confirmed" if quality == "ok" else "hypothesis"
        if quality != "ok":
            item["assessment_ru"] += "; качество журнала ограничивает вывод"
    elif item.get("access_denials") and not item.get("capacity_denials"):
        item["assessment"] = "access"
        item["assessment_ru"] = "Отказы доступа, не нехватка лицензий"
        item["problem_status"] = "confirmed"
    elif item.get("reserved_denials") and not item.get("capacity_denials"):
        item["assessment"] = "reserved"
        item["assessment_ru"] = "Отказы из-за резервирования"
        item["problem_status"] = "hypothesis"
    elif item["possible_excess"]:
        item["assessment"] = "possible_excess"
        item["assessment_ru"] = "Возможный избыток: пик заметно ниже известной ёмкости"
        item["problem_status"] = "hypothesis"
    else:
        item["assessment"] = "observe"
        item["assessment_ru"] = "Наблюдаемый спрос без подтверждённого дефицита"
        item["problem_status"] = "hypothesis"
    item["hypothesis"] = item["problem_status"] != "confirmed"
    reasons = []
    if high_demand:
        reasons.append("высокий спрос")
    if item.get("capacity_denials"):
        reasons.append("отказы по ёмкости")
    if item.get("long_holds"):
        reasons.append("длительные удержания")
    if item.get("retry_events"):
        reasons.append("повторные отказы")
    if item.get("reserved_denials"):
        reasons.append("резервирование")
    if item.get("median_release_seconds"):
        reasons.append("есть наблюдаемое время освобождения")
    item["signals"] = reasons


def _sufficient_for_absolute(item: dict) -> bool:
    return bool(
        item.get("capacity_known")
        and item.get("confirmed_capacity") is not None
        and item.get("observed_peak") is not None
        and item.get("journal_quality") == "ok"
    )


def _build_scenarios(rows: list[dict], comparison: list[dict], config: dict) -> list[dict]:
    scenarios = []
    by_key = {(row["server_id"], row["feature"]): row for row in rows}
    for item in rows:
        if item.get("long_holds"):
            extra_hours = round(float(item.get("long_hold_extra_hours") or 0), 2)
            scenario = {
                "kind": "shorten_holds",
                "server_id": item["server_id"],
                "feature": item["feature"],
                "assumption": (
                    f"Длительное удержание — сеанс не короче {LONG_HOLD_HOURS:g} ч. "
                    "Эффект считается как лицензие-часы сверх этого порога."
                ),
                "calculation": {
                    "long_holds": item.get("long_holds") or 0,
                    "extra_license_hours": extra_hours,
                    "threshold_hours": LONG_HOLD_HOURS,
                },
                "licenses_absolute": None,
                "licenses_range": None,
                "confirmed": False,
                "source_quality": item.get("journal_quality"),
            }
            if item.get("journal_quality") != "ok":
                scenario["effect"] = (
                    f"Наблюдаемый запас {extra_hours} лицензие-часов сверх порога — сценарная оценка. "
                    "Качество журнала возвратов недостаточно для абсолютного числа лицензий."
                )
            else:
                scenario["effect"] = (
                    f"Сокращение длительных удержаний до {LONG_HOLD_HOURS:g} ч высвобождает "
                    f"{extra_hours} наблюдаемых лицензие-часов."
                )
                scenario["confirmed"] = False
            scenarios.append(scenario)
        if item.get("reserved_denials"):
            scenarios.append({
                "kind": "reservation",
                "server_id": item["server_id"],
                "feature": item["feature"],
                "assumption": "Отказы класса reserved связаны с правилами резервирования, а не с доказанной нехваткой мест.",
                "calculation": {"reserved_denials": item["reserved_denials"]},
                "effect": (
                    f"Пересмотр RESERVE может снять до {item['reserved_denials']} отказов резервирования. "
                    "Это не основание для закупки."
                ),
                "licenses_absolute": None,
                "licenses_range": None,
                "confirmed": False,
                "source_quality": item.get("journal_quality"),
            })
        if item.get("capacity_denials"):
            scenario = {
                "kind": "increase_pool",
                "server_id": item["server_id"],
                "feature": item["feature"],
                "assumption": "Наблюдаемый пик — нижняя граница одновременного спроса, не размер пула.",
                "calculation": {
                    "capacity_denials": item["capacity_denials"],
                    "observed_peak": item.get("observed_peak"),
                    "confirmed_capacity": item.get("confirmed_capacity"),
                },
                "licenses_absolute": None,
                "licenses_range": None,
                "confirmed": False,
                "source_quality": item.get("journal_quality"),
            }
            if _sufficient_for_absolute(item):
                required = max(int(item["confirmed_capacity"]), int(item.get("observed_peak") or 0))
                if item.get("capacity_denials"):
                    required = max(required, int(item["confirmed_capacity"]) + 1)
                scenario["licenses_absolute"] = required
                scenario["confirmed"] = item.get("problem_status") == "confirmed"
                scenario["effect"] = (
                    f"При известной ёмкости {item['confirmed_capacity']} и наблюдаемом пике "
                    f"{item.get('observed_peak')} нижняя оценка потребности — {required} лицензий."
                )
            else:
                peak = item.get("observed_peak")
                scenario["licenses_range"] = {
                    "min": peak,
                    "max": None,
                    "note": "Ёмкость неизвестна или журнал возвратов неполный: абсолютное число лицензий не подтверждено.",
                }
                scenario["effect"] = (
                    f"Можно указать только диапазон: спрос не ниже наблюдаемого пика {peak if peak is not None else '—'}. "
                    "Абсолютное требуемое количество лицензий не подтверждено."
                )
            scenarios.append(scenario)
    for group in comparison:
        servers = group.get("servers") or []
        shortage = [row for row in servers if row.get("capacity_denials")]
        spare = [
            row for row in servers
            if row.get("capacity_known") and row.get("possible_excess")
        ]
        if not shortage or not spare:
            continue
        for need in shortage:
            for free in spare:
                compatible = _compatible(need, free)
                transferable = bool(
                    config.get("transfer_rights")
                    or (need.get("transferable") and free.get("transferable"))
                )
                confirmed = bool(
                    compatible and transferable and need.get("capacity_known") and free.get("capacity_known")
                    and need.get("journal_quality") == "ok" and free.get("journal_quality") == "ok"
                )
                movable = None
                if free.get("capacity_known") and free.get("observed_peak") is not None:
                    movable = max(0, int(free["confirmed_capacity"]) - int(free["observed_peak"]))
                scenarios.append({
                    "kind": "redistribute",
                    "server_id": need["server_id"],
                    "feature": need["feature"],
                    "from_server": free["server_id"],
                    "assumption": (
                        "Перераспределение допустимо только при совместимости фичи, праве на перенос "
                        "и подтверждённой ёмкости обоих пулов."
                    ),
                    "calculation": {
                        "need_capacity_denials": need.get("capacity_denials"),
                        "spare_capacity": free.get("confirmed_capacity"),
                        "spare_peak": free.get("observed_peak"),
                        "movable": movable,
                        "compatible": compatible,
                        "transferable": transferable,
                    },
                    "licenses_absolute": movable if confirmed else None,
                    "licenses_range": None if confirmed else {
                        "min": None,
                        "max": movable,
                        "note": "Без подтверждённой ёмкости, совместимости и права на перенос число перемещаемых лицензий не утверждается.",
                    },
                    "effect": (
                        f"С {free['server_id']} на {need['server_id']} для {need['feature']}: "
                        + (
                            f"можно рассматривать перенос до {movable} лицензий."
                            if confirmed and movable is not None
                            else "это гипотеза, перенос не подтверждён."
                        )
                    ),
                    "confirmed": confirmed,
                    "source_quality": need.get("journal_quality"),
                })
                by_key[(need["server_id"], need["feature"])] = need
    if comparison and not any(item["kind"] == "redistribute" for item in scenarios):
        features = ", ".join(group["feature"] for group in comparison[:8])
        scenarios.append({
            "kind": "redistribute",
            "server_id": None,
            "feature": None,
            "assumption": (
                "Перераспределение допустимо только при совместимости фичи, праве на перенос "
                "и подтверждённой ёмкости обоих пулов."
            ),
            "calculation": {
                "same_feature_groups": len(comparison),
                "features": [group["feature"] for group in comparison[:8]],
                "transfer_rights": bool(config.get("transfer_rights")),
            },
            "licenses_absolute": None,
            "licenses_range": {
                "min": None,
                "max": None,
                "note": "Без подтверждённой ёмкости, совместимости и права на перенос число перемещаемых лицензий не утверждается.",
            },
            "effect": (
                "Одинаковые фичи встречаются на нескольких серверах"
                + (f" ({features})" if features else "")
                + ". Перераспределение остаётся гипотезой: нет подтверждённой ёмкости, совместимости или права на перенос."
            ),
            "confirmed": False,
            "source_quality": None,
        })
    return scenarios


def _compatible(left: dict, right: dict) -> bool:
    if left.get("feature") != right.get("feature"):
        return False
    allowed = set(left.get("compatible_with") or []) | set(right.get("compatible_with") or [])
    if allowed:
        return right.get("server_id") in allowed or left.get("server_id") in allowed
    return bool(left.get("capacity_known") and right.get("capacity_known"))


def _pools_report(database, query: Query, period: dict) -> dict:
    pool_query = Query(start=query.start, end=query.end, servers=query.servers, feature=query.feature)
    config = _load_capacity_config()
    from analyzer.analytics import _peak_for

    peak = _peak_for(database, pool_query, period)
    connection = connect(database, readonly=True)
    try:
        connection.execute("SET statement_timeout = '120s'")
        daily_sql, daily_args = daily_where(pool_query, table="event_daily")
        pool_rows = list(connection.execute(
            f"""
            SELECT server_id, feature,
                   COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS checkins,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied' AND denial_class = 'capacity'), 0) AS capacity_denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied' AND denial_class = 'access'), 0) AS access_denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied' AND denial_class = 'reserved'), 0) AS reserved_denials
            FROM event_daily WHERE {daily_sql} AND feature <> ''
            GROUP BY 1, 2
            ORDER BY capacity_denials DESC, denials DESC, attempts DESC
            LIMIT 80
            """,
            daily_args,
        ))
        pairs = [(row["server_id"], row["feature"]) for row in pool_rows]
        session_stats = _pool_session_stats(connection, pool_query, pairs) if pairs else {}
        occupancy = _pool_occupancy(connection, pool_query, pairs) if pairs else {}
        denial_timing = _capacity_denial_timing(connection, pool_query, pairs, period) if pairs else {}
        retries = _pool_retry_stats(connection, pool_query, pairs) if pairs else {}
        span = _period_seconds(period)
        rows = []
        for row in pool_rows:
            item = dict(row)
            rule = _pool_rule(config, item["server_id"], item["feature"])
            stats = session_stats.get((item["server_id"], item["feature"])) or {}
            retry = retries.get((item["server_id"], item["feature"])) or {}
            checkouts = int(item.get("checkouts") or retry.get("checkouts") or 0)
            checkins = int(item.get("checkins") or retry.get("checkins") or 0)
            ratio = (checkins / checkouts) if checkouts else None
            quality = "poor" if checkouts and (ratio or 0) < 0.05 else "partial" if checkouts and (ratio or 0) < 0.5 else "ok"
            license_seconds = float(stats.get("license_seconds") or 0)
            occupied = occupancy.get((item["server_id"], item["feature"])) or {"peak": 0, "seconds_by_level": {}}
            timing = denial_timing.get((item["server_id"], item["feature"])) or {}
            item.update({
                "users": retry.get("denied_users"),
                "denied_users": retry.get("denied_users") or 0,
                "retry_events": retry.get("retry_events") or 0,
                "long_holds": int(stats.get("long_holds") or 0),
                "closed_sessions": int(stats.get("closed") or 0),
                "interrupted_sessions": int(stats.get("interrupted") or 0),
                "median_release_seconds": None if stats.get("median_seconds") is None else round(float(stats["median_seconds"])),
                "p90_release_seconds": None if stats.get("p90_seconds") is None else round(float(stats["p90_seconds"])),
                "long_hold_extra_hours": round(float(stats.get("long_hold_extra_hours") or 0), 2),
                "license_hours": round(license_seconds / 3600.0, 2),
                "avg_occupancy": round((license_seconds / span), 2) if span else None,
                "observed_peak": occupied.get("peak") or 0,
                "in_out_ratio": ratio,
                "journal_quality": quality,
                "confirmed_capacity": rule.get("capacity"),
                "capacity_known": rule.get("capacity") is not None,
                "transferable": bool(rule.get("transferable") or config.get("transfer_rights")),
                "compatible_with": rule.get("compatible_with") or [],
                "observed_peak_note": "Наблюдаемый пик — нижняя граница, не установленный размер пула.",
                "denial_rate": (item["denials"] / item["attempts"]) if item["attempts"] else 0,
            })
            if item["observed_peak"] is None:
                item["observed_peak"] = 0
            item.update(_occupancy_view(
                occupied.get("seconds_by_level") or {},
                int(item["observed_peak"] or 0),
                rule.get("capacity"),
            ))
            days = max(1, int(period.get("days") or 1))
            denial_events = int(timing.get("events") or item.get("capacity_denials") or 0)
            item["capacity_denial_events"] = denial_events
            item["capacity_denial_first"] = timing.get("first_day")
            item["capacity_denial_last"] = timing.get("last_day")
            item["capacity_denial_active_days"] = int(timing.get("active_days") or 0)
            item["capacity_denial_per_day"] = round(denial_events / days, 2)
            item["capacity_denial_peak_hour"] = timing.get("peak_hour")
            item["capacity_denial_hours"] = timing.get("hours") or [0] * 24
            item["capacity_denial_note"] = (
                "Частота считается по отказам класса «исчерпание лицензий». "
                "Без известной ёмкости это подтверждённый код отказа, но не подтверждённый размер пула."
            )
            _assess_pool(item)
            rows.append(item)
        grouped: dict[str, list[dict]] = {}
        for item in rows:
            grouped.setdefault(item["feature"], []).append(item)
        comparison = []
        for feature, servers in grouped.items():
            if len(servers) < 2:
                continue
            comparison.append({
                "feature": feature,
                "period": {"from": period.get("from"), "to": period.get("to")},
                "servers": [
                    {
                        "server_id": row["server_id"],
                        "attempts": row["attempts"],
                        "denials": row["denials"],
                        "capacity_denials": row["capacity_denials"],
                        "observed_peak": row["observed_peak"],
                        "confirmed_capacity": row["confirmed_capacity"],
                        "capacity_known": row["capacity_known"],
                        "assessment_ru": row["assessment_ru"],
                        "problem_status": row["problem_status"],
                        "transferable": row["transferable"],
                        "compatible_with": row["compatible_with"],
                        "possible_excess": row["possible_excess"],
                        "journal_quality": row["journal_quality"],
                        "feature": row["feature"],
                    }
                    for row in sorted(servers, key=lambda item: (-item["capacity_denials"], -item["attempts"], item["server_id"]))
                ],
            })
        comparison.sort(key=lambda item: (-sum(row["capacity_denials"] for row in item["servers"]), item["feature"]))
        scenarios = _build_scenarios(rows, comparison, config)
        return {
            "period": period,
            "scope": "pool",
            "personal_filter": bool(query.user or query.exact),
            "peak": peak.get("peak") or 0,
            "peak_at": peak.get("peak_at"),
            "capacity_source": {
                "source": config.get("source"),
                "dated": config.get("dated"),
                "transfer_rights": config.get("transfer_rights"),
                "error": config.get("error"),
            },
            "pools": rows,
            "same_feature_servers": comparison,
            "scenarios": scenarios,
            "notes": [
                "Занятость пула считается по всем пользователям выбранного сервера и фичи.",
                "Наблюдаемый пик не считается установленным количеством лицензий.",
                "Подтверждённая проблема отделяется от гипотезы: дефицит подтверждается только при известной ёмкости и приемлемом качестве журнала.",
                "Перераспределение между серверами предлагается только при совместимости, праве на перенос и подтверждённой ёмкости.",
            ],
        }
    finally:
        connection.close()


def export_summary_csv(database, query: Query):
    import csv
    import io

    overview = __import__("analyzer.analytics", fromlist=["analytics"]).analytics(database, query)
    denials = denial_report(database, query)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["section", "key", "value"])
    period = overview.get("period") or {}
    writer.writerow(["period", "from", period.get("from")])
    writer.writerow(["period", "to", period.get("to")])
    for key, value in (overview.get("totals") or {}).items():
        writer.writerow(["kpi", key, value])
    for row in denials.get("classes") or []:
        writer.writerow(["denial_class", row["class"], row["events"]])
    for row in overview.get("servers") or []:
        writer.writerow(["server", row["id"], row["attempts"]])
    for row in overview.get("features") or []:
        writer.writerow(["feature", row["id"], row["attempts"]])
    yield "\ufeff" + buffer.getvalue()
