"""Агрегированная аналитика журналов по времени, серверам и продуктам."""

from __future__ import annotations

from datetime import datetime, timedelta

from analyzer.aggregates import daily_where, ensure_aggregates
from analyzer.flexcodes import CLASS_RU, class_ru, reason_ru
from analyzer.periods import compare_values
from analyzer.report import apply_period, cache_get, cache_put, current_version, query_key, run_heavy
from analyzer.service import Query, _event_where, _session_where, stream_concurrency
from analyzer.store import connect

_COUNTS = """
    COUNT(*) FILTER (WHERE kind IN ('out', 'denied', 'queued')) AS attempts,
    COUNT(*) FILTER (WHERE kind = 'out') AS checkouts,
    COUNT(*) FILTER (WHERE kind = 'in') AS checkins,
    COUNT(*) FILTER (WHERE kind = 'denied') AS denials,
    COUNT(*) FILTER (WHERE kind = 'queued') AS queued,
    COUNT(*) FILTER (WHERE kind = 'unsupported') AS unsupported,
    COALESCE(SUM(count) FILTER (WHERE kind = 'out'), 0) AS issued,
    COALESCE(SUM(count) FILTER (WHERE kind = 'in'), 0) AS returned
"""

_DAILY_COUNTS = """
    COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
    COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts,
    COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS checkins,
    COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
    COALESCE(SUM(events) FILTER (WHERE kind = 'queued'), 0) AS queued,
    COALESCE(SUM(events) FILTER (WHERE kind = 'unsupported'), 0) AS unsupported,
    COALESCE(SUM(licenses) FILTER (WHERE kind = 'out'), 0) AS issued,
    COALESCE(SUM(licenses) FILTER (WHERE kind = 'in'), 0) AS returned
"""

_DURATION_BINS = (
    {"label": "До 15 мин", "min": 0, "max": 900},
    {"label": "15–60 мин", "min": 900, "max": 3600},
    {"label": "1–4 ч", "min": 3600, "max": 14400},
    {"label": "4–8 ч", "min": 14400, "max": 28800},
    {"label": "8 ч и более", "min": 28800, "max": None},
)


def _empty() -> dict:
    return {
        "totals": {key: 0 for key in (
            "attempts", "checkouts", "checkins", "denials", "queued", "unsupported",
            "issued", "returned", "users", "active_servers", "features", "denial_rate",
            "sessions", "closed_sessions", "open_sessions", "interrupted_sessions",
            "peak_concurrent", "license_hours",
        )},
        "range": None,
        "granularity": "day",
        "trend": [],
        "heatmap": [],
        "heatmap_denials": [],
        "servers": [],
        "features": [],
        "users": [],
        "denial_codes": [],
        "denial_classes": [],
        "sessions": {"license_hours": 0, "closed": 0, "average_seconds": None,
                     "duration": [{**item, "count": 0} for item in _DURATION_BINS]},
        "period": None,
        "comparison": None,
        "definitions": _definitions(),
    }


def _definitions() -> dict:
    return {
        "attempts": "Обращения: события OUT, DENIED и QUEUED.",
        "checkouts": "События успешной выдачи OUT.",
        "issued": "Количество выданных лицензий, сумма count по OUT.",
        "users": "Уникальные пользователи по нормализованному имени.",
        "sessions": "Сеансы, построенные из OUT/IN; это не число событий.",
        "denial_rate": "Отказы / обращения. Фильтр класса отказа не меняет знаменатель без отдельной пометки.",
        "license_hours": "Наблюдаемые лицензие-часы внутри выбранного периода.",
        "peak_concurrent": "Наблюдаемый пик одновременной занятости, не размер пула.",
    }


def analytics(database: str | None, query: Query) -> dict:
    """Возвращает ограниченные по размеру агрегаты без выгрузки строк журналов."""
    query, period = apply_period(query)
    if query.servers is not None and not query.servers:
        result = _empty()
        result["period"] = period
        return result
    ensure_aggregates(database)
    version = current_version(database)
    key = query_key(query, version, "analytics")
    hit = cache_get(key)
    if hit is not None:
        return hit
    result = run_heavy(_analytics, database, query, period)
    cache_put(key, result)
    return result


def _analytics(database, query: Query, period: dict) -> dict:
    result = _empty()
    result["period"] = period
    use_daily = not query.user and not query.exact
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    connection = connect(database, readonly=True)
    try:
        with connection.transaction():
            connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            connection.execute("SET LOCAL statement_timeout = '120s'")
            if use_daily:
                totals = _daily_totals(connection, query)
            else:
                totals = dict(connection.execute(
                    f"""
                    SELECT {_COUNTS},
                           COUNT(DISTINCT NULLIF(username_fold, '')) AS users,
                           COUNT(DISTINCT server_id) AS active_servers,
                           COUNT(DISTINCT NULLIF(feature, '')) AS features,
                           MIN(ts_msk) AS first_msk, MAX(ts_msk) AS last_msk
                    FROM events WHERE {where}
                    """,
                    args,
                ).fetchone())
            first = totals.pop("first_msk", None)
            last = totals.pop("last_msk", None)
            totals["denial_rate"] = totals["denials"] / totals["attempts"] if totals["attempts"] else 0
            totals["denial_rate_scope"] = (
                "class_of_attempts" if query.denial_class else "all_denials"
            )
            result["totals"] = totals
            result["range"] = {"from": first, "to": last} if first and last else None
            granularity = period.get("granularity") or "day"
            if query.detail:
                granularity = query.detail
            result["granularity"] = granularity
            if first and last:
                if use_daily:
                    result["trend"] = _daily_trend(connection, query, granularity)
                    result["heatmap"] = _daily_heatmap(connection, query, denied_only=False)
                    result["heatmap_denials"] = _daily_heatmap(connection, query, denied_only=True)
                    result["servers"] = _daily_ranking(connection, query, "server_id", 20)
                    result["features"] = _daily_ranking(connection, query, "feature", 15)
                    result["users"] = _user_ranking(connection, query, 15)
                    result["denial_codes"] = _daily_codes(connection, query)
                    result["denial_classes"] = _daily_classes(connection, query)
                else:
                    result["trend"] = _trend(connection, where, args, granularity)
                    result["heatmap"] = _heatmap(connection, where, args, denied_only=False)
                    result["heatmap_denials"] = _heatmap(connection, where, args, denied_only=True)
                    result["servers"] = _ranking(connection, where, args, "server_id", "server_id", 20)
                    result["features"] = _ranking(connection, where, args, "feature", "feature", 15)
                    result["users"] = _ranking(connection, where, args, "username_fold", "MIN(username)", 15)
                    result["denial_codes"] = _codes(connection, where, args)
                    result["denial_classes"] = _classes(connection, where, args)
            sessions = _session_metrics(connection, session_where, session_args, query)
            result["sessions"] = sessions
            peak = _peak_for(database, query, period)
            result["totals"]["users"] = totals.get("users") or 0
            result["totals"]["active_servers"] = totals.get("active_servers") or 0
            result["totals"]["features"] = totals.get("features") or 0
            result["totals"]["sessions"] = sessions.get("total") or 0
            result["totals"]["closed_sessions"] = sessions.get("closed") or 0
            result["totals"]["open_sessions"] = sessions.get("open") or 0
            result["totals"]["interrupted_sessions"] = sessions.get("interrupted") or 0
            result["totals"]["peak_concurrent"] = peak.get("peak") or 0
            result["totals"]["peak_at"] = peak.get("peak_at")
            result["totals"]["license_hours"] = sessions.get("license_hours") or 0
            result["comparison"] = _comparison(connection, query, period, use_daily)
            result["quality"] = _quality_notes(connection, query)
        return result
    finally:
        connection.close()


def _daily_totals(connection, query: Query) -> dict:
    where, args = daily_where(query, table="event_daily")
    row = dict(connection.execute(
        f"""
        SELECT {_DAILY_COUNTS},
               COUNT(DISTINCT server_id) AS active_servers,
               COUNT(DISTINCT NULLIF(feature, '')) AS features,
               MIN(day)::text AS first_msk,
               MAX(day)::text AS last_msk
        FROM event_daily WHERE {where}
        """,
        args,
    ).fetchone())
    user_where, user_args = daily_where(query, table="user_daily")
    users = connection.execute(
        f"""
        SELECT COUNT(DISTINCT NULLIF(username_fold, '')) AS users
        FROM user_daily WHERE {user_where}
        """,
        user_args,
    ).fetchone()
    row["users"] = users["users"] if users else 0
    if row.get("first_msk"):
        row["first_msk"] = row["first_msk"] + "T00:00:00+03:00"
        row["last_msk"] = row["last_msk"] + "T23:59:59+03:00"
    return row


def _daily_trend(connection, query: Query, granularity: str) -> list[dict]:
    if granularity == "hour":
        where, args = daily_where(query, table="event_hourly")
        rows = connection.execute(
            f"""
            SELECT day::text || 'T' || LPAD(hour::text, 2, '0') || ':00:00' AS day,
                   COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS checkins,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'queued'), 0) AS queued,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'unsupported'), 0) AS unsupported,
                   COALESCE(SUM(licenses) FILTER (WHERE kind = 'out'), 0) AS issued,
                   COALESCE(SUM(licenses) FILTER (WHERE kind = 'in'), 0) AS returned
            FROM event_hourly WHERE {where}
            GROUP BY day, hour ORDER BY day, hour
            """,
            args,
        )
        return [_with_rate(dict(row)) for row in rows]
    where, args = daily_where(query, table="event_daily")
    bucket = {
        "month": "TO_CHAR(DATE_TRUNC('month', day), 'YYYY-MM-DD')",
        "week": "TO_CHAR(DATE_TRUNC('week', day), 'YYYY-MM-DD')",
        "day": "day::text",
    }.get(granularity, "day::text")
    rows = connection.execute(
        f"""
        SELECT {bucket} AS day, {_DAILY_COUNTS}
        FROM event_daily WHERE {where}
        GROUP BY 1 ORDER BY 1
        """,
        args,
    )
    return [_with_rate(dict(row)) for row in rows]


def _daily_heatmap(connection, query: Query, *, denied_only: bool) -> list[dict]:
    where, args = daily_where(query, table="event_hourly")
    extra = " AND kind = 'denied'" if denied_only else ""
    rows = connection.execute(
        f"""
        SELECT weekday, hour,
               COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
               COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts,
               COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS checkins,
               COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
               COALESCE(SUM(events) FILTER (WHERE kind = 'queued'), 0) AS queued,
               COALESCE(SUM(events) FILTER (WHERE kind = 'unsupported'), 0) AS unsupported,
               COALESCE(SUM(licenses) FILTER (WHERE kind = 'out'), 0) AS issued,
               COALESCE(SUM(licenses) FILTER (WHERE kind = 'in'), 0) AS returned
        FROM event_hourly WHERE {where}{extra}
        GROUP BY 1, 2 ORDER BY 1, 2
        """,
        args,
    )
    payload = []
    for row in rows:
        item = dict(row)
        item["denial_rate"] = item["denials"] / item["attempts"] if item["attempts"] else 0
        payload.append(item)
    return payload


def _daily_ranking(connection, query: Query, column: str, limit: int) -> list[dict]:
    where, args = daily_where(query, table="event_daily")
    rows = connection.execute(
        f"""
        SELECT {column} AS id, {column} AS name, {_DAILY_COUNTS}
        FROM event_daily WHERE {where} AND {column} <> ''
        GROUP BY {column}
        ORDER BY attempts DESC, denials DESC, {column}
        LIMIT %s
        """,
        [*args, limit],
    )
    payload = []
    for row in rows:
        item = _with_rate(dict(row))
        payload.append(item)
    return payload


def _user_ranking(connection, query: Query, limit: int) -> list[dict]:
    where, args = daily_where(query, table="user_daily")
    rows = connection.execute(
        f"""
        SELECT username_fold AS id, MIN(username) AS name,
               COALESCE(SUM(attempts), 0) AS attempts,
               COALESCE(SUM(checkouts), 0) AS checkouts,
               COALESCE(SUM(checkins), 0) AS checkins,
               COALESCE(SUM(denials), 0) AS denials,
               COALESCE(SUM(queued), 0) AS queued,
               COALESCE(SUM(unsupported), 0) AS unsupported,
               COALESCE(SUM(issued), 0) AS issued,
               COALESCE(SUM(returned), 0) AS returned
        FROM user_daily
        WHERE {where} AND username_fold <> ''
        GROUP BY username_fold
        ORDER BY attempts DESC, denials DESC, username_fold
        LIMIT %s
        """,
        [*args, limit],
    )
    return [_with_rate(dict(row)) for row in rows]


def _daily_codes(connection, query: Query) -> list[dict]:
    where, args = daily_where(query, table="event_daily")
    rows = connection.execute(
        f"""
        SELECT error_code AS code, COALESCE(SUM(events), 0) AS count
        FROM event_daily WHERE {where} AND kind = 'denied'
        GROUP BY 1 ORDER BY count DESC, code LIMIT 30
        """,
        args,
    )
    return [
        {"code": row["code"], "count": row["count"],
         "label": reason_ru(None, row["code"]) or ("Прочий код FLEXlm" if row["code"] else "Код отсутствует")}
        for row in rows
    ]


def _daily_classes(connection, query: Query) -> list[dict]:
    where, args = daily_where(query, table="event_daily")
    rows = connection.execute(
        f"""
        SELECT denial_class AS class, COALESCE(SUM(events), 0) AS count
        FROM event_daily WHERE {where} AND kind = 'denied'
        GROUP BY 1 ORDER BY count DESC, class
        """,
        args,
    )
    payload = [dict(row) for row in rows]
    total = sum(row["count"] for row in payload) or 0
    return [
        {"class": row["class"] or "unknown", "label": class_ru(row["class"]),
         "count": row["count"], "share": (row["count"] / total) if total else 0}
        for row in payload
    ]


def _trend(connection, where: str, args: list, granularity: str) -> list[dict]:
    if granularity == "hour":
        expr = "TO_CHAR(LEFT(ts_msk, 13)::timestamp, 'YYYY-MM-DD\"T\"HH24:00:00')"
    else:
        expr = "TO_CHAR(DATE_TRUNC(%s, LEFT(ts_msk, 19)::timestamp), 'YYYY-MM-DD')"
    params = args if granularity == "hour" else [granularity, *args]
    rows = connection.execute(
        f"""
        SELECT {expr} AS day, {_COUNTS}
        FROM events WHERE {where} AND ts_msk IS NOT NULL AND ts_msk != ''
        GROUP BY 1 ORDER BY 1
        """,
        params,
    )
    return [_with_rate(dict(row)) for row in rows]


def _heatmap(connection, where: str, args: list, *, denied_only: bool) -> list[dict]:
    extra = " AND kind = 'denied'" if denied_only else ""
    rows = connection.execute(
        f"""
        SELECT EXTRACT(ISODOW FROM LEFT(ts_msk, 19)::timestamp)::int AS weekday,
               EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp)::int AS hour,
               {_COUNTS}
        FROM events WHERE {where} AND ts_msk IS NOT NULL AND ts_msk != ''{extra}
        GROUP BY 1, 2 ORDER BY 1, 2
        """,
        args,
    )
    payload = []
    for row in rows:
        item = dict(row)
        item["denial_rate"] = item["denials"] / item["attempts"] if item["attempts"] else 0
        payload.append(item)
    return payload


def _ranking(connection, where: str, args: list, column: str, label: str, limit: int) -> list[dict]:
    rows = connection.execute(
        f"""
        SELECT {column} AS id, {label} AS name, {_COUNTS}
        FROM events WHERE {where} AND {column} IS NOT NULL AND {column} != ''
        GROUP BY {column} ORDER BY attempts DESC, denials DESC, {column} LIMIT %s
        """,
        [*args, limit],
    )
    return [_with_rate(dict(row)) for row in rows]


def _codes(connection, where: str, args: list) -> list[dict]:
    rows = connection.execute(
        f"""
        SELECT COALESCE(NULLIF(error_code, ''), '') AS code, COUNT(*) AS count
        FROM events WHERE {where} AND kind = 'denied'
        GROUP BY 1 ORDER BY count DESC, code LIMIT 30
        """,
        args,
    )
    return [
        {"code": row["code"], "count": row["count"],
         "label": reason_ru(None, row["code"]) or ("Прочий код FLEXlm" if row["code"] else "Код отсутствует")}
        for row in rows
    ]


def _classes(connection, where: str, args: list) -> list[dict]:
    from analyzer.flexcodes import denial_class_sql

    rows = connection.execute(
        f"""
        SELECT {denial_class_sql()} AS class, COUNT(*) AS count
        FROM events WHERE {where} AND kind = 'denied'
        GROUP BY 1 ORDER BY count DESC, class
        """,
        args,
    )
    payload = [dict(row) for row in rows]
    total = sum(row["count"] for row in payload) or 0
    return [
        {"class": row["class"] or "unknown", "label": class_ru(row["class"]),
         "count": row["count"], "share": (row["count"] / total) if total else 0}
        for row in payload
    ]


def _session_metrics(connection, where: str, args: list, query: Query) -> dict:
    start = query.start
    end = query.end
    row = connection.execute(
        f"""
        WITH selected AS (
            SELECT count, status, duration_sec, NULLIF(start_msk, '')::timestamptz AS started,
                   NULLIF(effective_end_msk, '')::timestamptz AS ended,
                   NULLIF(end_msk, '')::timestamptz AS closed_at
            FROM sessions WHERE {where}
        ), bounds AS (SELECT %s::timestamptz AS lo, %s::timestamptz AS hi),
        measured AS (
            SELECT *,
                   CASE WHEN started IS NOT NULL AND ended IS NOT NULL THEN
                     GREATEST(0, EXTRACT(EPOCH FROM LEAST(ended, hi) - GREATEST(started, lo))) * count
                   ELSE 0 END AS license_seconds,
                   status = 'closed' AND closed_at IS NOT NULL AND
                     (lo IS NULL OR closed_at >= lo) AND (hi IS NULL OR closed_at <= hi)
                     AS closed_in_period
            FROM selected CROSS JOIN bounds
        )
        SELECT COALESCE(SUM(license_seconds), 0) / 3600 AS license_hours,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE closed_in_period) AS closed,
               COUNT(*) FILTER (WHERE status = 'open') AS opened,
               COUNT(*) FILTER (WHERE status = 'interrupted') AS interrupted,
               AVG(duration_sec) FILTER (WHERE closed_in_period) AS average_seconds,
               PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY duration_sec)
                   FILTER (WHERE closed_in_period) AS median_seconds,
               PERCENTILE_CONT(0.9) WITHIN GROUP (ORDER BY duration_sec)
                   FILTER (WHERE closed_in_period) AS p90_seconds,
               PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_sec)
                   FILTER (WHERE closed_in_period) AS p95_seconds,
               COUNT(*) FILTER (WHERE closed_in_period AND duration_sec < 900) AS d0,
               COUNT(*) FILTER (WHERE closed_in_period AND duration_sec >= 900 AND duration_sec < 3600) AS d1,
               COUNT(*) FILTER (WHERE closed_in_period AND duration_sec >= 3600 AND duration_sec < 14400) AS d2,
               COUNT(*) FILTER (WHERE closed_in_period AND duration_sec >= 14400 AND duration_sec < 28800) AS d3,
               COUNT(*) FILTER (WHERE closed_in_period AND duration_sec >= 28800) AS d4
        FROM measured
        """,
        [*args, start, end],
    ).fetchone()
    return {
        "license_hours": round(float(row["license_hours"]), 2),
        "total": row["total"],
        "closed": row["closed"],
        "open": row["opened"],
        "interrupted": row["interrupted"],
        "average_seconds": round(float(row["average_seconds"])) if row["average_seconds"] is not None else None,
        "median_seconds": round(float(row["median_seconds"])) if row["median_seconds"] is not None else None,
        "p90_seconds": round(float(row["p90_seconds"])) if row["p90_seconds"] is not None else None,
        "p95_seconds": round(float(row["p95_seconds"])) if row["p95_seconds"] is not None else None,
        "duration": [{**item, "count": row[f"d{index}"]} for index, item in enumerate(_DURATION_BINS)],
    }


def _mark_bucket(row: dict, kind: str, first_day: str, last_day: str) -> dict:
    label = row.get(kind) or ""
    complete = True
    if kind == "month" and len(label) == 7:
        complete = first_day <= f"{label}-01" and last_day >= _month_end(label)
    elif kind == "quarter" and "-Q" in label:
        year, quarter = label.split("-Q")
        start_month = (int(quarter) - 1) * 3 + 1
        start = f"{year}-{start_month:02d}-01"
        end_month = start_month + 2
        complete = first_day <= start and last_day >= _month_end(f"{year}-{end_month:02d}")
    row["complete"] = complete
    row["coverage"] = "полный" if complete else "неполный"
    return row


def _month_end(label: str) -> str:
    year, month = (int(part) for part in label.split("-"))
    if month == 12:
        nxt = datetime(year + 1, 1, 1)
    else:
        nxt = datetime(year, month + 1, 1)
    return (nxt - timedelta(days=1)).date().isoformat()


def _comparison(connection, query: Query, period: dict, use_daily: bool) -> dict | None:
    previous = period.get("previous")
    if not previous or not previous.get("available"):
        return {"available": False, "notes": (previous or {}).get("notes") or ["Нет предыдущего периода."]}
    if previous.get("mode") == "long_term":
        where, args = daily_where(query, table="event_daily")
        months = [
            _with_rate(dict(row))
            for row in connection.execute(
                f"""
                SELECT TO_CHAR(DATE_TRUNC('month', day), 'YYYY-MM') AS month, {_DAILY_COUNTS}
                FROM event_daily WHERE {where}
                GROUP BY 1 ORDER BY 1
                """,
                args,
            )
        ]
        quarters = [
            _with_rate(dict(row))
            for row in connection.execute(
                f"""
                SELECT TO_CHAR(DATE_TRUNC('quarter', day), 'YYYY-\"Q\"Q') AS quarter, {_DAILY_COUNTS}
                FROM event_daily WHERE {where}
                GROUP BY 1 ORDER BY 1
                """,
                args,
            )
        ]
        first_day = (period.get("from_day") or "")[:10]
        last_day = (period.get("to_day") or "")[:10]
        return {
            "available": True,
            "complete": True,
            "mode": "long_term",
            "months": [_mark_bucket(row, "month", first_day, last_day) for row in months],
            "quarters": [_mark_bucket(row, "quarter", first_day, last_day) for row in quarters],
            "notes": ["Для всего периода показаны изменения по календарным месяцам и кварталам. Неполный первый или последний интервал помечен отдельно."],
        }
    prev_query = Query(
        start=previous["from"],
        end=previous["to"],
        servers=query.servers,
        feature=query.feature,
        user=query.user,
        exact=query.exact,
        denial_class=query.denial_class,
    )
    if use_daily:
        prev = _daily_totals(connection, prev_query)
    else:
        where, args = _event_where(prev_query)
        prev = dict(connection.execute(
            f"SELECT {_COUNTS} FROM events WHERE {where}",
            args,
        ).fetchone())
    current = _daily_totals(connection, query) if use_daily else None
    if current is None:
        where, args = _event_where(query)
        current = dict(connection.execute(f"SELECT {_COUNTS} FROM events WHERE {where}", args).fetchone())
    metrics = {}
    for key in ("attempts", "checkouts", "denials", "checkins", "issued", "unsupported"):
        metrics[key] = compare_values(current.get(key) or 0, prev.get(key) or 0)
    current_rate = (current.get("denials") or 0) / current["attempts"] if current.get("attempts") else 0
    prev_rate = (prev.get("denials") or 0) / prev["attempts"] if prev.get("attempts") else 0
    metrics["denial_rate"] = compare_values(current_rate, prev_rate)
    notes = list(previous.get("notes") or [])
    if previous.get("complete"):
        notes.append(
            f"Сопоставление с {previous.get('from_day')} — {previous.get('to_day')} "
            f"({previous.get('days')} дн.)."
        )
    return {
        "available": True,
        "complete": previous.get("complete"),
        "mode": "previous",
        "period": previous,
        "metrics": metrics,
        "notes": notes,
        "limitation": None if previous.get("complete") else (notes[0] if notes else "Предыдущий период покрыт журналами не полностью."),
    }


def _quality_notes(connection, query: Query) -> list[dict]:
    where, args = daily_where(query, table="event_daily")
    rows = connection.execute(
        f"""
        SELECT server_id,
               COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS outs,
               COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS inns
        FROM event_daily
        WHERE {where} AND kind IN ('out', 'in')
        GROUP BY server_id
        ORDER BY server_id
        """,
        args,
    )
    notes = []
    for row in rows:
        outs = int(row["outs"] or 0)
        inns = int(row["inns"] or 0)
        ratio = (inns / outs) if outs else None
        if outs and (ratio is None or ratio < 0.05):
            notes.append({
                "server_id": row["server_id"],
                "outs": outs,
                "inns": inns,
                "in_out_ratio": ratio,
                "note": "Журнал жизненного цикла неполный: возвраты почти не регистрируются. Длительность удержания нельзя считать подтверждённой.",
            })
    return notes


def _with_rate(row: dict) -> dict:
    attempts = row.get("attempts") or 0
    row["denial_rate"] = (row.get("denials") or 0) / attempts if attempts else 0
    return row


def _peak_for(database, query: Query, period: dict) -> dict:
    unfiltered = query.servers is None and not query.feature and not query.user and not query.exact
    if unfiltered and period.get("period") in {"month", "quarter", "all"}:
        connection = connect(database, readonly=True)
        try:
            row = connection.execute(
                "SELECT value FROM meta WHERE key = %s",
                (f"peak_{period['period']}",),
            ).fetchone()
            if row and row["value"]:
                import json
                return json.loads(row["value"])
        finally:
            connection.close()
    return stream_concurrency(database, Query(
        start=query.start, end=query.end, servers=query.servers, feature=query.feature,
    ))


def ranking_page(database, query: Query, *, kind: str, offset: int = 0, limit: int = 50, sort: str = "attempts") -> dict:
    query, period = apply_period(query)
    ensure_aggregates(database)
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    connection = connect(database, readonly=True)
    try:
        if kind == "users":
            where, args = daily_where(query, table="user_daily")
            total = connection.execute(
                f"SELECT COUNT(DISTINCT username_fold) FROM user_daily WHERE {where} AND username_fold <> ''",
                args,
            ).fetchone()[0]
            order = {
                "denials": "denials DESC",
                "rate": "CASE WHEN SUM(attempts) = 0 THEN 0 ELSE SUM(denials)::float / SUM(attempts) END DESC",
                "attempts": "attempts DESC",
                "users": "attempts DESC",
            }.get(sort, "attempts DESC")
            rows = [
                _with_rate(dict(row))
                for row in connection.execute(
                    f"""
                    SELECT username_fold AS id, MIN(username) AS name,
                           COALESCE(SUM(attempts), 0) AS attempts,
                           COALESCE(SUM(checkouts), 0) AS checkouts,
                           COALESCE(SUM(denials), 0) AS denials,
                           COALESCE(SUM(issued), 0) AS issued
                    FROM user_daily WHERE {where} AND username_fold <> ''
                    GROUP BY username_fold
                    ORDER BY {order}, username_fold
                    LIMIT %s OFFSET %s
                    """,
                    [*args, limit, offset],
                )
            ]
        else:
            column = "server_id" if kind == "servers" else "feature"
            where, args = daily_where(query, table="event_daily")
            total = connection.execute(
                f"SELECT COUNT(DISTINCT {column}) FROM event_daily WHERE {where} AND {column} <> ''",
                args,
            ).fetchone()[0]
            order = {
                "denials": "denials DESC",
                "rate": "CASE WHEN attempts = 0 THEN 0 ELSE denials::float / attempts END DESC",
                "attempts": "attempts DESC",
            }.get(sort, "attempts DESC")
            rows = [
                _with_rate(dict(row))
                for row in connection.execute(
                    f"""
                    SELECT * FROM (
                        SELECT {column} AS id, {column} AS name, {_DAILY_COUNTS}
                        FROM event_daily WHERE {where} AND {column} <> ''
                        GROUP BY {column}
                    ) ranked
                    ORDER BY {order}, id
                    LIMIT %s OFFSET %s
                    """,
                    [*args, limit, offset],
                )
            ]
        return {"period": period, "total": total, "offset": offset, "limit": limit, "rows": rows, "kind": kind}
    finally:
        connection.close()
