"""Причины отказов, жизненный цикл сеансов и оценка пулов для отчётного дашборда."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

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


def lifecycle_report(database, query: Query) -> dict:
    query, period = apply_period(query)
    ensure_aggregates(database)
    key = query_key(query, current_version(database), "lifecycle")
    hit = cache_get(key)
    if hit is not None:
        return hit
    payload = run_heavy(_lifecycle_report, database, query, period)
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
            if int(totals["denials"] or 0) <= 400000:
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
        if use_daily:
            unsupported = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT feature, '' AS reason, COALESCE(SUM(events), 0) AS events, NULL AS users
                    FROM event_daily WHERE {daily_sql} AND kind = 'unsupported'
                    GROUP BY 1 ORDER BY events DESC LIMIT 30
                    """,
                    daily_args,
                )
            ]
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
            unsupported = [
                dict(row)
                for row in connection.execute(
                    f"""
                    SELECT COALESCE(NULLIF(feature, ''), '') AS feature,
                           COALESCE(NULLIF(reason, ''), '') AS reason,
                           COUNT(*) AS events,
                           COUNT(DISTINCT NULLIF(username_fold, '')) AS users
                    FROM events WHERE {where} AND kind = 'unsupported'
                    GROUP BY 1, 2 ORDER BY events DESC LIMIT 30
                    """,
                    args,
                )
            ]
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
        correlations = _correlations(connection, query, where, args)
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
            "matrix": matrix,
            "trend": trend,
            "incidents": incidents,
            "examples": examples,
            "correlations": correlations,
            "queue_note": "Очередь — состояние обращения, не отказ. Связь с последующей выдачей оценивается отдельно.",
            "classes_catalog": CLASS_RU,
            "filter_note": (
                "Выбран класс отказа: доля считается среди обращений того же периода; знаменатель обращений сохраняет выдачи и очередь."
                if query.denial_class else
                "Доля отказов считается как DENIED / обращения выбранного периода."
            ),
        }
    finally:
        connection.close()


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


def _correlations(connection, query: Query, where: str, args: list) -> list[dict]:
    window = "15 minutes"
    denial_count = int(connection.execute(
        f"SELECT COUNT(*) FROM events WHERE {where} AND kind = 'denied'",
        args,
    ).fetchone()[0] or 0)
    recovered = {"denials": denial_count, "followed_by_out": None}
    if denial_count <= 20000:
        recovered = connection.execute(
            f"""
            WITH denied AS (
                SELECT server_id, feature, username_fold, ts_msk
                FROM events WHERE {where} AND kind = 'denied'
            )
            SELECT COUNT(*) AS denials,
                   COUNT(*) FILTER (WHERE EXISTS (
                       SELECT 1 FROM events nxt
                       WHERE nxt.kind = 'out'
                         AND nxt.server_id = denied.server_id
                         AND nxt.feature IS NOT DISTINCT FROM denied.feature
                         AND nxt.username_fold = denied.username_fold
                         AND nxt.ts_msk > denied.ts_msk
                         AND LEFT(nxt.ts_msk, 19)::timestamp <= LEFT(denied.ts_msk, 19)::timestamp + INTERVAL '15 minutes'
                   )) AS followed_by_out
            FROM denied
            """,
            args,
        ).fetchone()
    restarts = connection.execute(
        """
        SELECT COUNT(*) FROM events
        WHERE kind IN ('shutdown', 'started')
          AND (%s::text IS NULL OR ts_msk >= %s)
          AND (%s::text IS NULL OR ts_msk <= %s)
        """,
        (query.start, query.start, query.end, query.end),
    ).fetchone()[0]
    return [
        {
            "id": "denial_then_out",
            "window": window,
            "observations": None if recovered["followed_by_out"] is None else int(recovered["followed_by_out"] or 0),
            "base": int(recovered["denials"] or 0),
            "limited": recovered["followed_by_out"] is None,
            "hypothesis": "Часть отказов могла быть кратковременной: после отказа тому же пользователю выдавали лицензию.",
            "causal": False,
        },
        {
            "id": "restarts",
            "window": "period",
            "observations": int(restarts or 0),
            "base": int(restarts or 0),
            "hypothesis": "Перезапуски сервера могут обрывать сеансы и порождать повторные обращения.",
            "causal": False,
        },
    ]


def _lifecycle_report(database, query: Query, period: dict) -> dict:
    where, args = _event_where(query)
    session_where, session_args = _session_where(query)
    connection = connect(database, readonly=True)
    try:
        connection.execute("SET statement_timeout = '120s'")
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
            [query.end, int(LONG_HOLD_HOURS * 3600), *session_args],
        ).fetchone()
        servers = []
        daily_where_sql, daily_args = daily_where(query, table="event_daily")
        for row in connection.execute(
            f"""
            SELECT server_id,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS outs,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'in'), 0) AS inns,
                   MIN(day)::text AS first_msk,
                   MAX(day)::text AS last_msk
            FROM event_daily
            WHERE {daily_where_sql} AND kind IN ('out', 'in')
            GROUP BY server_id ORDER BY server_id
            """,
            daily_args,
        ):
            outs = int(row["outs"] or 0)
            inns = int(row["inns"] or 0)
            ratio = inns / outs if outs else None
            quality = "poor" if outs and (ratio or 0) < 0.05 else "partial" if outs and (ratio or 0) < 0.5 else "ok"
            servers.append({
                "server_id": row["server_id"],
                "outs": outs,
                "inns": inns,
                "in_out_ratio": ratio,
                "first_msk": row["first_msk"],
                "last_msk": row["last_msk"],
                "quality": quality,
                "hold_conclusions_allowed": quality == "ok",
            })
        holders = [
            dict(row)
            for row in connection.execute(
                f"""
                SELECT server_id, feature, username, status, duration_sec, count, start_msk, end_msk
                FROM sessions
                WHERE {session_where}
                ORDER BY COALESCE(duration_sec, 0) DESC, start_msk DESC
                LIMIT 30
                """,
                session_args,
            )
        ]
        for item in holders:
            item["incomplete_observation"] = item["status"] != "closed"
            item["long_hold"] = (item.get("duration_sec") or 0) >= LONG_HOLD_HOURS * 3600
        offhours = connection.execute(
            f"""
            SELECT COUNT(*) FILTER (WHERE EXTRACT(ISODOW FROM LEFT(ts_msk, 19)::timestamp) >= 6) AS weekend,
                   COUNT(*) FILTER (WHERE EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) < %s
                                      OR EXTRACT(HOUR FROM LEFT(ts_msk, 19)::timestamp) >= %s) AS outside_work
            FROM events WHERE {where} AND kind = 'out' AND ts_msk IS NOT NULL
            """,
            [WORK_START, WORK_END, *args],
        ).fetchone()
        checkin_count = int(events["checkins"] or 0)
        orphans = None
        if checkin_count <= 50000:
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
                  )
                """,
                args,
            ).fetchone()[0]
        checkouts = int(events["checkouts"] or 0)
        checkins = int(events["checkins"] or 0)
        closed = int(sessions["closed"] or 0)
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
                "open": int(sessions["opened"] or 0),
                "interrupted": int(sessions["interrupted"] or 0),
                "returned_after_period": int(sessions["returned_after_period"] or 0),
                "median_seconds": sessions["median_seconds"],
                "p90_seconds": sessions["p90_seconds"],
                "p95_seconds": sessions["p95_seconds"],
                "long_holds": int(sessions["long_holds"] or 0),
            },
            "return_rate_events": (checkins / checkouts) if checkouts else None,
            "return_rate_sessions": (closed / checkouts) if checkouts else None,
            "cohort_note": "Показатель возврата по событиям OUT/IN отделён от связывания сеансов. Возвраты после границы периода учитываются отдельно.",
            "servers": servers,
            "holders": holders,
            "offhours": {"weekend_checkouts": int(offhours["weekend"] or 0), "outside_work_checkouts": int(offhours["outside_work"] or 0),
                         "work_start": WORK_START, "work_end": WORK_END},
            "orphan_checkins_estimate": None if orphans is None else int(orphans or 0),
            "settings": {"long_hold_hours": LONG_HOLD_HOURS, "work_start": WORK_START, "work_end": WORK_END},
        }
    finally:
        connection.close()


def _load_capacity_config() -> dict:
    path = Path(os.environ.get("ANALYZER_CAPACITY_FILE", "log_data/capacity.json"))
    if not path.is_file():
        alt = Path(__file__).resolve().parents[1] / "log_data" / "capacity.json"
        path = alt if alt.is_file() else path
    if not path.is_file():
        return {"source": None, "dated": None, "pools": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"source": str(path), "dated": None, "pools": {}, "error": "Файл ёмкости не разобран."}
    return {
        "source": data.get("source") or str(path),
        "dated": data.get("dated"),
        "pools": data.get("pools") or {},
    }


def _pools_report(database, query: Query, period: dict) -> dict:
    pool_query = Query(start=query.start, end=query.end, servers=query.servers, feature=query.feature)
    where, args = _event_where(pool_query)
    config = _load_capacity_config()
    from analyzer.analytics import _peak_for

    peak = _peak_for(database, pool_query, period)
    connection = connect(database, readonly=True)
    try:
        connection.execute("SET statement_timeout = '120s'")
        class_sql = denial_class_sql()
        rows = []
        daily_sql, daily_args = daily_where(pool_query, table="event_daily")
        pool_rows = connection.execute(
            f"""
            SELECT server_id, feature,
                   COALESCE(SUM(events) FILTER (WHERE kind IN ('out', 'denied', 'queued')), 0) AS attempts,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied' AND denial_class = 'capacity'), 0) AS capacity_denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied' AND denial_class = 'access'), 0) AS access_denials,
                   COALESCE(SUM(events) FILTER (WHERE kind = 'denied' AND denial_class = 'reserved'), 0) AS reserved_denials,
                   NULL AS users
            FROM event_daily WHERE {daily_sql} AND feature <> ''
            GROUP BY 1, 2
            ORDER BY capacity_denials DESC, denials DESC, attempts DESC
            LIMIT 80
            """,
            daily_args,
        )
        for row in pool_rows:
            key = f"{row['server_id']}|{row['feature']}"
            confirmed = (config.get("pools") or {}).get(key) or (config.get("pools") or {}).get(row["feature"])
            observed_peak = None
            item = dict(row)
            item["confirmed_capacity"] = confirmed
            item["capacity_known"] = confirmed is not None
            item["observed_peak_note"] = "Наблюдаемый пик — нижняя граница, не установленный размер пула."
            if confirmed is None:
                item["assessment"] = "unknown_capacity"
                item["assessment_ru"] = "Ёмкость пула неизвестна"
            elif item["capacity_denials"] and confirmed:
                item["assessment"] = "confirmed_shortage"
                item["assessment_ru"] = "Подтверждённый дефицит при известной ёмкости"
            elif item["access_denials"] and not item["capacity_denials"]:
                item["assessment"] = "access"
                item["assessment_ru"] = "Отказы доступа, не нехватка лицензий"
            elif item["reserved_denials"] and not item["capacity_denials"]:
                item["assessment"] = "reserved"
                item["assessment_ru"] = "Отказы из-за резервирования"
            else:
                item["assessment"] = "observe"
                item["assessment_ru"] = "Наблюдаемый спрос без подтверждённого дефицита"
            item["hypothesis"] = item["assessment"] != "confirmed_shortage"
            rows.append(item)
        comparison = [
            dict(row)
            for row in connection.execute(
                f"""
                SELECT feature, COUNT(DISTINCT server_id) AS servers,
                       COALESCE(SUM(events) FILTER (WHERE kind = 'denied'), 0) AS denials,
                       COALESCE(SUM(events) FILTER (WHERE kind = 'out'), 0) AS checkouts
                FROM event_daily WHERE {daily_sql} AND feature <> ''
                GROUP BY feature
                HAVING COUNT(DISTINCT server_id) > 1
                ORDER BY denials DESC, feature
                LIMIT 30
                """,
                daily_args,
            )
        ]
        scenarios = []
        for item in rows[:12]:
            if item["capacity_denials"] and item["capacity_known"]:
                extra = max(1, item["capacity_denials"] and 1)
                scenarios.append({
                    "kind": "increase_pool",
                    "server_id": item["server_id"],
                    "feature": item["feature"],
                    "assumption": "Ёмкость взята из конфигурации, отказы -4 считаются дефицитом.",
                    "effect": f"Добавление мест имеет смысл только после проверки, что {item['capacity_denials']} отказов действительно упирались в потолок {item['confirmed_capacity']}.",
                    "confirmed": True,
                })
            elif item["capacity_denials"]:
                scenarios.append({
                    "kind": "increase_pool",
                    "server_id": item["server_id"],
                    "feature": item["feature"],
                    "assumption": "Размер пула неизвестен, наблюдаемый пик не равен числу лицензий.",
                    "effect": "Можно оценить лишь диапазон: абсолютное требуемое количество лицензий не подтверждено.",
                    "confirmed": False,
                })
            if item["reserved_denials"]:
                scenarios.append({
                    "kind": "reservation",
                    "server_id": item["server_id"],
                    "feature": item["feature"],
                    "assumption": "Отказы -101/-87 связаны с правилами резервирования.",
                    "effect": "Имеет смысл проверить RESERVE, а не закупку.",
                    "confirmed": False,
                })
        return {
            "period": period,
            "scope": "pool",
            "personal_filter": bool(query.user or query.exact),
            "peak": peak.get("peak") or 0,
            "peak_at": peak.get("peak_at"),
            "capacity_source": config,
            "pools": rows,
            "same_feature_servers": comparison,
            "scenarios": scenarios,
            "notes": [
                "Занятость пула считается по всем пользователям выбранного сервера и фичи.",
                "Наблюдаемый пик не считается установленным количеством лицензий.",
                "Перераспределение между серверами предлагается только как гипотеза без подтверждённой ёмкости и права на перенос.",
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
