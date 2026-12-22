"""Сверка фактического пакета и отчёта LLM с контрольными SQL-показателями."""

from __future__ import annotations

import json
import time

from analyzer.analytics import analytics
from analyzer.deep_advice import fact_pack, job_status, latest_report, start_report, validate_report
from analyzer.insights import denial_report, lifecycle_report
from analyzer.recommendations import PURCHASE_RE, check_recommendations, recommendation_complete
from analyzer.report import apply_period
from analyzer.flexcodes import denial_class_sql
from analyzer.service import Query, _session_where, query_from_values
from analyzer.store import connect

CONTROL = {
    "all": {"attempts": 15563921, "checkouts": 13788904, "denials": 1775017, "users": 1361,
            "unsupported": 2603215, "checkins": 1759783, "closed": 1757866},
    "quarter": {"attempts": 2317184, "checkouts": 2023567, "denials": 293617, "users": 978,
                "unsupported": 276031, "checkins": 280789, "closed": 280555},
    "month": {"attempts": 900195, "checkouts": 764876, "denials": 135319, "users": 886,
              "unsupported": 101849, "checkins": 98848, "closed": 98634},
}


def sql_kpis(database, query: Query) -> dict:
    query, period = apply_period(query)
    connection = connect(database, readonly=True)
    try:
        where = ["TRUE"]
        args: list = []
        if query.start:
            where.append("ts_msk >= %s")
            args.append(query.start)
        if query.end:
            where.append("ts_msk <= %s")
            args.append(query.end)
        clause = " AND ".join(where)
        event_clause = clause + " AND kind IN ('out','in','denied','queued','unsupported')"
        events = connection.execute(
            f"""
            SELECT COUNT(*) FILTER (WHERE kind IN ('out', 'denied', 'queued')) AS attempts,
                   COUNT(*) FILTER (WHERE kind = 'out') AS checkouts,
                   COUNT(*) FILTER (WHERE kind = 'denied') AS denials,
                   COUNT(*) FILTER (WHERE kind = 'in') AS checkins,
                   COUNT(*) FILTER (WHERE kind = 'unsupported') AS unsupported,
                   COUNT(DISTINCT NULLIF(username_fold, '')) AS users
            FROM events WHERE {event_clause}
            """,
            args,
        ).fetchone()
        session_where, session_args = _session_where(query)
        sessions = connection.execute(
            f"""
            SELECT COUNT(*) FILTER (WHERE status = 'closed') AS closed
            FROM sessions WHERE {session_where}
            """,
            session_args,
        ).fetchone()
        class_sql = denial_class_sql()
        classes = {
            row["class"] or "unknown": int(row["events"] or 0)
            for row in connection.execute(
                f"""
                SELECT {class_sql} AS class, COUNT(*) AS events
                FROM events WHERE {event_clause} AND kind = 'denied'
                GROUP BY 1
                """,
                args,
            )
        }
        return {
            "period": period,
            "attempts": int(events["attempts"] or 0),
            "checkouts": int(events["checkouts"] or 0),
            "denials": int(events["denials"] or 0),
            "checkins": int(events["checkins"] or 0),
            "unsupported": int(events["unsupported"] or 0),
            "users": int(events["users"] or 0),
            "closed": int(sessions["closed"] or 0),
            "classes": classes,
            "class_sum": sum(classes.values()),
        }
    finally:
        connection.close()


def _pack_value(pack: dict, fact_id: str):
    for item in pack.get("facts") or []:
        if item.get("id") == fact_id:
            return (item.get("payload") or {}).get("value")
    return None


def compare_sql(pack: dict, sql: dict, overview: dict, denials: dict, lifecycle: dict) -> dict:
    mismatches = []
    mapping = {
        "attempts": _pack_value(pack, "kpi.attempts"),
        "checkouts": _pack_value(pack, "kpi.checkouts"),
        "denials": _pack_value(pack, "kpi.denials"),
        "checkins": _pack_value(pack, "kpi.checkins"),
        "unsupported": _pack_value(pack, "kpi.unsupported"),
        "users": _pack_value(pack, "kpi.users"),
    }
    for key, packed in mapping.items():
        if int(packed or 0) != int(sql.get(key) or 0):
            mismatches.append(f"{key}: пакет {packed}, SQL {sql.get(key)}")
        api_value = (overview.get("totals") or {}).get(key)
        if key != "users" and api_value is not None and int(api_value) != int(sql.get(key) or 0):
            mismatches.append(f"{key}: API {api_value}, SQL {sql.get(key)}")
    closed = ((lifecycle.get("sessions") or {}).get("closed"))
    if closed is not None and int(closed) != int(sql.get("closed") or 0):
        mismatches.append(f"closed: lifecycle {closed}, SQL {sql.get('closed')}")
    if int(denials.get("class_sum") or 0) != int(sql.get("denials") or 0):
        mismatches.append("сумма классов отказов не равна DENIED")
    if sql.get("class_sum") != sql.get("denials"):
        mismatches.append("SQL-сумма классов не равна DENIED")
    return {"ok": not mismatches, "mismatches": mismatches, "sql": sql, "pack": mapping}


def score_report(report: dict, pack: dict, sql: dict) -> dict:
    body = (report or {}).get("report") or report or {}
    recs = body.get("recommendations") or []
    issues = check_recommendations(recs, pack)
    summary = str(body.get("summary") or "")
    formatted = {
        "attempts": format(int(sql["attempts"]), ",").replace(",", " "),
        "checkouts": format(int(sql["checkouts"]), ",").replace(",", " "),
        "denials": format(int(sql["denials"]), ",").replace(",", " "),
    }
    factual = all(token in summary for token in formatted.values()) and not issues
    classes_present = {row["class"] for row in pack.get("classes") or [] if row.get("events")}
    rec_classes = {item.get("reason_class") for item in recs}
    covered = classes_present <= rec_classes or (
        "capacity" in classes_present and rec_classes & {"capacity", "capacity_unknown"}
        and (classes_present - {"capacity"}) <= rec_classes
    )
    specific = all(
        recommendation_complete(item) and item.get("metric") and len(str(item.get("action") or "")) >= 40
        for item in recs
    ) if recs else False
    purchase_safe = not any(
        item.get("reason_class") in {"access", "version"} and PURCHASE_RE.search(str(item.get("action") or ""))
        for item in recs
    )
    unconfirmed = [item for item in recs if not item.get("confirmed")]
    checks_marked = all(item.get("verification_actions") for item in unconfirmed)
    useful = bool(recs) and covered and purchase_safe and checks_marked
    return {
        "factual_accuracy": factual,
        "specificity": specific,
        "usefulness": useful,
        "classes_covered": covered,
        "purchase_safe": purchase_safe,
        "unconfirmed": len(unconfirmed),
        "verification_marked": checks_marked,
        "recommendation_issues": issues,
        "recommendations": len(recs),
        "hypotheses": len(body.get("hypotheses") or []),
    }


def evaluate_period(database, period: str, *, run_llm: bool = False, timeout: int = 420) -> dict:
    query = query_from_values(period=period)
    sql = sql_kpis(database, query)
    overview = analytics(database, query)
    denials = denial_report(database, query)
    lifecycle = lifecycle_report(database, query)
    pack = fact_pack(database, query)
    pack_again = fact_pack(database, query)
    comparison = compare_sql(pack, sql, overview, denials, lifecycle)
    control = CONTROL.get(period) or {}
    control_mismatch = [
        f"{key}: SQL {sql.get(key)}, контроль {value}"
        for key, value in control.items() if int(sql.get(key) or 0) != int(value)
    ]
    fact_only = validate_report({"hypotheses": []}, pack)
    llm = {"ran": False}
    if run_llm:
        started = start_report(database, query, force=True)
        deadline = time.time() + timeout
        payload = job_status(started["id"], database)
        while time.time() < deadline and payload and payload.get("status") == "running":
            time.sleep(1)
            payload = job_status(started["id"], database)
        llm = {
            "ran": True,
            "id": started["id"],
            "status": (payload or {}).get("status"),
            "model": (payload or {}).get("model"),
            "error": (payload or {}).get("error"),
            "finished_at": (payload or {}).get("finished_at"),
            "result": (payload or {}).get("result"),
        }
    latest = latest_report(database, query)
    stored = ((latest.get("report") or {}).get("result") or {})
    llm_result = llm.get("result") or stored
    scored_source = llm_result if llm.get("ran") and llm.get("status") == "done" else (stored if stored and not latest.get("stale") else fact_only)
    scored = score_report(scored_source, pack, sql)
    replay = None
    body = (scored_source or {}).get("report") or {}
    if body:
        replay = validate_report({"hypotheses": body.get("hypotheses") or []}, pack)
    return {
        "period": period,
        "bounds": {"from_day": sql["period"].get("from_day"), "to_day": sql["period"].get("to_day")},
        "sql_match": comparison["ok"],
        "sql_mismatches": comparison["mismatches"],
        "control_match": not control_mismatch,
        "control_mismatches": control_mismatch,
        "pack_reproducible": pack.get("pack_id") == pack_again.get("pack_id"),
        "fact_only_ok": fact_only.get("ok"),
        "fact_only_quality": fact_only.get("quality"),
        "llm": {key: llm.get(key) for key in ("ran", "id", "status", "model", "error", "finished_at")},
        "stale": latest.get("stale"),
        "score": scored,
        "replay_same_recommendations": (
            None if replay is None else replay.get("report", {}).get("recommendations") == body.get("recommendations")
        ),
        "sql": {key: sql[key] for key in ("attempts", "checkouts", "denials", "users", "unsupported", "checkins", "closed", "class_sum")},
        "sample_recommendations": [
            {key: item.get(key) for key in ("priority", "reason_class", "server", "feature", "metric", "confirmed", "fact_ids")}
            for item in ((scored_source.get("report") or scored_source).get("recommendations") or [])[:5]
        ],
    }


def evaluate_all(database=None, *, run_llm: bool = False) -> dict:
    periods = [evaluate_period(database, period, run_llm=run_llm) for period in ("month", "quarter", "all")]
    return {
        "ok": all(item["sql_match"] and item["control_match"] and item["pack_reproducible"] and item["fact_only_ok"]
                  and item["score"]["factual_accuracy"] and item["score"]["purchase_safe"]
                  and item["score"]["verification_marked"] for item in periods),
        "periods": periods,
    }


def main() -> None:
    import argparse
    from analyzer.envfile import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description="Сверка LLM-отчёта с SQL")
    parser.add_argument("--run-llm", action="store_true")
    parser.add_argument("--period", choices=("month", "quarter", "all"))
    args = parser.parse_args()
    if args.period:
        payload = evaluate_period(None, args.period, run_llm=args.run_llm)
    else:
        payload = evaluate_all(None, run_llm=args.run_llm)
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
