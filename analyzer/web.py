"""Отчётный экран: сводка обращений за лицензией по времени МСК."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from analyzer.advice import advise
from analyzer.analytics import analytics, export_ranking_csv, ranking_page
from analyzer.capacity import assess
from analyzer.deep_advice import cancel_job, job_status, latest_report, render_markdown, start_report
from analyzer.insights import denial_report, event_page, export_summary_csv, lifecycle_report, pools_report
from analyzer.ollama_client import status as llm_status
from analyzer.service import (
    concurrency,
    denials,
    export_csv,
    meta,
    query_from_values,
    session_rows,
    start_ingest,
    stop_ingest,
    summary,
    timeline,
    user_events,
    users,
)

STATIC = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    from analyzer.store import async_connect

    connection = await async_connect()
    await connection.close()
    if os.environ.get("ANALYZER_INGEST") == "1":
        start_ingest()
    try:
        yield
    finally:
        stop_ingest()


app = FastAPI(title="Лицензии Model Studio", lifespan=_lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def _no_store(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "analytics.html")


@app.get("/analytics")
def analytics_page() -> FileResponse:
    return FileResponse(STATIC / "analytics.html")


def _query(
    from_: str | None,
    to: str | None,
    servers: str | None,
    feature: str | None,
    user: str | None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
):
    return query_from_values(
        from_=from_,
        to=to,
        servers=servers,
        feature=feature,
        user=user,
        exact=exact,
        denial_class=denial_class,
        period=period,
        detail=detail,
    )


@app.get("/api/meta")
def api_meta() -> dict:
    return meta(None)


@app.get("/api/analytics")
def api_analytics(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
) -> dict:
    try:
        query = _query(from_, to, servers, feature, user, exact, denial_class, period, detail)
    except ValueError as exc:
        raise HTTPException(422, "Некорректный период") from exc
    return analytics(None, query)


def _report_query(
    from_: str | None,
    to: str | None,
    servers: str | None,
    feature: str | None,
    user: str | None,
    exact: str | None,
    denial_class: str | None,
    period: str | None,
    detail: str | None,
):
    try:
        return _query(from_, to, servers, feature, user, exact, denial_class, period, detail)
    except ValueError as exc:
        raise HTTPException(422, "Некорректный период") from exc


@app.get("/api/analytics/denials")
def api_analytics_denials(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
) -> dict:
    return denial_report(None, _report_query(from_, to, servers, feature, user, exact, denial_class, period, detail))


@app.get("/api/analytics/lifecycle")
def api_analytics_lifecycle(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
    long_hold_hours: float | None = None,
    work_start: int | None = None,
    work_end: int | None = None,
    night_start: int | None = None,
) -> dict:
    return lifecycle_report(
        None,
        _report_query(from_, to, servers, feature, user, exact, denial_class, period, detail),
        long_hold_hours=long_hold_hours,
        work_start=work_start,
        work_end=work_end,
        night_start=night_start,
    )


@app.get("/api/analytics/pools")
def api_analytics_pools(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
) -> dict:
    return pools_report(None, _report_query(from_, to, servers, feature, user, exact, denial_class, period, detail))


@app.get("/api/analytics/events")
def api_analytics_events(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    detail: str | None = None,
    kind: str | None = None,
    limit: int = 50,
    offset: int = 0,
    weekday: int | None = None,
    hour: int | None = None,
) -> dict:
    return event_page(
        None,
        _report_query(from_, to, servers, feature, user, exact, denial_class, period, detail),
        kind=kind,
        limit=limit,
        offset=offset,
        weekday=weekday,
        hour=hour,
    )


@app.get("/api/analytics/ranking")
def api_analytics_ranking(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    kind: str = "users",
    offset: int = 0,
    limit: int = 50,
    sort: str = "attempts",
    dir: str = "desc",
) -> dict:
    return ranking_page(
        None,
        _report_query(from_, to, servers, feature, user, exact, denial_class, period, None),
        kind=kind,
        offset=offset,
        limit=limit,
        sort=sort,
        direction=dir,
    )


@app.get("/api/analytics/ranking.csv")
def api_analytics_ranking_csv(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    kind: str = "users",
    sort: str = "attempts",
    dir: str = "desc",
) -> StreamingResponse:
    filename = f"modelstudio-ranking-{kind}-{sort}.csv"
    return StreamingResponse(
        export_ranking_csv(
            None,
            _report_query(from_, to, servers, feature, user, exact, denial_class, period, None),
            kind=kind,
            sort=sort,
            direction=dir,
        ),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.get("/api/summary")
def api_summary(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return summary(None, _query(from_, to, servers, feature, user))


@app.get("/api/timeline")
def api_timeline(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return timeline(None, _query(from_, to, servers, feature, user))


@app.get("/api/concurrency")
def api_concurrency(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return concurrency(None, _query(from_, to, servers, feature, user))


@app.get("/api/users")
def api_users(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return users(None, _query(from_, to, servers, feature, user))


@app.get("/api/events")
def api_events(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    exact: str | None = None,
    limit: int = 500,
    offset: int = 0,
) -> dict:
    return user_events(None, _query(from_, to, servers, feature, None, exact), limit=limit, offset=offset)


@app.get("/api/capacity")
def api_capacity(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return assess(None, _query(from_, to, servers, feature, user))


@app.get("/api/llm")
def api_llm() -> dict:
    return llm_status()


@app.get("/api/advice")
def api_advice(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return advise(None, _query(from_, to, servers, feature, user))


@app.get("/api/denials")
def api_denials(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return denials(None, _query(from_, to, servers, feature, user))


@app.get("/api/sessions")
def api_sessions(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
) -> dict:
    return session_rows(None, _query(from_, to, servers, feature, user))


@app.get("/api/export.csv")
def api_export(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
) -> StreamingResponse:
    return StreamingResponse(
        export_csv(None, _query(from_, to, servers, feature, user, exact, denial_class, period)),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=modelstudio-licenses-msk.csv"},
    )


@app.get("/api/export/summary.csv")
def api_export_summary(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
) -> StreamingResponse:
    return StreamingResponse(
        export_summary_csv(None, _query(from_, to, servers, feature, user, exact, denial_class, period)),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=modelstudio-analytics-summary.csv"},
    )


@app.post("/api/llm/report")
def api_llm_report_start(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
    force: bool = False,
) -> dict:
    return start_report(
        None,
        _report_query(from_, to, servers, feature, user, exact, denial_class, period, None),
        force=force,
    )


@app.get("/api/llm/report")
def api_llm_report_latest(
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    servers: str | None = None,
    feature: str | None = None,
    user: str | None = None,
    exact: str | None = None,
    denial_class: str | None = None,
    period: str | None = None,
) -> dict:
    return latest_report(None, _report_query(from_, to, servers, feature, user, exact, denial_class, period, None))


@app.get("/api/llm/report/{job_id}")
def api_llm_report_job(job_id: str) -> dict:
    payload = job_status(job_id, None)
    if payload is None:
        raise HTTPException(404, "Задача не найдена")
    return payload


@app.post("/api/llm/report/{job_id}/cancel")
def api_llm_report_cancel(job_id: str) -> dict:
    return cancel_job(job_id)


@app.get("/api/llm/report/{job_id}/markdown")
def api_llm_report_markdown(job_id: str):
    payload = job_status(job_id, None)
    if payload is None:
        raise HTTPException(404, "Задача не найдена")
    from fastapi.responses import PlainTextResponse

    return PlainTextResponse(render_markdown(payload), media_type="text/markdown; charset=utf-8")


@app.post("/api/reload")
async def api_reload() -> dict:
    start_ingest()
    return meta()
