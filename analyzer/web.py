"""Отчётный экран: сводка обращений за лицензией по времени МСК."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from analyzer.advice import advise
from analyzer.capacity import assess
from analyzer.ollama_client import status as llm_status
from analyzer.service import (
    concurrency,
    denials,
    export_csv,
    meta,
    query_from_values,
    session_rows,
    start_ingest,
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
    start_ingest()
    yield


app = FastAPI(title="Лицензии Model Studio", lifespan=_lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def _no_store(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


def _query(
    from_: str | None,
    to: str | None,
    servers: str | None,
    feature: str | None,
    user: str | None,
    exact: str | None = None,
):
    return query_from_values(from_=from_, to=to, servers=servers, feature=feature, user=user, exact=exact)


@app.get("/api/meta")
def api_meta() -> dict:
    return meta(None)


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
) -> dict:
    return user_events(None, _query(from_, to, servers, feature, None, exact))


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
) -> StreamingResponse:
    return StreamingResponse(
        export_csv(None, _query(from_, to, servers, feature, user)),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=modelstudio-licenses-msk.csv"},
    )


@app.post("/api/reload")
async def api_reload() -> dict:
    start_ingest()
    return meta()
