"""Кэш отчётов, ограничение тяжёлых запросов и единый ключ выборки."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict

from analyzer.periods import CALC_VERSION
from analyzer.service import Query, stream_concurrency
from analyzer.store import connect

_CACHE: OrderedDict[str, tuple[float, dict]] = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_LIMIT = 48
_HEAVY = threading.BoundedSemaphore(2)
_META_LOCK = threading.Lock()
HEAVY_TIMEOUT = 120


def query_key(query: Query, version: str, block: str) -> str:
    payload = {
        "block": block,
        "version": version,
        "calc": CALC_VERSION,
        "start": query.start,
        "end": query.end,
        "servers": sorted(query.servers) if query.servers is not None else None,
        "feature": query.feature,
        "user": query.user,
        "exact": query.exact,
        "denial_class": query.denial_class,
        "period": query.period,
        "detail": query.detail,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def current_version(database=None) -> str:
    connection = connect(database, readonly=True)
    try:
        ingested = connection.execute("SELECT value FROM meta WHERE key = 'ingested_at'").fetchone()
        built = connection.execute("SELECT value FROM meta WHERE key = 'aggregates_built_at'").fetchone()
        return f"{CALC_VERSION}:{ingested[0] if ingested else ''}:{built[0] if built else ''}"
    finally:
        connection.close()


def cache_get(key: str) -> dict | None:
    with _CACHE_LOCK:
        item = _CACHE.get(key)
        if not item:
            return None
        _CACHE.move_to_end(key)
        return item[1]


def cache_put(key: str, value: dict) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.time(), value)
        _CACHE.move_to_end(key)
        while len(_CACHE) > _CACHE_LIMIT:
            _CACHE.popitem(last=False)


def invalidate_cache() -> None:
    with _CACHE_LOCK:
        _CACHE.clear()


def run_heavy(fn, *args, **kwargs):
    acquired = _HEAVY.acquire(timeout=HEAVY_TIMEOUT)
    if not acquired:
        raise TimeoutError("Тяжёлый отчёт занят другим запросом. Повторите позже.")
    try:
        return fn(*args, **kwargs)
    finally:
        _HEAVY.release()


def cached_concurrency(database, query: Query) -> dict:
    version = current_version(database)
    key = query_key(query, version, "concurrency")
    hit = cache_get(key)
    if hit is not None:
        return hit
    payload = run_heavy(stream_concurrency, database, query)
    cache_put(key, payload)
    return payload


def apply_period(query: Query, *, default_period: str | None = None) -> tuple[Query, dict]:
    from analyzer.periods import resolve_period
    from analyzer.service import meta

    info = meta()
    span = info.get("range") or {}
    period_name = query.period or default_period
    if period_name in {"month", "quarter", "all"}:
        resolved = resolve_period(
            period=period_name,
            from_=None,
            to=None,
            first_msk=span.get("from"),
            last_msk=span.get("to"),
            detail=query.detail,
        )
        query = Query(
            start=resolved["from"],
            end=resolved["to"],
            servers=query.servers,
            feature=query.feature,
            user=query.user,
            exact=query.exact,
            denial_class=query.denial_class,
            period=resolved["period"],
            detail=query.detail,
        )
    elif query.start or query.end:
        resolved = resolve_period(
            period="custom",
            from_=query.start,
            to=query.end,
            first_msk=span.get("from"),
            last_msk=span.get("to"),
            detail=query.detail,
        )
    elif period_name:
        resolved = resolve_period(
            period=period_name,
            from_=None,
            to=None,
            first_msk=span.get("from"),
            last_msk=span.get("to"),
            detail=query.detail,
        )
        query = Query(
            start=resolved["from"],
            end=resolved["to"],
            servers=query.servers,
            feature=query.feature,
            user=query.user,
            exact=query.exact,
            denial_class=query.denial_class,
            period=resolved["period"],
            detail=query.detail,
        )
    else:
        resolved = resolve_period(
            period="all" if span else "month",
            from_=span.get("from"),
            to=span.get("to"),
            first_msk=span.get("from"),
            last_msk=span.get("to"),
            detail=query.detail,
        )
        if span:
            query = Query(
                start=query.start or resolved["from"],
                end=query.end or resolved["to"],
                servers=query.servers,
                feature=query.feature,
                user=query.user,
                exact=query.exact,
                denial_class=query.denial_class,
                period=query.period or "all",
                detail=query.detail,
            )
    resolved["data_version"] = current_version()
    resolved["published_at"] = info.get("ingested_at")
    resolved["sources"] = [
        {"server_id": item["server_id"], "source_file": item["source_file"], "first_msk": item["first_msk"], "last_msk": item["last_msk"]}
        for item in info.get("servers") or []
    ]
    resolved["servers_loaded"] = len(info.get("servers") or [])
    return query, resolved
