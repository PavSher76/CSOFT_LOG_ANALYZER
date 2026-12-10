"""Сборка сеансов: выдача стыкуется с возвратом в порядке журнала."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from analyzer.models import USER_KINDS, LogEvent, Session


def build_sessions(events: list[LogEvent]) -> tuple[list[Session], dict[str, int]]:
    by_server: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        by_server[event.server_id].append(event)

    sessions: list[Session] = []
    orphans: dict[str, int] = defaultdict(int)
    for server_id, server_events in by_server.items():
        server_events.sort(key=lambda item: item.line_no)
        last_utc, last_msk = _last_stamp(server_events)
        open_queues: dict[tuple, list[Session]] = defaultdict(list)
        for event in server_events:
            if event.kind == "out":
                session = _open_session(event)
                open_queues[_key(event)].append(session)
                sessions.append(session)
            elif event.kind == "in":
                queue = open_queues.get(_key(event))
                if queue:
                    _close(queue.pop(0), event, "closed")
                else:
                    orphans[server_id] += 1
            elif event.kind in {"shutdown", "started"}:
                _interrupt_open(open_queues, event)
        for queue in open_queues.values():
            for session in queue:
                session.status = "open"
                session.end_utc = None
                session.end_msk = None
                session.effective_end_utc = last_utc or session.start_utc
                session.effective_end_msk = last_msk or session.start_msk
                session.duration_sec = _seconds(session.start_utc, session.effective_end_utc)
    return sessions, dict(orphans)


def _key(event: LogEvent) -> tuple:
    return (event.feature or "", event.username or "", event.client_host or "")


def _open_session(event: LogEvent) -> Session:
    return Session(
        server_id=event.server_id,
        feature=event.feature or "",
        username=event.username or "",
        client_host=event.client_host,
        count=max(1, event.count),
        start_utc=event.ts_utc,
        end_utc=None,
        start_msk=event.ts_msk,
        end_msk=None,
        effective_end_msk=event.ts_msk,
        effective_end_utc=event.ts_utc,
        duration_sec=0,
        status="open",
    )


def _close(session: Session, event: LogEvent, status: str) -> None:
    session.status = status
    session.end_utc = event.ts_utc
    session.end_msk = event.ts_msk
    session.effective_end_utc = event.ts_utc
    session.effective_end_msk = event.ts_msk
    session.duration_sec = _seconds(session.start_utc, event.ts_utc)


def _interrupt_open(open_queues: dict[tuple, list[Session]], event: LogEvent) -> None:
    for queue in open_queues.values():
        for session in queue:
            _close(session, event, "interrupted")
        queue.clear()


def _last_stamp(events: list[LogEvent]) -> tuple[str | None, str | None]:
    stamped = [event for event in events if event.ts_msk and event.ts_utc]
    if not stamped:
        return None, None
    last = max(stamped, key=lambda event: event.ts_utc)
    return last.ts_utc, last.ts_msk


def _seconds(start: str, end: str) -> int:
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    return max(0, int(delta.total_seconds()))
