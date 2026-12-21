"""Сборка сеансов: выдача стыкуется с возвратом в порядке журнала."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from datetime import datetime

from analyzer.models import LogEvent, Session


def build_sessions(events: list[LogEvent]) -> tuple[list[Session], dict[str, int]]:
    by_server: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        by_server[event.server_id].append(event)

    sessions: list[Session] = []
    orphans: dict[str, int] = {}
    for server_id, server_events in by_server.items():
        server_events.sort(key=lambda item: (item.line_no, getattr(item, "record_no", 0), item.ts_utc or ""))
        builder = SessionBuilder()
        for event in server_events:
            builder.add(event)
        last_utc, last_msk = _last_stamp(server_events)
        sessions.extend(builder.finish(last_utc, last_msk))
        if builder.orphans:
            orphans[server_id] = builder.orphans
    return sessions, orphans


def rebuild_sessions(events: list[LogEvent]) -> tuple[list[Session], int]:
    """Собирает сеансы сервера по полной истории, сохраняя поколения журнала."""
    ordered = sorted(
        events,
        key=lambda item: (getattr(item, "generation", 0), item.line_no, getattr(item, "record_no", 0), item.ts_utc or ""),
    )
    builder = SessionBuilder()
    for event in ordered:
        builder.add(event)
    last_utc, last_msk = _last_stamp(ordered)
    return builder.finish(last_utc, last_msk), builder.orphans


class SessionBuilder:
    """Стыкует выдачу и возврат по ходу файла.

    collect=True хранит все сеансы для коротких журналов.
    collect=False отдаёт сеанс, как только он закрыт, и не копит миллионы выдач.
    """

    def __init__(self, *, collect: bool = True) -> None:
        self.collect = collect
        self.sessions: list[Session] = []
        self.open_queues: dict[tuple, list[Session]] = defaultdict(list)
        self.held: dict[tuple, int] = defaultdict(int)
        self.orphans = 0
        self._last_utc: str | None = None
        self._last_msk: str | None = None
        self._ready: list[Session] = []

    def add(self, event: LogEvent) -> list[Session]:
        if event.ts_utc and event.ts_msk:
            self._last_utc = event.ts_utc
            self._last_msk = event.ts_msk
        if event.kind == "out":
            session = _open_session(event)
            self.open_queues[_key(event)].append(session)
            if self.collect:
                self.sessions.append(session)
        elif event.kind == "in":
            self._return(event)
        elif event.kind in {"shutdown", "started"}:
            self._interrupt(event)
        ready = self._ready
        self._ready = []
        return ready

    def finish(self, last_utc: str | None = None, last_msk: str | None = None) -> list[Session]:
        end_utc = last_utc or self._last_utc
        end_msk = last_msk or self._last_msk
        for queue in self.open_queues.values():
            for session in queue:
                session.status = "open"
                session.end_utc = None
                session.end_msk = None
                session.effective_end_utc = end_utc or session.start_utc
                session.effective_end_msk = end_msk or session.start_msk
                session.duration_sec = _seconds(session.start_utc, session.effective_end_utc)
                if not self.collect:
                    self._ready.append(session)
            queue.clear()
        if self.collect:
            return self.sessions
        ready = self._ready
        self._ready = []
        return ready

    def _return(self, event: LogEvent) -> None:
        remaining = max(1, event.count)
        key = _key(event)
        queue = self.open_queues.get(key)
        while remaining > 0 and queue:
            session = queue[0]
            take = min(session.count, remaining)
            if take == session.count:
                queue.pop(0)
                _close(session, event, "closed")
                if not self.collect:
                    self._ready.append(session)
            else:
                closed = replace(session, count=take)
                _close(closed, event, "closed")
                session.count -= take
                if self.collect:
                    self.sessions.append(closed)
                else:
                    self._ready.append(closed)
            remaining -= take
        held = self.held.get(key, 0)
        if remaining > 0 and held > 0:
            take = min(held, remaining)
            self.held[key] = held - take
            remaining -= take
        if remaining:
            self.orphans += remaining

    def _interrupt(self, event: LogEvent) -> None:
        for key, queue in list(self.open_queues.items()):
            for session in queue:
                _close(session, event, "interrupted")
                self.held[key] += session.count
                if not self.collect:
                    self._ready.append(session)
            queue.clear()


def _key(event: LogEvent) -> tuple:
    return (
        event.feature or "",
        (event.username or "").casefold(),
        (event.client_host or "").casefold(),
    )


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


def _last_stamp(events: list[LogEvent]) -> tuple[str | None, str | None]:
    stamped = [event for event in events if event.ts_msk and event.ts_utc]
    if not stamped:
        return None, None
    last = max(stamped, key=lambda event: event.ts_utc)
    return last.ts_utc, last.ts_msk


def _seconds(start: str, end: str) -> int:
    delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    return max(0, int(delta.total_seconds()))
