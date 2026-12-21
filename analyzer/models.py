"""Общие структуры разобранного журнала."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class LogEvent:
    server_id: str
    source_file: str
    line_no: int
    ts_utc: str
    ts_msk: str
    ts_local: str
    offset_minutes: int
    tz_label: str
    tz_source: str
    daemon: str
    kind: str
    feature: str | None
    username: str | None
    client_host: str | None
    count: int
    reason: str | None
    error_code: str | None
    raw: str
    generation: int = 0
    record_no: int = 0


@dataclass
class ServerParse:
    server_id: str
    source_file: str
    hostname: str | None
    tz_label: str | None
    tz_source: str | None
    offset_minutes: int | None
    warnings: list[str] = field(default_factory=list)
    events: list[LogEvent] = field(default_factory=list)

    @property
    def user_event_count(self) -> int:
        return sum(1 for event in self.events if event.kind in USER_KINDS)


@dataclass
class Session:
    server_id: str
    feature: str
    username: str
    client_host: str | None
    count: int
    start_utc: str
    end_utc: str | None
    start_msk: str
    end_msk: str | None
    effective_end_msk: str
    effective_end_utc: str
    duration_sec: int
    status: str


USER_KINDS = frozenset({"out", "in", "denied", "queued", "unsupported"})
LIFECYCLE_KINDS = frozenset({"started", "shutdown"})
