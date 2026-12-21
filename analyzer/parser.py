"""Разбор debug-журнала FLEXlm сервера лицензий Model Studio.

В обычной строке есть только время суток. Дата приходит метками TIMESTAMP,
Start-Date и датой запуска, а при флаге lmgrd -datestamp — в каждой строке
вместе со смещением. Пояс берётся из Start-Date, из смещения строки или из
явной подписи и переводится в Europe/Moscow.
"""

from __future__ import annotations

import codecs
import re
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

from analyzer.models import USER_KINDS, LogEvent, ServerParse
from analyzer.timezones import MSK, TzMatch, format_offset, offset_minutes_at, resolve_tz_label

BACKWARD_JUMP = 10 * 60

SKIP_NAMES = {
    "timezone_overrides.json",
    "timezone_overrides.example.json",
    ".ds_store",
    ".gitkeep",
}
SKIP_SUFFIXES = {
    ".json",
    ".md",
    ".py",
    ".csv",
    ".zip",
    ".7z",
    ".lic",
    ".nfo",
    ".exe",
    ".dll",
    ".png",
    ".jpg",
    ".jpeg",
    ".xml",
    ".html",
    ".css",
    ".js",
    ".sqlite",
    ".gz",
    ".bak",
    ".ini",
}

_MONTHS = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

_LINE_ISO = re.compile(
    r"^\s*(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+\((?P<daemon>[^)]+)\)\s?(?P<msg>.*)$",
    re.IGNORECASE,
)
_LINE_TOD = re.compile(
    r"^\s*(?P<h>\d{1,2}):(?P<mi>\d{2}):(?P<s>\d{2})\s+\((?P<daemon>[^)]+)\)\s?(?P<msg>.*)$"
)
_ISO_STAMP = re.compile(
    r"(?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})[T ](?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})"
    r"(?:\.\d+)?(?P<off>Z|[+-]\d{2}:?\d{2})?",
    re.IGNORECASE,
)
_START_DATE = re.compile(
    r"Start-Date:\s*(?:[A-Za-z]+\s+)?(?P<mon>[A-Za-z]+)\s+(?P<day>\d{1,2})\s+"
    r"(?P<year>\d{4})\s+(?P<h>\d{1,2}):(?P<mi>\d{2}):(?P<s>\d{2})\s+(?P<tz>.+?)\s*$",
    re.IGNORECASE,
)
_TIMESTAMP = re.compile(r"\bTIMESTAMP\s+(\d{1,2})/(\d{1,2})/(\d{4})\b", re.IGNORECASE)
_STARTED_ON = re.compile(
    r"(FlexNet|FLEXlm|FLEXnet).{0,160}?started on\s+(?P<host>\S+)"
    r".*?\((?P<m>\d{1,2})/(?P<d>\d{1,2})/(?P<y>\d{4})\)",
    re.IGNORECASE,
)
_SERVER_STARTED = re.compile(r"Server started on\s+(?P<host>\S+)", re.IGNORECASE)
_VENDOR_STARTED = re.compile(r"^Started\s+\S+\s+\(pid\s+\d+\)", re.IGNORECASE)
_SHUTDOWN = re.compile(
    r"\bEXITING\b|\bSHUTTING DOWN\b|shutdown requested|Server shutdown",
    re.IGNORECASE,
)
_ACTION = re.compile(
    r"^(?P<kind>OUT|IN|DENIED|DENY|QUEUED|UNSUPPORTED)\s*:\s*(?P<body>.*)$",
    re.IGNORECASE,
)
_FEATURE = re.compile(r'^(?:"(?P<q>[^"]+)"|(?P<bare>\S+))\s*(?P<rest>.*)$')
_REST = re.compile(
    r"^(?P<uh>\S+)(?:\s+\[[^\]]*\])?(?:\s+\((?P<paren>.*)\))?(?:\s+\^\^\^.*)?\s*$"
)
_COUNT = re.compile(r"^(\d+)\s+licenses?$", re.IGNORECASE)
_ERROR_CODE = re.compile(r"\((-?\d+)\s*,")
_HEADER_TZ = re.compile(
    r"^\s*#\s*(?:timezone|time\s*zone|часовой пояс|tz)\s*[:=]\s*(?P<tz>.+?)\s*$",
    re.IGNORECASE,
)
# В журнале перевод строки иногда пропадает, и следующая запись прилипает к версии фичи:
# «NanoCAD_Plus.22.015:58:41 (NANOSOFT) OUT: ...».
_RECORD_START = re.compile(r"\d{1,2}:\d{2}:\d{2}\s+\(")
_TZ_LINE = re.compile(
    r"(?:time\s*zone(?:\s+offset)?|timezone|часовой пояс)\s*[:=]\s*(?P<tz>.+?)\s*$",
    re.IGNORECASE,
)


@dataclass
class _Row:
    line_no: int
    tod: time | None
    explicit_date: date | None
    daemon: str | None
    msg: str
    raw: str
    inline: TzMatch | None
    kind: str | None
    feature: str | None
    username: str | None
    client_host: str | None
    count: int
    reason: str | None
    error_code: str | None
    hostname_hint: str | None
    record_no: int = 0


def detect_log_encoding(path: Path) -> tuple[str, str | None]:
    """Возвращает кодировку и предупреждение, если данные неоднозначны."""
    with path.open("rb") as handle:
        prefix = handle.read(4)
    if prefix.startswith(b"\xff\xfe") or prefix.startswith(b"\xfe\xff"):
        return "utf-16", None
    if prefix.startswith(b"\xef\xbb\xbf"):
        utf8_ok, warning = _utf8_valid(path, skip=3)
        if utf8_ok:
            return "utf-8-sig", warning
        return "cp1251", "UTF-8 BOM есть, но дальше файл не читается как UTF-8; взята Windows-1251."
    utf8_ok, warning = _utf8_valid(path, skip=0)
    if utf8_ok:
        return "utf-8", warning
    return "cp1251", None


def _utf8_valid(path: Path, *, skip: int) -> tuple[bool, str | None]:
    decoder = codecs.getincrementaldecoder("utf-8")()
    warning = None
    with path.open("rb") as handle:
        if skip:
            handle.read(skip)
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            try:
                decoder.decode(chunk)
            except UnicodeDecodeError:
                return False, None
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            return False, "Файл оборван на незавершённом символе UTF-8."
    return True, warning


def read_log_text(path: Path) -> str:
    encoding, _warning = detect_log_encoding(path)
    data = path.read_bytes()
    if encoding.startswith("utf-16"):
        return data.decode(encoding)
    if encoding == "utf-8-sig":
        return data.decode("utf-8-sig")
    try:
        return data.decode(encoding)
    except UnicodeDecodeError:
        return data.decode("cp1251", errors="replace")


def iter_log_files(log_dir: Path) -> list[Path]:
    if not log_dir.is_dir():
        return []
    found: list[Path] = []
    for path in sorted(log_dir.iterdir(), key=lambda item: item.name.casefold()):
        if not path.is_file():
            continue
        if path.name.startswith("."):
            continue
        if path.name.casefold() in SKIP_NAMES:
            continue
        if path.suffix.casefold() in SKIP_SUFFIXES:
            continue
        found.append(path)
    return found


def split_glued(line: str) -> list[str]:
    """Делит физическую строку на записи FLEXlm, если перевод строки потерялся."""
    starts = [item.start() for item in _RECORD_START.finditer(line)]
    if len(starts) <= 1:
        return [line]
    chunks: list[str] = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(line)
        piece = line[:end] if index == 0 else line[start:end]
        piece = piece.strip()
        if piece:
            chunks.append(piece)
    return chunks or [line]


def parse_log_file(path: Path, override: str | None = None) -> ServerParse:
    parsed = _collect(path.name, path.stem, _iter_records_from_path(path), override)
    _encoding, warning = detect_log_encoding(path)
    if warning:
        parsed.warnings.append(warning)
    return parsed


def parse_log_text(
    text: str,
    server_id: str,
    source_file: str,
    override: str | None = None,
) -> ServerParse:
    records = _iter_records_from_text(text)
    return _collect(source_file, server_id, records, override)


def open_log_stream(path: Path, override: str | None = None):
    """Пара (состояние разбора, генератор событий). Состояние полное после конца генератора."""
    running = _Running(path.name, path.stem, override)

    def generate():
        yield from _iter_events(running, _iter_records_from_path(path))
        running.finish()

    _encoding, warning = detect_log_encoding(path)
    if warning:
        running.warnings.append(warning)
    return running, generate()


def _iter_records_from_text(text: str):
    for line_no, line in enumerate(text.splitlines(), start=1):
        raw = line.rstrip("\r")
        if not raw.strip():
            continue
        for record_no, piece in enumerate(split_glued(raw)):
            yield line_no, record_no, piece


def _iter_records_from_path(path: Path):
    with _open_log(path) as handle:
        for line_no, line in enumerate(handle, start=1):
            raw = line.rstrip("\r\n")
            if not raw.strip():
                continue
            for record_no, piece in enumerate(split_glued(raw)):
                yield line_no, record_no, piece


def _open_log(path: Path):
    encoding, _warning = detect_log_encoding(path)
    return path.open("r", encoding=encoding, errors="replace")


class _Running:
    def __init__(self, source_file: str, server_id: str, override: str | None):
        self.source_file = source_file
        self.server_id = server_id
        self.warnings: list[str] = []
        self.hostname: str | None = None
        self.start_decl: TzMatch | None = None
        self.override_match = None
        self.skipped_date = 0
        self.skipped_tz = 0
        self.user_events = 0
        self.first_msk: str | None = None
        self.last_msk: str | None = None
        self.tz_label: str | None = None
        self.tz_source: str | None = None
        self.offset_minutes: int | None = None
        self._offsets: Counter = Counter()
        self._sources: Counter = Counter()
        self._labels: Counter = Counter()
        if override:
            self.override_match = resolve_tz_label(override)
            if self.override_match is None:
                self.warnings.append(f"Пояс из переопределения не распознан: {override}.")

    def note(self, event: LogEvent) -> None:
        if event.kind not in USER_KINDS:
            return
        self.user_events += 1
        self._offsets[event.offset_minutes] += 1
        self._sources[event.tz_source] += 1
        if event.tz_label:
            self._labels[event.tz_label] += 1
        if self.first_msk is None or event.ts_msk < self.first_msk:
            self.first_msk = event.ts_msk
        if self.last_msk is None or event.ts_msk > self.last_msk:
            self.last_msk = event.ts_msk

    def finish(self) -> tuple[str | None, str | None, int | None]:
        if self.skipped_date:
            self.warnings.append(f"{self.skipped_date} событий без даты пропущены.")
        if self.skipped_tz:
            self.warnings.append(
                f"{self.skipped_tz} событий без часового пояса не приведены к МСК. "
                "Добавьте пояс в журнал (Start-Date или -datestamp) либо укажите его "
                f"для {self.source_file} в log_data/timezone_overrides.json."
            )
        if self.user_events == 0:
            self.warnings.append("В файле нет событий выдачи, возврата или отказа.")
        offset = _mode(self._offsets)
        source = _mode(self._sources)
        if len(self._offsets) > 1:
            listed = ", ".join(format_offset(item) for item in sorted(self._offsets))
            self.warnings.append(f"В файле несколько смещений ({listed}). Каждое событие переведено по своему.")
        self.warnings = _collapse_date_warnings(self.warnings)
        self.tz_label = _display_label(self.start_decl, self._labels, offset, source)
        self.tz_source = source
        self.offset_minutes = offset
        return self.tz_label, self.tz_source, self.offset_minutes


def _collect(source_file: str, server_id: str, records, override: str | None) -> ServerParse:
    running, events = _iterate(source_file, server_id, records, override)
    label, source, offset = running.finish()
    return ServerParse(
        server_id=server_id,
        source_file=source_file,
        hostname=running.hostname,
        tz_label=label,
        tz_source=source,
        offset_minutes=offset,
        warnings=running.warnings,
        events=events,
    )


def _iterate(source_file: str, server_id: str, records, override: str | None):
    running = _Running(source_file, server_id, override)
    events: list[LogEvent] = []
    for event in _iter_events(running, records):
        events.append(event)
    return running, events


def _iter_events(running: _Running, records):
    rows: list[_Row] = []
    decls: list[tuple[int, TzMatch, str]] = []
    carry: tuple[TzMatch, str] | None = None
    segment_cap = 250_000
    anchors = 0

    def row_is_anchor(row: _Row) -> bool:
        return row.explicit_date is not None and row.tod is not None

    def recount_anchors() -> None:
        nonlocal anchors
        anchors = sum(1 for item in rows if row_is_anchor(item))

    def flush(*, keep_last: bool, pin: bool = False):
        nonlocal rows, decls, carry
        if not rows:
            return
        dates, date_warnings = _assign_dates(rows)
        running.warnings.extend(date_warnings)
        end = len(rows) - 1 if keep_last and not pin and len(rows) > 1 else len(rows)
        for event in _events_from(running, rows[:end], dates[:end], decls, carry):
            running.note(event)
            yield event
        prior = [item for item in decls if item[0] < end]
        if prior:
            carry = (prior[-1][1], prior[-1][2])
        if pin:
            pinned = None
            for index, row in enumerate(rows):
                if dates[index] is not None and row.tod is not None:
                    pinned = _blank(row.line_no, "")
                    pinned.tod = row.tod
                    pinned.explicit_date = dates[index]
            rows = [pinned] if pinned is not None else []
            decls = []
        elif keep_last and len(rows) > 1:
            last_decls = [(0, match, source) for index, match, source in decls if index == len(rows) - 1]
            rows = [rows[-1]]
            decls = last_decls
        else:
            rows = []
            decls = []
        recount_anchors()

    for line_no, record_no, raw in records:
        header = _HEADER_TZ.match(raw)
        flex = _match_flex(raw)
        if header and flex is None:
            match = resolve_tz_label(header.group("tz"))
            blank = _blank(line_no, raw)
            blank.record_no = record_no
            rows.append(blank)
            if row_is_anchor(blank):
                anchors += 1
            if match:
                decls.append((len(rows) - 1, match, "header"))
            else:
                running.warnings.append(f"Строка {line_no}: пояс в заголовке не распознан ({header.group('tz')}).")
            continue
        if flex is None:
            continue
        row, start_match, tz_line = flex
        row.line_no = line_no
        row.record_no = record_no
        row.raw = raw[:500]
        if row.hostname_hint:
            running.hostname = row.hostname_hint
        rows.append(row)
        if row_is_anchor(row):
            anchors += 1
        index = len(rows) - 1
        if start_match:
            decls.append((index, start_match, "start-date"))
            running.start_decl = start_match
        if row.inline:
            decls.append((index, row.inline, "iso"))
        if tz_line:
            decls.append((index, tz_line, "time-zone-line"))
        if anchors >= 2:
            yield from flush(keep_last=True)
        elif len(rows) >= segment_cap and anchors >= 1:
            yield from flush(keep_last=False, pin=True)
    yield from flush(keep_last=False)


def _events_from(running: _Running, rows, dates, decls, carry):
    kept_kinds = USER_KINDS | {"started", "shutdown"}

    def pick(index: int):
        prior = [item for item in decls if item[0] <= index]
        if prior:
            return prior[-1][1], prior[-1][2]
        if carry:
            return carry
        if running.override_match:
            return running.override_match, "override"
        return None, None

    for index, row in enumerate(rows):
        if row.kind not in kept_kinds:
            continue
        if row.tod is None or dates[index] is None:
            if row.kind in USER_KINDS:
                running.skipped_date += 1
            continue
        if row.inline:
            match, source = row.inline, "iso"
        else:
            match, source = pick(index)
        if match is None or source is None:
            if row.kind in USER_KINDS:
                running.skipped_tz += 1
            continue
        local = datetime.combine(dates[index], row.tod).replace(tzinfo=match.tz)
        try:
            offset = int(local.utcoffset().total_seconds() // 60)  # type: ignore[union-attr]
        except Exception:
            if row.kind in USER_KINDS:
                running.skipped_tz += 1
            continue
        yield LogEvent(
            server_id=running.server_id,
            source_file=running.source_file,
            line_no=row.line_no,
            ts_utc=_iso(local.astimezone(timezone.utc)),
            ts_msk=_iso(local.astimezone(MSK)),
            ts_local=_iso(local),
            offset_minutes=offset,
            tz_label=match.label,
            tz_source=source,
            daemon=row.daemon or "",
            kind=row.kind,
            feature=row.feature,
            username=row.username,
            client_host=row.client_host,
            count=row.count,
            reason=row.reason,
            error_code=row.error_code,
            raw=row.raw,
            record_no=row.record_no,
        )


def _collapse_date_warnings(warnings: list[str]) -> list[str]:
    mismatches = [item for item in warnings if "не сошлась" in item]
    if len(mismatches) <= 1:
        return warnings
    rest = [item for item in warnings if "не сошлась" not in item]
    rest.append(
        f"{len(mismatches)} промежутков между метками даты не сошлись, "
        "оставлена оценка от предыдущей метки."
    )
    return rest


def _display_label(
    start_decl: TzMatch | None,
    labels: Counter | list[str],
    offset: int | None,
    source: str | None,
) -> str | None:
    if start_decl is not None and offset is not None and source == "start-date":
        return start_decl.label
    if start_decl is not None and offset is not None and labels:
        try:
            probe = datetime.now(start_decl.tz)
            if offset_minutes_at(start_decl.tz, probe) == offset:
                return start_decl.label
        except Exception:
            pass
    if labels:
        return _mode(labels)
    if offset is not None:
        return format_offset(offset)
    return start_decl.label if start_decl else None


def _mode(values: Counter | list):
    if not values:
        return None
    counts = values if isinstance(values, Counter) else Counter(values)
    return counts.most_common(1)[0][0]


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="seconds")


def _blank(line_no: int, raw: str) -> _Row:
    return _Row(line_no, None, None, None, "", raw[:500], None, None, None, None, None, 1, None, None, None)


def _match_flex(raw: str) -> tuple[_Row, TzMatch | None, TzMatch | None] | None:
    iso = _LINE_ISO.match(raw)
    tod_match = None if iso else _LINE_TOD.match(raw)
    if iso is None and tod_match is None:
        return None
    inline = None
    explicit: date | None = None
    if iso:
        stamp = _ISO_STAMP.match(iso.group("stamp"))
        if stamp is None:
            return None
        tod = time(int(stamp.group("h")), int(stamp.group("mi")), int(stamp.group("s")))
        explicit = _safe_date(int(stamp.group("y")), int(stamp.group("mo")), int(stamp.group("d")))
        daemon = iso.group("daemon").strip()
        msg = iso.group("msg").strip()
        off = stamp.group("off")
        if off:
            inline = resolve_tz_label(off)
    else:
        assert tod_match is not None
        tod = time(int(tod_match.group("h")), int(tod_match.group("mi")), int(tod_match.group("s")))
        daemon = tod_match.group("daemon").strip()
        msg = tod_match.group("msg").strip()

    start_match = None
    start = _START_DATE.search(msg)
    if start:
        month = _MONTHS.get(start.group("mon")[:3].lower())
        if month:
            explicit = _safe_date(int(start.group("year")), month, int(start.group("day"))) or explicit
        start_match = resolve_tz_label(start.group("tz"))

    if explicit is None:
        ts = _TIMESTAMP.search(msg)
        if ts:
            explicit = _safe_date(int(ts.group(3)), int(ts.group(1)), int(ts.group(2)))

    hostname = None
    started = _STARTED_ON.search(msg)
    if started:
        hostname = started.group("host")
        if explicit is None:
            explicit = _safe_date(int(started.group("y")), int(started.group("m")), int(started.group("d")))

    server_started = _SERVER_STARTED.search(msg)
    if server_started and hostname is None:
        hostname = server_started.group("host")

    tz_line = None
    if start is None:
        tz_found = _TZ_LINE.search(msg)
        if tz_found:
            tz_line = resolve_tz_label(tz_found.group("tz"))

    action = _parse_action(msg)
    if action is None and msg.startswith("T)"):
        # В журнале встречается обломок поля демона: "(lmgrd) T) IN: ...".
        repaired = _parse_action(msg[2:].lstrip())
        if repaired is not None:
            action = repaired
            msg = msg[2:].lstrip()
    kind = action["kind"] if action else _lifecycle(msg)
    row = _Row(
        line_no=0,
        tod=tod,
        explicit_date=explicit,
        daemon=daemon,
        msg=msg,
        raw="",
        inline=inline,
        kind=kind,
        feature=action.get("feature") if action else None,
        username=action.get("username") if action else None,
        client_host=action.get("client_host") if action else None,
        count=action.get("count", 1) if action else 1,
        reason=action.get("reason") if action else None,
        error_code=action.get("error_code") if action else None,
        hostname_hint=hostname,
    )
    return row, start_match, tz_line


def _lifecycle(msg: str) -> str | None:
    if _SHUTDOWN.search(msg):
        return "shutdown"
    if "Start-Date:" in msg:
        return "started"
    if _STARTED_ON.search(msg):
        return "started"
    if _VENDOR_STARTED.match(msg.strip()):
        return "started"
    return None


def _parse_action(msg: str) -> dict | None:
    found = _ACTION.match(msg.strip())
    if not found:
        return None
    kind = found.group("kind").lower()
    if kind == "deny":
        kind = "denied"
    body = found.group("body").strip()
    feat = _FEATURE.match(body)
    if not feat:
        return None
    feature = (feat.group("q") or feat.group("bare") or "").strip()
    if not feature:
        return None
    rest = feat.group("rest").strip()
    username = None
    client_host = None
    reason = None
    count = 1
    if rest.startswith("(") and rest.endswith(")"):
        reason = rest[1:-1].strip()
    elif rest:
        parsed = _REST.match(rest)
        if parsed:
            username, client_host = _split_user(parsed.group("uh"))
            if parsed.group("paren") is not None:
                reason = parsed.group("paren").strip()
        else:
            username, client_host = _split_user(rest.split()[0])
    error_code = None
    if reason:
        count_match = _COUNT.match(reason)
        if count_match:
            count = int(count_match.group(1))
            reason = None
        else:
            code = _ERROR_CODE.search(reason)
            if code:
                error_code = code.group(1)
    return {
        "kind": kind,
        "feature": feature,
        "username": username,
        "client_host": client_host,
        "count": count,
        "reason": reason,
        "error_code": error_code,
    }


def _split_user(token: str) -> tuple[str | None, str | None]:
    token = token.strip().strip(",")
    if not token:
        return None, None
    if "@" not in token:
        return token, None
    user, host = token.split("@", 1)
    return user or None, host or None


def _safe_date(year: int, month: int, day: int) -> date | None:
    try:
        return date(year, month, day)
    except ValueError:
        return None


def _tod_seconds(value: time) -> int:
    return value.hour * 3600 + value.minute * 60 + value.second


def _assign_dates(rows: list[_Row]) -> tuple[list[date | None], list[str]]:
    count = len(rows)
    dates: list[date | None] = [None] * count
    anchors = []
    for index, row in enumerate(rows):
        if row.explicit_date is not None and row.tod is not None:
            dates[index] = row.explicit_date
            anchors.append(index)
    warnings: list[str] = []
    if not anchors:
        if any(row.tod is not None and row.kind in USER_KINDS for row in rows):
            warnings.append("В файле нет метки даты (TIMESTAMP, Start-Date, дата запуска или -datestamp).")
        return dates, warnings

    first = anchors[0]
    cursor = dates[first]
    later = rows[first].tod
    for index in range(first - 1, -1, -1):
        tod = rows[index].tod
        if tod is None or cursor is None or later is None:
            continue
        if _tod_seconds(tod) - _tod_seconds(later) > BACKWARD_JUMP:
            cursor = cursor - timedelta(days=1)
        dates[index] = cursor
        later = tod

    boundaries = anchors + [count]
    for start, end in zip(anchors, boundaries[1:]):
        applied, ok, rolls = _walk_forward(rows, dates, start, end)
        if not ok and end < count:
            backward, back_ok = _walk_backward(rows, dates, start, end)
            if back_ok:
                applied = backward
                ok = True
        for index, value in applied.items():
            dates[index] = value
        if not ok and end < count:
            start_date = dates[start]
            end_date = dates[end]
            quiet_gap = rolls == 0 and start_date is not None and end_date is not None and end_date > start_date
            if not quiet_gap:
                warnings.append(
                    f"Строки {rows[start].line_no}–{rows[end].line_no}: дата между метками не сошлась, "
                    "оставлена оценка от предыдущей метки."
                )
        if end == count and rolls >= 2:
            warnings.append("После последней метки даты больше одних суток, проверьте хвост файла.")
    return dates, warnings


def _walk_forward(rows, dates, start: int, end: int):
    applied: dict[int, date] = {}
    cursor = dates[start]
    prev = rows[start].tod
    rolls = 0
    if cursor is None or prev is None:
        return applied, True, rolls
    for index in range(start + 1, end):
        tod = rows[index].tod
        if tod is None:
            continue
        if _tod_seconds(prev) - _tod_seconds(tod) > BACKWARD_JUMP:
            cursor = cursor + timedelta(days=1)
            rolls += 1
        applied[index] = cursor
        prev = tod
    if end >= len(rows) or dates[end] is None or rows[end].tod is None:
        return applied, True, rolls
    check = cursor
    if _tod_seconds(prev) - _tod_seconds(rows[end].tod) > BACKWARD_JUMP:
        check = check + timedelta(days=1)
    return applied, check == dates[end], rolls


def _walk_backward(rows, dates, start: int, end: int):
    applied: dict[int, date] = {}
    cursor = dates[end]
    later = rows[end].tod
    if cursor is None or later is None:
        return applied, False
    earliest_tod = later
    for index in range(end - 1, start, -1):
        tod = rows[index].tod
        if tod is None:
            continue
        if _tod_seconds(tod) - _tod_seconds(later) > BACKWARD_JUMP:
            cursor = cursor - timedelta(days=1)
        applied[index] = cursor
        later = tod
        earliest_tod = tod
    if rows[start].tod is None or dates[start] is None:
        return applied, False
    check = cursor
    if _tod_seconds(rows[start].tod) - _tod_seconds(earliest_tod) > BACKWARD_JUMP:
        check = check - timedelta(days=1)
    return applied, check == dates[start]
