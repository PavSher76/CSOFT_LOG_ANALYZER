"""Разбор подписи часового пояса из журнала FLEXlm и перевод в МСК."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# Имена поясов Windows, которые lmgrd пишет в Start-Date на серверах CSoft.
WINDOWS_TO_IANA = {
    "Kaliningrad Standard Time": "Europe/Kaliningrad",
    # Старые имена Windows до переименования в Russian Standard Time. TZ 2 — Москва, UTC+3.
    "Russia TZ 1 Standard Time": "Europe/Kaliningrad",
    "Russia TZ 2 Standard Time": "Europe/Moscow",
    "Russian Standard Time": "Europe/Moscow",
    "Russia Time Zone 3": "Europe/Samara",
    "Ekaterinburg Standard Time": "Asia/Yekaterinburg",
    "Yekaterinburg Standard Time": "Asia/Yekaterinburg",
    "Omsk Standard Time": "Asia/Omsk",
    "Novosibirsk Standard Time": "Asia/Novosibirsk",
    "North Asia Standard Time": "Asia/Krasnoyarsk",
    "North Asia East Standard Time": "Asia/Irkutsk",
    "Transbaikal Standard Time": "Asia/Chita",
    "Yakutsk Standard Time": "Asia/Yakutsk",
    "Vladivostok Standard Time": "Asia/Vladivostok",
    "Magadan Standard Time": "Asia/Magadan",
    "Sakhalin Standard Time": "Asia/Sakhalin",
    "Russia Time Zone 10": "Asia/Srednekolymsk",
    "Russia Time Zone 11": "Asia/Anadyr",
    "Kamchatka Standard Time": "Asia/Kamchatka",
    "Eastern Standard Time": "America/New_York",
    "Eastern Daylight Time": "America/New_York",
    "Central Standard Time": "America/Chicago",
    "Central Daylight Time": "America/Chicago",
    "GMT Standard Time": "Europe/London",
    "Greenwich Standard Time": "Atlantic/Reykjavik",
    "W. Europe Standard Time": "Europe/Berlin",
    "Central Europe Standard Time": "Europe/Budapest",
    "China Standard Time": "Asia/Shanghai",
    "Tokyo Standard Time": "Asia/Tokyo",
    "Московское время": "Europe/Moscow",
    "Екатеринбургское время": "Asia/Yekaterinburg",
}

ABBREV_TO_IANA = {
    "msk": "Europe/Moscow",
    "мск": "Europe/Moscow",
    "yekt": "Asia/Yekaterinburg",
    "екат": "Asia/Yekaterinburg",
    "omst": "Asia/Omsk",
    "krat": "Asia/Krasnoyarsk",
    "irkt": "Asia/Irkutsk",
    "yakt": "Asia/Yakutsk",
    "vlat": "Asia/Vladivostok",
    "magt": "Asia/Magadan",
    "samt": "Europe/Samara",
    "pett": "Asia/Kamchatka",
}

_WINDOWS_SORTED = sorted(WINDOWS_TO_IANA, key=len, reverse=True)

_OFFSET_IN_TEXT = re.compile(
    r"(?:UTC|GMT)\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?",
    re.IGNORECASE,
)
_BARE_OFFSET = re.compile(r"([+-])(\d{2}):?(\d{2})")


def moscow_tz() -> tzinfo:
    try:
        return ZoneInfo("Europe/Moscow")
    except ZoneInfoNotFoundError:
        return timezone(timedelta(hours=3))


MSK = moscow_tz()


@dataclass(frozen=True)
class TzMatch:
    tz: tzinfo
    label: str
    iana: str | None


def format_offset(minutes: int) -> str:
    sign = "+" if minutes >= 0 else "-"
    absolute = abs(int(minutes))
    return f"UTC{sign}{absolute // 60:02d}:{absolute % 60:02d}"


def msk_relation(offset_minutes: int) -> str:
    delta = int(offset_minutes) - 180
    if delta == 0:
        return "совпадает с МСК"
    hours = abs(delta) / 60
    text = f"{hours:g}"
    if delta > 0:
        return f"опережает МСК на {text}\u00a0ч"
    return f"отстаёт от МСК на {text}\u00a0ч"


def offset_minutes_at(tz: tzinfo, when: datetime) -> int:
    probe = when.replace(tzinfo=None)
    aware = probe.replace(tzinfo=tz)
    delta = aware.utcoffset()
    if delta is None:
        raise ValueError("у пояса нет смещения")
    return int(delta.total_seconds() // 60)


def _fixed(sign: str, hours: str, minutes: str | None, label: str) -> TzMatch:
    total = int(hours) * 60 + int(minutes or 0)
    if sign == "-":
        total = -total
    return TzMatch(timezone(timedelta(minutes=total)), label, None)


def _iana(name: str, label: str) -> TzMatch | None:
    try:
        return TzMatch(ZoneInfo(name), label, name)
    except ZoneInfoNotFoundError:
        return None


def resolve_tz_label(label: str) -> TzMatch | None:
    """Понять пояс по строке из журнала. Числовое смещение важнее имени."""
    raw = " ".join(label.strip().split())
    if not raw:
        return None
    folded = raw.casefold()
    if folded in {"z", "utc", "gmt", "utc+0", "gmt+0"}:
        return TzMatch(timezone.utc, raw, "UTC")

    iana = _iana(raw, raw)
    if iana is not None:
        return iana

    found = _OFFSET_IN_TEXT.search(raw)
    if found:
        return _fixed(found.group(1), found.group(2), found.group(3), raw)

    if re.fullmatch(r"[+-]\d{2}:?\d{2}", raw) or re.fullmatch(r"[+-]\d{2}", raw):
        match = _BARE_OFFSET.fullmatch(raw) or re.fullmatch(r"([+-])(\d{2})", raw)
        if match:
            minutes = match.group(3) if match.lastindex and match.lastindex >= 3 else None
            return _fixed(match.group(1), match.group(2), minutes, raw)

    bare = _BARE_OFFSET.search(raw)
    if bare and not re.search(r"[A-Za-zА-Яа-я]", raw):
        return _fixed(bare.group(1), bare.group(2), bare.group(3), raw)

    for name in _WINDOWS_SORTED:
        if name.casefold() in folded:
            match = _iana(WINDOWS_TO_IANA[name], raw)
            if match is not None:
                return match

    abbrev = ABBREV_TO_IANA.get(folded)
    if abbrev:
        return _iana(abbrev, raw)
    return None
