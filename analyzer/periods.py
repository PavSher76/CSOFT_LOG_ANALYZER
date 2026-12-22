"""Скользящие отчётные периоды относительно последней даты пользовательского события в МСК."""

from __future__ import annotations

from datetime import date, datetime, timedelta

from analyzer.timezones import MSK

CALC_VERSION = "todo2-2"
MONTH_DAYS = 30
QUARTER_DAYS = 90
PERIODS = ("month", "quarter", "all")
PERIOD_RU = {
    "month": "Последний месяц",
    "quarter": "Последний квартал",
    "all": "Весь период",
    "custom": "Произвольный период",
}


def parse_day(value: str | None) -> date | None:
    if not value:
        return None
    return date.fromisoformat(value[:10])


def day_start(day: date) -> str:
    return datetime(day.year, day.month, day.day, 0, 0, 0, tzinfo=MSK).isoformat(timespec="seconds")


def day_end(day: date) -> str:
    return datetime(day.year, day.month, day.day, 23, 59, 59, tzinfo=MSK).isoformat(timespec="seconds")


def inclusive_days(start: date, end: date) -> int:
    return (end - start).days + 1


def shift_day(day: date, offset: int) -> date:
    return day + timedelta(days=offset)


def granularity_for(period: str, start: date | None, end: date | None, detail: str | None = None) -> str:
    if detail in {"hour", "day", "week", "month"}:
        return detail
    if period == "month":
        return "day"
    if period == "quarter":
        return "week"
    if period == "all":
        return "month"
    if start and end:
        span = inclusive_days(start, end)
        if span <= 2:
            return "hour"
        if span <= 45:
            return "day"
        if span <= 180:
            return "week"
        return "month"
    return "day"


def resolve_period(
    *,
    period: str | None,
    from_: str | None,
    to: str | None,
    first_msk: str | None,
    last_msk: str | None,
    detail: str | None = None,
) -> dict:
    """Считает границы периода. Обе календарные даты МСК входят в выборку."""
    first_day = parse_day(first_msk)
    last_day = parse_day(last_msk)
    last_stamp = last_msk
    incomplete_last_day = bool(last_stamp and last_stamp[11:19] < "23:59:59")
    empty = first_day is None or last_day is None
    chosen = (period or "").strip().lower() or None
    custom = bool(from_ or to)
    if custom:
        chosen = "custom"
    elif chosen not in PERIODS:
        chosen = "month" if not empty else "all"

    notes: list[str] = []
    if empty:
        return {
            "period": chosen or "all",
            "period_ru": PERIOD_RU.get(chosen or "all", PERIOD_RU["custom"]),
            "from": None,
            "to": None,
            "from_day": None,
            "to_day": None,
            "days": 0,
            "granularity": "day",
            "detail": detail,
            "history_from": first_msk,
            "history_to": last_msk,
            "incomplete_last_day": False,
            "short_history": False,
            "empty": True,
            "previous": None,
            "notes": ["В базе нет пользовательских событий с известным временем МСК."],
        }

    if chosen == "custom":
        start_day = parse_day(from_) or first_day
        end_day = parse_day(to) or last_day
        if start_day > end_day:
            start_day, end_day = end_day, start_day
        start_day = max(start_day, first_day)
        end_day = min(end_day, last_day)
    elif chosen == "all":
        start_day, end_day = first_day, last_day
    else:
        length = MONTH_DAYS if chosen == "month" else QUARTER_DAYS
        end_day = last_day
        start_day = shift_day(end_day, 1 - length)
        if start_day < first_day:
            start_day = first_day
            notes.append("История короче выбранного периода: начало сдвинуто к первой доступной дате.")

    days = inclusive_days(start_day, end_day) if start_day <= end_day else 0
    short_history = chosen in {"month", "quarter"} and days < (MONTH_DAYS if chosen == "month" else QUARTER_DAYS)
    if incomplete_last_day and end_day == last_day:
        notes.append(
            f"Последний день {end_day.isoformat()} неполный: последняя запись {last_stamp}."
        )
    previous = _previous_window(chosen, start_day, end_day, first_day, last_day)
    return {
        "period": chosen,
        "period_ru": PERIOD_RU.get(chosen, PERIOD_RU["custom"]),
        "from": day_start(start_day),
        "to": day_end(end_day),
        "from_day": start_day.isoformat(),
        "to_day": end_day.isoformat(),
        "days": days,
        "granularity": granularity_for(chosen, start_day, end_day, detail),
        "detail": detail,
        "history_from": first_msk,
        "history_to": last_msk,
        "incomplete_last_day": incomplete_last_day and end_day == last_day,
        "short_history": short_history,
        "empty": days == 0,
        "previous": previous,
        "notes": notes,
        "calc_version": CALC_VERSION,
    }


def _previous_window(period: str, start: date, end: date, first: date, last: date) -> dict | None:
    if period == "all":
        return {
            "available": True,
            "complete": True,
            "mode": "long_term",
            "from_day": first.isoformat(),
            "to_day": last.isoformat(),
            "notes": ["Для всего периода сравнение строится по месяцам и кварталам истории."],
        }
    length = inclusive_days(start, end)
    prev_end = shift_day(start, -1)
    prev_start = shift_day(prev_end, 1 - length)
    if prev_end < first:
        return {
            "available": False,
            "complete": False,
            "mode": "previous",
            "from_day": None,
            "to_day": None,
            "from": None,
            "to": None,
            "notes": ["Предыдущий сопоставимый период журналами не покрыт."],
        }
    covered_start = max(prev_start, first)
    complete = covered_start == prev_start and prev_end <= last
    notes = []
    if not complete:
        notes.append(
            "Предыдущий период покрыт журналами не полностью: "
            f"доступно {inclusive_days(covered_start, prev_end)} из {length} дней, "
            f"с {covered_start.isoformat()} по {prev_end.isoformat()}."
        )
    return {
        "available": True,
        "complete": complete,
        "mode": "previous",
        "from_day": covered_start.isoformat(),
        "to_day": prev_end.isoformat(),
        "from": day_start(covered_start),
        "to": day_end(prev_end),
        "days": inclusive_days(covered_start, prev_end),
        "requested_from_day": prev_start.isoformat(),
        "notes": notes,
    }


def compare_values(current: float | int | None, previous: float | int | None) -> dict:
    if current is None or previous is None:
        return {"current": current, "previous": previous, "delta": None, "ratio": None}
    delta = current - previous
    ratio = None if previous == 0 else delta / previous
    return {"current": current, "previous": previous, "delta": delta, "ratio": ratio}
