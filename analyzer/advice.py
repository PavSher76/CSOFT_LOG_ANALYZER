"""Текст оценки: цифры считает журнал, формулировку пишет Ollama."""

from __future__ import annotations

import json
import re
from pathlib import Path

from analyzer.capacity import assess
from analyzer.ollama_client import OllamaError, chat, host, parse_model_json, status
from analyzer.service import Query

SYSTEM = """Ты аналитик серверов лицензий Model Studio (FLEXlm).
Пиши по-русски и только по переданному JSON. Не выдумывай пользователей, фичи и число лицензий.
Поля summary, real_denials, sufficiency, release, not_a_reason_to_buy — это связные абзацы, не числа и не копия входного JSON.
real_denials: кто получил отказ из-за исчерпания мест (класс capacity), на какой фиче и сервере.
sufficiency: хватает ли лицензий. extra — уже посчитанное число, которое стоит добавить на этом сервере. Не увеличивай его.
Если extra равен 0, напиши, что увеличивать количество не нужно.
Если access_denials больше нуля, не пиши, что других отказов нет.
release: кто вернул лицензию, кто держал её дольше рабочего дня и мешал другим, кого прервал перезапуск.
Если status равен closed, лицензию вернули: долгое удержание не называй отсутствием возврата.
Число реальных отказов не пересчитывай: каждая запись denials с class=capacity — один отказ на одном сервере.
not_a_reason_to_buy: отказы по списку доступа. Если таких нет, пустая строка.
recommendations — массив {server, feature, add, text} только для фич с extra больше 0. add копируй из extra.
"""


def advise(database: Path, query: Query) -> dict:
    facts = assess(database, query)
    info = status()
    if not info["ok"]:
        return {"facts": facts, "llm": _down(info)}
    try:
        raw = chat(SYSTEM, json.dumps(_brief(facts), ensure_ascii=False), info["model"])
    except OllamaError as exc:
        return {"facts": facts, "llm": {"ok": False, "host": host(), "model": info.get("model"), "error": str(exc)}}
    parsed = parse_model_json(raw)
    if parsed is None:
        return {
            "facts": facts,
            "llm": {
                "ok": False,
                "host": info["host"],
                "model": info["model"],
                "error": "Модель ответила не в формате оценки. Повторите запрос.",
                "raw": raw[:4000],
            },
        }
    return {
        "facts": facts,
        "llm": {"ok": True, "host": info["host"], "model": info["model"], "text": _public_text(parsed, facts)},
    }


def _down(info: dict) -> dict:
    return {"ok": False, "host": info.get("host") or host(), "model": info.get("model"), "error": info.get("error")}


def _brief(facts: dict) -> dict:
    release = facts["release"]
    holders = []
    for item in release["holders"][:6]:
        longest = item.get("longest") or {}
        holders.append(
            {
                "username": item["username"],
                "hold": item["hold"],
                "longest": item["max_hold"],
                "feature": longest.get("feature"),
                "server": longest.get("server"),
                "status": longest.get("status"),
            }
        )
    return {
        "real_denials": facts["real_denials"],
        "access_denials": facts["access_denials"],
        "other_denials": facts["other_denials"],
        "add_total": facts["add_total"],
        "features": [
            {
                "server": item["server"],
                "feature": item["feature"],
                "peak": item["peak"],
                "pool_at_denial": item["inferred_pool"],
                "capacity_denials": item["capacity_denials"],
                "access_denials": item["access_denials"],
                "queued": item["queued"],
                "extra": item["extra"],
                "denied_users": item["denied_users"],
                "note": item["note"],
            }
            for item in facts["features"]
        ],
        "denials": facts["denial_examples"],
        "release_summary": release["summary"],
        "returned": f"{release['checkins']} из {release['checkouts']}",
        "interrupted": release["interrupted"],
        "holders": holders,
        "rules": facts["rules"],
    }


def _public_text(data: dict, facts: dict) -> dict:
    sufficiency = _sentence(data.get("sufficiency"))
    if facts["access_denials"] and re.search(r"других отказов нет|иных отказов нет", sufficiency, re.IGNORECASE):
        sufficiency = ""
    if facts["add_total"] and re.search(r"увеличивать количество не нужно|увеличивать число лицензий не нужно", sufficiency, re.IGNORECASE):
        sufficiency = ""
    summary = _sentence(data.get("summary"))
    if _summary_conflicts(summary, facts):
        summary = ""
    access = _sentence(data.get("not_a_reason_to_buy"))
    if facts["access_denials"] and "доступ" not in access.lower():
        access = _access_fallback(facts)
    return {
        "summary": summary or _summary_fallback(facts),
        "real_denials": _sentence(data.get("real_denials")) or _capacity_fallback(facts),
        "sufficiency": sufficiency or _sufficiency_fallback(facts),
        "recommendations": _recommendations(data, facts),
        "release": _sentence(data.get("release")) or facts["release"]["summary"],
        "not_a_reason_to_buy": access,
    }


def _recommendations(data: dict, facts: dict) -> list[dict]:
    wording = {}
    for item in data.get("recommendations") or []:
        if not isinstance(item, dict):
            continue
        key = (_str(item.get("server")).casefold(), _str(item.get("feature")).casefold())
        text = _sentence(item.get("text")) or _str(item.get("text"))
        if text:
            wording[key] = text
    rows = []
    for item in facts["features"]:
        if not item["extra"]:
            continue
        key = (item["server"].casefold(), item["feature"].casefold())
        rows.append(
            {
                "server": item["server"],
                "feature": item["feature"],
                "add": item["extra"],
                "text": wording.get(key) or item["note"],
            }
        )
    return rows


def _summary_conflicts(text: str, facts: dict) -> bool:
    low = text.casefold()
    for item in facts["features"]:
        if item["capacity_denials"] != 1:
            continue
        mentions = item["server"].casefold() in low and item["feature"].casefold() in low
        if mentions and re.search(r"\bдва\b|\bдве\b", low):
            return True
    return False


def _summary_fallback(facts: dict) -> str:
    if facts["add_total"]:
        head = (
            f"По журналу не хватает {facts['add_total']} лицензий. "
            f"Реальных отказов из-за нехватки: {facts['real_denials']}, "
            f"по списку доступа: {facts['access_denials']}."
        )
    else:
        head = "По журналу увеличивать число лицензий не нужно."
    return f"{head} {facts['release']['summary']}"


def _capacity_fallback(facts: dict) -> str:
    rows = [
        f"{item['username']} — {item['feature']} на {item['server_id']} ({item['reason_ru']})"
        for item in facts["denial_examples"]
        if item["class"] == "capacity"
    ]
    if not rows:
        return "Отказов из-за исчерпания лицензий нет."
    return "Реальные отказы из-за нехватки мест: " + "; ".join(rows) + "."


def _access_fallback(facts: dict) -> str:
    rows = [
        f"{item['username']} — {item['feature']} на {item['server_id']} ({item['reason_ru']})"
        for item in facts["denial_examples"]
        if item["class"] == "access"
    ]
    if not rows:
        return ""
    return "Это не повод покупать лицензии: " + "; ".join(rows) + "."


def _sufficiency_fallback(facts: dict) -> str:
    notes = [f"{item['server']} {item['feature']}: {item['note']}" for item in facts["features"] if item["extra"] or item["access_denials"]]
    if not notes:
        return "Нехватки лицензий в журнале нет. Виден пик использования, итоговое число в файле лицензии журнал не пишет."
    return " ".join(notes)


def _sentence(value) -> str:
    if isinstance(value, str):
        text = value.strip()
        if len(text) < 12 or text.isdigit() or text[0] in "{[":
            return ""
        return text
    if isinstance(value, list):
        parts = []
        for item in value:
            if isinstance(item, str):
                bit = item.strip()
            elif isinstance(item, dict):
                raw = item.get("text") or item.get("reason") or ""
                bit = raw.strip() if isinstance(raw, str) else ""
            else:
                bit = ""
            if len(bit) >= 12 and bit[0] not in "{[":
                parts.append(bit)
        return " ".join(parts)
    return ""


def _str(value) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)

