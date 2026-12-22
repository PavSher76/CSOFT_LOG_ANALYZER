"""Проверка рекомендаций по фактическому пакету, серверу, фиче и ограничениям."""

from __future__ import annotations

import re

REQUIRED_FIELDS = ("fact_ids", "reason_class", "priority", "expected_effect", "metric", "action")
PURCHASE_RE = re.compile(
    r"закуп|купить|покупк|добавить лиценз|увеличить (?:число |количество )?лиценз|расширить пул|increase.?pool",
    re.IGNORECASE,
)
REDISTRIBUTE_RE = re.compile(r"перераспредел|перенести лиценз|перенос лиценз", re.IGNORECASE)
HOLD_CLAIM_RE = re.compile(
    r"фактическ\w+ длительност|доказанн\w+ длительн|удержива\w+ лиценз\w+ дольше|долгое удержание доказан",
    re.IGNORECASE,
)
NON_CAPACITY_PURCHASE = {
    "access", "version", "reserved", "unavailable", "clock", "expired", "other", "unknown",
    "quality", "lifecycle", "monitoring",
}
REASON_CLASSES = NON_CAPACITY_PURCHASE | {"capacity", "capacity_unknown"}
CLASS_RU = {
    "capacity": "Исчерпание лицензий",
    "capacity_unknown": "Неизвестная ёмкость",
    "access": "Ограничение доступа",
    "reserved": "Резервирование",
    "unavailable": "Инфраструктурный отказ",
    "version": "Несовместимость версии",
    "expired": "Истёкший срок действия",
    "clock": "Ошибки времени или конфигурации",
    "other": "Прочие причины",
    "unknown": "Неизвестная причина",
    "quality": "Качество журнала",
    "lifecycle": "Возвраты и удержание",
    "monitoring": "Мониторинг",
}


def pack_index(pack: dict) -> dict:
    facts = {item["id"]: item for item in pack.get("facts") or [] if item.get("id")}
    servers: set[str] = set()
    features: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    pools: dict[tuple[str, str], dict] = {}
    quality: dict[str, dict] = {}
    for item in pack.get("facts") or []:
        payload = item.get("payload") or {}
        kind = item.get("kind")
        if kind in {"pool", "denial_pool"}:
            server = payload.get("server_id")
            feature = payload.get("feature")
            if server:
                servers.add(server)
            if feature:
                features.add(feature)
            if server and feature:
                pairs.add((server, feature))
            if kind == "pool" and server and feature:
                pools[(server, feature)] = payload
        elif kind == "quality" and payload.get("server_id"):
            servers.add(payload["server_id"])
            quality[payload["server_id"]] = payload
        elif kind == "sample":
            for row in payload.get("rows") or []:
                if row.get("server_id"):
                    servers.add(row["server_id"])
                if row.get("feature"):
                    features.add(row["feature"])
                if row.get("server_id") and row.get("feature"):
                    pairs.add((row["server_id"], row["feature"]))
    for row in pack.get("pools") or []:
        server, feature = row.get("server_id"), row.get("feature")
        if server:
            servers.add(server)
        if feature:
            features.add(feature)
        if server and feature:
            pairs.add((server, feature))
            pools.setdefault((server, feature), row)
    source = pack.get("capacity_source") or (facts.get("capacity.source") or {}).get("payload") or {}
    transfer_rights = bool(source.get("transfer_rights"))
    if any(row.get("transferable") for row in pools.values()):
        transfer_rights = True
    known_capacity = any(row.get("capacity_known") for row in pools.values())
    return {
        "facts": facts,
        "servers": servers,
        "features": features,
        "pairs": pairs,
        "pools": pools,
        "quality": quality,
        "transfer_rights": transfer_rights,
        "capacity_known": known_capacity,
        "capacity_source": source,
    }


def _fact_ids(item: dict) -> list[str]:
    raw = item.get("fact_ids") or []
    if isinstance(raw, str):
        return [raw]
    return [str(value) for value in raw if value]


def _pool_for(item: dict, index: dict) -> dict:
    server, feature = item.get("server"), item.get("feature")
    if server and feature:
        return index["pools"].get((server, feature)) or {}
    return {}


def check_recommendation(item: dict, pack: dict, index: dict | None = None) -> list[str]:
    index = index or pack_index(pack)
    issues = []
    if not isinstance(item, dict):
        return ["Рекомендация должна быть объектом"]
    missing = [field for field in REQUIRED_FIELDS if not item.get(field)]
    if missing:
        issues.append("В рекомендации нет обязательных полей: " + ", ".join(missing))
    fact_ids = _fact_ids(item)
    if not fact_ids:
        issues.append("Рекомендация не ссылается на факты")
    unknown = [fact_id for fact_id in fact_ids if fact_id not in index["facts"]]
    if unknown:
        issues.append("Рекомендация ссылается на неизвестный факт")
    reason = str(item.get("reason_class") or "")
    if reason and reason not in REASON_CLASSES:
        issues.append(f"Неизвестный класс причины {reason}")
    if item.get("priority") not in {None, "", "high", "medium", "low"}:
        issues.append("Некорректный приоритет рекомендации")
    server = item.get("server") or None
    feature = item.get("feature") or None
    if server and index["servers"] and server not in index["servers"]:
        issues.append(f"Рекомендация ссылается на неизвестный сервер {server}")
    if feature and index["features"] and feature not in index["features"]:
        issues.append(f"Рекомендация ссылается на неизвестную фичу {feature}")
    if server and feature and index["pairs"] and (server, feature) not in index["pairs"]:
        issues.append(f"Сервер {server} и фича {feature} не образуют известный пул")
    action = " ".join(str(item.get(key) or "") for key in ("action", "expected_effect", "applicability"))
    pool = _pool_for(item, index)
    capacity_known = bool(pool.get("capacity_known")) if pool else index["capacity_known"]
    if PURCHASE_RE.search(action):
        if reason in NON_CAPACITY_PURCHASE or reason == "capacity_unknown":
            issues.append("Закупка предложена для отказа, который не является дефицитом")
        elif not capacity_known:
            issues.append("Закупка предложена при неизвестной ёмкости пула")
        elif reason == "capacity" and pool and pool.get("assessment") not in {None, "confirmed_shortage"}:
            issues.append("Закупка предложена без подтверждённого дефицита")
    if REDISTRIBUTE_RE.search(action) and not index["transfer_rights"]:
        if "после" not in action.casefold() and "только при" not in action.casefold() and "проверк" not in action.casefold():
            issues.append("Перераспределение предложено без права на перенос")
    quality = index["quality"].get(server) if server else None
    if quality and not quality.get("hold_conclusions_allowed", quality.get("quality") == "ok"):
        if HOLD_CLAIM_RE.search(action):
            issues.append("Вывод о длительности удержания сделан при неполном журнале")
    confirmed = item.get("confirmed")
    checks = item.get("verification_actions") or []
    if confirmed is False and not checks:
        issues.append("Для неподтверждённой рекомендации не указаны проверочные действия")
    return issues


def check_recommendations(items: list, pack: dict) -> list[str]:
    index = pack_index(pack)
    issues = []
    for item in items or []:
        issues.extend(check_recommendation(item, pack, index))
    return issues


def hypothesis_allowed(item: dict, pack: dict) -> bool:
    text = str(item.get("text") or "")
    if not text.strip():
        return False
    index = pack_index(pack)
    if PURCHASE_RE.search(text) and not index["capacity_known"]:
        return False
    if PURCHASE_RE.search(text) and re.search(r"доступ|верси|INCLUDE|EXCLUDE|неподдерж", text, re.IGNORECASE):
        return False
    if REDISTRIBUTE_RE.search(text) and not index["transfer_rights"]:
        if "провер" not in text.casefold() and "после" not in text.casefold():
            return False
    ids = item.get("fact_ids") or []
    servers = []
    for fact_id in ids:
        payload = (index["facts"].get(fact_id) or {}).get("payload") or {}
        if payload.get("server_id"):
            servers.append(payload["server_id"])
    if HOLD_CLAIM_RE.search(text):
        for server in servers or list(index["quality"]):
            quality = index["quality"].get(server) or {}
            if quality and not quality.get("hold_conclusions_allowed", quality.get("quality") == "ok"):
                return False
    return True


def recommendation_complete(item: dict) -> bool:
    return all(item.get(field) for field in REQUIRED_FIELDS) and bool(_fact_ids(item))
