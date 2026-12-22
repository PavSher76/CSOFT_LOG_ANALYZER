"""Проверяемая аналитическая записка из фактов и гипотез LLM."""

from __future__ import annotations

import re

from analyzer.flexcodes import class_ru


def _n(value) -> str:
    return format(int(value or 0), ",").replace(",", " ")


def _pct(value: float) -> str:
    return "<0,1%" if 0 < value < 0.001 else f"{value * 100:.1f}".replace(".", ",") + "%"


def _hours(value) -> str:
    return f"{float(value) / 3600:.1f}".replace(".", ",") + " ч" if value is not None else "нет данных"


def build_narrative(pack: dict, model: dict) -> dict:
    facts = {item["id"]: item.get("payload") or {} for item in pack.get("facts") or []}

    def value(key):
        return facts.get(f"kpi.{key}", {}).get("value") or 0

    attempts, denials, outs, inns = (int(value(key)) for key in ("attempts", "denials", "checkouts", "checkins"))
    unsupported = int(value("unsupported"))
    rate = denials / attempts if attempts else None
    classes = sorted((pack.get("classes") or []), key=lambda row: -int(row.get("events") or 0))
    class_counts = {row["class"]: int(row.get("events") or 0) for row in classes}
    cap = class_counts.get("capacity", 0)
    comparison = pack.get("comparison") or {}
    changes = comparison.get("metrics") or {}
    delta = changes.get("denials", {}).get("ratio")
    summary = f"За период зарегистрировано {_n(attempts)} обращений, {_n(outs)} выдач OUT и {_n(denials)} отказов DENIED."
    if rate is not None:
        summary += f" Доля отказов составляет {_pct(rate)} от обращений."
    if delta is not None:
        summary += f" По сравнению с предыдущим периодом число отказов {'выросло' if delta > 0 else 'снизилось' if delta < 0 else 'не изменилось'}" + (f" на {_pct(abs(delta))}." if delta else ".")
    if denials:
        summary += f" Исчерпание лицензий составляет {_n(cap)} событий ({_pct(cap / denials)} от отказов)."
    summary += f" Отдельно зарегистрировано {_n(unsupported)} событий UNSUPPORTED."
    causes = "\n".join(
        f"• {class_ru(row['class'])}: {_n(row['events'])} ({_pct(int(row['events']) / denials)} отказов)."
        for row in classes if denials and row.get("events")
    ) or "Отказы в выбранном периоде отсутствуют."

    matrix = []
    for fact_id, row in facts.items():
        if fact_id.startswith("denial.pool.") and row.get("denials"):
            matrix.append((fact_id, row, {item["class"]: int(item.get("events") or 0) for item in row.get("classes") or []}))
    pools = [row for row in pack.get("pools") or [] if row.get("capacity_denials")]
    pool_lines = []
    for row in sorted(pools, key=lambda x: -int(x.get("capacity_denials") or 0))[:5]:
        known = row.get("confirmed_capacity") if row.get("capacity_known") else None
        pool_lines.append(f"• {row['server_id']} / {row['feature']}: {_n(row['capacity_denials'])} отказов по ёмкости; "
                          + (f"подтверждённая ёмкость {_n(known)}." if known is not None else "размер пула неизвестен."))
    pool_text = "\n".join(pool_lines) or "Подтверждённых отказов по ёмкости в представленных пулах нет."

    sessions = facts.get("lifecycle.sessions", {})
    quality = [row for key, row in facts.items() if key.startswith("quality.") and row.get("quality") in {"poor", "partial"}]
    lifecycle = (f"За период зарегистрировано {_n(inns)} возвратов IN при {_n(outs)} выдачах OUT. "
                 + (f"Отношение количества событий IN/OUT — {_pct(inns / outs)}; это не доля действительно возвращённых лицензий. " if outs else "")
                 + f"В выборке сеансов: {_n(sessions.get('closed'))} закрытых, {_n(sessions.get('open'))} открытых, {_n(sessions.get('interrupted'))} прерванных. "
                 + f"Медиана закрытого сеанса — {_hours(sessions.get('median_seconds'))}, P90 — {_hours(sessions.get('p90_seconds'))}, P95 — {_hours(sessions.get('p95_seconds'))}. ")
    if sessions.get("long_holds") is not None:
        lifecycle += f" По расчётной длительности отмечено {_n(sessions['long_holds'])} долгих сеансов; это кандидат для проверки, особенно при неполном журнале. "
    if quality:
        biggest = max(quality, key=lambda row: int(row.get("outs") or 0))
        lifecycle += (f"Неполное наблюдение возвратов в {len(quality)} источниках. Например, {biggest.get('server_id')}: "
                      f"{_n(biggest.get('outs'))} OUT и {_n(biggest.get('inns'))} IN. Прерванные и открытые сеансы нельзя считать доказанным длительным удержанием.")

    recommendations = []

    def add(priority, reason, row, ids, action, effect, applicability, metric):
        recommendations.append({"priority": priority, "reason_class": reason, "server": row.get("server_id"),
                                "feature": row.get("feature"), "fact_ids": ids, "action": action,
                                "expected_effect": effect, "applicability": applicability, "metric": metric})

    plans = {
        "capacity": ("Проверить лицензионный файл, фактическое число мест и пиковое использование пула. Оценить перераспределение или расширение после проверки совместимости и ёмкости.", "Сокращение отказов при подтверждённом дефиците", "После подтверждения размера пула и правил переноса", "Число и доля отказов по ёмкости"),
        "version": ("Сопоставить версии клиентов, доступные фичи и лицензионные файлы; выполнить контрольную выдачу совместимой версии.", "Снижение отказов несовместимости", "После проверки версий и прав на продукт", "Отказы класса несовместимости"),
        "reserved": ("Проверить правила резервирования, фактическую загрузку резерва и потребность остальных пользователей; согласовать изменение резервов.", "Снижение отказов из-за резервирования", "С учётом обязательных резервов", "Отказы резервирования и загрузка резервов"),
        "access": ("Сверить состав групп, правила доступа INCLUDE/EXCLUDE и права пользователей; проверить контрольные обращения.", "Устранение ошибочных ограничений доступа", "После согласования прав с владельцем продукта", "Отказы доступа и затронутые пользователи"),
        "clock": ("Проверить синхронизацию часов, часовые пояса и настройки сервера и клиента.", "Устранение отказов времени и конфигурации", "После подтверждения причины в журнале", "Отказы по времени и конфигурации"),
        "unavailable": ("Проверить доступность сервера, службу поставщика лицензий и сетевые ошибки; настроить контроль состояния.", "Снижение инфраструктурных отказов", "После локализации причины", "Число инфраструктурных отказов"),
        "expired": ("Сверить срок действия лицензии и процедуру продления.", "Снижение отказов по сроку действия", "После проверки лицензионного файла", "Отказы по сроку действия"),
        "other": ("Разобрать исходные коды и тексты отказов, выделить повторяемые симптомы и согласовать корректирующие действия.", "Выявление устранимых причин", "После диагностики конкретных кодов", "Число отказов по подтверждённым причинам"),
        "unknown": ("Проверить исходные строки отказов и полноту классификации; уточнить противоречивые коды и сообщения.", "Снижение доли неизвестных причин", "После проверки первичных записей", "Число отказов с неизвестной причиной"),
    }
    if cap and not matrix:
        for row in sorted(pools, key=lambda x: -int(x.get("capacity_denials") or 0))[:3]:
            fact_id = f"pool.{row['server_id']}.{row['feature']}"
            if fact_id in facts:
                matrix.append((fact_id, row, {"capacity": int(row["capacity_denials"])}))
    for reason, plan in plans.items():
        if not class_counts.get(reason):
            continue
        ranked = sorted((item for item in matrix if item[2].get(reason)), key=lambda item: -item[2][reason])
        for fact_id, row, counts in ranked[:(3 if reason == "capacity" else 2)]:
            context = f"Число отказов данного класса: {_n(counts[reason])}."
            if row.get("attempts"):
                context += f" Это {_pct(counts[reason] / row['attempts'])} обращений пула."
            if row.get("denied_users"):
                context += f" Пользователей с отказами всех классов в пуле: {_n(row['denied_users'])}."
            add("high" if reason == "capacity" else "medium", reason, row, [fact_id, f"denial.class.{reason}"],
                f"{context} {plan[0]}", *plan[1:])
        if not ranked:
            add("high" if reason == "capacity" else "medium", reason, {}, [f"denial.class.{reason}"],
                f"{_n(class_counts[reason])} отказов данного класса. {plan[0]}", *plan[1:])
    if quality:
        row = max(quality, key=lambda item: int(item.get("outs") or 0))
        add("high", "quality", row, [f"quality.{row['server_id']}", "lifecycle.returns"],
            "Проверить полноту журнала возвратов и собрать снимки фактического состояния пула до оценки длительного удержания.",
            "Повышение достоверности оценки занятости", "Для источников с неполным наблюдением IN", "Полнота OUT/IN и подтверждённые окончания сеансов")
    management = ("Приоритизировать пулы по количеству и доле отказов, отдельно отслеживать несовместимость, резервирование и доступ. "
                  "Сравнение с предыдущим периодом учитывать с поправкой на покрытие источников. "
                  "Оценка оптимального количества лицензий требует подтверждённой ёмкости и достоверного журнала возвратов.")
    top = sorted(matrix, key=lambda item: -int(item[1].get("denials") or 0))[:2]
    if top and denials:
        combined = sum(int(item[1].get("denials") or 0) for item in top)
        if combined <= denials:
            management += f" На ведущие {len(top)} проблемных пула приходится {_pct(combined / denials)} отказов; их проверка имеет наибольший наблюдаемый охват событий."
    hypotheses = []
    topics = set()
    for item in model.get("hypotheses") or []:
        if not isinstance(item, dict):
            continue
        text = item.get("text")
        ids = item.get("fact_ids")
        if (isinstance(text, str) and text.strip() and len(text) <= 500 and not re.search(r"\d", text)
                and isinstance(ids, list) and ids and all(isinstance(key, str) and key in facts for key in ids)
                and not re.search(r"закуп|купить|добавить лиценз|увеличить количество лиценз", text, re.IGNORECASE)):
            topic = item.get("topic")
            if re.search(r"нехватк|дефицит|ёмкост|capacity", text, re.IGNORECASE):
                topic = "capacity"
            elif topic not in {"capacity", "version", "reserved", "access", "lifecycle", "quality", "demand", "infrastructure"}:
                topic = "general"
            if topic in topics:
                continue
            topics.add(topic)
            hypotheses.append({"topic": topic, "text": text.strip(), "fact_ids": ids})
    recommendations.sort(key=lambda row: (row["priority"] != "high", row["reason_class"] != "capacity"))
    action_plan = {
        "days_7": [f"{r.get('server') or 'Все источники'} {r.get('feature') or ''}: {r['action']}" for r in recommendations if r["priority"] == "high"],
        "days_30": [f"{r.get('server') or 'Все источники'} {r.get('feature') or ''}: {r['action']}" for r in recommendations if r["priority"] != "high"],
        "days_90": ["Сравнить число и долю отказов по классам с базовым периодом; оценить результат согласованных изменений и полноту журналов."],
        "roles": ["Администратор сервера лицензий", "Владелец продукта", "Аналитик лицензий"],
    }
    return {"summary": summary, "denials": causes, "pools": pool_text, "lifecycle": lifecycle,
            "management": management, "confidence": "Количество событий подтверждается агрегатами. Выводы о фактической ёмкости, продолжительности удержания и причинах повторных попыток зависят от полноты источников и конфигурации.",
            "recommendations": recommendations, "action_plan": action_plan, "hypotheses": hypotheses[:5]}
