"""Короткие русские формулировки типичных отказов FLEXlm и классы причин."""

from __future__ import annotations

BY_CODE = {
    "-4": "Исчерпано число лицензий",
    "-5": "Такая лицензия на сервере не найдена",
    "-8": "Лицензия повреждена или неверна",
    "-10": "Срок действия лицензии истёк",
    "-15": "Нет соединения с сервером лицензий",
    "-18": "Сервер лицензий не запущен",
    "-21": "Версия продукта не поддерживается лицензией",
    "-25": "Лицензия не подходит для этой версии",
    "-31": "Лицензия уже выдана этому пользователю",
    "-34": "Слишком большое расхождение часов",
    "-36": "Часовой пояс клиента не разрешён лицензией",
    "-38": "Отказ по правилу файла опций",
    "-39": "Пользователь или компьютер не в списке доступа",
    "-68": "Заимствование лицензии не разрешено",
    "-87": "Лицензии зарезервированы другим",
    "-88": "Ошибка системных часов",
    "-92": "Фича снята при перечитывании файла или неверный hostid",
    "-96": "Сервер лицензий занят",
    "-97": "Служба поставщика лицензий не запущена",
    "-101": "Все лицензии зарезервированы для других",
    "-104": "Срок заимствования превышает разрешённый",
}

BY_TEXT = (
    ("users already reached", "Исчерпано число лицензий"),
    ("licensed number of users", "Исчерпано число лицензий"),
    ("all licenses are in use", "Исчерпано число лицензий"),
    ("include list", "Пользователь или компьютер не в списке доступа"),
    ("excluded", "Пользователь или компьютер в списке запрета"),
    ("on the exclude", "Пользователь или компьютер в списке запрета"),
    ("exclude list", "Пользователь или компьютер в списке запрета"),
    ("expired", "Срок действия лицензии истёк"),
    ("clock difference", "Слишком большое расхождение часов"),
    ("time zone", "Часовой пояс клиента не разрешён лицензией"),
    ("timezone", "Часовой пояс клиента не разрешён лицензией"),
    ("reserved for others", "Все лицензии зарезервированы для других"),
    ("cannot find license", "Файл лицензии не найден"),
    ("no such feature", "Такая лицензия на сервере не найдена"),
    ("cannot connect", "Нет соединения с сервером лицензий"),
    ("vendor daemon is down", "Служба поставщика лицензий не запущена"),
    ("borrow support not enabled", "Заимствование лицензии не разрешено"),
    ("cannot borrow that long", "Срок заимствования превышает разрешённый"),
)

CLASS_RU = {
    "capacity": "Исчерпание лицензий",
    "access": "Ограничение доступа INCLUDE/EXCLUDE",
    "reserved": "Резервирование",
    "unavailable": "Недоступность сервера или службы",
    "version": "Несовместимость фичи или версии",
    "expired": "Истёкший срок действия",
    "clock": "Ошибки времени или конфигурации",
    "other": "Прочие причины",
    "unknown": "Неизвестная или неоднозначная причина",
}

CODE_CLASS = {
    "-4": "capacity",
    "-38": "access",
    "-39": "access",
    "-87": "reserved",
    "-101": "reserved",
    "-15": "unavailable",
    "-18": "unavailable",
    "-96": "unavailable",
    "-97": "unavailable",
    "-5": "version",
    "-21": "version",
    "-25": "version",
    "-10": "expired",
    "-34": "clock",
    "-36": "clock",
    "-88": "clock",
    "-8": "other",
    "-31": "other",
    "-68": "other",
    "-92": "other",
    "-104": "other",
}

TEXT_CLASS = (
    ("users already reached", "capacity"),
    ("licensed number of users", "capacity"),
    ("all licenses are in use", "capacity"),
    ("include list", "access"),
    ("exclude list", "access"),
    ("on the exclude", "access"),
    ("excluded", "access"),
    ("reserved for others", "reserved"),
    ("cannot connect", "unavailable"),
    ("cannot find license file", "unavailable"),
    ("vendor daemon is down", "unavailable"),
    ("lmgrd is not running", "unavailable"),
    ("no such feature", "version"),
    ("version not supported", "version"),
    ("not supported by license", "version"),
    ("expired", "expired"),
    ("clock difference", "clock"),
    ("time zone", "clock"),
    ("timezone", "clock"),
    ("system clock", "clock"),
)


def reason_ru(reason: str | None, code: str | None) -> str | None:
    if code and code in BY_CODE:
        return BY_CODE[code]
    text = (reason or "").lower()
    for needle, label in BY_TEXT:
        if needle in text:
            return label
    return None


def class_ru(name: str | None) -> str:
    return CLASS_RU.get(name or "", CLASS_RU["unknown"])


def _text_class(reason: str | None) -> str | None:
    text = (reason or "").lower()
    if not text:
        return None
    for needle, name in TEXT_CLASS:
        if needle in text:
            return name
    return None


def classify_denial(reason: str | None, code: str | None) -> dict:
    """Возвращает взаимоисключающий класс, исходный код и признак неоднозначности."""
    raw_code = (code or "").strip()
    code_class = CODE_CLASS.get(raw_code)
    text_class = _text_class(reason)
    ambiguous = bool(code_class and text_class and code_class != text_class)
    if ambiguous:
        chosen = "unknown"
    elif code_class:
        chosen = code_class
    elif text_class:
        chosen = text_class
    elif raw_code or (reason or "").strip():
        chosen = "other" if raw_code else "unknown"
    else:
        chosen = "unknown"
    return {
        "class": chosen,
        "class_ru": class_ru(chosen),
        "code": raw_code,
        "reason": reason or "",
        "reason_ru": reason_ru(reason, raw_code) or class_ru(chosen),
        "ambiguous": ambiguous,
        "known_code": raw_code in BY_CODE,
    }


def denial_class_sql(code_expr: str = "error_code", reason_expr: str = "reason", *, escape: bool = True) -> str:
    """SQL-выражение класса отказа. Совпадает с classify_denial для известных кодов и текстов."""
    code = f"COALESCE(NULLIF({code_expr}, ''), '')"
    text = f"LOWER(COALESCE({reason_expr}, ''))"
    wild = "%%" if escape else "%"
    code_case = " ".join(f"WHEN {code} = '{item}' THEN '{name}'" for item, name in CODE_CLASS.items())
    text_case = " ".join(f"WHEN {text} LIKE '{wild}{needle}{wild}' THEN '{name}'" for needle, name in TEXT_CLASS)
    return f"""
    CASE
      WHEN ({code} <> '' AND ({' OR '.join(f"{code} = '{item}'" for item in CODE_CLASS)})
            AND ({' OR '.join(f"{text} LIKE '{wild}{needle}{wild}'" for needle, _name in TEXT_CLASS)})
            AND (
              CASE {code_case} ELSE NULL END
              IS DISTINCT FROM
              CASE {text_case} ELSE NULL END
            )
            AND CASE {text_case} ELSE NULL END IS NOT NULL)
        THEN 'unknown'
      WHEN {code} <> '' THEN CASE {code_case} ELSE 'other' END
      WHEN {text} <> '' THEN CASE {text_case} ELSE 'unknown' END
      ELSE 'unknown'
    END
    """
