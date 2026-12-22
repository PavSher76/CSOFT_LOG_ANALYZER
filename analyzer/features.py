"""Краткие описания лицензионных фич для подсказок в интерфейсе."""

from __future__ import annotations

_UNKNOWN = "Описание этой фичи в справочнике не задано."

_BASE = {
    "ModelStudioCS_Pipeline": "Model Studio CS Трубопроводы: проектирование технологических трубопроводов.",
    "ModelStudioCS_AEC": "Model Studio CS АЭК: архитектура и строительные конструкции.",
    "ModelStudioCS_Corporate": "Model Studio CS Корпоратив: корпоративный набор модулей Model Studio CS.",
    "ModelStudioCS_HEATVENT": "Model Studio CS Отопление и вентиляция: системы ОВиК.",
    "ModelStudioCS_SchematiCS": "Model Studio CS Схематика: принципиальные схемы.",
    "ModelStudioCS_WATER": "Model Studio CS Водоснабжение: сети водоснабжения и канализации.",
    "ModelStudioCS_CIRCUIT": "Model Studio CS Электрика: электрические схемы и цепи.",
    "ModelStudioCS_Cabling": "Model Studio CS Кабели: кабельные трассы и раскладка.",
    "ModelStudioCS_ELAY": "Model Studio CS ЭО: электроосвещение и силовое электрооборудование.",
    "ModelStudioCS_ELC": "Model Studio CS ЭС: электроснабжение.",
    "ModelStudioCS_FIRE": "Model Studio CS Пожарная безопасность: системы противопожарной защиты.",
    "ModelStudioCS_Layout": "Model Studio CS Компоновка: размещение оборудования и компоновочные решения.",
    "ModelStudioCS_Line": "Model Studio CS Линии: линейные объекты и трассы.",
    "ModelStudioCS_Panels": "Model Studio CS Щиты: компоновка щитов и шкафов.",
    "ModelStudioCS_Storm": "Model Studio CS Ливнёвка: ливневая канализация.",
    "MS_PIPELINE": "Model Studio CS Трубопроводы: проектирование технологических трубопроводов.",
    "MS_AEC": "Model Studio CS АЭК: архитектура и строительные конструкции.",
    "MS_CORPORATE": "Model Studio CS Корпоратив: корпоративный набор модулей Model Studio CS.",
    "MS_HEATVENT": "Model Studio CS Отопление и вентиляция: системы ОВиК.",
    "MS_SCHEMATICS": "Model Studio CS Схематика: принципиальные схемы.",
    "MS_CABLE": "Model Studio CS Кабели: кабельные трассы и раскладка.",
    "MS_CIRCUITS": "Model Studio CS Электрика: электрические схемы и цепи.",
    "MS_ELC": "Model Studio CS ЭС: электроснабжение.",
    "MS_FIRE": "Model Studio CS Пожарная безопасность: системы противопожарной защиты.",
    "MS_GEO": "Model Studio CS Генплан: генеральный план и вертикальная планировка.",
    "MS_MODELARCHIVE": "Model Studio CS Архив моделей: хранение и выдача моделей.",
    "MS_Navigator": "Model Studio CS Навигатор: просмотр и навигация по модели.",
    "NanoCAD_Plus": "nanoCAD Plus: базовая платформа nanoCAD для черчения и оформления.",
    "NanoCAD_B": "nanoCAD: базовая платформа nanoCAD.",
    "MODELER3D_C3D": "3D-моделирование на геометрическом ядре C3D.",
    "RasterTools": "Растровые инструменты: подложки, очистка и векторизация растров.",
    "nSPDSComp": "СПДС: оформление строительной документации по СПДС.",
    "Spds": "СПДС: оформление строительной документации по СПДС.",
    "nMechComp": "Машиностроительные компоненты: стандартные изделия и оформление.",
    "NanoCorp": "nanoCAD Корпоратив: корпоративная лицензия платформы nanoCAD.",
    "NanoBIM": "nanoCAD BIM: информационное моделирование зданий.",
    "NanoOPS": "nanoCAD ОПС: охранно-пожарная сигнализация.",
    "NanoPPR": "nanoCAD ППР: проекты производства работ.",
    "NanoELS": "nanoCAD Электроснабжение: расчёт и проектирование электроснабжения.",
    "NANOCADPC": "nanoCAD Облака точек: работа с облаками точек.",
    "NPC_RECLOUDS": "ReCloudS: обработка облаков точек.",
    "ReCloudS": "ReCloudS: обработка облаков точек.",
    "NS_Navigator": "Навигатор nanoCAD: просмотр и навигация по модели.",
    "CADLIB_Viewer": "CADLib Viewer: просмотр моделей и документов CADLib.",
    "CADLibWeb_Expert": "CADLib Web Expert: веб-доступ к моделям и экспертиза CADLib.",
    "NanoGeonika_KERNEL": "GeoniCS ядро: базовая платформа инженерной геодезии и генплана.",
    "NanoGeonika_CIVIL": "GeoniCS Генплан: гражданское проектирование и генплан.",
    "NanoGeonika_SECTIONS": "GeoniCS Сечения: поперечные и продольные сечения.",
    "NanoGeonika_ALIGNMENTS": "GeoniCS Трассы: проектирование трасс.",
    "NanoGeonika_NETWORKS": "GeoniCS Сети: инженерные сети.",
    "NanoGeonika_GEOMODEL": "GeoniCS Геомодель: цифровая модель рельефа.",
    "NanoGeonika_Geomodel": "GeoniCS Геомодель: цифровая модель рельефа.",
    "EarthWork": "Земляные работы: расчёт объёмов и картограмма земляных масс.",
    "ElectriCA": "ElectriCS: электротехнические расчёты и схемы.",
    "EnergyCS_TKZ": "EnergyCS ТКЗ: расчёт токов короткого замыкания.",
    "ERROR: BLANK FEATURE": "В журнале указано пустое имя фичи.",
    "MSCS_Pipe": "Демонстрационная фича трубопроводов Model Studio CS.",
    "MSCS_Building": "Демонстрационная фича зданий Model Studio CS.",
    "MSCS_Cable": "Демонстрационная фича кабельных трасс Model Studio CS.",
    "MSCS_HVAC": "Демонстрационная фича отопления и вентиляции Model Studio CS.",
}

_SUBSCRIPTION_SUFFIXES = ("_Subscription", "_Subs")


def feature_description(name: str | None) -> str:
    raw = (name or "").strip()
    if not raw:
        return _UNKNOWN
    if raw in _BASE:
        return _BASE[raw]
    for suffix in _SUBSCRIPTION_SUFFIXES:
        if raw.endswith(suffix):
            base = raw[: -len(suffix)]
            text = _BASE.get(base)
            if text:
                return text + " Подписочная лицензия."
    return _UNKNOWN


def feature_descriptions(names: list[str] | None) -> dict[str, str]:
    return {name: feature_description(name) for name in names or []}
