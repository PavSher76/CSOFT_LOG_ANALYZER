"""Команды: собрать сводку, напечатать отчёт, открыть экран."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys

from analyzer import __version__
from analyzer.envfile import load_dotenv, server_port
from analyzer.advice import advise
from analyzer.capacity import assess
from analyzer.service import (
    denials,
    format_duration,
    ingest,
    meta,
    query_from_values,
    summary,
    users,
)


def main(argv: list[str] | None = None) -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(
        prog="python -m analyzer",
        description="Консолидация журналов серверов лицензий Model Studio и перевод времени в МСК.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command")

    ingest_cmd = commands.add_parser("ingest", help="Перечитать ./log_data и обновить сводку")
    ingest_cmd.add_argument(
        "--reparse",
        action="store_true",
        help="Повторно разобрать журналы, даже если отпечаток файла не изменился",
    )
    commands.add_parser("rebuild-sessions", help="Пересобрать сеансы из сохранённых событий PostgreSQL")
    commands.add_parser("build-aggregates", help="Пересобрать дневные агрегаты отчётной аналитики")
    indexes_cmd = commands.add_parser("indexes", help="Создать и проверить индексы отчётности PostgreSQL")
    indexes_cmd.add_argument("--status", action="store_true", help="Только показать состояние индексов")
    indexes_cmd.add_argument("--no-analyze", action="store_true", help="Пропустить обновление статистики планировщика")
    commands.add_parser("redecode", help="Перечитать журналы и поправить ошибочно декодированные поля событий")

    report = commands.add_parser("report", help="Текстовый отчёт по обращениям")
    _filter_args(report)

    advise_cmd = commands.add_parser("advise", help="Оценка нехватки лицензий и высвобождения, текст пишет Ollama")
    _filter_args(advise_cmd)

    quality_cmd = commands.add_parser("llm-quality", help="Сверить пакет LLM и рекомендации с SQL на трёх периодах")
    quality_cmd.add_argument("--run-llm", action="store_true", help="Заново сформировать отчёт модели")
    quality_cmd.add_argument("--period", choices=("month", "quarter", "all"), help="Один период вместо трёх")

    serve = commands.add_parser("serve", help="Открыть отчёт в браузере")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=None, help="Порт отчёта. По умолчанию PORT из .env")
    serve.add_argument(
        "--ingest",
        action="store_true",
        help="После старта запустить импорт журналов отдельным процессом",
    )
    serve.add_argument(
        "--no-ingest",
        action="store_true",
        help="Не запускать импорт при старте. Отчёт открывается по уже сохранённой базе",
    )

    args = parser.parse_args(argv)
    command = args.command or "serve"
    if command == "ingest":
        if args.reparse:
            os.environ["ANALYZER_REPARSE"] = "1"
        _print_ingest(asyncio.run(ingest()))
    elif command == "rebuild-sessions":
        from analyzer.service import rebuild_all_sessions

        print(rebuild_all_sessions())
    elif command == "build-aggregates":
        from analyzer.aggregates import ensure_aggregates

        print(ensure_aggregates(force=True))
    elif command == "indexes":
        from analyzer.indexes import build_indexes

        for item in build_indexes(status_only=args.status, analyze=not args.no_analyze):
            print(f"{item['name']}: {item['state']} ({item['bytes']:,} байт)")
    elif command == "redecode":
        from analyzer.service import redecode_from_logs

        print(redecode_from_logs())
    elif command == "report":
        _print_report(args)
    elif command == "advise":
        _print_advise(args)
    elif command == "llm-quality":
        from analyzer.llm_quality import evaluate_all, evaluate_period
        import json

        payload = evaluate_period(None, args.period, run_llm=args.run_llm) if args.period else evaluate_all(None, run_llm=args.run_llm)
        print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
    else:
        _serve(args)


def _filter_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--from", dest="from_", help="Начало периода, МСК")
    parser.add_argument("--to", dest="to", help="Конец периода, МСК")
    parser.add_argument("--server", help="Идентификатор сервера (имя файла без расширения)")
    parser.add_argument("--feature", help="Имя фичи")
    parser.add_argument("--user", help="Фрагмент имени пользователя или компьютера")


def _print_ingest(info: dict) -> None:
    print(f"Каталог: {info.get('log_dir')}")
    if not info["servers"]:
        print("Серверы не найдены.")
    for server in info["servers"]:
        zone = server["offset_label"] or "пояс не извлечён"
        print(
            f"{server['source_file']}: {server['title']}, {zone}, {server['msk_relation']}, "
            f"источник: {server['tz_source_ru']}, событий {server['user_events']}"
        )
    for warning in info["warnings"]:
        print(f"! {warning}")


def _print_report(args: argparse.Namespace) -> None:
    asyncio.run(ingest())
    query = _query(args)
    info = meta()
    report = summary(None, query)
    people = users(None, query)["users"]
    refused = denials(None, query)["denials"][:8]
    print("Лицензии Model Studio — сводка обращений, время МСК")
    if info.get("range"):
        print(f"Журналы: {info['range']['from']} — {info['range']['to']}")
    print(
        f"Обращения {report['attempts']}: выдачи {report['checkouts']}, "
        f"отказы {report['denials']}, очередь {report['queued']}"
    )
    rate = round(report["denial_rate"] * 100, 1)
    print(
        f"Пользователи {report['users']}, компьютеры {report['hosts']}, "
        f"доля отказов {rate:g}%"
    )
    print(
        f"Пик одновременных лицензий: {report['peak_concurrent']}"
        + (f" в {report['peak_at']}" if report["peak_at"] else "")
    )
    print(f"Средний закрытый сеанс: {format_duration(report['avg_duration_sec'])}")
    print(f"Прервано перезапуском: {report['interrupted_sessions']}, не закрыто в журнале: {report['open_sessions']}")
    blamed = [person for person in people if person["denials"]]
    if blamed:
        print("\nОтказы по пользователям:")
        for person in blamed:
            where = ", ".join(person["servers"])
            print(f"  {person['username']}: {person['denials']} ({where})")
    if refused:
        print("\nПоследние отказы:")
        for item in refused:
            reason = item["reason_ru"] or item["reason"] or ""
            print(f"  {item['ts_msk']}  {item['username']}@{item['client_host']}  {item['feature']}  {reason}")
    for warning in info.get("warnings") or []:
        print(f"! {warning}")
    _print_capacity(assess(None, query))
    print("\nТекст модели: python -m analyzer advise")


def _print_advise(args: argparse.Namespace) -> None:
    asyncio.run(ingest())
    query = _query(args)
    payload = advise(None, query)
    _print_capacity(payload["facts"])
    llm = payload["llm"]
    if not llm.get("ok"):
        print(f"\n{llm.get('error')}")
        return
    text = llm.get("text") or {}
    print(f"\nМодель {llm.get('model')}")
    for title, key in (
        ("Оценка", "summary"),
        ("Реальные отказы", "real_denials"),
        ("Достаточность", "sufficiency"),
        ("Высвобождение", "release"),
        ("Не повод покупать лицензии", "not_a_reason_to_buy"),
    ):
        if text.get(key):
            print(f"\n{title}\n{text[key]}")
    for item in text.get("recommendations") or []:
        print(f"  {item.get('server')} {item.get('feature')}: +{item.get('add')} — {item.get('text')}")


def _print_capacity(facts: dict) -> None:
    print(
        f"Реальных отказов из-за нехватки: {facts['real_denials']}, "
        f"по списку доступа: {facts['access_denials']}, добавить лицензий: {facts['add_total']}"
    )
    for item in facts["features"]:
        if item["extra"] or item["capacity_denials"] or item["access_denials"]:
            print(f"  {item['server']} {item['feature']}: {item['note']}")
    print(facts["release"]["summary"])


def _query(args: argparse.Namespace):
    return query_from_values(
        from_=args.from_,
        to=args.to,
        servers=args.server,
        feature=args.feature,
        user=args.user,
    )


def _serve(args: argparse.Namespace) -> None:
    import uvicorn

    from analyzer.web import app

    host = getattr(args, "host", "127.0.0.1")
    want_ingest = bool(getattr(args, "ingest", False)) and not bool(getattr(args, "no_ingest", False))
    if want_ingest:
        os.environ["ANALYZER_INGEST"] = "1"
    else:
        os.environ["ANALYZER_INGEST"] = "0"
    port = args.port if getattr(args, "port", None) is not None else server_port()
    print(f"Отчёт: http://{host}:{port}")
    if os.environ["ANALYZER_INGEST"] == "1":
        print("Импорт журналов пойдёт отдельным процессом. Страница отчёта доступна сразу.")
    else:
        print("Импорт при старте выключен. Чтобы перечитать журналы: python -m analyzer ingest")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main(sys.argv[1:])
