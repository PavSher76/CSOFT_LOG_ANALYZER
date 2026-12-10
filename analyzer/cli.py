"""Команды: собрать сводку, напечатать отчёт, открыть экран."""

from __future__ import annotations

import argparse
import sys

from analyzer import __version__
from analyzer.envfile import load_dotenv, server_port
from analyzer.paths import db_path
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

    commands.add_parser("ingest", help="Перечитать ./log_data и обновить сводку")

    report = commands.add_parser("report", help="Текстовый отчёт по обращениям")
    _filter_args(report)

    advise_cmd = commands.add_parser("advise", help="Оценка нехватки лицензий и высвобождения, текст пишет Ollama")
    _filter_args(advise_cmd)

    serve = commands.add_parser("serve", help="Открыть отчёт в браузере")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=None, help="Порт отчёта. По умолчанию PORT из .env")

    args = parser.parse_args(argv)
    command = args.command or "serve"
    if command == "ingest":
        _print_ingest(ingest())
    elif command == "report":
        _print_report(args)
    elif command == "advise":
        _print_advise(args)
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
    ingest()
    query = _query(args)
    info = meta()
    report = summary(db_path(), query)
    people = users(db_path(), query)["users"]
    refused = denials(db_path(), query)["denials"][:8]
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
    _print_capacity(assess(db_path(), query))
    print("\nТекст модели: python -m analyzer advise")


def _print_advise(args: argparse.Namespace) -> None:
    ingest()
    query = _query(args)
    payload = advise(db_path(), query)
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

    port = args.port if args.port is not None else server_port()
    print(f"Отчёт: http://{args.host}:{port}")
    uvicorn.run(app, host=args.host, port=port, log_level="info")


if __name__ == "__main__":
    main(sys.argv[1:])
