"""Управление дополнительными индексами отчётной аналитики PostgreSQL."""

from __future__ import annotations

from dataclasses import dataclass

from psycopg import sql


@dataclass(frozen=True)
class ReportIndex:
    name: str
    table: str
    columns: str
    predicate: str = ""

    def statement(self, *, concurrently: bool = False) -> str:
        concurrent = " CONCURRENTLY" if concurrently else ""
        condition = f" WHERE {self.predicate}" if self.predicate else ""
        return f"CREATE INDEX{concurrent} IF NOT EXISTS {self.name} ON public.{self.table} ({self.columns}){condition}"


# Индексы отборов и поиска по временным интервалам исходных событий и сеансов.
CORE_INDEXES = (
    ReportIndex("idx_events_feature_msk", "events", "feature, ts_msk"),
    ReportIndex("idx_events_user_msk_line", "events", "username_fold, ts_msk, line_no"),
    ReportIndex("idx_events_denied_pool_msk", "events", "server_id, feature, ts_msk", "kind = 'denied'"),
    ReportIndex("idx_sessions_effective_end", "sessions", "effective_end_msk"),
    ReportIndex("idx_sessions_feature_end", "sessions", "feature, effective_end_msk"),
    ReportIndex("idx_sessions_return_match", "sessions", "end_msk, server_id, username_fold, feature", "end_msk IS NOT NULL"),
    ReportIndex("idx_sessions_status_end", "sessions", "status, end_msk"),
)

# Первичные ключи агрегатов уже начинаются с day. Эти индексы нужны для отборов по
# конкретным фичам и пользователям на длинных интервалах.
AGGREGATE_INDEXES = (
    ReportIndex("idx_event_daily_feature_day", "event_daily", "feature, day"),
    ReportIndex("idx_event_hourly_feature_day", "event_hourly", "feature, day"),
    ReportIndex("idx_user_daily_user_day", "user_daily", "username_fold, day"),
    ReportIndex("idx_user_daily_feature_day", "user_daily", "feature, day"),
    ReportIndex("idx_session_daily_feature_day", "session_daily", "feature, day"),
)

REPORT_INDEXES = CORE_INDEXES + AGGREGATE_INDEXES


def index_status(connection) -> list[dict]:
    """Проверяет наличие и пригодность каждого управляемого индекса."""
    rows = connection.execute(
        """
        SELECT i.relname, t.relname, x.indisvalid, x.indisready,
               pg_relation_size(i.oid), pg_get_indexdef(i.oid),
               ARRAY(SELECT pg_get_indexdef(i.oid, position, false)
                     FROM generate_series(1, x.indnkeyatts::integer) AS position),
               pg_get_expr(x.indpred, x.indrelid)
        FROM pg_index x
        JOIN pg_class i ON i.oid = x.indexrelid
        JOIN pg_class t ON t.oid = x.indrelid
        JOIN pg_namespace n ON n.oid = i.relnamespace
        WHERE n.nspname = 'public' AND i.relname = ANY(%s)
        """,
        ([item.name for item in REPORT_INDEXES],),
    ).fetchall()
    existing = {row[0]: row for row in rows}
    status = []
    for spec in REPORT_INDEXES:
        row = existing.get(spec.name)
        if row is None:
            state = "missing"
        elif (row[1] != spec.table or row[6] != spec.columns.split(", ")
              or (row[7] or "").strip("()").replace("::text", "") != spec.predicate):
            state = "conflict"
        elif not row[2] or not row[3]:
            state = "invalid"
        else:
            state = "valid"
        status.append({"name": spec.name, "table": spec.table, "state": state,
                       "bytes": int(row[4]) if row else 0, "definition": row[5] if row else None})
    return status


def build_indexes(database=None, *, status_only: bool = False, analyze: bool = True) -> list[dict]:
    """Создаёт недостающие индексы по одному без длительной блокировки записи.

    Не выполняет импорт, пересчёт сеансов или заполнение агрегатов. Команда
    допускает безопасный повтор после отменённого CREATE INDEX CONCURRENTLY.
    """
    from analyzer.store import connect

    with connect(database, schema=False) as connection:
        if status_only:
            return index_status(connection)
        connection.execute("SET lock_timeout = '120s'")
        connection.execute("SET statement_timeout = '0'")
        connection.execute("SET maintenance_work_mem = '512MB'")
        connection.execute("SET max_parallel_maintenance_workers = 2")
        if not connection.execute("SELECT pg_try_advisory_lock(872014, 2)").fetchone()[0]:
            raise RuntimeError("Другой процесс уже создаёт индексы отчётности")
        try:
            from analyzer.aggregates import AGGREGATE_STATEMENTS

            # Создание пустых таблиц агрегатов безопасно и не запускает пересчёт.
            for statement in AGGREGATE_STATEMENTS:
                if statement.lstrip().startswith("CREATE TABLE"):
                    connection.execute(statement)
            states = {item["name"]: item for item in index_status(connection)}
            tables = {row[0] for row in connection.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
            for spec in REPORT_INDEXES:
                state = states[spec.name]["state"]
                if spec.table not in tables or state == "valid":
                    continue
                if state == "conflict":
                    raise RuntimeError(f"Индекс {spec.name} относится к другой таблице")
                if state == "invalid":
                    connection.execute(sql.SQL("DROP INDEX CONCURRENTLY {}").format(sql.Identifier("public", spec.name)))
                print(f"Создание {spec.name}…", flush=True)
                connection.execute(spec.statement(concurrently=True))
                print(f"Готово: {spec.name}", flush=True)
            if analyze:
                for table in sorted({item.table for item in REPORT_INDEXES} & tables):
                    print(f"ANALYZE {table}…", flush=True)
                    connection.execute(sql.SQL("ANALYZE {}").format(sql.Identifier("public", table)))
            return index_status(connection)
        finally:
            connection.execute("SELECT pg_advisory_unlock(872014, 2)")
