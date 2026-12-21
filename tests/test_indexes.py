"""Проверка создания и повторного применения индексов отчётности."""

import unittest
from uuid import uuid4

import psycopg
from psycopg import sql

from analyzer.indexes import REPORT_INDEXES, build_indexes
from analyzer.store import connect
from tests.support import ADMIN_URL


class ReportIndexesTests(unittest.TestCase):
    def test_create_and_repeat_without_changing_tables(self):
        name = f"analyzer_indexes_test_{uuid4().hex[:12]}"
        database = ADMIN_URL.rsplit("/", 1)[0] + "/" + name
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        self.addCleanup(self._drop_database, name)
        with connect(database) as connection:
            connection.execute("DROP INDEX IF EXISTS public.idx_events_feature_msk")
            before = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        status = {item["name"]: item["state"] for item in build_indexes(database, status_only=True)}
        self.assertEqual(status["idx_events_feature_msk"], "missing")

        for _ in range(2):
            result = build_indexes(database, analyze=False)
            self.assertEqual({item["name"] for item in result}, {item.name for item in REPORT_INDEXES})
            self.assertTrue(all(item["state"] == "valid" for item in result), result)
        with connect(database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0], before)

    @staticmethod
    def _drop_database(name):
        with psycopg.connect(ADMIN_URL, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))
