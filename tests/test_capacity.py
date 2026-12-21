"""Реальные отказы, нехватка мест и высвобождение лицензий."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyzer.advice import advise
from analyzer.capacity import assess
from analyzer.demo_data import write_demo
from analyzer.ollama_client import parse_model_json
from analyzer.service import query_from_values
from tests.support import ingest_logs, load_demo, prepare_db, write_log


class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = None
        write_demo(self.root / "log_data")
        load_demo(self.root / "log_data")

    def tearDown(self):
        self.tmp.cleanup()

    def _feature(self, server_id: str, feature: str) -> dict:
        facts = assess(self.db, query_from_values())
        return next(item for item in facts["features"] if item["server_id"] == server_id and item["feature"] == feature)

    def test_capacity_denial_asks_for_one_more_seat(self):
        facts = assess(self.db, query_from_values())
        pipe = self._feature("lic-ekb-02", "MSCS_Pipe")
        self.assertEqual(pipe["capacity_denials"], 1)
        self.assertEqual(pipe["inferred_pool"], 2)
        self.assertEqual(pipe["extra"], 1)
        self.assertEqual(pipe["recommended_total"], 3)
        self.assertEqual(pipe["denied_users"], ["sokolov"])

        building = self._feature("lic-msk-01", "MSCS_Building")
        self.assertEqual(building["inferred_pool"], 2)
        self.assertEqual(building["extra"], 1)

        cable = self._feature("lic-vld-03", "MSCS_Cable")
        self.assertEqual(cable["capacity_denials"], 1)
        self.assertEqual(cable["queued"], 1)
        self.assertEqual(cable["extra"], 1)

        self.assertEqual(facts["real_denials"], 3)
        self.assertEqual(facts["access_denials"], 1)
        self.assertEqual(facts["add_total"], 3)

    def test_access_denial_does_not_ask_for_licenses(self):
        hvac = self._feature("lic-msk-01", "MSCS_HVAC")
        self.assertEqual(hvac["capacity_denials"], 0)
        self.assertEqual(hvac["access_denials"], 1)
        self.assertEqual(hvac["extra"], 0)
        self.assertIsNone(hvac["recommended_total"])
        self.assertIsNone(hvac["inferred_pool"])

    def test_release_flags_workday_holds_and_restart(self):
        release = assess(self.db, query_from_values())["release"]
        self.assertEqual(release["checkins"], 10)
        self.assertEqual(release["checkouts"], 11)
        self.assertEqual(release["interrupted_sessions"], 1)
        self.assertEqual(release["open_sessions"], 0)
        self.assertEqual(release["workday_sessions"], 2)
        self.assertGreaterEqual(release["long_sessions"], 2)
        held = {item["username"] for item in release["holders"] if item["max_hold_sec"] >= 8 * 3600}
        self.assertEqual(held, {"ivanov", "orlova"})
        self.assertNotIn("sokolov", release["summary"])
        self.assertIn("дольше рабочего дня", release["summary"])
        self.assertIn("Перезапуск", release["summary"])

    def test_bounded_capacity_matches_full_scan(self):
        from analyzer.capacity import _assess_bounded, _assess_full

        full = _assess_full(self.db, query_from_values())
        bounded = _assess_bounded(self.db, query_from_values())
        self.assertEqual(bounded["real_denials"], full["real_denials"])
        self.assertEqual(bounded["access_denials"], full["access_denials"])
        self.assertEqual(bounded["add_total"], full["add_total"])
        self.assertEqual(
            {
                (item["server_id"], item["feature"]): (item["extra"], item["inferred_pool"], item["capacity_denials"])
                for item in bounded["features"]
            },
            {
                (item["server_id"], item["feature"]): (item["extra"], item["inferred_pool"], item["capacity_denials"])
                for item in full["features"]
            },
        )
        self.assertEqual(bounded["release"]["checkins"], full["release"]["checkins"])
        self.assertEqual(bounded["release"]["interrupted_sessions"], full["release"]["interrupted_sessions"])
        self.assertEqual(bounded["release"]["workday_sessions"], full["release"]["workday_sessions"])

    def test_advise_keeps_computed_facts_and_model_text(self):
        answer = """```json
{"summary":"Не хватает по одной","real_denials":"три отказа -4","sufficiency":"пул по 2","recommendations":[{"server":"LIC-EKB-02","feature":"MSCS_Pipe","add":1,"text":"добавить одну"}],"release":"держат день","not_a_reason_to_buy":"smirnov HVAC"}
```"""
        with (
            patch("analyzer.advice.status", return_value={"ok": True, "host": "http://127.0.0.1:11434", "model": "test", "error": None}),
            patch("analyzer.advice.chat", return_value=answer),
        ):
            payload = advise(self.db, query_from_values())
        self.assertEqual(payload["facts"]["add_total"], 3)
        self.assertTrue(payload["llm"]["ok"])
        self.assertEqual(payload["llm"]["model"], "test")
        self.assertEqual(payload["llm"]["text"]["recommendations"][0]["add"], 1)
        self.assertIn("Не хватает", payload["llm"]["text"]["summary"])

    def test_sloppy_model_json_stays_readable(self):
        raw = """{"summary":"3","real_denials":3,"sufficiency":"Других отказов нет.","recommendations":[],"release":{"checkouts":11},"not_a_reason_to_buy":[{"reason":"Отказ по списку доступа. Новые лицензии его не снимут."}]}"""
        with (
            patch("analyzer.advice.status", return_value={"ok": True, "host": "http://127.0.0.1:11434", "model": "test", "error": None}),
            patch("analyzer.advice.chat", return_value=raw),
        ):
            text = advise(self.db, query_from_values())["llm"]["text"]
        self.assertNotIn("{", text["release"])
        self.assertIn("дольше рабочего дня", text["release"])
        self.assertIn("sokolov", text["real_denials"])
        self.assertIn("доступ", text["sufficiency"].lower() + text["not_a_reason_to_buy"].lower())
        self.assertEqual(len(text["recommendations"]), 3)
        self.assertTrue(all(item["add"] == 1 for item in text["recommendations"]))

    def test_model_miscount_is_replaced_by_journal_totals(self):
        raw = (
            '{"summary":"Два из них произошли на сервере LIC-EKB-02 по фиче MSCS_Pipe.",'
            '"real_denials":"Отказы получили sokolov, smirnov и orlov из-за нехватки.",'
            '"sufficiency":"Нужно добавить 3 лицензии. Увеличивать количество не нужно.",'
            '"recommendations":[],'
            '"release":"Лицензии вернули. Дольше рабочего дня держали ivanov и orlova.",'
            '"not_a_reason_to_buy":"Отказ по списку доступа получил smirnov на MSCS_HVAC."}'
        )
        with (
            patch("analyzer.advice.status", return_value={"ok": True, "host": "http://127.0.0.1:11434", "model": "test", "error": None}),
            patch("analyzer.advice.chat", return_value=raw),
        ):
            text = advise(self.db, query_from_values())["llm"]["text"]
        self.assertIn("не хватает 3", text["summary"])
        self.assertNotIn("Два из них", text["summary"])
        self.assertNotIn("не нужно", text["sufficiency"])
        self.assertIn("sokolov", text["real_denials"])

    def test_advise_reports_when_ollama_is_down(self):
        with patch("analyzer.advice.status", return_value={"ok": False, "host": "http://127.0.0.1:11434", "model": None, "error": "Ollama не отвечает"}):
            payload = advise(self.db, query_from_values())
        self.assertFalse(payload["llm"]["ok"])
        self.assertEqual(payload["facts"]["real_denials"], 3)
        self.assertIn("не отвечает", payload["llm"]["error"])


class ModelJsonTests(unittest.TestCase):
    def test_fenced_json(self):
        parsed = parse_model_json('текст\n{"summary": "мало", "recommendations": []}\n')
        self.assertEqual(parsed["summary"], "мало")
        self.assertEqual(parsed["recommendations"], [])

    def test_rejects_non_object(self):
        self.assertIsNone(parse_model_json("[1, 2]"))


class PoolCapacityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name) / "log_data"
        self.logs.mkdir()
        prepare_db()

    def tearDown(self):
        self.tmp.cleanup()

    def _feature(self, query, server_id="s", feature="F") -> dict:
        facts = assess(None, query)
        return next(item for item in facts["features"] if item["server_id"] == server_id and item["feature"] == feature)

    def test_user_filter_keeps_shared_pool_occupancy(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" u1@h1',
                '10:01:01 (csoft) OUT: "F" u2@h2',
                '10:01:02 (csoft) OUT: "F" u3@h3',
                '10:02:00 (csoft) DENIED: "F" ivanov@h4 (Licensed number of users already reached. (-4,342))',
                "10:03:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        ingest_logs(self.logs)
        row = self._feature(query_from_values(user="ivanov"))
        self.assertEqual(row["inferred_pool"], 3)
        self.assertEqual(row["extra"], 1)
        self.assertEqual(row["recommended_total"], 4)
        self.assertEqual(row["denied_users"], ["ivanov"])
        self.assertIn("пул", (row.get("scope") or row.get("note") or "").lower() + str(row))

    def test_unknown_pool_when_history_is_incomplete(self):
        write_log(
            self.logs / "s.log",
            [
                '10:02:00 (csoft) DENIED: "F" ivanov@h4 (Licensed number of users already reached. (-4,342))',
            ],
        )
        ingest_logs(self.logs)
        row = self._feature(query_from_values())
        self.assertIsNone(row["inferred_pool"])
        self.assertTrue(row.get("pool_uncertain") or "неизвест" in (row.get("note") or "").lower())
        self.assertIsNone(row["recommended_total"])

    def test_access_denials_do_not_increase_license_need(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" u1@h1',
                '10:02:00 (csoft) DENIED: "F" a@h2 (User/host not on INCLUDE list for feature. (-39,0))',
                '10:02:01 (csoft) DENIED: "F" b@h3 (User/host on EXCLUDE list for feature. (-38,0))',
                "10:03:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        ingest_logs(self.logs)
        row = self._feature(query_from_values())
        self.assertEqual(row["capacity_denials"], 0)
        self.assertEqual(row["access_denials"], 2)
        self.assertEqual(row["extra"], 0)
        self.assertIsNone(row["recommended_total"])

    def test_queue_within_two_minutes_is_same_request(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" u1@h1',
                '10:02:00 (csoft) DENIED: "F" ivanov@h4 (Licensed number of users already reached. (-4,342))',
                '10:02:30 (csoft) QUEUED: "F" ivanov@h4',
                "10:03:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        ingest_logs(self.logs)
        row = self._feature(query_from_values())
        self.assertEqual(row["capacity_denials"], 1)
        self.assertEqual(row["queued"], 1)
        self.assertEqual(row["extra"], 1)

    def test_period_server_and_feature_filters_keep_pools_apart(self):
        write_log(
            self.logs / "s1.log",
            [
                '10:01:00 (csoft) OUT: "F" u1@h1',
                '10:01:01 (csoft) OUT: "G" u1@h1',
                '10:02:00 (csoft) DENIED: "F" ivanov@h4 (Licensed number of users already reached. (-4,342))',
                "11:00:00 (csoft) TIMESTAMP 12/9/2026",
                '11:01:00 (csoft) OUT: "F" u2@h2',
                '11:02:00 (csoft) DENIED: "F" petrov@h5 (Licensed number of users already reached. (-4,342))',
                "11:03:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        write_log(
            self.logs / "s2.log",
            [
                '10:01:00 (csoft) OUT: "F" other@hx',
                '10:01:01 (csoft) OUT: "F" other2@hy',
                '10:02:00 (csoft) DENIED: "F" guest@hz (Licensed number of users already reached. (-4,342))',
                "10:03:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        ingest_logs(self.logs)
        morning = self._feature(
            query_from_values(servers="s1", feature="F", to="2026-12-09T10:30:00+03:00"),
            server_id="s1",
        )
        self.assertEqual(morning["inferred_pool"], 1)
        self.assertEqual(morning["capacity_denials"], 1)
        other = self._feature(query_from_values(servers="s2", feature="F"), server_id="s2")
        self.assertEqual(other["inferred_pool"], 2)
        feature_g = [
            item
            for item in assess(None, query_from_values(servers="s1", feature="G"))["features"]
            if item["feature"] == "G"
        ]
        self.assertTrue(feature_g)
        self.assertEqual(feature_g[0]["capacity_denials"], 0)

    def test_bounded_branch_matches_full_scan_with_user_filter(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" u1@h1',
                '10:01:01 (csoft) OUT: "F" u2@h2',
                '10:01:02 (csoft) OUT: "F" u3@h3',
                '10:02:00 (csoft) DENIED: "F" ivanov@h4 (Licensed number of users already reached. (-4,342))',
                "10:03:00 (csoft) TIMESTAMP 12/9/2026",
            ],
        )
        ingest_logs(self.logs)
        from analyzer.capacity import _assess_bounded, _assess_full

        query = query_from_values(user="ivanov")
        full = _assess_full(None, query)
        bounded = _assess_bounded(None, query)
        self.assertEqual(bounded["add_total"], full["add_total"])
        self.assertEqual(bounded["real_denials"], full["real_denials"])
        self.assertEqual(bounded["scope"], full["scope"])
        self.assertEqual(
            [(item["inferred_pool"], item["extra"], item["recommended_total"], item["capacity_denials"]) for item in bounded["features"]],
            [(item["inferred_pool"], item["extra"], item["recommended_total"], item["capacity_denials"]) for item in full["features"]],
        )

    def test_partial_license_return_matches_peak_and_hold(self):
        write_log(
            self.logs / "s.log",
            [
                '10:01:00 (csoft) OUT: "F" a@h (3 licenses)',
                '10:02:00 (csoft) IN: "F" a@h (1 license)',
                '10:04:00 (csoft) IN: "F" a@h (2 licenses)',
            ],
        )
        ingest_logs(self.logs)
        from analyzer.service import concurrency, summary

        peak = concurrency(None, query_from_values())
        self.assertEqual(peak["peak"], 3)
        report = summary(None, query_from_values())
        self.assertEqual(report["peak_concurrent"], 3)
        row = self._feature(query_from_values())
        self.assertEqual(row["peak"], 3)
        hold = assess(None, query_from_values())["release"]["holders"][0]["hold_sec"]
        self.assertEqual(hold, 1 * 60 + 2 * 180)


if __name__ == "__main__":
    unittest.main()

