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
from analyzer.service import ingest, query_from_values


class CapacityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "analyzer.sqlite"
        write_demo(self.root / "log_data")
        ingest(self.root / "log_data", self.db)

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
        from analyzer.capacity import _assess_bounded

        full = assess(self.db, query_from_values())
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


if __name__ == "__main__":
    unittest.main()
