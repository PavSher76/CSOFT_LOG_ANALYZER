import unittest
from unittest.mock import patch

from analyzer.deep_advice import PROMPT_VERSION, _fact_only_report, _load_current_done, render_markdown, validate_report
from analyzer.service import Query


class DeepNarrativeTests(unittest.TestCase):
    def test_old_prompt_report_is_not_reused(self):
        reports = [{"status": "done", "data_version": "same", "prompt_version": "todo2-llm-1"}]
        with patch("analyzer.deep_advice._iter_scope_payloads", return_value=reports):
            self.assertIsNone(_load_current_done(None, "scope", "same", Query(), {}))
            reports.append({"status": "done", "data_version": "same", "prompt_version": PROMPT_VERSION})
            self.assertEqual(_load_current_done(None, "scope", "same", Query(), {}), reports[-1])

    def test_bad_model_text_is_replaced_with_fact_based_analysis(self):
        classes = [{"class": "capacity", "events": 116166}, {"class": "version", "events": 11182},
                   {"class": "reserved", "events": 7155}, {"class": "access", "events": 806}, {"class": "clock", "events": 10}]
        facts = [{"id": f"kpi.{key}", "kind": "kpi", "payload": {"value": val}}
                 for key, val in {"attempts": 900195, "denials": 135319, "checkouts": 764876,
                                  "checkins": 98848, "unsupported": 101849}.items()]
        facts += [{"id": f"denial.class.{row['class']}", "kind": "denial_class", "payload": row} for row in classes]
        pools = [{"server_id": "nanosoft_flex", "feature": "EarthWork", "denials": 28469, "capacity_denials": 28469,
                  "capacity_known": False}, {"server_id": "flex", "feature": "Pipeline", "denials": 10078, "capacity_denials": 10078,
                  "capacity_known": False}]
        for row in pools:
            facts.append({"id": f"denial.pool.{row['server_id']}.{row['feature']}", "kind": "denial_pool",
                          "payload": {**row, "classes": [{"class": "capacity", "events": row["capacity_denials"]}]}})
        facts += [{"id": "lifecycle.returns", "kind": "lifecycle", "payload": {}},
                  {"id": "lifecycle.sessions", "kind": "lifecycle", "payload": {"closed": 98634, "interrupted": 663904}},
                  {"id": "quality.csoft_flex", "kind": "quality", "payload": {"server_id": "csoft_flex", "quality": "poor", "outs": 543212, "inns": 0}}]
        pack = {"facts": facts, "classes": classes, "pools": pools, "comparison": {"metrics": {"denials": {"ratio": .792}}},
                "period": {"from_day": "2026-11-09", "to_day": "2026-12-08"}}
        model = {"summary": "Отказы доступа, unsupported: 25.1%", "denials": {"capacity": 116166}, "pools": {},
                 "lifecycle": {}, "management": {}, "confidence": "medium", "recommendations": [], "action_plan": {},
                 "hypotheses": [{"text": "Проверить влияние повторных попыток на спрос.", "fact_ids": ["kpi.denials"]},
                                {"text": "Необоснованная гипотеза", "fact_ids": ["missing"]}]}
        checked = validate_report(model, pack)
        self.assertTrue(checked["ok"], checked["issues"])
        body = checked["report"]
        self.assertIn("15,0%", body["summary"])
        self.assertNotIn("25.1%", body["summary"])
        self.assertIn("116 166", body["denials"])
        self.assertIn("не доля", body["lifecycle"])
        self.assertEqual(body["recommendations"][0]["feature"], "EarthWork")
        self.assertTrue(any(row["reason_class"] == "version" and "версии" in row["action"] for row in body["recommendations"]))
        self.assertEqual(len(body["hypotheses"]), 1)
        repeated = validate_report({"hypotheses": [
            {"topic": "capacity", "text": "Проверить ёмкость пула.", "fact_ids": ["kpi.denials"]},
            {"topic": "capacity", "text": "Проверить возможный дефицит другого пула.", "fact_ids": ["kpi.denials"]},
            {"topic": "version", "text": "Проверить версии клиента и фичи.", "fact_ids": ["denial.class.version"]},
        ]}, pack)
        self.assertEqual(len(repeated["report"]["hypotheses"]), 2)
        rendered = render_markdown(checked)
        self.assertIn("Ожидаемый эффект", rendered)
        self.assertIn("Гипотезы LLM", rendered)
        self.assertNotIn('"capacity":', rendered)
        minimal = validate_report({"hypotheses": model["hypotheses"]}, pack)
        self.assertTrue(minimal["ok"])
        self.assertEqual(minimal["report"]["summary"], body["summary"])
        self.assertEqual(minimal["report"]["recommendations"], body["recommendations"])
        with_extra = validate_report({"hypotheses": model["hypotheses"], "recommendations": [], "action_plan": {}}, pack)
        self.assertTrue(with_extra["ok"])
        self.assertEqual(len(with_extra["report"]["hypotheses"]), 1)
        fallback = _fact_only_report(pack, "Невалидный JSON.")
        self.assertTrue(fallback["ok"])
        self.assertIn("Гипотезы LLM недоступны", fallback["report"]["confidence"])
        self.assertEqual(fallback["report"]["recommendations"], body["recommendations"])
