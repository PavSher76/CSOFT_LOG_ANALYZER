"""Сценарии проверки рекомендаций LLM: классы отказов, журнал и ёмкость."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from analyzer.deep_advice import fact_pack, validate_report
from analyzer.recommendations import check_recommendations
from analyzer.service import query_from_values
from tests.support import ingest_logs, prepare_db, write_log


HEADER = [
    "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
    "10:00:01 (lmgrd) FlexNet Licensing (v11.19) started on HOST (IBM PC) (12/9/2026)",
    "10:00:02 (lmgrd) Started csoft (pid 1)",
]


class RecommendationScenarioTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _load(self, lines: list[str]) -> dict:
        prepare_db()
        write_log(self.logs / "lic-scn-01.log", HEADER + lines, header=False)
        ingest_logs(self.logs)
        pack = fact_pack(None, query_from_values())
        checked = validate_report({"hypotheses": []}, pack)
        self.assertTrue(checked["ok"], checked.get("issues"))
        recs = checked["report"]["recommendations"]
        self.assertTrue(recs)
        self.assertFalse(check_recommendations(recs, pack))
        for item in recs:
            self.assertTrue(item.get("fact_ids"))
            self.assertTrue(item.get("reason_class"))
            self.assertTrue(item.get("priority"))
            self.assertTrue(item.get("expected_effect"))
            self.assertTrue(item.get("metric"))
            if not item.get("confirmed"):
                self.assertTrue(item.get("verification_actions"))
        return {"pack": pack, "checked": checked, "recs": recs}

    def _purchase(self, pack, reason, server="lic-scn-01", feature="Feat"):
        return validate_report({
            "summary": "текст",
            "denials": "текст",
            "pools": "текст",
            "lifecycle": "текст",
            "management": "текст",
            "recommendations": [{
                "priority": "high",
                "server": server,
                "feature": feature,
                "reason_class": reason,
                "fact_ids": ["kpi.denials"],
                "action": "Нужно купить ещё лицензии",
                "expected_effect": "снижение отказов",
                "applicability": "всегда",
                "metric": "отказы",
            }],
            "action_plan": {"days_7": [], "days_30": [], "days_90": [], "hypotheses": [], "roles": []},
            "confidence": "гипотеза",
        }, pack)

    def test_capacity_shortage_recommends_capacity_check_without_using_peak_as_pool(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) DENIED: "Feat" bob@ws2 (Licensed number of users already reached. (-4,342))',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        recs = data["recs"]
        capacity = [item for item in recs if item["reason_class"] in {"capacity", "capacity_unknown"}]
        self.assertTrue(capacity)
        self.assertTrue(all(item["reason_class"] == "capacity_unknown" for item in capacity))
        self.assertTrue(all("пик" in " ".join(item.get("constraints") or []).lower() or "ёмкост" in item["action"].lower()
                            for item in capacity))
        self.assertTrue(all("закуп" not in item["action"].lower() and "купить" not in item["action"].lower()
                            for item in recs))

    def test_access_denials_are_not_solved_by_purchase(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) DENIED: "Feat" bob@ws2 (User/host not on INCLUDE list for feature. (-39,0))',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        access = [item for item in data["recs"] if item["reason_class"] == "access"]
        self.assertTrue(access)
        self.assertTrue(all("INCLUDE" in item["action"] or "доступ" in item["action"].lower() for item in access))
        self.assertTrue(all("купить" not in item["action"].lower() for item in data["recs"]))
        rejected = self._purchase(data["pack"], "access")
        self.assertFalse(rejected["ok"])
        self.assertTrue(any("Закупка" in issue or "закуп" in issue.lower() for issue in rejected["issues"]))

    def test_version_denials_are_not_solved_by_purchase(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) DENIED: "Feat" bob@ws2 (License server system does not support this version of this feature. (-25,0))',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        version = [item for item in data["recs"] if item["reason_class"] == "version"]
        self.assertTrue(version)
        self.assertTrue(all("верси" in item["action"].lower() for item in version))
        rejected = self._purchase(data["pack"], "version")
        self.assertFalse(rejected["ok"])
        hyp = validate_report({"hypotheses": [{
            "topic": "version",
            "text": "Из-за отказов версии нужно купить дополнительные лицензии.",
            "fact_ids": ["kpi.denials"],
        }]}, data["pack"])
        self.assertTrue(hyp["ok"])
        self.assertFalse(hyp["report"]["hypotheses"])

    def test_infrastructure_errors_recommend_service_check(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) DENIED: "Feat" bob@ws2 (Vendor daemon is down. (-97,0))',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        infra = [item for item in data["recs"] if item["reason_class"] == "unavailable"]
        self.assertTrue(infra)
        self.assertTrue(all("служб" in item["action"].lower() or "сервер" in item["action"].lower() for item in infra))
        rejected = self._purchase(data["pack"], "unavailable")
        self.assertFalse(rejected["ok"])

    def test_no_denials_keeps_monitoring_and_unknown_capacity(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        classes = {item["reason_class"] for item in data["recs"]}
        self.assertIn("monitoring", classes)
        self.assertIn("capacity_unknown", classes)
        self.assertFalse(any(item["reason_class"] in {"capacity", "access", "version"} for item in data["recs"]))
        self.assertIn("Отказы в выбранном периоде отсутствуют", data["checked"]["report"]["denials"])

    def test_missing_in_limits_hold_conclusions(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) OUT: "Feat" bob@ws2',
            '10:03:00 (csoft) DENIED: "Feat" cat@ws3 (Licensed number of users already reached. (-4,342))',
        ])
        quality = [item for item in data["recs"] if item["reason_class"] == "quality"]
        self.assertTrue(quality)
        self.assertTrue(any("нет возвратов IN" in item["action"] or "IN" in item["action"] for item in quality))
        self.assertTrue(all(item.get("verification_actions") for item in quality))
        self.assertIn("нельзя считать доказанным длительным удержанием", data["checked"]["report"]["lifecycle"])

    def test_partial_returns_are_recommended_for_review(self):
        data = self._load([
            '10:00:00 (csoft) OUT: "Feat" ann@ws1 (2 licenses)',
            '11:00:00 (csoft) IN: "Feat" ann@ws1 (1 license)',
        ])
        partial = [item for item in data["recs"] if item["reason_class"] == "lifecycle"]
        self.assertTrue(partial)
        self.assertTrue(any("частичн" in item["action"].lower() for item in partial))
        self.assertGreaterEqual((data["pack"]["lifecycle"] or {}).get("partial_returns") or 0, 1)

    def test_unknown_capacity_blocks_purchase_and_marks_verification(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) DENIED: "Feat" bob@ws2 (Licensed number of users already reached. (-4,342))',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        self.assertTrue(all(not row.get("capacity_known") for row in data["pack"].get("pools") or []))
        rejected = self._purchase(data["pack"], "capacity")
        self.assertFalse(rejected["ok"])
        unknown = [item for item in data["recs"] if item["reason_class"] == "capacity_unknown"]
        self.assertTrue(unknown)
        self.assertTrue(all(item.get("verification_actions") for item in unknown))
        self.assertTrue(all(not item.get("confirmed") for item in unknown))

    def test_unknown_server_recommendation_is_rejected(self):
        data = self._load([
            '10:01:00 (csoft) OUT: "Feat" ann@ws1',
            '10:02:00 (csoft) DENIED: "Feat" bob@ws2 (Licensed number of users already reached. (-4,342))',
            '10:10:00 (csoft) IN: "Feat" ann@ws1',
        ])
        checked = validate_report({
            "summary": "текст",
            "denials": "текст",
            "pools": "текст",
            "lifecycle": "текст",
            "management": "текст",
            "recommendations": [{
                "priority": "high",
                "server": "missing-server",
                "feature": "Feat",
                "reason_class": "capacity",
                "fact_ids": ["kpi.denials"],
                "action": "Проверить лицензионный файл пула.",
                "expected_effect": "уточнение ёмкости",
                "applicability": "после проверки",
                "metric": "отказы",
            }],
            "action_plan": {"days_7": [], "days_30": [], "days_90": [], "hypotheses": [], "roles": []},
            "confidence": "гипотеза",
        }, data["pack"])
        self.assertFalse(checked["ok"])
        self.assertTrue(any("неизвестный сервер" in issue for issue in checked["issues"]))


if __name__ == "__main__":
    unittest.main()
