"""Регрессии отчётной аналитики TODO2: периоды, классы отказов, агрегаты и LLM."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyzer.analytics import analytics, export_ranking_csv, ranking_page
from analyzer.features import feature_description
from analyzer.deep_advice import fact_pack, validate_report
from analyzer.demo_data import write_demo
from analyzer.flexcodes import classify_denial
from analyzer.insights import denial_report, lifecycle_report, pools_report
from analyzer.periods import resolve_period
from analyzer.service import query_from_values
from tests.support import load_demo, prepare_db, write_log, ingest_logs


class PeriodTests(unittest.TestCase):
    def test_month_and_quarter_bounds_are_inclusive(self):
        month = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(month["from_day"], "2026-11-09")
        self.assertEqual(month["to_day"], "2026-12-08")
        self.assertEqual(month["days"], 30)
        self.assertTrue(month["incomplete_last_day"])
        quarter = resolve_period(
            period="quarter", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(quarter["from_day"], "2026-09-10")
        self.assertEqual(quarter["days"], 90)
        all_period = resolve_period(
            period="all", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(all_period["from_day"], "2024-12-23")
        self.assertEqual(all_period["granularity"], "month")

    def test_short_history_and_missing_previous(self):
        short = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2026-12-01T00:00:00+03:00", last_msk="2026-12-08T11:00:00+03:00",
        )
        self.assertEqual(short["from_day"], "2026-12-01")
        self.assertTrue(short["short_history"])
        self.assertFalse(short["previous"]["available"])
        partial = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2026-11-01T00:00:00+03:00", last_msk="2026-12-08T11:00:00+03:00",
        )
        self.assertEqual(partial["from_day"], "2026-11-09")
        self.assertTrue(partial["previous"]["available"])
        self.assertFalse(partial["previous"]["complete"])
        self.assertEqual(partial["previous"]["from_day"], "2026-11-01")
        self.assertIn("не полностью", partial["previous"]["notes"][0])
        month = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(month["previous"]["from_day"], "2026-10-10")
        self.assertEqual(month["previous"]["to_day"], "2026-11-08")
        self.assertTrue(month["previous"]["complete"])
        quarter = resolve_period(
            period="quarter", from_=None, to=None,
            first_msk="2024-12-23T08:00:10+03:00", last_msk="2026-12-08T11:01:08+03:00",
        )
        self.assertEqual(quarter["previous"]["from_day"], "2026-06-12")
        self.assertEqual(quarter["previous"]["to_day"], "2026-09-09")
        self.assertEqual(quarter["previous"]["days"], 90)

    def test_leap_day_and_empty(self):
        leap = resolve_period(
            period="month", from_=None, to=None,
            first_msk="2024-02-01T00:00:00+03:00", last_msk="2024-03-01T10:00:00+03:00",
        )
        self.assertEqual(leap["from_day"], "2024-02-01")
        empty = resolve_period(period="month", from_=None, to=None, first_msk=None, last_msk=None)
        self.assertTrue(empty["empty"])


class DenialClassTests(unittest.TestCase):
    def test_known_codes_and_ambiguous_text(self):
        self.assertEqual(classify_denial("Licensed number of users already reached", "-4")["class"], "capacity")
        self.assertEqual(classify_denial("All licenses are reserved for others.", "-101")["class"], "reserved")
        self.assertEqual(classify_denial("User/host on EXCLUDE list for feature.", "-38")["class"], "access")
        self.assertEqual(classify_denial("License server system does not support this version of this feature.", "-25")["class"], "version")
        ambiguous = classify_denial("User/host on EXCLUDE list for feature.", "-4")
        self.assertEqual(ambiguous["class"], "unknown")
        self.assertTrue(ambiguous["ambiguous"])
        self.assertEqual(classify_denial("", "")["class"], "unknown")


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_demo_classes_sum_and_period_default_api(self):
        write_demo(self.logs)
        load_demo(self.logs)
        report = analytics(None, query_from_values())
        self.assertEqual(report["totals"]["attempts"], 16)
        self.assertEqual(report["totals"]["denials"], 4)
        self.assertTrue(report["trend"])
        self.assertIn("checkins", report["trend"][0])
        self.assertIn("denial_rate", report["trend"][0])
        self.assertIn("attempts", report["trend"][0])
        self.assertIn("trend_compare", report)
        classes = denial_report(None, query_from_values())
        self.assertTrue(classes["class_sum_matches"])
        self.assertEqual(classes["class_sum"], classes["denials"])
        self.assertGreaterEqual({row["class"] for row in classes["classes"]}, {"capacity"})
        capacity = next(row for row in classes["classes"] if row["class"] == "capacity")
        self.assertGreater(capacity["events"], 0)
        self.assertGreater(capacity["share_of_attempts"], 0)
        self.assertGreaterEqual(capacity["users"], 1)
        self.assertGreaterEqual(capacity["servers"], 1)
        self.assertGreaterEqual(capacity["features"], 1)
        self.assertTrue(capacity["trend"])
        self.assertIn("неоднознач", classes["ambiguous"]["note"])
        self.assertEqual(classes["queue"]["events"], 1)
        self.assertEqual(classes["queued"], 1)
        month = analytics(None, query_from_values(period="month"))
        self.assertEqual(month["period"]["period"], "month")
        self.assertEqual(month["totals"]["attempts"], 16)
        self.assertFalse(month["comparison"]["available"])
        all_period = analytics(None, query_from_values(period="all"))
        self.assertEqual(all_period["period"]["period"], "all")
        self.assertEqual(all_period["comparison"]["mode"], "long_term")
        self.assertTrue(all_period["comparison"]["months"])
        self.assertTrue(all_period["comparison"]["quarters"])
        filtered = analytics(None, query_from_values(denial_class="capacity"))
        self.assertEqual(filtered["totals"]["attempts"], 15)
        self.assertEqual(filtered["totals"]["denials"], 3)
        self.assertEqual(filtered["totals"]["checkouts"], 11)
        self.assertEqual(filtered["totals"]["denial_rate_scope"], "class_of_attempts")
        pipe = next(item for item in classes["matrix"] if item["feature"] == "MSCS_Pipe")
        self.assertGreater(pipe["denials"], 0)
        self.assertTrue(pipe["classes"])
        self.assertEqual(pipe["occupancy_at_denial_median"], 2)
        self.assertGreaterEqual(pipe["denied_users"], 1)
        self.assertGreaterEqual(pipe["recurrence_days"], 1)
        self.assertGreaterEqual(pipe["peak_interval_count"], 1)
        ids = {row["id"] for row in classes["correlations"]}
        self.assertEqual(ids, {
            "denial_then_out", "denial_then_in", "denial_at_peak",
            "denial_work_hours", "unavailable", "restart_then_denial",
        })
        for row in classes["correlations"]:
            self.assertTrue(row["window"])
            self.assertIsInstance(row["observations"], int)
            self.assertFalse(row["causal"])
            self.assertIn("hypothesis", row)

    def test_unsupported_and_queue_interval(self):
        prepare_db()
        write_log(self.logs / "s.log", [
            '10:00:00 (csoft) UNSUPPORTED: "OldFeat" user@host (No such feature exists. (-5,346))',
            '10:01:00 (csoft) QUEUED: "Feat" user@host',
            '10:04:00 (csoft) OUT: "Feat" user@host',
            '10:10:00 (csoft) IN: "Feat" user@host',
        ], header=True)
        ingest_logs(self.logs)
        report = denial_report(None, query_from_values())
        self.assertEqual(report["denials"], 0)
        self.assertEqual(report["unsupported"], 1)
        self.assertTrue(report["unsupported_reasons"])
        reason = report["unsupported_reasons"][0]
        self.assertEqual(reason["code"], "-5")
        self.assertIn("No such feature exists", reason["reason"])
        self.assertIn("недоступность продукта", reason["link"])
        self.assertEqual(report["queue"]["events"], 1)
        self.assertEqual(report["queue"]["linked"], 1)
        self.assertEqual(report["queue"]["median_seconds"], 180)

    def test_lifecycle_separates_events_and_sessions(self):
        write_demo(self.logs)
        load_demo(self.logs)
        life = lifecycle_report(None, query_from_values())
        self.assertIn("checkouts", life["events"])
        self.assertIn("closed", life["sessions"])
        self.assertNotEqual(life["events"]["checkouts"], life["sessions"]["closed"])

    def test_unknown_capacity_is_not_peak(self):
        write_demo(self.logs)
        load_demo(self.logs)
        pools = pools_report(None, query_from_values())
        self.assertTrue(pools["pools"])
        self.assertTrue(all(item["capacity_known"] is False for item in pools["pools"]))
        self.assertTrue(all("пик" in item["observed_peak_note"] for item in pools["pools"]))
        self.assertTrue(all(item["problem_status"] == "hypothesis" for item in pools["pools"] if item["capacity_denials"]))
        self.assertTrue(all(item.get("licenses_absolute") is None for item in pools["scenarios"] if item["kind"] == "increase_pool"))
        self.assertTrue(pools["same_feature_servers"])
        self.assertTrue(all(item["confirmed"] is False for item in pools["scenarios"] if item["kind"] == "redistribute"))

    def test_pool_profile_peak_and_capacity_denial_frequency(self):
        write_demo(self.logs)
        load_demo(self.logs)
        pools = pools_report(None, query_from_values())
        pipe = next(item for item in pools["pools"] if item["server_id"] == "lic-ekb-02" and item["feature"] == "MSCS_Pipe")
        self.assertGreaterEqual(pipe["observed_peak"], 2)
        self.assertEqual(len(pipe["occupancy_profile"]), 5)
        self.assertGreater(pipe["high_occupancy_share"], 0)
        self.assertEqual(pipe["occupancy_basis"], "peak")
        self.assertGreater(pipe["capacity_denial_events"], 0)
        self.assertGreater(pipe["capacity_denial_per_day"], 0)
        self.assertTrue(pipe["capacity_denial_first"])
        self.assertEqual(len(pipe["capacity_denial_hours"]), 24)
        self.assertEqual(sum(pipe["capacity_denial_hours"]), pipe["capacity_denial_events"])

    def test_confirmed_capacity_enables_shortage_and_limits_redistribution(self):
        write_demo(self.logs)
        load_demo(self.logs)
        capacity_path = self.logs / "capacity.json"
        capacity_path.write_text(
            '{"source":"тест","dated":"2026-12-10","transfer_rights":false,'
            '"pools":{"lic-ekb-02|MSCS_Pipe":2,"lic-msk-01|MSCS_Building":2,'
            '"lic-vld-03|MSCS_Cable":{"capacity":2,"transferable":true,"compatible_with":["lic-ekb-02"]}}}',
            encoding="utf-8",
        )
        with patch.dict("os.environ", {"ANALYZER_CAPACITY_FILE": str(capacity_path)}):
            pools = pools_report(None, query_from_values())
        pipe = next(item for item in pools["pools"] if item["feature"] == "MSCS_Pipe")
        self.assertTrue(pipe["capacity_known"])
        self.assertEqual(pipe["assessment"], "confirmed_shortage")
        increase = next(item for item in pools["scenarios"] if item["kind"] == "increase_pool" and item["feature"] == "MSCS_Pipe")
        self.assertIsNotNone(increase["licenses_absolute"])
        self.assertTrue(all(item["confirmed"] is False for item in pools["scenarios"] if item["kind"] == "redistribute"))

    def test_partial_returns_are_marked(self):
        prepare_db()
        write_log(self.logs / "s.log", [
            '10:00:00 (csoft) OUT: "F" u@h (2 licenses)',
            '11:00:00 (csoft) IN: "F" u@h (1 license)',
        ], header=True)
        ingest_logs(self.logs)
        life = lifecycle_report(None, query_from_values())
        self.assertEqual(life["events"]["issued"], 2)
        self.assertEqual(life["events"]["returned"], 1)
        self.assertGreaterEqual(life["partial_returns"], 1)
        self.assertIn("cohort", life)
        self.assertTrue(life["invariants"]["ok"])

    def test_lifecycle_cohort_settings_and_quality(self):
        write_demo(self.logs)
        load_demo(self.logs)
        life = lifecycle_report(None, query_from_values())
        self.assertEqual(life["events"]["checkouts"], 11)
        self.assertGreaterEqual(life["events"]["checkins"], 1)
        self.assertGreaterEqual(life["cohort"]["started"], 1)
        self.assertIn("return_rate", life["cohort"])
        self.assertIn("unconfirmed", life["sessions"])
        self.assertIn("duration", life["sessions"])
        self.assertIn("evening_checkouts", life["offhours"])
        self.assertIn("night_checkouts", life["offhours"])
        self.assertTrue(life["hold_rankings"]["servers"])
        self.assertTrue(life["servers"])
        self.assertIn("coverage_days", life["servers"][0])
        self.assertIn("interrupted", life["servers"][0])
        strict = lifecycle_report(None, query_from_values(), long_hold_hours=0.25)
        loose = lifecycle_report(None, query_from_values(), long_hold_hours=24)
        self.assertGreaterEqual(strict["sessions"]["long_holds"], loose["sessions"]["long_holds"])
        self.assertEqual(strict["settings"]["long_hold_hours"], 0.25)

    def test_ranking_page_sorts_by_denial_rate(self):
        write_demo(self.logs)
        load_demo(self.logs)
        page = ranking_page(None, query_from_values(), kind="features", sort="rate", limit=10)
        self.assertGreaterEqual(page["total"], 1)
        rates = [row["denial_rate"] for row in page["rows"]]
        self.assertEqual(rates, sorted(rates, reverse=True))
        self.assertIn("limit_note", page)
        self.assertTrue(page["rows"][0]["description"])
        self.assertIn("denied_users", page["rows"][0])
        self.assertIn("hold_seconds", page["rows"][0])
        self.assertIn("observed_peak", page["rows"][0])

    def test_ranking_sorts_users_hold_and_peak(self):
        write_demo(self.logs)
        load_demo(self.logs)
        report = analytics(None, query_from_values())
        self.assertEqual(report["ranking_limits"]["features"]["limit"], 15)
        self.assertIn("обращен", report["ranking_limits"]["features"]["note"])
        self.assertTrue(report["features"][0]["description"])
        for sort, field in (("users", "denied_users"), ("hold", "hold_seconds"), ("peak", "observed_peak")):
            page = ranking_page(None, query_from_values(), kind="features", sort=sort, limit=10)
            values = [row[field] or 0 for row in page["rows"]]
            self.assertEqual(values, sorted(values, reverse=True))
        users = ranking_page(None, query_from_values(), kind="users", sort="peak", limit=10)
        peaks = [row["observed_peak"] or 0 for row in users["rows"]]
        self.assertEqual(peaks, sorted(peaks, reverse=True))
        ascending = ranking_page(None, query_from_values(), kind="features", sort="checkouts", direction="asc", limit=10)
        checkouts = [row["checkouts"] or 0 for row in ascending["rows"]]
        self.assertEqual(checkouts, sorted(checkouts))
        self.assertEqual(ascending["dir"], "asc")
        named = ranking_page(None, query_from_values(), kind="features", sort="name", direction="asc", limit=10)
        names = [str(row["name"] or "").casefold() for row in named["rows"]]
        self.assertEqual(names, sorted(names))
        exported = "".join(export_ranking_csv(None, query_from_values(), kind="features", sort="peak"))
        self.assertIn("observed_peak", exported)
        self.assertIn("MSCS_Pipe", exported)
        self.assertIn("трубопровод", feature_description("MSCS_Pipe").lower())
        self.assertIn("Подписочная", feature_description("ModelStudioCS_Pipeline_Subs"))


class LlmValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)
        write_demo(self.logs)
        load_demo(self.logs)
        self.pack = fact_pack(None, query_from_values())

    def tearDown(self):
        self.tmp.cleanup()

    def test_invented_number_and_access_purchase_are_rejected(self):
        bad = {
            "summary": "Отказов 999999",
            "denials": "текст",
            "pools": "текст",
            "lifecycle": "текст",
            "management": "текст",
            "recommendations": [{
                "priority": "high",
                "server": "lic-vld-03",
                "feature": "MSCS_Cable",
                "reason_class": "access",
                "fact_ids": ["kpi.denials"],
                "action": "Нужно купить ещё лицензии",
                "expected_effect": "снижение отказов",
                "applicability": "всегда",
                "metric": "отказы",
            }],
            "action_plan": {"days_7": [], "days_30": [], "days_90": [], "hypotheses": [], "roles": []},
            "confidence": "гипотеза",
        }
        checked = validate_report(bad, self.pack)
        self.assertFalse(checked["ok"])
        self.assertTrue(checked["issues"])
        dated = dict(bad)
        dated["summary"] = "Период 2026-11-09 — 2026-12-08, отказов 4"
        dated["recommendations"] = []
        allowed = validate_report(dated, self.pack)
        self.assertNotIn("Неподтверждённое число 2026", allowed["issues"])

    def test_missing_model_keeps_facts(self):
        from analyzer.deep_advice import latest_report

        with patch("analyzer.deep_advice.status", return_value={"ok": False, "error": "нет модели", "model": None, "host": "http://127.0.0.1"}):
            payload = latest_report(None, query_from_values())
        self.assertTrue(payload["facts_available"])
        self.assertTrue(payload["sql_available"])
        self.assertFalse(payload["llm"]["ok"])
        self.assertTrue(payload["data_version"])
        self.assertTrue(self.pack["facts"])


class LlmJobTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.logs = Path(self.tmp.name)
        write_demo(self.logs)
        load_demo(self.logs)
        from analyzer import deep_advice
        deep_advice._JOBS.clear()

    def tearDown(self):
        from analyzer import deep_advice
        deep_advice._JOBS.clear()
        self.tmp.cleanup()

    def _wait(self, job_id, timeout=8):
        from analyzer.deep_advice import job_status
        import time
        deadline = time.time() + timeout
        payload = job_status(job_id)
        while time.time() < deadline and payload and payload.get("status") == "running":
            time.sleep(0.05)
            payload = job_status(job_id)
        return payload

    def test_background_job_exposes_status_model_time_and_version(self):
        from analyzer.deep_advice import latest_report, start_report

        report = {
            "summary": "Отказов 4",
            "denials": "Исчерпание лицензий",
            "pools": "Ёмкость неизвестна",
            "lifecycle": "Возвраты учтены отдельно",
            "management": "Нужна проверка ёмкости",
            "recommendations": [],
            "action_plan": {"days_7": [], "days_30": [], "days_90": [], "hypotheses": [], "roles": []},
            "confidence": "гипотеза",
        }
        with patch("analyzer.deep_advice.status", return_value={"ok": True, "model": "test-model", "host": "http://127.0.0.1", "error": None}):
            with patch("analyzer.deep_advice.chat", return_value=__import__("json").dumps(report, ensure_ascii=False)):
                started = start_report(None, query_from_values())
                self.assertEqual(started["status"], "running")
                self.assertTrue(started["created_at"])
                self.assertTrue(started["data_version"])
                done = self._wait(started["id"])
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["model"], "test-model")
        self.assertTrue(done["finished_at"])
        self.assertTrue(done["data_version"])
        latest = latest_report(None, query_from_values())
        self.assertEqual(latest["report"]["id"], started["id"])
        self.assertEqual(latest["status"], "done")
        self.assertEqual(latest["model"], "test-model")
        self.assertTrue(latest["finished_at"])
        self.assertEqual(latest["data_version"], done["data_version"])

    def test_retry_force_starts_new_job_and_cancel_stops_running(self):
        from analyzer.deep_advice import cancel_job, latest_report, start_report
        import time

        def slow_chat(*_args, **kwargs):
            check = kwargs.get("cancel_check")
            for _ in range(40):
                if check and check():
                    from analyzer.ollama_client import OllamaCancelled
                    raise OllamaCancelled("Формирование отчёта отменено.")
                time.sleep(0.05)
            return "{}"

        with patch("analyzer.deep_advice.status", return_value={"ok": True, "model": "test-model", "host": "http://127.0.0.1", "error": None}):
            with patch("analyzer.deep_advice.chat", side_effect=slow_chat):
                started = start_report(None, query_from_values())
                self.assertEqual(started["status"], "running")
                cancelled = cancel_job(started["id"])
                self.assertEqual(cancelled["status"], "cancelled")
                stopped = self._wait(started["id"])
                self.assertEqual(stopped["status"], "cancelled")
                latest = latest_report(None, query_from_values())
                self.assertTrue(latest["facts_available"])
                retried = start_report(None, query_from_values(), force=True)
                self.assertEqual(retried["status"], "running")
                self.assertNotEqual(retried["id"], started["id"])
                cancel_job(retried["id"])
                self._wait(retried["id"])

    def test_unavailable_model_keeps_sql_and_previous_result_access(self):
        from analyzer.deep_advice import latest_report, start_report

        report = {
            "summary": "Отказов 4",
            "denials": "текст",
            "pools": "текст",
            "lifecycle": "текст",
            "management": "текст",
            "recommendations": [],
            "action_plan": {"days_7": [], "days_30": [], "days_90": [], "hypotheses": [], "roles": []},
            "confidence": "гипотеза",
        }
        with patch("analyzer.deep_advice.status", return_value={"ok": True, "model": "test-model", "host": "http://127.0.0.1", "error": None}):
            with patch("analyzer.deep_advice.chat", return_value=__import__("json").dumps(report, ensure_ascii=False)):
                started = start_report(None, query_from_values())
                done = self._wait(started["id"])
        self.assertEqual(done["status"], "done")
        with patch("analyzer.deep_advice.status", return_value={"ok": False, "error": "нет модели", "model": None, "host": "http://127.0.0.1"}):
            latest = latest_report(None, query_from_values())
            failed = start_report(None, query_from_values(), force=True)
            failed_done = self._wait(failed["id"])
        self.assertEqual(latest["report"]["id"], started["id"])
        self.assertTrue(latest["sql_available"])
        self.assertFalse(latest["llm"]["ok"])
        self.assertEqual(failed_done["status"], "error")
        again = latest_report(None, query_from_values())
        self.assertEqual(again["report"]["id"], started["id"])


if __name__ == "__main__":
    unittest.main()
