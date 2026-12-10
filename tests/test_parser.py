"""Разбор журнала, пояс и перевод в МСК."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from analyzer.parser import parse_log_text
from analyzer.sessions import build_sessions


class ParserTests(unittest.TestCase):
    def test_iso_offset_converts_to_moscow(self):
        text = '2026-12-10T08:05:00+10:00 (csoft) OUT: "MSCS_Cable" kim@WS-VLD-02\n'
        parsed = parse_log_text(text, "vld", "vld.log")
        event = next(item for item in parsed.events if item.kind == "out")
        self.assertEqual(event.ts_msk, "2026-12-10T01:05:00+03:00")
        self.assertEqual(event.ts_local, "2026-12-10T08:05:00+10:00")
        self.assertEqual(event.offset_minutes, 600)
        self.assertEqual(event.username, "kim")
        self.assertEqual(event.client_host, "WS-VLD-02")

    def test_start_date_and_midnight_rollover(self):
        text = "\n".join(
            [
                " 9:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Tue Dec 08 2026 09:00:00 Ekaterinburg Standard Time",
                " 9:00:01 (lmgrd) FlexNet Licensing (v11.19.4.0 build 300000 x64_n6) started on LIC-EKB-02 (IBM PC) (12/8/2026)",
                " 9:11:30 (csoft) DENIED: \"MSCS_Pipe\" sokolov@WS-EKB-09 (Licensed number of users already reached. (-4,342))",
                "15:05:00 (csoft) TIMESTAMP 12/8/2026",
                "18:05:00 (csoft) OUT: \"MSCS_Pipe\" ivanov@WS-EKB-01",
                "11:00:00 (csoft) OUT: \"MSCS_Building\" ivanov@WS-EKB-01",
                "16:10:00 (csoft) TIMESTAMP 12/9/2026",
                "23:40:00 (csoft) OUT: \"MSCS_Cable\" petrova@WS-EKB-03",
                " 0:25:00 (csoft) IN: \"MSCS_Cable\" petrova@WS-EKB-03",
                " 4:15:00 (csoft) TIMESTAMP 12/10/2026",
            ]
        )
        parsed = parse_log_text(text, "ekb", "ekb.log")
        self.assertEqual(parsed.hostname, "LIC-EKB-02")
        self.assertEqual(parsed.tz_label, "Ekaterinburg Standard Time")
        self.assertEqual(parsed.offset_minutes, 300)
        self.assertEqual(parsed.tz_source, "start-date")
        self.assertFalse(any("не сошлась" in item for item in parsed.warnings), parsed.warnings)
        denial = next(item for item in parsed.events if item.kind == "denied")
        self.assertEqual(denial.ts_msk, "2026-12-08T07:11:30+03:00")
        self.assertEqual(denial.error_code, "-4")
        self.assertEqual(denial.username, "sokolov")
        building = next(item for item in parsed.events if item.feature == "MSCS_Building")
        self.assertEqual(building.ts_local, "2026-12-09T11:00:00+05:00")
        self.assertEqual(building.ts_msk, "2026-12-09T09:00:00+03:00")
        checkin = next(item for item in parsed.events if item.kind == "in")
        self.assertEqual(checkin.ts_local, "2026-12-10T00:25:00+05:00")
        self.assertEqual(checkin.ts_msk, "2026-12-09T22:25:00+03:00")

    def test_prelude_before_first_timestamp(self):
        text = "\n".join(
            [
                "# timezone: Europe/Moscow",
                "22:10:00 (csoft) OUT: \"F\" a@h1",
                "23:40:00 (csoft) IN: \"F\" a@h1",
                " 4:15:00 (csoft) TIMESTAMP 12/9/2026",
                " 4:20:00 (csoft) OUT: \"F\" b@h2",
            ]
        )
        parsed = parse_log_text(text, "s", "s.log")
        outs = [item for item in parsed.events if item.kind == "out"]
        self.assertEqual(outs[0].ts_msk, "2026-12-08T22:10:00+03:00")
        self.assertEqual(outs[1].ts_msk, "2026-12-09T04:20:00+03:00")
        self.assertEqual(parsed.tz_source, "header")

    def test_missing_timezone_is_not_assumed(self):
        text = "\n".join(
            [
                "10:00:00 (csoft) TIMESTAMP 12/9/2026",
                "10:01:00 (csoft) OUT: \"F\" a@h",
            ]
        )
        parsed = parse_log_text(text, "s", "plain.log")
        self.assertEqual([item for item in parsed.events if item.kind == "out"], [])
        self.assertTrue(any("часового пояса" in item for item in parsed.warnings))

    def test_override_used_only_as_fallback(self):
        text = "\n".join(
            [
                "10:00:00 (csoft) TIMESTAMP 12/9/2026",
                "10:00:00 (csoft) OUT: \"F\" a@h",
            ]
        )
        parsed = parse_log_text(text, "s", "plain.log", override="Asia/Novosibirsk")
        event = next(item for item in parsed.events if item.kind == "out")
        self.assertEqual(event.ts_msk, "2026-12-09T06:00:00+03:00")
        self.assertEqual(event.tz_source, "override")

    def test_cp1251_and_license_count(self):
        text = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                "10:05:00 (csoft) OUT: \"MSCS_Pipe\" Кузнецов@ПК-1 (2 licenses)",
                "11:00:00 (csoft) IN: \"MSCS_Pipe\" Кузнецов@ПК-1",
            ]
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "win.log"
            path.write_bytes(text.encode("cp1251"))
            from analyzer.parser import parse_log_file

            parsed = parse_log_file(path)
        event = next(item for item in parsed.events if item.kind == "out")
        self.assertEqual(event.username, "Кузнецов")
        self.assertEqual(event.client_host, "ПК-1")
        self.assertEqual(event.count, 2)
        sessions, orphans = build_sessions(parsed.events)
        self.assertEqual(orphans, {})
        self.assertEqual(sessions[0].count, 2)
        self.assertEqual(sessions[0].status, "closed")
        self.assertEqual(sessions[0].duration_sec, 55 * 60)

    def test_feature_restart_line_does_not_drop_session(self):
        text = "\n".join(
            [
                "10:00:00 (lmgrd) FlexNet Licensing (v11.19) started on HOST (IBM PC) (12/9/2026)",
                "10:00:01 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:01 Russian Standard Time",
                "10:01:00 (csoft) OUT: \"MSCS_Pipe\" ivanov@WS-1",
                "10:02:00 (csoft) Server started on HOST for: MSCS_Pipe",
                "10:03:00 (csoft) OUT: \"MSCS_Pipe\" ivanov@WS-1 (1 license)",
            ]
        )
        parsed = parse_log_text(text, "s", "s.log")
        sessions, _orphans = build_sessions(parsed.events)
        self.assertEqual([item.status for item in sessions], ["open", "open"])

    def test_shutdown_interrupts_open_checkout(self):
        text = "\n".join(
            [
                "2026-12-10T11:00:00+10:00 (csoft) OUT: \"MSCS_HVAC\" kim@WS-VLD-02",
                "2026-12-10T11:05:12+10:00 (lmgrd) EXITING DUE TO SIGNAL 15",
            ]
        )
        parsed = parse_log_text(text, "vld", "vld.log")
        sessions, _orphans = build_sessions(parsed.events)
        self.assertEqual(sessions[0].status, "interrupted")
        self.assertEqual(sessions[0].duration_sec, 312)
        self.assertEqual(sessions[0].end_msk, "2026-12-10T04:05:12+03:00")

    def test_include_denial_reason(self):
        text = (
            "2026-12-10T08:12:44+03:00 (csoft) "
            'DENIED: "MSCS_HVAC" smirnov@WS-MSK-07 '
            "(User/host not on INCLUDE list for feature. (-39,0))\n"
        )
        parsed = parse_log_text(text, "msk", "msk.log")
        event = parsed.events[0]
        self.assertEqual(event.kind, "denied")
        self.assertEqual(event.error_code, "-39")
        from analyzer.flexcodes import reason_ru

        self.assertEqual(reason_ru(event.reason, event.error_code), "Пользователь или компьютер не в списке доступа")

    def test_russia_tz2_is_moscow(self):
        text = "\n".join(
            [
                "8:58:20 (lmgrd) (@lmgrd-SLOG@) Start-Date: Thu Nov 27 2025 08:58:20 Russia TZ 2 Standard Time",
                "8:58:21 (lmgrd) FlexNet Licensing (v11.19) started on LIC-TGP (IBM PC) (11/27/2025)",
                '9:09:12 (CSOFT) DENIED: "ModelStudioCS_Pipeline" VisunVV@TGP-N00103  (Licensed number of users already reached. (-4,342))',
            ]
        )
        parsed = parse_log_text(text, "flex", "flex.log")
        event = next(item for item in parsed.events if item.kind == "denied")
        self.assertEqual(event.offset_minutes, 180)
        self.assertEqual(event.ts_msk, "2025-11-27T09:09:12+03:00")
        self.assertEqual(event.error_code, "-4")
        self.assertEqual(event.username, "VisunVV")
        self.assertEqual(parsed.hostname, "LIC-TGP")

    def test_glued_line_keeps_timestamp_and_checkout(self):
        text = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Tue Mar 25 2025 10:00:00 Novosibirsk Standard Time",
                "23:50:00 (NANOSOFT) OUT: \"F\" a@HOST",
                "23:52:35 (NANOSOFT) MODELER3D_C3D.22.023:52:35 (NANOSOFT) MODELER3D_C3D.22.0 0:00:08 (lmgrd) TIMESTAMP 3/26/2025",
                "0:10:00 (NANOSOFT) IN: \"F\" a@host",
                "0:10:12 (NANOSOFT) TIMESTAMP 3/26/2025",
            ]
        )
        parsed = parse_log_text(text, "nsk", "nsk.log")
        self.assertFalse(any("не сошлась" in item for item in parsed.warnings), parsed.warnings)
        checkout = next(item for item in parsed.events if item.kind == "out")
        checkin = next(item for item in parsed.events if item.kind == "in")
        self.assertEqual(checkout.ts_local, "2025-03-25T23:50:00+07:00")
        self.assertEqual(checkin.ts_local, "2025-03-26T00:10:00+07:00")
        sessions, orphans = build_sessions(parsed.events)
        self.assertEqual(orphans, {})
        self.assertEqual(sessions[0].status, "closed")

    def test_return_after_restart_is_not_an_orphan(self):
        text = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                "10:01:00 (csoft) OUT: \"MSCS_Pipe\" ivanov@WS-1",
                "10:05:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:05:00 Russian Standard Time",
                "10:06:00 (csoft) IN: \"MSCS_Pipe\" ivanov@WS-1",
            ]
        )
        parsed = parse_log_text(text, "s", "s.log")
        sessions, orphans = build_sessions(parsed.events)
        self.assertEqual(orphans, {})
        self.assertEqual(sessions[0].status, "interrupted")

    def test_quiet_restart_next_day_keeps_previous_date(self):
        text = "\n".join(
            [
                "14:04:14 (lmgrd) (@lmgrd-SLOG@) Start-Date: Tue Nov 17 2026 14:04:14 Novosibirsk Standard Time",
                "14:10:00 (csoft) OUT: \"F\" a@h",
                "15:36:24 (lmgrd) FlexNet Licensing (v11.16.2.0) started on ksl-fs701 (IBM PC) (11/18/2026)",
            ]
        )
        parsed = parse_log_text(text, "nsk", "nsk.log")
        self.assertFalse(any("не сошлась" in item for item in parsed.warnings), parsed.warnings)
        checkout = next(item for item in parsed.events if item.kind == "out")
        self.assertEqual(checkout.ts_local, "2026-11-17T14:10:00+07:00")


if __name__ == "__main__":
    unittest.main()
