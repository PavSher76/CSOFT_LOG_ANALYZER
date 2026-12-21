"""Разбор журнала, пояс и перевод в МСК."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from analyzer.parser import parse_log_text
from analyzer.sessions import SessionBuilder, build_sessions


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
                "11:00:00 (csoft) IN: \"MSCS_Pipe\" Кузнецов@ПК-1 (2 licenses)",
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

    def test_broken_daemon_suffix_still_reads_return(self):
        text = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                '10:01:00 (NANOSOFT) OUT: "NanoCAD_Plus" LarchenkoEE@KRK09-W0109',
                '13:39:35 (lmgrd) T) IN: "NanoCAD_Plus" LarchenkoEE@KRK09-W0109  (SHUTDOWN)',
            ]
        )
        parsed = parse_log_text(text, "nanosoft", "nanosoft.log")
        kinds = [item.kind for item in parsed.events if item.kind in {"out", "in"}]
        self.assertEqual(kinds, ["out", "in"])
        returned = next(item for item in parsed.events if item.kind == "in")
        self.assertEqual(returned.username, "LarchenkoEE")
        self.assertEqual(returned.feature, "NanoCAD_Plus")
        self.assertEqual(returned.line_no, 3)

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

    def test_cp1251_cyrillic_after_ascii_prefix(self):
        prefix = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                "10:00:01 (csoft) TIMESTAMP 12/9/2026",
            ]
        )
        padding = ("10:00:02 (csoft) " + ("x" * 80) + "\n") * 4000
        tail = '11:00:00 (csoft) OUT: "MSCS_Pipe" Кузнецов@ПК-1\n'
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "win.log"
            path.write_bytes(prefix.encode("ascii") + b"\n" + padding.encode("ascii") + tail.encode("cp1251"))
            from analyzer.parser import parse_log_file

            parsed = parse_log_file(path)
        event = next(item for item in parsed.events if item.kind == "out")
        self.assertEqual(event.username, "Кузнецов")
        self.assertEqual(event.client_host, "ПК-1")

    def test_utf8_split_multibyte_and_bom(self):
        text = "\n".join(
            [
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
                '10:05:00 (csoft) OUT: "F" Кузнецов@ПК-1',
            ]
        )
        with tempfile.TemporaryDirectory() as folder:
            utf8 = Path(folder) / "utf8.log"
            payload = text.encode("utf-8")
            # Split inside the first Cyrillic letter if present near a 1MiB boundary is covered by incremental decoder.
            utf8.write_bytes(b"\xef\xbb\xbf" + payload)
            from analyzer.parser import parse_log_file

            parsed = parse_log_file(utf8)
            event = next(item for item in parsed.events if item.kind == "out")
            self.assertEqual(event.username, "Кузнецов")

            split = Path(folder) / "split.log"
            letter = "Я".encode("utf-8")
            split.write_bytes((b"a" * (1024 * 1024 - 1)) + letter + b"\n")
            from analyzer.parser import detect_log_encoding

            encoding, warning = detect_log_encoding(split)
            self.assertEqual(encoding, "utf-8")
            self.assertIsNone(warning)
            self.assertIn("Я", split.read_text(encoding=encoding))

            le = Path(folder) / "le.log"
            le.write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
            parsed = parse_log_file(le)
            event = next(item for item in parsed.events if item.kind == "out")
            self.assertEqual(event.username, "Кузнецов")

            be = Path(folder) / "be.log"
            be.write_bytes(b"\xfe\xff" + text.encode("utf-16-be"))
            parsed = parse_log_file(be)
            event = next(item for item in parsed.events if item.kind == "out")
            self.assertEqual(event.client_host, "ПК-1")

            ascii_path = Path(folder) / "ascii.log"
            ascii_path.write_text(
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time\n"
                '10:05:00 (csoft) OUT: "F" ivanov@WS-1\n',
                encoding="ascii",
            )
            parsed = parse_log_file(ascii_path)
            event = next(item for item in parsed.events if item.kind == "out")
            self.assertEqual(event.username, "ivanov")

    def test_truncated_utf8_reports_damage(self):
        from analyzer.parser import detect_log_encoding

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "broken.log"
            path.write_bytes(
                "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time\n".encode("ascii")
                + "Кузнецов".encode("utf-8")[:-1]
            )
            encoding, warning = detect_log_encoding(path)
            self.assertIn(encoding, {"utf-8", "cp1251"})
            self.assertTrue(warning or encoding == "cp1251")


HEADER = [
    "10:00:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:00:00 Russian Standard Time",
]


def _sessions(lines: list[str]):
    parsed = parse_log_text("\n".join(HEADER + lines), "s", "s.log")
    return build_sessions(parsed.events)


def _stream_sessions(lines: list[str]):
    parsed = parse_log_text("\n".join(HEADER + lines), "s", "s.log")
    builder = SessionBuilder(collect=False)
    ready = []
    for event in parsed.events:
        ready.extend(builder.add(event))
    ready.extend(builder.finish())
    return ready, builder.orphans


def _held(sessions) -> int:
    return sum(item.count for item in sessions if item.status == "open")


class LicenseCountTests(unittest.TestCase):
    def test_partial_return_keeps_remainder_open(self):
        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h (3 licenses)',
                '10:02:00 (csoft) IN: "F" a@h (1 license)',
            ]
        )
        self.assertEqual(orphans, {})
        closed = [item for item in sessions if item.status == "closed"]
        opened = [item for item in sessions if item.status == "open"]
        self.assertEqual(sum(item.count for item in closed), 1)
        self.assertEqual(_held(sessions), 2)
        self.assertEqual(closed[0].start_msk, "2026-12-09T10:01:00+03:00")
        self.assertEqual(closed[0].end_msk, "2026-12-09T10:02:00+03:00")
        self.assertEqual(opened[0].start_msk, "2026-12-09T10:01:00+03:00")
        self.assertEqual(opened[0].count, 2)

        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h (3 licenses)',
                '10:02:00 (csoft) IN: "F" a@h (1 license)',
                '10:03:00 (csoft) IN: "F" a@h (2 licenses)',
            ]
        )
        self.assertEqual(orphans, {})
        self.assertEqual(_held(sessions), 0)
        self.assertEqual(sum(item.count for item in sessions if item.status == "closed"), 3)
        self.assertEqual(sorted(item.count for item in sessions), [1, 2])

    def test_return_closes_several_checkouts_fifo(self):
        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h (1 license)',
                '10:02:00 (csoft) OUT: "F" a@h (2 licenses)',
                '10:03:00 (csoft) IN: "F" a@h (3 licenses)',
            ]
        )
        self.assertEqual(orphans, {})
        self.assertEqual(_held(sessions), 0)
        self.assertEqual([item.status for item in sessions], ["closed", "closed"])
        self.assertEqual(sorted(item.count for item in sessions), [1, 2])
        first = next(item for item in sessions if item.count == 1)
        second = next(item for item in sessions if item.count == 2)
        self.assertEqual(first.duration_sec, 120)
        self.assertEqual(second.duration_sec, 60)

    def test_return_above_remainder_is_orphan(self):
        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h (2 licenses)',
                '10:02:00 (csoft) IN: "F" a@h (3 licenses)',
            ]
        )
        self.assertEqual(orphans, {"s": 1})
        self.assertEqual(_held(sessions), 0)
        self.assertEqual(sum(item.count for item in sessions if item.status == "closed"), 2)

    def test_partial_return_then_shutdown_interrupts_remainder(self):
        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h (3 licenses)',
                '10:02:00 (csoft) IN: "F" a@h (1 license)',
                "10:03:00 (lmgrd) EXITING DUE TO SIGNAL 15",
            ]
        )
        self.assertEqual(orphans, {})
        closed = next(item for item in sessions if item.status == "closed")
        interrupted = next(item for item in sessions if item.status == "interrupted")
        self.assertEqual(closed.count, 1)
        self.assertEqual(interrupted.count, 2)
        self.assertEqual(interrupted.end_msk, "2026-12-09T10:03:00+03:00")

    def test_return_after_restart_uses_license_count(self):
        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h (3 licenses)',
                "10:02:00 (lmgrd) (@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 10:02:00 Russian Standard Time",
                '10:03:00 (csoft) IN: "F" a@h (1 license)',
                '10:04:00 (csoft) IN: "F" a@h (2 licenses)',
            ]
        )
        self.assertEqual(orphans, {})
        self.assertEqual(sessions[0].status, "interrupted")
        self.assertEqual(sessions[0].count, 3)

    def test_independent_keys_do_not_share_remainder(self):
        sessions, orphans = _sessions(
            [
                '10:01:00 (csoft) OUT: "F" a@h1 (2 licenses)',
                '10:01:00 (csoft) OUT: "G" a@h1 (2 licenses)',
                '10:01:00 (csoft) OUT: "F" b@h2 (2 licenses)',
                '10:02:00 (csoft) IN: "F" a@h1 (1 license)',
            ]
        )
        self.assertEqual(orphans, {})
        by_key = {(item.feature, item.username, item.client_host, item.status): item.count for item in sessions}
        self.assertEqual(by_key[("F", "a", "h1", "closed")], 1)
        self.assertEqual(by_key[("F", "a", "h1", "open")], 1)
        self.assertEqual(by_key[("G", "a", "h1", "open")], 2)
        self.assertEqual(by_key[("F", "b", "h2", "open")], 2)

    def test_stream_and_collect_match_on_partial_returns(self):
        lines = [
            '10:01:00 (csoft) OUT: "F" a@h (3 licenses)',
            '10:02:00 (csoft) IN: "F" a@h (1 license)',
            '10:03:00 (csoft) OUT: "F" a@h (1 license)',
            '10:04:00 (csoft) IN: "F" a@h (3 licenses)',
        ]
        collected, orphans = _sessions(lines)
        streamed, stream_orphans = _stream_sessions(lines)
        self.assertEqual(orphans, {})
        self.assertEqual(stream_orphans, 0)
        self.assertEqual(
            sorted((item.status, item.count, item.start_msk, item.end_msk) for item in collected),
            sorted((item.status, item.count, item.start_msk, item.end_msk) for item in streamed),
        )


if __name__ == "__main__":
    unittest.main()
