"""Демонстрационные журналы трёх площадок. Время внутри файла — локальное."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

BANNER = "# Демонстрационный журнал. Замените этот файл реальным flex.log сервера лицензий."

EKB = [
    ("2026-12-08 09:00:00", "lmgrd", "(@lmgrd-SLOG@) Start-Date: Tue Dec 08 2026 09:00:00 Ekaterinburg Standard Time"),
    ("2026-12-08 09:00:01", "lmgrd", "FlexNet Licensing (v11.19.4.0 build 300000 x64_n6) started on LIC-EKB-02 (IBM PC) (12/8/2026)"),
    ("2026-12-08 09:00:02", "lmgrd", "Copyright (c) 1988-2024 Flexera Software LLC. All Rights Reserved."),
    ("2026-12-08 09:00:03", "lmgrd", r"License file(s): C:\Program Files\CSoft\CSoft License Server\licenses\modelstudio.lic"),
    ("2026-12-08 09:00:04", "lmgrd", "lmgrd tcp-port 27000"),
    ("2026-12-08 09:00:05", "lmgrd", "Started csoft (pid 2204)"),
    ("2026-12-08 09:00:06", "csoft", "Server started on LIC-EKB-02 for: MSCS_Pipe MSCS_Cable MSCS_Building"),
    ("2026-12-08 09:02:00", "csoft", 'OUT: "MSCS_Pipe" ivanov@WS-EKB-01'),
    ("2026-12-08 09:10:00", "csoft", 'OUT: "MSCS_Pipe" orlova@WS-EKB-04'),
    ("2026-12-08 09:11:30", "csoft", 'DENIED: "MSCS_Pipe" sokolov@WS-EKB-09 (Licensed number of users already reached. (-4,342))'),
    ("2026-12-08 15:05:00", "csoft", "TIMESTAMP 12/8/2026"),
    ("2026-12-08 18:00:00", "csoft", 'IN: "MSCS_Pipe" orlova@WS-EKB-04'),
    ("2026-12-08 18:05:00", "csoft", 'IN: "MSCS_Pipe" ivanov@WS-EKB-01'),
    ("2026-12-09 11:00:00", "csoft", 'OUT: "MSCS_Building" ivanov@WS-EKB-01'),
    ("2026-12-09 13:30:00", "csoft", 'IN: "MSCS_Building" ivanov@WS-EKB-01'),
    ("2026-12-09 16:10:00", "csoft", "TIMESTAMP 12/9/2026"),
    ("2026-12-09 23:40:00", "csoft", 'OUT: "MSCS_Cable" petrova@WS-EKB-03'),
    ("2026-12-10 00:25:00", "csoft", 'IN: "MSCS_Cable" petrova@WS-EKB-03'),
    ("2026-12-10 04:15:00", "csoft", "TIMESTAMP 12/10/2026"),
]

MSK_EVENTS = [
    ("2026-12-09 09:00:00", "lmgrd", "(@lmgrd-SLOG@) Start-Date: Wed Dec 09 2026 09:00:00 Russian Standard Time"),
    ("2026-12-09 09:00:01", "lmgrd", "FlexNet Licensing (v11.19.4.0 build 300000 x64_n6) started on LIC-MSK-01 (IBM PC) (12/9/2026)"),
    ("2026-12-09 09:00:04", "lmgrd", "Started csoft (pid 4180)"),
    ("2026-12-09 09:00:05", "csoft", "Server started on LIC-MSK-01 for: MSCS_Building MSCS_HVAC"),
    ("2026-12-09 09:05:12", "csoft", 'OUT: "MSCS_Building" kozlova@WS-MSK-14'),
    ("2026-12-09 09:06:40", "csoft", 'OUT: "MSCS_Building" ivanov@WS-MSK-02'),
    ("2026-12-09 09:07:02", "csoft", 'DENIED: "MSCS_Building" smirnov@WS-MSK-07 (Licensed number of users already reached. (-4,342))'),
    ("2026-12-09 12:30:00", "csoft", 'IN: "MSCS_Building" kozlova@WS-MSK-14'),
    ("2026-12-09 15:45:18", "csoft", 'IN: "MSCS_Building" ivanov@WS-MSK-02'),
    ("2026-12-10 08:10:00", "csoft", 'OUT: "MSCS_HVAC" petrova@WS-MSK-03'),
    ("2026-12-10 08:12:44", "csoft", 'DENIED: "MSCS_HVAC" smirnov@WS-MSK-07 (User/host not on INCLUDE list for feature. (-39,0))'),
    ("2026-12-10 09:00:00", "csoft", 'OUT: "MSCS_Building" Кузнецов@ПК-12'),
    ("2026-12-10 10:30:00", "csoft", 'IN: "MSCS_Building" Кузнецов@ПК-12'),
    ("2026-12-10 11:00:00", "csoft", 'IN: "MSCS_HVAC" petrova@WS-MSK-03'),
]

VLD = [
    ("2026-12-10 08:00:00", "lmgrd", "(@lmgrd-SLOG@) Start-Date: Thu Dec 10 2026 08:00:00 Vladivostok Standard Time"),
    ("2026-12-10 08:00:01", "lmgrd", "FlexNet Licensing (v11.19.4.0 build 300000 x64_n6) started on LIC-VLD-03 (IBM PC) (12/10/2026)"),
    ("2026-12-10 08:00:04", "lmgrd", "Started csoft (pid 902)"),
    ("2026-12-10 08:00:05", "csoft", "Server started on LIC-VLD-03 for: MSCS_Cable MSCS_HVAC"),
    ("2026-12-10 08:05:00", "csoft", 'OUT: "MSCS_Cable" kim@WS-VLD-02'),
    ("2026-12-10 08:20:00", "csoft", 'OUT: "MSCS_Cable" ivanov@WS-VLD-11'),
    ("2026-12-10 08:21:05", "csoft", 'DENIED: "MSCS_Cable" orlov@WS-VLD-05 (Licensed number of users already reached. (-4,342))'),
    ("2026-12-10 08:21:06", "csoft", 'QUEUED: "MSCS_Cable" orlov@WS-VLD-05'),
    ("2026-12-10 09:40:00", "csoft", 'IN: "MSCS_Cable" kim@WS-VLD-02'),
    ("2026-12-10 10:15:00", "csoft", 'IN: "MSCS_Cable" ivanov@WS-VLD-11'),
    ("2026-12-10 11:00:00", "csoft", 'OUT: "MSCS_HVAC" kim@WS-VLD-02'),
    ("2026-12-10 11:05:12", "lmgrd", "EXITING DUE TO SIGNAL 15"),
]


def write_demo(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "lic-ekb-02.log").write_text(_classic(EKB), encoding="utf-8")
    (directory / "lic-msk-01.log").write_text(_iso(MSK_EVENTS, "+03:00"), encoding="utf-8")
    (directory / "lic-vld-03.log").write_text(_iso(VLD, "+10:00"), encoding="utf-8")


def _classic(events: list[tuple[str, str, str]]) -> str:
    lines = [BANNER]
    for stamp, daemon, message in events:
        moment = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
        lines.append(f"{moment.hour:2d}:{moment.minute:02d}:{moment.second:02d} ({daemon}) {message}".rstrip())
    return "\n".join(lines) + "\n"


def _iso(events: list[tuple[str, str, str]], offset: str) -> str:
    lines = [BANNER]
    for stamp, daemon, message in events:
        moment = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
        prefix = moment.strftime("%Y-%m-%dT%H:%M:%S") + offset
        lines.append(f"{prefix} ({daemon}) {message}".rstrip())
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    from analyzer.paths import log_dir

    target = log_dir()
    write_demo(target)
    print(f"Демонстрационные журналы записаны в {target}")
