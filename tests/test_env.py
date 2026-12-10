"""Порт отчёта читается из .env и не затирает уже заданное окружение."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from analyzer.envfile import load_dotenv, server_port


class EnvFileTests(unittest.TestCase):
    def test_reads_port_and_keeps_existing_value(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env"
            path.write_text("PORT=9000\n# comment\nexport NAME='Лицензии'\n", encoding="utf-8")
            os.environ.pop("PORT", None)
            os.environ["NAME"] = "уже задано"
            load_dotenv(path)
            self.assertEqual(server_port(), 9000)
            self.assertEqual(os.environ["NAME"], "уже задано")
        os.environ.pop("PORT", None)
        os.environ.pop("NAME", None)

    def test_rejects_port_outside_range(self):
        os.environ["PORT"] = "70000"
        try:
            with self.assertRaises(SystemExit):
                server_port()
        finally:
            os.environ.pop("PORT", None)


if __name__ == "__main__":
    unittest.main()
