"""Validate the native menu protocol allowlist."""
from pathlib import Path
import re
import unittest


class WebMenuModeTest(unittest.TestCase):
    def test_only_supported_modes_reach_menu_setup(self):
        src = Path(__file__).resolve().parents[1] / "rust/src/ui/menu_session.rs"
        body = src.read_text(encoding="utf8")
        gate = body[body.index("if !matches!", body.index("fn manifest(")):]
        self.assertEqual(set(re.findall(r'"([a-z0-9-]+)"', gate.split("||", 1)[0])),
                         {"0", "1", "page", "local-sets", "multi", "input", "confirm"})
        self.assertLess(gate.index("invalid menu options"), gate.index("CHOICE"))
