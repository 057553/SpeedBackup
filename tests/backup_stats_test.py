"""Check native routing and lifecycle ownership."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
CODE = re.sub(r'\s+', '', (ROOT / "rust/src/runtime/controller.rs").read_text(encoding="utf8"))


class BackupStatsTest(unittest.TestCase):
    def test_remote_management_uses_one_snapshot(self):
        self.assertIn('self.manage_target()?;', CODE)
        for name in ("selected", "manual", "local-delete", "stats"):
            self.assertIn(f'self.job("{name}",', CODE)

    def test_shell_cannot_dispatch_retired_listing(self):
        self.assertNotIn("_remote_service", CODE)
        self.assertNotIn("_remote_pump", CODE)
        self.assertIn("fnnavigate(", CODE)

    def test_native_launcher_rejects_unstructured_responses(self):
        self.assertIn("row.len()==64", CODE)
        self.assertIn("is_ascii_hexdigit()", CODE)
        self.assertIn("private_endpoint_and_control_characters", CODE)

    def test_exit_cleanup_cannot_repeat_publication(self):
        cleanup = CODE[CODE.index("fncleanup("):CODE.index("fnfinish(", CODE.index("fncleanup("))]
        self.assertNotIn("dispatch(", cleanup)
        self.assertIn("self.unwatch()", cleanup)
        self.assertIn("ensure(!self.closed)?;", CODE)
