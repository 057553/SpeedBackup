"""The publication gate is native. Exercise it in metadata_index.rs on Android."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class IndexSelection(unittest.TestCase):
    def test_preview_and_upload(self):
        controller = (ROOT / "rust/src/runtime/controller.rs").read_text(encoding="utf8")
        native = (ROOT / "rust/src/storage/metadata_index.rs").read_text(encoding="utf8")
        for callback in ("ix-publish-context", "ix-taint", "b-index-policy"):
            self.assertNotIn(callback, controller)
            self.assertNotIn(callback, native)
        publish = native.split("fn publish_nonstream(", 1)[1].split("fn nonstream(", 1)[0]
        self.assertLess(publish.index("publication_bin("), publish.index("nonstream("))
        self.assertIn("publication_requires_current_protocol_and_real_tool_directory", native)
