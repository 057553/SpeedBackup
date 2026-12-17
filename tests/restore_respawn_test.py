"""Run production respawn guards with deterministic Android command fixtures."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

class RespawnTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("rustc"), "rustc required")
    def test_guard_policy(self):
        source = Path(__file__).resolve().parents[1] / "rust/src/guard/guard_policy.rs"
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "policy_test.exe"
            body = "mod policy {\n" + source.read_text(encoding="utf8") + "\n}"
            subprocess.run(["rustc", "--test", "--edition=2021", "-", "-o", exe],
                           input=body.encode(), check=True)
            subprocess.run([exe], check=True)

    @unittest.skipUnless(shutil.which("rustc"), "rustc required")
    def test_receipts(self):
        source = Path(__file__).resolve().parents[1] / "rust/src"
        guard = (source / "guard/guard_orchestrator.rs").read_text(encoding="utf8")
        lease = (source / "storage/restore_block.rs").read_text(encoding="utf8")
        body = """use std::io;
type Result<T=()> = io::Result<T>;
fn check(ok:bool)->Result { ok.then_some(()).ok_or(io::ErrorKind::InvalidData.into()) }
"""
        body += guard[guard.index("#[derive", guard.index("enum Quiesce")-45):guard.index("fn restore_token(")]
        body += lease[lease.index("#[derive"):lease.index("fn output(")]
        body += lease[lease.index("fn uid_for"):lease.index("fn release(")]
        body += lease[lease.index("#[test]"):]
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "guard_test.exe"
            subprocess.run(["rustc", "--test", "--edition=2021", "-", "-o", exe],
                           input=body.encode(), check=True)
            subprocess.run([exe], check=True)


if __name__ == "__main__":
    unittest.main()
