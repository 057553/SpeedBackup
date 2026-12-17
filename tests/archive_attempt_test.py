"""Exercise backup publication and freezer ownership independently."""
from pathlib import Path
import os
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = (ROOT / 'rust/src/runtime/controller.rs').read_text(encoding='utf-8')


class ArchiveAttemptTest(unittest.TestCase):
    def test_native_session_event_receivers(self):
        # The private Rust extractor still acknowledges endpoint resolution.
        # No controller can send commands to a parent shell.
        source = ROOT / 'rust/src'
        events = re.compile(
            r'\b(?:ok|call|need|send_frame|input|lines|list)\(\s*"'
            r'((?:g|ps|rp|tx|as|b|r|ix)-[a-zA-Z0-9-]+)"')
        self.assertNotIn("_remote_pump()", CONTROLLER)
        self.assertIn('"tx-resolved"', (source / 'tasks/extract.rs').read_text(encoding='utf8'))
        for path in source.rglob('*.rs'):
            emitted = set(events.findall(path.read_text(encoding='utf-8')))
            self.assertFalse(emitted - ({"tx-resolved"} if path.name == "transfer_context.rs" else set()),
                             f'{path.name} missing receivers {sorted(emitted)}')

    def test_native_capability_handshake(self):
        # Actual candidate1 DEX ENSURE framing. Use the complete current native
        # CSV to check both endpoints, and reject lookalikes and conflicting rows.
        bash = shutil.which('bash') or str(Path(os.environ.get('ProgramFiles', '')) / 'Git/bin/bash.exe')
        source = (ROOT / 'rust/src/bin/cgfreezer.rs').read_text(encoding='utf-8')
        csv = re.search(r'const CAPS: &str = "([^"]+)";', source).group(1)
        first, last = csv.split(',')[0], csv.split(',')[-1]
        raw = 'CGFREEZER_DAEMON_CAPS ok=true protocol=line-v9-backend-select-r485 caps=' + csv + ' parentDirect=true'
        legacy = 'CGROUP_FREEZE_DAEMON_ENSURE ok=true reason=qa-cap hello=- caps=' + raw.replace(' ', '_')
        cases = [(raw, 0), (legacy, 0), (legacy + '|', 0), (legacy + '\n' + raw, 0),
                 (legacy.replace('caps=' + first + ',', 'caps=pre-' + first + ','), 1),
                 (legacy.replace(last + '_parentDirect', last + '-extra_parentDirect'), 1),
                 (legacy + '\n' + raw.replace('ok=true', 'ok=false'), 1),
                 (raw + '\n' + raw, 1), ('unrelated ' + csv, 1)]
        with tempfile.TemporaryDirectory() as directory:
            native = (ROOT / 'rust/src/runtime/process_helpers.rs').read_text(encoding='utf8')
            code = """
use std::{collections::HashSet, path::Path};
fn read_lines_lossy(path: &Path) -> std::io::Result<Vec<String>> {
    Ok(std::fs::read_to_string(path)?.lines().map(String::from).collect())
}
fn main() { std::process::exit(cmd_cgfreezer_caps_ok(&std::env::args().skip(1).collect::<Vec<_>>())); }
""" + native[native.index('fn is_cap_token('):native.index('/// Replaces ' + chr(96) + '_speedscan_required_caps_missing_summary')]
            exe = Path(directory) / 'caps.exe'
            subprocess.run(['rustc', '--edition=2021', '-', '-o', str(exe)], input=code.encode(), check=True)
            for i, (message, expected) in enumerate(cases):
                path = Path(directory) / str(i)
                path.write_text(message + '\n', encoding='utf-8', newline='\n')
                self.assertEqual(subprocess.run([str(exe), str(path), first + ' ' + last]).returncode, expected, message)

    def test_release_restores_token_and_preserves_external_freeze(self):
        # Exercise the same receipt parser, retry decision and restoration checks
        # linked into speednative, including wrong-token and external-freeze cases.
        with tempfile.TemporaryDirectory() as directory:
            exe = Path(directory) / ('freezer.exe' if os.name == 'nt' else 'freezer')
            subprocess.run(['rustc', '--edition=2021', '--test',
                            str(ROOT / 'rust/src/guard/freezer_transaction.rs'), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    @staticmethod
    def publication_case(case):
        # Compile the actual receipt state machine on the host as well as Android.
        with tempfile.TemporaryDirectory() as directory:
            exe = Path(directory) / ('publication.exe' if os.name == 'nt' else 'publication')
            source = ROOT / 'rust/src/tasks/publication.rs'
            driver = f'#[path = r"{source}"] mod publication;'
            subprocess.run(['rustc', '--edition=2021', '--test', '-', '-o', str(exe)],
                           input=driver.encode(), check=True)
            test = 'publication::tests::' + case
            result = subprocess.run([str(exe), '--exact', test], capture_output=True, check=True)
            if b'1 passed' not in result.stdout:
                raise AssertionError(result.stdout)

    def test_stream_receipt_reaches_backup_ledger(self):
        self.publication_case('stream_only_records_validated_bytes')

    def test_local_publication_resumes_at_first_unfinished_step(self):
        self.publication_case('resumes_only_unfinished_steps')

    def test_publication_requires_matching_archive_receipt(self):
        self.publication_case('rejects_mismatched_receipts')

    def test_guard_taint_and_retry_boundary(self):
        self.publication_case("guard_taint_is_rechecked_before_publication")
        pack=(Path(__file__).resolve().parents[1]/"rust/src/tasks/pack.rs").read_text("utf8")
        self.assertIn('guard=="0"&&guard::archive_barrier(j,pkg,entry,true,plan.as_ref().and_then(|p|p.owner).is_some_and(|o|o.frozen()))?&&tainted(j)=="0"', ''.join(pack.split()).replace(',)', ')'))

    def test_freezer_app_admission(self):
        source = Path(__file__).resolve().parents[1] / "rust/src/guard/guard_orchestrator.rs"
        code = source.read_text("utf8")
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "admission.exe"
            body = code[code.index("fn skip_ordinary("):code.index("pub(super) struct BackupGuard")]
            subprocess.run(["rustc", "--test", "--edition=2021", "-", "-o", exe],
                           input=body.encode(), check=True)
            subprocess.run([exe], check=True)


if __name__ == '__main__':
    unittest.main()
