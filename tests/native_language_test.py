"""Detect native terminal messages that bypass the product OpenCC renderer."""
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1] / "rust/src"
# Two pre-existing notices are frozen with the install-verification module.
LEGACY = {
    'eprintln!("舊版工作仍在執行，請先結束後重試")',
    'eprintln!("其他工作仍有待復原的安裝設定，請先停止該工作")',
}
SINK = re.compile(r'\b(?:(?:e?print(?:ln)?|write(?:ln)?)\s*!|ui_raw|fail_raw|send_frame)\s*\(')
TOKENS = re.compile(r'//[^\n]*|/\*.*?\*/|r(?P<h>#{0,16})".*?"(?P=h)|"(?:\\.|[^"\\])*"|[()]', re.S)
HAN = re.compile(r'[\u3400-\u9fff]')
LOCALIZED = re.compile(r'\b(?:terminal_text|tr)\s*\(\s*("(?:\\.|[^"\\])*")\s*,?\s*\)')


BIND = re.compile(r'\blet\s+(?:mut\s+)?(\w+)\s*=\s*([^;]+);')


# These existing records consist entirely of data. A new dynamic message
# must use ui() or explicitly translate the human part of its template.
DATA_ONLY = {
    # Audio skip rows contain the original application label and package only.
    # The heading goes through ui() before these identifiers are displayed.
    'tasks/ledger.rs': {'ui_raw("2",row)'},
    # Both archive_receipts summaries translate labels before inserting archive names.
    'tasks/pack.rs': {'ui_raw("1",&message)'},
    # classify translates fixed wording before handing the formatted row to the emitter.
    'ui/list_session.rs': {'ui_raw(level,line)'},
    'android/appstate_run.rs': {'ui_raw("2",line)'},
    'storage/metadata_index.rs': {'ui_raw("0",&path)', 'ui_raw("3",&format!("[{}/{}]{label}",i+1,files.len()))'},
    'storage/payload_report.rs': {'ui_raw("0",file)'},
    'storage/prescan_ops.rs': {'ui_raw("",&format!("{display}{brand}"))', 'ui_raw("",name)',
                       'ui_raw("",&format!("{index}:{name}{pkg}"))'},
    # The heading is translated separately. Never convert a URL or directory name.
    'remote/remote_ops_session.rs': {'ui_raw("3",name)', 'ui_raw("0",message)',
                              'ui_raw("2",&format!("{}({})",base_url()?,self.dir))'},
    # backup_storage renders labels with terminal_text before interpolating raw paths.
    'remote/remote_transfer.rs': {'ui_raw("1",&format!("✓{item}"))', 'ui_raw("1",storage_line)', 'ui_raw("2",&self.note)' },
}


def translated_endpoint_loop(source, file, match):
    if file != 'remote/remote_ops_session.rs' or match[0] != 'ui_raw(':
        return False
    if not re.search(r'for line in endpoint_lines\([^;{}]+\)\s*\{\s*$',source[:match.start()]):
        return False
    helper = re.search(r'(?ms)^fn endpoint_lines\(.*?^\}',source)
    if not helper or re.search(r'(?m)^\s*let\s+.*\btr\s*=',helper[0]):
        return False
    return not HAN.search(LOCALIZED.sub('""',helper[0]))


def violations(source, file):
    for match in SINK.finditer(source):
        depth = 1
        for token in TOKENS.finditer(source, match.end()):
            if token[0] == '(':
                depth += 1
            elif token[0] == ')':
                depth -= 1
            if depth:
                continue
            expr = source[match.start():token.end()]
            if expr.startswith(('ui_raw', 'fail_raw')) and not source[:match.start()].endswith('fn '):
                if not re.search(r'\btr\s*\(', expr) and ''.join(expr.split()) not in DATA_ONLY.get(file, ()):
                    if ''.join(expr.split()) == 'ui_raw("",&line)' and translated_endpoint_loop(source,file,match):
                        break
                    yield f'{file}: unlocalized dynamic UI message {expr[:80]}'
            if file == 'guard/install_verification.rs' and expr in LEGACY:
                break
            if expr.startswith('write') and not re.search(r'\bstd(?:out|err)\s*\(', expr):
                if not HAN.search(expr):
                    break
                # Resolve simple stdout/stderr bindings within the current function.
                start = source.rfind('fn ', 0, match.start())
                scope = source[max(start, 0):match.start()]
                bindings = dict(BIND.findall(scope))
                writer = re.match(r'\s*(?:&\s*(?:mut\s+)?)?(\w+)', source[match.end():token.start()])
                if not writer or not re.search(r'\bstd(?:out|err)\s*\(', bindings.get(writer[1], '')):
                    break  # Structured records and buffers are rendered by consumers.
            raw = LOCALIZED.sub('""', expr)
            if any(HAN.search(t[0]) for t in TOKENS.finditer(raw) if '"' in t[0] and not t[0].startswith('/')):
                yield f'{file}:{source.count(chr(10), 0, match.start()) + 1} use ui(), tr() or terminal_text()'
            break


class NativeLanguage(unittest.TestCase):
    def test_native_output(self):
        errors = []
        for file in sorted(ROOT.rglob('*.rs')):
            source = file.read_text(encoding='utf-8')
            errors.extend(violations(source, file.relative_to(ROOT).as_posix()))
        self.assertFalse(errors, '\n'.join(errors))

    def test_endpoint_labels_must_be_translated_before_composition(self):
        file = 'remote/remote_ops_session.rs'
        source = (ROOT / file).read_text(encoding='utf-8')
        broken = source.replace('tr("遠端位址:")', '"遠端位址:"')
        self.assertTrue(list(violations(broken, file)))
        self.assertTrue(list(violations('ui_raw("",&line)',file)))

    def test_gate(self):
        for code in ('ui_raw("2", message)', 'fail_raw(&msg)', 'let mut e = io::stderr().lock(); writeln!(e, "失敗")', 'println!("備份")', 'ui_raw("2", &format!("檔案{path}"))',
                     'eprintln!("{}失敗", terminal_text("備份"))',
                     'writeln!(io::stderr().lock(),\n r#"資料夾"#)',
                     'send_frame("ui", &["0".into(), "失敗".into()])'):
            self.assertTrue(list(violations(code, 'new.rs')), code)
        for code in ('ui("1", "完成")', 'writeln!(writer, "測試")',
                     'ui_raw("0", &format!("{}{path}", tr("失敗")))'):
            self.assertFalse(list(violations(code, 'new.rs')), code)


if __name__ == '__main__':
    unittest.main()
