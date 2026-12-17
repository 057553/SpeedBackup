"""Run the production archive selection logic on the host."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[1] / "rust/src/tasks"


class ConfigBackupTest(unittest.TestCase):
    def test_config(self):
        backup = (SRC / "backup.rs").read_text(encoding="utf8")
        pack = (SRC / "pack.rs").read_text(encoding="utf8")
        code = r"""
use std::{io,fs,path::Path};
type Result<T=()> = io::Result<T>;
fn invalid() -> io::Error { io::Error::other("invalid") }
fn clean(s:&str)->bool{!s.contains(['\r','\n','\0'])}
fn text(p:&Path)->Result<&str>{p.to_str().ok_or_else(invalid)}
"""
        code += backup[backup.index("fn archive_names("):backup.index("#[cfg(test)]",backup.index("fn archive_names("))]
        for name in ("excluded_children(", "archive_root<", "arguments("):
            start = pack.index(f"fn {name}")
            # Top-level closing brace in rustfmt output, independent of item order.
            code += pack[start:pack.index("\n}", start) + 2] + "\n"
        code += r"""
#[test]
fn policy()->Result<()>{
    let root=std::env::current_dir()?;
    let names=["first".into(),"second dir".into()];
    for key in ["user", "user_de", "media", "data", "obb"] {
        let args = arguments(key,&root,&names)?;
        for child in excluded_children(key) {
            assert!(args.contains(&format!("--exclude=first/{child}")));
        }
        assert_eq!(args.contains(&"--exclude=Backup_*".into()), !matches!(key,"user"|"user_de"));
    }
    let hma=arguments("hma",&root,&names)?;
    assert!(hma.ends_with(&names));
    assert!(!hma.iter().any(|arg|arg.ends_with("/cache")));
    let thanox=arguments("thanox",&root,&names)?;
    assert!(thanox.contains(&"--exclude=second dir/cache".into()));
    assert!(arguments("hma",&root,&["../escape".into()]).is_err());
    Ok(())
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / ("roots.exe" if os.name == "nt" else "roots")
            subprocess.run(["rustc", "--edition", "2021", "--test", "-", "-o", str(binary)],
                           input=code.encode(), check=True)
            subprocess.run([str(binary)], cwd=tmp, check=True)


if __name__ == "__main__":
    unittest.main()
