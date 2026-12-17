from pathlib import Path
import re, shutil, subprocess, tempfile
r=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as d:
    exe=Path(d)/'display-test.exe'
    subprocess.run(['rustc','--edition=2021','--test',str(r/'rust/src/ui/display_size.rs'),'-o',str(exe)],check=True)
    subprocess.run([str(exe)],check=True)
print('SIZE_FORMAT_PASS Rust golden vectors')
