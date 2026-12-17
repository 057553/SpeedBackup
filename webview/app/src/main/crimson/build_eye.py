"""Build the app's in-process renderer separately from the root executable."""
import os
from pathlib import Path
import subprocess
import sys

src = Path(__file__).resolve().parent
sdk, output = map(Path, sys.argv[1:])
ndk = sdk / 'ndk/30.0.16248370'
if not ndk.exists():
    ndk = Path(os.environ.get('ANDROID_NDK_HOME') or os.environ.get('ANDROID_NDK_ROOT') or str(ndk))
host = {'win32':'windows', 'linux':'linux', 'darwin':'darwin'}[sys.platform]
clang = ndk / 'toolchains/llvm/prebuilt' / (host+'-x86_64') / 'bin' / ('clang.exe' if os.name=='nt' else 'clang')
output.parent.mkdir(parents=True, exist_ok=True)
lib = output.parent.parent.parent / 'crimson.a'
subprocess.run(['rustc', '--edition=2021', '--target=aarch64-linux-android',
                '--crate-type=staticlib','-Copt-level=3','-Cpanic=abort',
                src/'crimson.rs','-o',lib], check=True)
subprocess.run([clang,'--target=aarch64-linux-android28','-shared','-fPIC','-O2','-s',
                '-Wl,-soname,libcrimson.so,--gc-sections,--exclude-libs,ALL,-z,max-page-size=16384,-z,defs',
                src/'bridge.c',lib,'-lm','-ldl','-llog','-o',output],check=True)
