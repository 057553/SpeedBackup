"""Run migrated connection policy tests on an Android target with the configured Cargo runner."""
from pathlib import Path
import subprocess

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1] / "rust"
    for name in ("connection_generation_owns_probes", "health_ignores_expected_path_failures"):
        run = subprocess.run(["cargo", "test", "--frozen", "--target", "aarch64-linux-android",
                              "--bin", "speednative", name], cwd=root, check=True,
                             stdout=subprocess.PIPE, text=True, encoding="utf8")
        print(run.stdout)
        if "1 passed" not in run.stdout or name not in run.stdout:
            raise RuntimeError(f"Missing native health test {name}")
