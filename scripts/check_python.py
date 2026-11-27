"""Run the standard-library client tests from any working directory."""
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    raise SystemExit(subprocess.call(
        [sys.executable, "-m", "unittest", "discover", "-s", "python", "-v"],
        cwd=root,
    ))
