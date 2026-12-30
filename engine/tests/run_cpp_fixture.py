"""Run an independently linked native test in a fresh owned fixture directory."""
import subprocess
import sys
import tempfile
from pathlib import Path
with tempfile.TemporaryDirectory(prefix="ac-native-fixture-") as temp:
    output=Path(temp)/"new"
    subprocess.run([str(Path(sys.argv[1]).resolve()), str(output)], check=True, timeout=180)
