"""Use the production desktop supervisor with only its UI entry observed."""

import os
from pathlib import Path


script = Path("/app/client/container/run.sh").read_text()
original = "python -m client.ui &"
assert script.count(original) == 1
script = script.replace(original, "python -m tests.member2_desktop.observed_ui &")
os.execvp("bash", ["bash", "-c", script, "observed-desktop", "ui"])
