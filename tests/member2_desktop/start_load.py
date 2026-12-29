"""Retain the real desktop supervisor; observe only the UI entry point."""

import os
from pathlib import Path


assert os.environ.get('M2_UI_LOAD_FIXTURE') == '1'
script = Path('/app/client/container/run.sh').read_text()
original = 'python -m client.ui &'
assert script.count(original) == 1
script = script.replace(original, 'python -X faulthandler -m tests.member2_desktop.load_observed &')
os.execvp('bash', ['bash', '-c', script, 'load-desktop', 'ui'])
