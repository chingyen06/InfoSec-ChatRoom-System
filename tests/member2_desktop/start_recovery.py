"""Keep the production supervisor and replace only the observed UI entry."""

import os
from pathlib import Path

assert os.environ.get('M2_RECOVERY_UI_FIXTURE') == '1'
script = Path('/app/client/container/run.sh').read_text()
assert script.count('python -m client.ui &') == 1
script = script.replace('python -m client.ui &',
                        'python -X faulthandler -m tests.member2_desktop.recovery_observed &')
os.execvp('bash', ['bash', '-c', script, 'recovery-desktop', 'ui'])
