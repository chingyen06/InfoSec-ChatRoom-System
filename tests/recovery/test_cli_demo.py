"""M5 tests: Standalone CLI demo execution."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from client.recovery import cli


def test_cli_main_demo_succeeds(capsys) -> None:
    exit_code = cli.main(["demo"])
    assert exit_code == 0
    captured = capsys.readouterr().out
    assert "P4 Secure Data Recovery CLI Demo" in captured
    assert "Dry-run verification passed" in captured
    assert "Same-device restore completed" in captured
    assert "Repeat restore deduplication verified" in captured
    assert "Cross-device request safely blocked without P3 authorizer" in captured


def test_cli_module_subprocess_demo() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    proc = subprocess.run(
        [sys.executable, "-m", "client.recovery.cli", "demo"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Demo finished cleanly" in proc.stdout
