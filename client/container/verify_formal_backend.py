"""Explicit P3 and formal P2 acceptance; empty, failed or skipped suites fail."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import shutil

import pytest

from client.container.verify_backend import AcceptanceResults


UPSTREAM = (
    "tests/device/backend_auth.py",
    "tests/device/backend_browser.py",
    "tests/device/backend_trust.py",
    "tests/device/backend_delivery.py",
)
FORMAL = (
    "tests/member2_backend/formal_entry.py",
    "tests/member2_backend/device_reconnect.py",
    "tests/member2_backend/trust_flow.py",
    "tests/member2_backend/revocation_flow.py",
    "tests/member2_backend/error_ref_flow.py",
    "tests/member2_backend/policy_flow.py",
    "tests/member2_backend/safety_flow.py",
    "tests/member2_backend/formal_matrix.py",
    "tests/member2_backend/process_restart.py",
    "tests/member2_backend/formal_tk.py",
)


def main():
    revision = os.environ.get("M2_FORMAL_REVISION", "")
    if (os.environ.get("RUN_FORMAL_BACKEND_INTEGRATION") != "1" or
            not re.fullmatch("[0-9a-f]{40}", revision) or
            os.environ.get("POSTGRES_HOST") != "127.0.0.1" or not os.environ.get("P33_TEST_DATA_DIR")):
        raise SystemExit("Use the explicit disposable formal acceptance stack")
    evidence = Path("/evidence")
    manifest = {}
    for directory in ("client", "server", "tests"):
        for path in sorted(Path(directory).rglob("*.py")):
            manifest[path.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    (evidence / "sources.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    shutil.copyfile("/opt/requirements/resolved.txt", evidence / "packages.txt")
    results = AcceptanceResults()
    display = subprocess.Popen(["Xvfb", ":97", "-screen", "0", "1280x900x24", "-nolisten", "tcp", "-noreset"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if subprocess.run(["xdpyinfo", "-display", ":97"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0:
                break
            if display.poll() is not None:
                raise RuntimeError("Acceptance display exited")
            time.sleep(.1)
        else:
            raise RuntimeError("Acceptance display unavailable")
        code = pytest.main([*UPSTREAM, *FORMAL, "-vv", "--tb=short", "-p", "no:cacheprovider",
                            "--junitxml=/evidence/formal.xml"], plugins=[results])
    finally:
        display.terminate()
        display.wait(timeout=10)
    upstream = sum(name.startswith("tests/device/") for name in results.passed)
    formal = sum(name.startswith("tests/member2_backend/") for name in results.passed)
    summary = {"revision": revision, "server_id": os.environ["SERVER_ID"], "upstream_passed": upstream,
               "formal_p2_passed": formal, "failed": len(results.failed), "skipped": len(results.skipped),
               "collected_files": [*UPSTREAM, *FORMAL]}
    (evidence / "result.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, sort_keys=True))
    complete = all(any(node.startswith(path + "::") for node in results.passed) for path in (*UPSTREAM, *FORMAL))
    return 0 if code == 0 and complete and upstream >= 5 and formal >= 12 and not results.failed and not results.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
