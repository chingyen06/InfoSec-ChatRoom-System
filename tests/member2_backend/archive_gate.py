"""Keep each Tk/X server lifetime in its own process in the isolated TLS gate."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET


GROUPS = (
    ("provider_tls", "tests/device/recovery_live.py"),
    ("desktop_tls", "tests/device/desktop_live.py"),
    ("expiry_matrix", "tests/member2_backend/archive_expiry_live.py::test_real_application_archive_expiry"),
    ("expiry_tk", "tests/member2_backend/archive_expiry_live.py::test_real_tk_expired_copy_keeps_envelopes_and_valid_history"),
)


def main():
    if os.environ.get("M2_ARCHIVE_TLS_FIXTURE") != "1" or os.environ.get("SSL_CERT_FILE") != "/cert/relay.pem":
        raise SystemExit("Use the disposable archive TLS Compose overlay")
    groups = []
    with TemporaryDirectory(prefix="m247-results-") as folder:
        for name, node in GROUPS:
            xml = Path(folder) / (name + ".xml")
            result = subprocess.run([sys.executable, "-B", "-m", "pytest", "-p", "no:cacheprovider", "-q", "-s",
                                     "--tb=short", "--junitxml=" + str(xml), node])
            suites = list(ET.parse(xml).getroot().iter("testsuite")) if xml.exists() else []
            counts = {key: sum(int(suite.attrib.get(key, 0)) for suite in suites)
                      for key in ("tests", "failures", "errors", "skipped")}
            passed = result.returncode == 0 and counts["tests"] > 0 and not any(
                counts[key] for key in ("failures", "errors", "skipped"))
            groups.append({"name": name, "node": node, "exit": result.returncode, "passed": passed, **counts})
    summary = {"groups": groups, "tests": sum(group["tests"] for group in groups),
               "failures": sum(group["failures"] for group in groups),
               "errors": sum(group["errors"] for group in groups),
               "skipped": sum(group["skipped"] for group in groups)}
    good = all(group["passed"] for group in groups) and summary["tests"] == 14
    summary["exit"] = 0 if good else 1
    print("M247_GATE_RESULT " + json.dumps(summary, sort_keys=True), flush=True)
    return summary["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
