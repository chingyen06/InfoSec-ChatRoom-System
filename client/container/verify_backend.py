"""Explicit real-backend acceptance; skipped/empty acceptance cannot pass."""

import json
import os

import pytest


class AcceptanceResults:
    def __init__(self):
        self.passed, self.skipped, self.failed = set(), set(), set()

    def pytest_runtest_logreport(self, report):
        if report.skipped:
            self.skipped.add(report.nodeid)
        if report.failed:
            self.failed.add(report.nodeid)
        if report.when == "call" and report.passed:
            self.passed.add(report.nodeid)


def main():
    if os.environ.get("RUN_BACKEND_INTEGRATION") != "1" or not os.environ.get("M2_BACKEND_REVISION"):
        raise SystemExit("Use the explicit isolated backend acceptance stack")
    results = AcceptanceResults()
    code = pytest.main(["tests/integration/test_crypto_backend.py", "tests/member2_backend", "-q", "--tb=short",
                        "-p", "no:cacheprovider"], plugins=[results])
    protocol = sum(name.startswith("tests/integration/") for name in results.passed)
    application = sum(name.startswith("tests/member2_backend/") for name in results.passed)
    print(json.dumps({"backend_ref": os.environ["M2_BACKEND_REF"], "backend_revision": os.environ["M2_BACKEND_REVISION"],
                      "protocol_passed": protocol, "p2_application_passed": application,
                      "offline_delivery": "recent_history_or_pending_retry" if os.environ["M2_BACKEND_REF"] == "protocol-integration"
                                          else "recent_history_only",
                      "skipped": len(results.skipped), "failed": len(results.failed)}, sort_keys=True))
    return 0 if code == 0 and protocol > 0 and application > 0 and not results.skipped and not results.failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
