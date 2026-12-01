import contextlib
import io
import logging
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from client.application.bootstrap import main
from client.logging_config import LOGGER_NAME
from client.storage import DATABASE_FILENAME, SCHEMA_VERSION
from client.storage.migrations import APPLICATION_ID


class BootstrapTests(unittest.TestCase):
    def tearDown(self):
        logger = logging.getLogger(LOGGER_NAME)
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()

    def test_check_config_does_not_create_data_directory(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            data_dir = Path(directory) / "not-created"
            result = main(["--check-config", "--data-dir", str(data_dir)], environ={})
            self.assertEqual(result, 0)
            self.assertFalse(data_dir.exists())
            self.assertIn("client.config_valid", output.getvalue())

    def test_bootstrap_initializes_database_and_can_run_again(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            data_dir = Path(directory) / "client-data"
            for _ in range(2):
                self.assertEqual(main(["--data-dir", str(data_dir)], environ={}), 0)
            self.assertTrue(data_dir.is_dir())
            self.assertEqual([path.name for path in data_dir.iterdir()], [DATABASE_FILENAME])
            connection = sqlite3.connect(data_dir / DATABASE_FILENAME)
            try:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            finally:
                connection.close()
            self.assertIn("chat UI is not connected yet", output.getvalue())

    def test_invalid_configuration_does_not_leak_or_create_data(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            data_dir = Path(directory) / "not-created"
            result = main(
                ["--rest-url", "http://example.test?token=private-token", "--data-dir", str(data_dir)],
                environ={},
            )
            self.assertEqual(result, 2)
            self.assertFalse(data_dir.exists())
            self.assertNotIn("private-token", output.getvalue())

    def test_unwritable_data_location_reports_no_raw_path(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            path = Path(directory) / "private-path"
            path.write_text("already a file", encoding="utf-8")
            result = main(["--data-dir", str(path)], environ={})
            self.assertEqual(result, 1)
            self.assertIn("client.storage_unavailable", output.getvalue())
            self.assertNotIn("private-path", output.getvalue())

    def test_newer_database_is_rejected_without_leaking_path(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as output:
            path = Path(directory) / DATABASE_FILENAME
            connection = sqlite3.connect(path)
            try:
                connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
                connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
            finally:
                connection.close()
            self.assertEqual(main(["--data-dir", directory], environ={}), 1)
            self.assertIn("client.storage_unsupported", output.getvalue())
            self.assertNotIn(directory, output.getvalue())

    def test_python_module_entrypoint_needs_no_server_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {
                key: value
                for key, value in os.environ.items()
                if not key.startswith(("CHAT_CLIENT_", "POSTGRES_", "JWT_"))
            }
            result = subprocess.run(
                [sys.executable, "-m", "client", "--check-config", "--data-dir", str(Path(directory) / "not-created")],
                cwd=Path(__file__).resolve().parents[2],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("client.config_valid", result.stderr)
            self.assertFalse((Path(directory) / "not-created").exists())
