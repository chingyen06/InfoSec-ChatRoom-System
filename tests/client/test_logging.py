import io
import logging
import unittest

from client.logging_config import LOGGER_NAME, configure_logging


class SafeLoggingTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.logger = configure_logging("DEBUG", stream=self.output)

    def tearDown(self):
        for handler in self.logger.handlers[:]:
            self.logger.removeHandler(handler)
            handler.close()

    def test_known_event_remains_useful_without_extra_fields_or_traceback(self):
        try:
            raise ValueError("private exception message")
        except ValueError:
            self.logger.exception("client.ready", extra={"token": "private token"}, stack_info=True)
        result = self.output.getvalue()
        self.assertIn("client.ready", result)
        self.assertNotIn("private", result)
        self.assertNotIn("Traceback", result)
        self.assertNotIn("Stack", result)

    def test_sensitive_payloads_and_format_arguments_are_omitted(self):
        for payload in (
            "Bearer private-token",
            {"password": "private-password", "private_key": "private-key", "message": "private-chat"},
            "-----BEGIN PRIVATE KEY-----\nprivate-key\n-----END PRIVATE KEY-----",
            "https://example.test/ws?token=private-token",
        ):
            self.logger.info(payload)
        self.logger.info("client.ready", "private-argument")
        self.logger.info("password=%s", "private-password")
        self.assertEqual(self.output.getvalue(), "INFO [REDACTED]\n" * 6)

    def test_arbitrary_objects_are_not_formatted(self):
        class Secret:
            def __str__(self):
                raise AssertionError("Sensitive object must not be formatted")

        self.logger.info(Secret())
        self.assertEqual(self.output.getvalue(), "INFO [REDACTED]\n")

    def test_children_are_redacted_and_records_do_not_reach_root_handlers(self):
        root_output = io.StringIO()
        root = logging.getLogger()
        handler = logging.StreamHandler(root_output)
        root.addHandler(handler)
        try:
            logging.getLogger(LOGGER_NAME + ".transport").error("private-token")
        finally:
            root.removeHandler(handler)
            handler.close()
        self.assertEqual(root_output.getvalue(), "")
        self.assertEqual(self.output.getvalue(), "ERROR [REDACTED]\n")

    def test_reconfiguration_does_not_duplicate_events(self):
        configure_logging("INFO", stream=self.output)
        self.logger.info("client.ready")
        self.assertEqual(self.output.getvalue().count("client.ready"), 1)
