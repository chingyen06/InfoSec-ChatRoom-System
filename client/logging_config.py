"""Emit only known events; arbitrary payloads never reach the log output."""

import logging
from typing import TextIO

LOGGER_NAME = "infosec_chatroom.client"
_EVENT_MESSAGES = {
    "client.config_valid": "Client configuration is valid; no data directory was created.",
    "client.config_invalid": "Client configuration is invalid.",
    "client.storage_unavailable": "Cannot initialize the client database.",
    "client.storage_unsupported": "Client database is unrecognized or requires a newer client.",
    "client.ready": "Client bootstrap ready; chat UI is not connected yet.",
}
_LEVEL_NAMES = {10: "DEBUG", 20: "INFO", 30: "WARNING", 40: "ERROR", 50: "CRITICAL"}


class SafeEventFormatter(logging.Formatter):
    """Drop free text, arguments, extra fields, exception details and stack traces.

    Event codes must be constants from the allowlist. Do not add user input or
    sensitive values to that allowlist. This also protects child logger output.
    """

    def format(self, record: logging.LogRecord) -> str:
        level = _LEVEL_NAMES.get(record.levelno, "LOG")
        if type(record.msg) is str and not record.args and record.msg in _EVENT_MESSAGES:
            return f"{level} {record.msg}: {_EVENT_MESSAGES[record.msg]}"
        return f"{level} [REDACTED]"


def configure_logging(level: str = "INFO", *, stream: TextIO | None = None) -> logging.Logger:
    """Configure only the client namespace, without propagating to root handlers."""
    logger = logging.getLogger(LOGGER_NAME)
    handler = logging.StreamHandler(stream)
    handler.setFormatter(SafeEventFormatter())
    for previous in logger.handlers[:]:
        logger.removeHandler(previous)
        previous.close()
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.disabled = False
    logger.propagate = False
    return logger
