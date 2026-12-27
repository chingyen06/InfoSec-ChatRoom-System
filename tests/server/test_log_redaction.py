import logging

import pytest

from app.log_redaction import TokenRedactionFilter

SECRET = "header.payload.signature"


@pytest.mark.parametrize("logger_name", TokenRedactionFilter.LOGGER_NAMES)
@pytest.mark.parametrize("path", [f"/ws?token={SECRET}&device_id=d1", f"/ws?device_id=d1&token={SECRET}"])
def test_token_is_removed_from_server_logs(client, caplog, logger_name, path):
    logger = logging.getLogger(logger_name)
    logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.INFO, logger=logger_name):
            logger.info('%s - "WebSocket %s" [accepted]', ("127.0.0.1", 5000), path)
    finally:
        logger.removeHandler(caplog.handler)
    assert SECRET not in caplog.text
    assert "token=[REDACTED]" in caplog.text
    assert "device_id=d1" in caplog.text


def test_other_records_are_unchanged(client, caplog):
    logger = logging.getLogger("uvicorn.error")
    logger.addHandler(caplog.handler)
    try:
        with caplog.at_level(logging.INFO, logger="uvicorn.error"):
            logger.info("Finished server process [%d]", 42)
    finally:
        logger.removeHandler(caplog.handler)
    assert "Finished server process [42]" in caplog.text
