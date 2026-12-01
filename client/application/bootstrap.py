"""Validate settings and prepare local storage before future UI integration."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping, Sequence

from client.config import ClientSettings, ConfigurationError
from client.logging_config import configure_logging
from client.storage import DATABASE_FILENAME, LocalDatabase, LocalDatabaseError, UnsupportedSchemaError


def main(argv: Sequence[str] | None = None, *, environ: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="InfoSec ChatRoom client bootstrap (chat UI pending)")
    parser.add_argument("--rest-url", help="REST base URL; overrides CHAT_CLIENT_REST_URL")
    parser.add_argument("--ws-url", help="WebSocket endpoint; overrides CHAT_CLIENT_WS_URL")
    parser.add_argument("--data-dir", help="Local data directory; overrides CHAT_CLIENT_DATA_DIR")
    parser.add_argument("--log-level", help="Log level; overrides CHAT_CLIENT_LOG_LEVEL")
    parser.add_argument("--check-config", action="store_true", help="Validate settings without creating directories")
    args = parser.parse_args(argv)
    try:
        settings = ClientSettings.from_env(
            environ,
            rest_url=args.rest_url,
            ws_url=args.ws_url,
            data_dir=args.data_dir,
            log_level=args.log_level,
        )
    except ConfigurationError as error:
        logger = configure_logging()
        logger.error("client.config_invalid")
        # ConfigurationError messages contain field descriptions, never input values.
        print(f"Configuration error: {error}", file=sys.stderr)
        return 2

    logger = configure_logging(settings.log_level)
    if args.check_config:
        logger.info("client.config_valid")
        return 0
    try:
        LocalDatabase(settings.data_dir / DATABASE_FILENAME).initialize()
    except UnsupportedSchemaError:
        logger.error("client.storage_unsupported")
        return 1
    except LocalDatabaseError:
        logger.error("client.storage_unavailable")
        return 1
    logger.info("client.ready")
    return 0
