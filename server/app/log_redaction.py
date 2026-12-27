import logging
import re


class TokenRedactionFilter(logging.Filter):
    """WebSocket 的 JWT 放在 query，uvicorn 會記錄完整網址；輸出前遮蔽 token。"""

    LOGGER_NAMES = ("uvicorn.error", "uvicorn.access")
    PATTERN = re.compile(r"([?&]token=)[^&\s\"']+", re.IGNORECASE)

    @classmethod
    def install(cls) -> None:
        redaction = cls()
        for name in cls.LOGGER_NAMES:
            logging.getLogger(name).addFilter(redaction)

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self._redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self._redact(argument) for argument in record.args)
        return True

    def _redact(self, value: object) -> object:
        return self.PATTERN.sub(r"\1[REDACTED]", value) if isinstance(value, str) else value
