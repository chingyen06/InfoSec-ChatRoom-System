"""Bounded Retry-After seconds from the documented API; never raw header text."""


def valid_retry_after(value):
    return value if type(value) is int and 0 <= value <= 2**31 - 1 else None


def retry_after_seconds(headers):
    if headers is None:
        return None
    values = headers.get_all("Retry-After") if callable(getattr(headers, "get_all", None)) else None
    if values is not None and len(values) != 1:
        return None
    value = values[0] if values is not None else headers.get("Retry-After")
    if type(value) is not str:
        return None
    value = value.strip()
    if not 1 <= len(value) <= 10 or not value.isascii() or not value.isdecimal():
        return None
    return valid_retry_after(int(value))
