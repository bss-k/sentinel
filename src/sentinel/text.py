"""Sanitizing untrusted text for display and bounded output."""

import re

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(value: str | None) -> str:
    """Strip control characters (terminal escapes and similar), keeping tabs and newlines."""
    return _CONTROL.sub("", value or "")


def truncate(value: str, limit: int) -> tuple[str, bool]:
    """Cut value to at most limit characters; also report whether it was cut."""
    if len(value) <= limit:
        return value, False
    return value[: limit - 1] + "…", True
