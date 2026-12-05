from __future__ import annotations

import re

from ulid import ULID

_ULID_PATTERN = re.compile(r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$")


def new_ulid() -> str:
    """Generate a new sortable 26-character Crockford Base32 ULID string."""
    return str(ULID())


def is_valid_ulid(value: str) -> bool:
    """Validate strict ULID string format without path separators or whitespace."""
    if not isinstance(value, str) or len(value) != 26:
        return False
    if not _ULID_PATTERN.match(value):
        return False
    try:
        ULID.from_str(value)
        return True
    except ValueError:
        return False
