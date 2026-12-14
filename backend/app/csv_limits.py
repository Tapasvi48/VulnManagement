"""Python's csv module refuses any cell over 131072 characters ("field larger than field limit").

Tenable exports put a whole Plugin Output (package lists, SSL dumps, registry listings) in one
cell, often far beyond that. raise_field_limit() lifts the limit to the largest value the
platform accepts; it is process-wide and idempotent, and runs when the `app` package is
imported so every csv reader (scan parsers, generic importer, inventory, preview) gets it.
What is *stored* from a huge cell is capped separately (PLUGIN_OUTPUT_MAX_CHARS).
"""

import csv
import sys

# Plugin Output kept per finding; longer text is cut here with a "truncated" flag on the row.
PLUGIN_OUTPUT_MAX_CHARS = 64 * 1024

_done = False


def raise_field_limit() -> int:
    global _done
    if _done:
        return csv.field_size_limit()
    limit = sys.maxsize
    while True:
        try:
            csv.field_size_limit(limit)
            break
        except OverflowError:  # C long is 32-bit on some platforms (Windows)
            limit = int(limit / 10)
    _done = True
    return limit


def cap_text(value: str | None, limit: int = PLUGIN_OUTPUT_MAX_CHARS) -> tuple[str | None, int | None]:
    """(text cut to `limit` characters, original length when it was cut else None)."""
    if value is None or len(value) <= limit:
        return value, None
    return value[:limit], len(value)
