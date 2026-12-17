"""Dates as scanners write them, parsed once per distinct text.

Used for the per-finding "First Discovered" / "Last Observed" columns of a Tenable.sc (and
similar) export, so first seen / last seen come from the scan data instead of the day a sheet
was uploaded (see app/remediation/lifecycle.py).

Accepted (case-insensitive):
  * Tenable.sc / Nessus text:   "Nov 13, 2026 10:00:00 UTC", "Mar 4, 2024 06:38:21 EST",
                                "Thu Nov 13 10:00:00 2026"
  * ISO 8601 (also what the Excel reader writes for a date cell): "2026-11-13T10:00:00Z",
                                "2026-11-13 10:00:00", "2026-11-13"
  * day-first / month-first slashes: "13/11/2026 10:00" (day > 12) or "11/13/2026"
  * epoch seconds (or milliseconds): "1794650400"

A value that cannot be read, is before 1995 or is more than two days in the future (a clock
or export error) is None: the caller then falls back to the scan's own time.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache

# Zone abbreviations Tenable.sc writes after the time (its server's zone). Anything else is
# read as UTC.
_ZONES = {
    "UTC": 0, "GMT": 0, "Z": 0, "EST": -5, "EDT": -4, "CST": -6, "CDT": -5, "MST": -7, "MDT": -6,
    "PST": -8, "PDT": -7, "IST": 5.5, "CET": 1, "CEST": 2, "BST": 1, "SGT": 8, "JST": 9, "AEST": 10,
    "AEDT": 11, "GST": 4, "PKT": 5, "WIB": 7, "HKT": 8, "EET": 2, "EEST": 3,
}
_TEXT_FORMATS = (
    "%b %d, %Y %H:%M:%S", "%b %d, %Y %H:%M", "%b %d, %Y", "%a %b %d %H:%M:%S %Y", "%d %b %Y %H:%M:%S",
    "%d %b %Y", "%Y/%m/%d %H:%M:%S", "%Y/%m/%d", "%B %d, %Y %H:%M:%S", "%B %d, %Y",
)
_ZONE_RE = re.compile(r"\s+([A-Za-z]{1,5})$")
_OFFSET_RE = re.compile(r"\s*([+-])(\d{2}):?(\d{2})$")
_SLASH_RE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?$")
_EARLIEST = datetime(1995, 1, 1, tzinfo=timezone.utc)


def _sane(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    if value < _EARLIEST or value > datetime.now(timezone.utc) + timedelta(days=2):
        return None
    return value


@lru_cache(maxsize=65536)
def _parse(text: str) -> datetime | None:
    text = text.strip()
    if not text:
        return None
    if text.isdigit():
        number = int(text)
        if number > 10**11:  # milliseconds
            number //= 1000
        try:
            return _sane(datetime.fromtimestamp(number, tz=timezone.utc))
        except (OverflowError, OSError, ValueError):
            return None
    iso = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        return _sane(datetime.fromisoformat(iso))
    except ValueError:
        pass
    m = _SLASH_RE.match(text)
    if m:
        a, b, year = int(m.group(1)), int(m.group(2)), int(m.group(3))
        month, day = (b, a) if a > 12 else (a, b)  # day-first only when it cannot be a month
        try:
            return _sane(datetime(year, month, day, int(m.group(4) or 0), int(m.group(5) or 0),
                                  int(m.group(6) or 0), tzinfo=timezone.utc))
        except ValueError:
            return None
    offset = timedelta(0)
    om = _OFFSET_RE.search(text)
    if om:
        sign = 1 if om.group(1) == "+" else -1
        offset = sign * timedelta(hours=int(om.group(2)), minutes=int(om.group(3)))
        text = text[:om.start()]
    else:
        zm = _ZONE_RE.search(text)
        if zm and zm.group(1).upper() in _ZONES:
            offset = timedelta(hours=_ZONES[zm.group(1).upper()])
            text = text[:zm.start()]
    for fmt in _TEXT_FORMATS:
        try:
            naive = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return _sane((naive - offset).replace(tzinfo=timezone.utc))
    return None


def parse_scan_date(value) -> datetime | None:
    """A scanner's date text (or a datetime) as an aware UTC datetime, or None."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return _sane(value)
    return _parse(str(value)[:64])


__all__ = ["parse_scan_date"]
