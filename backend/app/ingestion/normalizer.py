"""Derives normalized_finding fields from a raw finding.

Extraction is intentionally best-effort: when OEM/product/version can't be
reliably determined, fields are left None rather than guessed, since a wrong
guess pollutes the dedup key used later (node-type + name + OEM + software +
version).
"""

import re
from functools import lru_cache

from cpe import CPE

_CPE_PATTERN = re.compile(r"cpe:(?:2\.3:|/)[aoh][:/][^\s,;\"]+")

_SEVERITY_MAP = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


def normalized_severity_from_raw(raw_severity: int, cvss_v3: float | None) -> str:
    if raw_severity in _SEVERITY_MAP:
        return _SEVERITY_MAP[raw_severity]
    if cvss_v3 is not None:
        if cvss_v3 >= 9.0:
            return "critical"
        if cvss_v3 >= 7.0:
            return "high"
        if cvss_v3 >= 4.0:
            return "medium"
        if cvss_v3 > 0:
            return "low"
    return "info"


def extract_software_identity(
    plugin_output: str | None, explicit_cpe: str | None = None
) -> tuple[str | None, str | None, str | None, str | None]:
    """Best-effort (cpe, oem_vendor, software_product, software_version).

    Prefers explicit_cpe (e.g. a scanner-provided CPE column, given verbatim rather than
    guessed) when present; otherwise falls back to regex-searching plugin_output.
    """
    cpe_str = explicit_cpe or None
    if not cpe_str:
        if not plugin_output:
            return None, None, None, None
        match = _CPE_PATTERN.search(plugin_output)
        if not match:
            return None, None, None, None
        cpe_str = match.group(0)

    return (cpe_str, *_parse_cpe(cpe_str))


@lru_cache(maxsize=65536)
def _parse_cpe(cpe_str: str) -> tuple[str | None, str | None, str | None]:
    """(vendor, product, version) of a CPE string. Cached: a scan repeats the same few
    thousand CPEs across lakhs of findings, and parsing one costs ~50 us."""
    try:
        parsed = CPE(cpe_str)
        vendor = next(iter(parsed.get_vendor()), None) or None
        product = next(iter(parsed.get_product()), None) or None
        version = next(iter(parsed.get_version()), None) or None
        return vendor, product, version
    except Exception:
        return None, None, None
