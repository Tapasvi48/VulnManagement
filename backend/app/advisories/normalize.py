"""Pure helpers for advisories: vendor / product keys, version comparison, severity, the
"does this text state exploitation" test, CVE extraction and the record hash.

The estate match is by vendor + product of the software a scanner reported (CPE vendor /
product on the vulnerability) or inventory fields - never by an IP address.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from functools import cmp_to_key

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CVE_STRICT = re.compile(r"^CVE-\d{4}-\d{4,}$")

_CORPORATE = {
    "inc", "incorporated", "corp", "corporation", "co", "company", "ltd", "limited", "llc", "gmbh", "ag", "sa",
    "plc", "oy", "oyj", "ab", "nv", "bv", "kk", "systems", "system", "technologies", "technology", "group",
    "the", "software", "foundation", "project", "international", "holdings", "solutions", "and",
}
# Spelled-out vendor names that do not reduce to the CPE vendor by the rules alone.
_VENDOR_ALIASES = {
    "paloalto": "paloaltonetworks",
    "paloaltonetwork": "paloaltonetworks",
    "hewlettpackardenterprise": "hpe",
    "hewlettpackard": "hp",
    "telefonaktiebolagetlmericsson": "ericsson",
    "lmericsson": "ericsson",
    "nokiasolutionsnetworks": "nokia",
    "nokianetworks": "nokia",
    "junipernetworks": "juniper",
    "aristanetworks": "arista",
    "ciscosystems": "cisco",
    "phpgroup": "php",
    "apachesoftware": "apache",
    "fortinetinc": "fortinet",
    "f5networks": "f5",
    "msrc": "microsoft",
    "microsoftsecurityresponsecenter": "microsoft",
}
_PRODUCT_NOISE = {
    "software", "firmware", "the", "for", "version", "versions", "release", "releases", "edition", "series",
    "and", "all", "of", "on", "package", "packages",
}

SEVERITIES = ("critical", "high", "medium", "low", "none")
_SEVERITY_WORDS = {
    "critical": "critical", "important": "high", "high": "high", "moderate": "medium", "medium": "medium",
    "low": "low", "none": "none", "informational": "none", "info": "none",
}


def clean_text(value, limit: int | None = None) -> str | None:
    if value is None:
        return None
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value)).strip()
    if not text:
        return None
    return text[:limit] if limit else text


def strip_html(text: str | None) -> str | None:
    if not text:
        return text
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = (text.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
            .replace("&quot;", '"').replace("&#39;", "'"))
    return re.sub(r"\s+", " ", text).strip() or None


def vendor_key(vendor: str | None) -> str | None:
    """"Cisco Systems, Inc." -> "cisco"; "Red Hat" -> "redhat"; "palo_alto_networks" ->
    "paloaltonetworks". The CPE vendor field already has this form."""
    if not vendor:
        return None
    words = [w for w in re.split(r"[^a-z0-9]+", vendor.lower()) if w]
    kept = [w for w in words if w not in _CORPORATE] or words
    key = "".join(kept)
    return _VENDOR_ALIASES.get(key, key) or None


def product_key(product: str | None, vendor: str | None = None) -> str | None:
    """"Cisco IOS XE Software" -> "ios_xe"; "Red Hat Enterprise Linux 9" -> "enterprise_linux";
    the CPE product field ("ios_xe", "enterprise_linux", "php") maps onto itself."""
    if not product:
        return None
    words = [w for w in re.split(r"[^a-z0-9.+]+", product.lower()) if w]
    vendor_words = set(re.split(r"[^a-z0-9]+", (vendor or "").lower())) - {""}
    vkey = vendor_key(vendor) if vendor else None
    stripped = [w for w in words if w not in vendor_words and w != vkey]
    words = stripped or words
    words = [w for w in words if w not in _PRODUCT_NOISE] or words
    # Trailing version-like tokens ("9", "17.9", "v2", "8.x") are not part of the product.
    while len(words) > 1 and re.fullmatch(r"v?\d+(\.[\dx*]+)*[a-z]?", words[-1]):
        words.pop()
    key = "_".join(w.strip(".+") for w in words if w.strip(".+"))
    return key or None


def product_keys(vendor: str | None, product: str | None) -> list[str]:
    """The estate keys one (vendor, product) pair matches on: "vendor:product"."""
    vk, pk = vendor_key(vendor), product_key(product, vendor)
    return [f"{vk}:{pk}"] if vk and pk else []


def normalize_severity(text: str | None, cvss: float | None = None) -> str | None:
    if text:
        word = str(text).strip().lower().split()[0] if str(text).strip() else ""
        if word in _SEVERITY_WORDS:
            return _SEVERITY_WORDS[word]
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0:
            return "low"
        return "none"
    return None


def worst_severity(values) -> str | None:
    ranked = [v for v in values if v in SEVERITIES]
    return min(ranked, key=SEVERITIES.index) if ranked else None


def cves_in(*texts) -> list[str]:
    out: list[str] = []
    for text in texts:
        if not text:
            continue
        items = text if isinstance(text, (list, tuple, set)) else [text]
        for item in items:
            for match in CVE_RE.findall(str(item)):
                cve = match.upper()
                if cve not in out:
                    out.append(cve)
    return out


def valid_cve(value: str) -> str | None:
    cve = (value or "").strip().upper()
    return cve if CVE_STRICT.match(cve) and len(cve) <= 32 else None


# --- "the vendor says it is exploited" -------------------------------------------------------
# Only an explicit statement counts. "No known exploitation", "not aware of any malicious use"
# and "could be exploited" (a description of impact) do not.
_EXPLOITED = re.compile(
    r"(exploited\s*:\s*yes"
    r"|\bactively\s+exploited\b"
    r"|\bexploited\s+in\s+the\s+wild\b"
    r"|\bin[- ]the[- ]wild\s+exploitation\b"
    r"|\b(?:has\s+been|have\s+been|is\s+being|are\s+being|was|were)\s+(?:actively\s+)?exploited\b"
    r"|\bexploitation\s+(?:has\s+been|was|is)\s+(?:observed|detected|reported|confirmed)\b"
    r"|\b(?:aware\s+of|observed|detected|confirmed)\s+(?:active\s+|limited\s+|targeted\s+)?"
    r"(?:exploitation|attempted\s+exploitation|exploitation\s+attempts|malicious\s+use|attacks?)\b"
    r"|\bknown\s+to\s+be\s+exploited\b"
    r"|\bexploit\s+status\s*:\s*exploited\b)",
    re.IGNORECASE,
)
_NOT_EXPLOITED = re.compile(
    r"(exploited\s*:\s*no"
    r"|\bnot\s+(?:been\s+|being\s+)?(?:actively\s+)?exploited\b"
    r"|\bno\s+(?:known\s+|public\s+|active\s+|evidence\s+of\s+)?(?:exploitation|exploits?|malicious\s+use|attacks?)\b"
    r"|\bnot\s+aware\s+of\s+any\b"
    r"|\bunaware\s+of\s+any\b"
    r"|\bhas\s+not\s+(?:observed|detected|seen)\b"
    r"|\bcould\s+be\s+exploited\b|\bcan\s+be\s+exploited\b|\bmay\s+be\s+exploited\b|\bmight\s+be\s+exploited\b"
    r"|\bif\s+exploited\b|\bsuccessfully\s+exploited\b|\bto\s+be\s+exploited\b(?!\s+in))",
    re.IGNORECASE,
)


def states_exploitation(*texts) -> bool:
    """True when one of the texts states, in so many words, that the vulnerability is being
    (or has been) exploited. Each sentence is judged on its own; a sentence that also says
    "not" / "no known" / "could be" does not count."""
    for text in texts:
        if not text:
            continue
        for sentence in re.split(r"(?<=[.;!?])\s+|\n+", str(text)):
            if _EXPLOITED.search(sentence) and not _NOT_EXPLOITED.search(sentence):
                return True
    return False


# --- versions --------------------------------------------------------------------------------


def _parts(version: str) -> list:
    out: list = []
    for token in re.findall(r"\d+|[a-z]+", str(version).lower()):
        out.append(int(token) if token.isdigit() else token)
    return out


def compare_versions(a: str, b: str) -> int:
    """-1 / 0 / 1. Numeric parts compare as numbers; a letter suffix sorts after the bare
    number ("17.9.4a" > "17.9.4"), pre-release words before ("1.0rc1" < "1.0")."""
    pa, pb = _parts(a), _parts(b)
    pre = {"alpha", "beta", "rc", "pre", "dev", "preview"}

    def prerelease(parts, index):
        token = parts[index]
        return token in pre or (token in {"a", "b"} and index + 1 < len(parts)
                                and isinstance(parts[index + 1], int))

    for i in range(max(len(pa), len(pb))):
        x = pa[i] if i < len(pa) else None
        y = pb[i] if i < len(pb) else None
        if x == y:
            continue
        if x is None:
            return 1 if prerelease(pb, i) else -1
        if y is None:
            return -1 if prerelease(pa, i) else 1
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, int):
            return -1 if not prerelease(pb, i) else 1
        if isinstance(y, int):
            return 1 if not prerelease(pa, i) else -1
        return -1 if x < y else 1
    return 0


_RANGE_OP = re.compile(r"(<=|>=|<|>|=)\s*([0-9][^\s,|<>=]*)")


def _in_range(version: str, spec: str) -> bool | None:
    """A range such as "<2.4.1", ">=1.0 <2.0", "vers:semver/>=1.0|<1.2.3". None when the
    spec carries no comparison (a bare version or free text)."""
    ops = _RANGE_OP.findall(spec.split("/", 1)[1] if spec.startswith("vers:") else spec)
    if not ops:
        return None
    for op, bound in ops:
        c = compare_versions(version, bound)
        if (op == "<" and not c < 0) or (op == "<=" and not c <= 0) or (op == ">" and not c > 0) \
                or (op == ">=" and not c >= 0) or (op == "=" and c != 0):
            return False
    return True


def version_affected(version: str | None, affected: list[str], fixed: list[str]) -> bool:
    """Is `version` of a product affected, going by an advisory's affected versions / ranges
    and fixed versions? Unknown version: yes (the product is in the estate; the vendor's fix
    still applies). A version at or above the fix on its own branch: no."""
    if not version or not _parts(version):
        return True
    explicit = False
    for spec in affected or []:
        spec = str(spec).strip()
        if not spec:
            continue
        hit = _in_range(version, spec)
        if hit is None:
            explicit = explicit or bool(_parts(spec))
            if compare_versions(version, spec) == 0:
                return True
        elif hit:
            return True
    fixes = [f for f in (str(x).strip() for x in fixed or []) if _parts(f)]
    if fixes:
        head = _parts(version)[0]
        branch = [f for f in fixes if _parts(f)[0] == head]
        if branch:
            return any(compare_versions(version, f) < 0 for f in branch)
        return compare_versions(version, min(fixes, key=cmp_to_key(compare_versions))) < 0
    # Only explicit affected versions were listed and ours is not one of them.
    return not explicit and not any(_RANGE_OP.search(str(s)) for s in affected or [])


# --- misc ------------------------------------------------------------------------------------


def record_hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def parse_dt(value) -> datetime | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        from email.utils import parsedate_to_datetime

        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            m = re.match(r"^(\d{4}-\d{2}-\d{2})", text)
            if not m:
                return None
            parsed = datetime.fromisoformat(m.group(1))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
