"""Operating-system names read out of service banners.

A banner such as `Apache/2.4.7 (Ubuntu)` is the software vendor's claim about the machine it runs on, which is weaker
evidence than an nmap fingerprint. Anything found here is stored with `os_source='banner'` so the UI can label it an
inference instead of a measurement."""
import re

# (display name, pattern matched against lower-cased banner text). Order matters: the more specific distribution
# names come before the family they descend from, so a Raspbian box is not flattened to "Debian".
HINTS = [
    ("Ubuntu", r"\bubuntu\b"), ("Raspbian", r"\braspbian\b"), ("Debian", r"\bdebian\b"),
    ("Fedora", r"\bfedora\b"), ("CentOS", r"\bcentos\b"), ("Red Hat Enterprise Linux", r"\bred\s*hat\b|\brhel\b"),
    ("Amazon Linux", r"\bamzn\d*\b|\bamazon linux\b"), ("AlmaLinux", r"\balma(?:linux)?\b"), ("Rocky Linux", r"\brocky\b"),
    ("SUSE Linux", r"\bsles\b|\bopensuse\b|\bsuse\b"), ("Alpine Linux", r"\balpine\b"),
    ("Windows", r"\bwindows\b|\bwin(?:srv|2003|xp)\b|\biis[/ ]\d|\bms-httpapi\b"),
    ("FreeBSD", r"\bfreebsd\b"), ("OpenBSD", r"\bopenbsd\b"), ("NetBSD", r"\bnetbsd\b"),
    ("macOS", r"\bdarwin\b|\bmacos\b|\bmac os x\b"), ("Android", r"\bandroid\b"),
    ("Juniper Junos", r"\bjunos\b"), ("VxWorks", r"\bvxworks\b"), ("OpenWrt", r"\bopenwrt\b"),
]


def from_texts(texts):
    """First OS name mentioned by any of these strings, or "" when none of them names one."""
    text = " ".join(str(t or "") for t in texts).lower().strip()
    if not text:
        return ""
    for name, pat in HINTS:
        if re.search(pat, text):
            return name
    return ""


def from_banners(rec):
    """OS name from the banners and technology guesses attached to one scan record (ports / web)."""
    parts = []
    for p in rec.get("ports") or []:
        parts.extend(str(p.get(k) or "") for k in ("product", "version", "extrainfo", "service"))
    for w in rec.get("web") or []:
        parts.append(str(w.get("server") or ""))
        parts.extend(str(t) for t in (w.get("tech") or []))
    return from_texts(parts)
