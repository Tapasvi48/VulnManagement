"""What a Tenable.sc / Nessus export says about a finding beyond CVE and CVSS.

Read from raw_finding (vpr_score, exploit_available) and raw_finding.raw_row (the rest - see
app/ingestion/nessus_csv_parser.py), and used in three places:

  * scoring (app/prioritization/pipeline.py -> scoring.public_rating): "Exploit?", "Exploit
    Ease", "Exploit Frameworks" and the VPR feed the public threat rating;
  * tags on the vulnerability (exploit framework, accepted risk, end of life);
  * the vulnerability detail (app/api/routes/vulnerability_groups.py).
"""

import re
from datetime import date, datetime

# Tenable lists frameworks as "Metasploit (Exploit name), Core Impact, CANVAS (...)" or one per
# line; the names below are what the console shows as tags.
_FRAMEWORKS = (
    ("metasploit", "Metasploit"),
    ("core impact", "Core Impact"),
    ("core", "Core Impact"),
    ("canvas", "CANVAS"),
    ("d2 elliot", "D2 Elliot"),
    ("elliot", "D2 Elliot"),
    ("exploithub", "ExploitHub"),
    ("exploit hub", "ExploitHub"),
)

# "Exploit Ease" values that mean an exploit exists (or none is needed).
EXPLOIT_EASE_YES = ("exploits are available", "no exploit is required")

# VPR (Tenable's Vulnerability Priority Rating, 0.1-10) thresholds used by the public rating.
VPR_HIGH = 9.0
VPR_MEDIUM = 7.0


def exploit_frameworks(value: str | None) -> list[str]:
    """Distinct framework names in an "Exploit Frameworks" cell, in a fixed spelling."""
    if not value:
        return []
    out: list[str] = []
    for part in re.split(r"[\n,;|]+", value):
        text = re.sub(r"\(.*?\)", "", part).strip().lower()
        if not text or text in ("none", "n/a", "no"):
            continue
        name = next((label for key, label in _FRAMEWORKS if text.startswith(key)), None)
        name = name or part.split("(")[0].strip()
        if name and name not in out:
            out.append(name)
    return out


def parse_date(value: str | None) -> date | None:
    """Tenable.sc writes dates as "Jan 5, 2024 10:01:12 UTC", "2024/01/05" or ISO; Excel
    cells come through as ISO. None when it cannot be read."""
    if not value:
        return None
    text = str(value).strip()
    if not text or text.lower() in ("n/a", "none", "-"):
        return None
    iso = re.match(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", text)
    if iso:
        try:
            return date(int(iso.group(1)), int(iso.group(2)), int(iso.group(3)))
        except ValueError:
            return None
    cleaned = re.sub(r"\s+(UTC|GMT|[A-Z]{3,4})$", "", text)
    for fmt in ("%b %d, %Y %H:%M:%S", "%b %d, %Y", "%B %d, %Y", "%d %b %Y", "%m/%d/%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(cleaned, fmt).date()
        except ValueError:
            continue
    return None


def end_of_life(value: str | None, today: date | None = None) -> bool:
    """True when a "Security End of Life Date" is set and has passed."""
    when = parse_date(value)
    return when is not None and when <= (today or date.today())
