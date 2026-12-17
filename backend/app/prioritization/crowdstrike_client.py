"""CrowdStrike Falcon vulnerability intelligence -> the local crowdstrike_cve table.

What is pulled, and from where
------------------------------
* Falcon Spotlight (`/spotlight/combined/vulnerabilities/v1`, scope "Vulnerabilities: Read").
  Spotlight returns one row per (host, vulnerability); every row carries a `cve` object with
  CrowdStrike's own assessment of that CVE - the ExPRT.AI rating, exploit status, CISA KEV
  flag, attributed adversaries and the recommended remediation. We keep the per-CVE part and
  count the hosts.
* Falcon Intelligence (`/intel/...vulnerabilities...`, scope "Intel: Read"), optional. Used
  only for CVEs our scans found that Spotlight returned nothing for.
* A Spotlight CSV export, for tenants where an API client cannot be issued.

The limitation that shapes everything else
------------------------------------------
Spotlight only knows a CVE if a host running the Falcon sensor has it. Routers, base stations
and most vendor network functions do not run the sensor, so many CVEs in a Nessus scan of a
telecom estate will never appear here. That is why the scorer treats "no CrowdStrike row" as
missing data and falls back to the public feeds, rather than scoring it as low risk.

Three ways rows arrive (see sync())
-----------------------------------
1. estate - every open Spotlight vulnerability in the tenant, paged.
2. targeted - `cve.id:[...]` lookups for CVEs present in our scan data but not yet local;
   this also returns CVEs Spotlight has only seen as closed.
3. intel - Falcon Intelligence for whatever is still missing.

Scoring never calls this module's network functions; it reads the table via get_cs_intel().

SECURITY: the client secret and the bearer token never go into a log line, an exception
message we raise, or a return value. _safe_error() is what turns a failure into text.
"""

import csv
import io
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from contextlib import contextmanager

import httpx
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.cache import memo as _memo
from app.models.threat_intel import CrowdStrikeCve, CrowdStrikeLookup
from app.models.vulnerability_group import VulnerabilityGroup
from app.settings_store import (
    CROWDSTRIKE_SYNC_STATE_KEY,
    get_crowdstrike_settings,
    get_crowdstrike_sync_state,
    get_secret,
    set_setting,
)

logger = logging.getLogger(__name__)

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

EXPRT_RATINGS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_EXPRT_RANK = {rating: rank for rank, rating in enumerate(reversed(EXPRT_RATINGS), start=1)}

# Spotlight's exploit_status scale.
EXPLOIT_UNPROVEN = 0
EXPLOIT_AVAILABLE = 30
EXPLOIT_EASILY_ACCESSIBLE = 60
EXPLOIT_ACTIVELY_USED = 90

EXPLOIT_STATUS_LABELS = {
    EXPLOIT_UNPROVEN: "unproven",
    EXPLOIT_AVAILABLE: "exploit available",
    EXPLOIT_EASILY_ACCESSIBLE: "easily accessible",
    EXPLOIT_ACTIVELY_USED: "actively used",
}

# Text forms seen in console exports and the Intelligence API.
_EXPLOIT_STATUS_TEXT = {
    "unproven": EXPLOIT_UNPROVEN,
    "none": EXPLOIT_UNPROVEN,
    "available": EXPLOIT_AVAILABLE,
    "exploit available": EXPLOIT_AVAILABLE,
    "poc": EXPLOIT_AVAILABLE,
    "easily accessible": EXPLOIT_EASILY_ACCESSIBLE,
    "easily_accessible": EXPLOIT_EASILY_ACCESSIBLE,
    "actively used": EXPLOIT_ACTIVELY_USED,
    "actively_used": EXPLOIT_ACTIVELY_USED,
    "actively exploited": EXPLOIT_ACTIVELY_USED,
}

_SPOTLIGHT_PATH = "/spotlight/combined/vulnerabilities/v1"
_INTEL_QUERY_PATH = "/intel/queries/vulnerabilities/v1"
_INTEL_ENTITY_PATH = "/intel/entities/vulnerabilities/GET/v1"
_PAGE_LIMIT = 5000  # Spotlight's maximum page size
# CVE ids per request. The list travels in the URL's filter; 200 ids is ~5 KB encoded,
# comfortably under the 8 KB a request line can usually carry.
_CVE_FILTER_BATCH = 200
_UPSERT_BATCH = 500
# A CVE looked up within this window is skipped by the incremental sync (not by a full one).
LOOKUP_FRESH_HOURS = 24
_MAX_PAGES_PER_BATCH = 20  # targeted Spotlight: stop paging once every CVE in the batch is seen
_RETRIES = 5  # transient server errors / dropped connections per request (see _request)


class CrowdStrikeError(Exception):
    """A failure with a message that is safe to show an admin."""


# Falcon cloud -> API base URL. The API client only works against its own cloud.
CLOUD_BASE_URLS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}
CLOUD_LABELS = {"us-1": "US-1", "us-2": "US-2", "eu-1": "EU-1", "us-gov-1": "US-GOV-1 (GovCloud)"}
# The client secret is sent to this host, so it must be CrowdStrike's.
API_HOST_SUFFIXES = ("crowdstrike.com",)


def cloud_for(api_base: str) -> str | None:
    """The cloud id of a base URL, or None for a URL that is not one of the four."""
    base = (api_base or "").strip().rstrip("/").lower()
    return next((cloud for cloud, url in CLOUD_BASE_URLS.items() if url == base), None)


def validate_api_base(api_base: str) -> str:
    """https, on a crowdstrike.com host, no credentials in the URL. Raises CrowdStrikeError."""
    from app.net_guard import UnsafeUrlError, validate_outbound_url

    try:
        return validate_outbound_url(api_base, label="CrowdStrike API base URL",
                                     allowed_suffixes=API_HOST_SUFFIXES)
    except UnsafeUrlError as exc:
        raise CrowdStrikeError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Parsing - pure functions, no network, covered by tests/test_crowdstrike.py
# ---------------------------------------------------------------------------


def normalize_exprt(value) -> str | None:
    text = str(value or "").strip().upper()
    return text if text in _EXPRT_RANK else None


def normalize_exploit_status(value) -> int | None:
    """Spotlight sends 0/30/60/90; exports and the Intelligence API send words."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = int(value)
    else:
        text = str(value).strip().lower()
        if text in _EXPLOIT_STATUS_TEXT:
            return _EXPLOIT_STATUS_TEXT[text]
        try:
            number = int(float(text))
        except ValueError:
            return None
    # Snap to the scale so an unexpected value still lands on a known tier.
    for threshold in (EXPLOIT_ACTIVELY_USED, EXPLOIT_EASILY_ACCESSIBLE, EXPLOIT_AVAILABLE):
        if number >= threshold:
            return threshold
    return EXPLOIT_UNPROVEN


def _as_float(value) -> float | None:
    try:
        return None if value in (None, "") else float(value)
    except (TypeError, ValueError):
        return None


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("true", "yes", "y", "1")


def _as_list(value) -> list:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    return [value]


def _actor_names(value) -> list[str]:
    """Actors arrive as plain names (Spotlight) or objects with a name (Intelligence)."""
    names: list[str] = []
    for item in _as_list(value):
        name = item.get("name") if isinstance(item, dict) else item
        name = str(name or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def parse_spotlight_row(resource: dict) -> dict | None:
    """One Spotlight vulnerability resource -> a crowdstrike_cve row dict, or None when the
    resource has no usable CVE id (Spotlight also reports non-CVE misconfigurations)."""
    cve = resource.get("cve") or {}
    cve_id = str(cve.get("id") or "").strip().upper()
    if not _CVE_RE.fullmatch(cve_id):
        return None

    remediation = []
    for entity in ((resource.get("remediation") or {}).get("entities") or []):
        if not isinstance(entity, dict):
            continue
        item = {
            key: entity.get(key)
            for key in ("title", "action", "reference", "link", "vendor_url")
            if entity.get(key)
        }
        if item and item not in remediation:
            remediation.append(item)

    cisa = cve.get("cisa_info") or {}
    products = []
    for app in resource.get("apps") or []:
        if isinstance(app, dict):
            name = str(app.get("product_name_normalized") or app.get("product_name_version") or "").strip()
            if name and name not in products:
                products.append(name)
    details = {
        "cisa_due_date": (str(cisa.get("due_date") or "").strip()[:40] or None),
        "remediation_level": (str(cve.get("remediation_level") or "").strip()[:16] or None),
        "exploitability_score": _as_float(cve.get("exploitability_score")),
        "impact_score": _as_float(cve.get("impact_score")),
        "cwes": [str(c) for c in _as_list(cve.get("cwes"))][:10],
        "types": [str(t) for t in _as_list(cve.get("types"))][:10],
        "products": products[:20],
        "spotlight_published": (str(cve.get("spotlight_published_date") or "").strip()[:40] or None),
        "exprt_updated": (str(cve.get("exprt_updated_timestamp") or cve.get("exprt_rating_updated") or "").strip()[:40] or None),
        "exploit_sources": [str(x) for x in _as_list(cve.get("exploit_sources") or cve.get("exploit_source"))][:10],
    }
    details = {k: v for k, v in details.items() if v not in (None, [], "")}
    return {
        "cve_id": cve_id,
        "exprt_rating": normalize_exprt(cve.get("exprt_rating")),
        "exploit_status": normalize_exploit_status(cve.get("exploit_status")),
        "base_score": _as_float(cve.get("base_score")),
        "severity": (str(cve.get("severity") or "").strip().upper() or None),
        "vector": (str(cve.get("vector") or "").strip()[:128] or None),
        "is_cisa_kev": _as_bool(cisa.get("is_cisa_kev")),
        "actors": _actor_names(cve.get("actors")),
        "description": (str(cve.get("description") or "").strip() or None),
        "remediation": remediation,
        "references": [str(r) for r in _as_list(cve.get("references"))][:50],
        "vendor_advisory": [str(r) for r in _as_list(cve.get("vendor_advisory"))][:50],
        "published_date": (str(cve.get("published_date") or "").strip()[:40] or None),
        "details": details,
        "source": "spotlight",
    }


def parse_intel_row(resource: dict) -> dict | None:
    """One Falcon Intelligence vulnerability entity -> a row dict. The Intelligence API has
    no ExPRT rating (that is a Spotlight product), so exprt_rating stays null and the scorer
    uses the exploit status and actors only."""
    cve_id = str(resource.get("cve") or resource.get("id") or "").strip().upper()
    if not _CVE_RE.fullmatch(cve_id):
        return None
    cvss = resource.get("cvss_v3_base") or resource.get("cvss_v2_base") or {}
    actors = _actor_names(resource.get("related_actors")) or _actor_names(resource.get("actors"))
    return {
        "cve_id": cve_id,
        "exprt_rating": normalize_exprt(resource.get("exprt_rating")),
        "exploit_status": normalize_exploit_status(resource.get("exploit_status")),
        "base_score": _as_float(cvss.get("score") if isinstance(cvss, dict) else None),
        "severity": (
            str((cvss.get("severity") if isinstance(cvss, dict) else None)
                or resource.get("severity") or "").strip().upper() or None
        ),
        "vector": (
            str(cvss.get("vector") or "").strip()[:128] or None if isinstance(cvss, dict) else None
        ),
        "is_cisa_kev": False,
        "actors": actors,
        "description": (str(resource.get("description") or "").strip() or None),
        "remediation": [],
        "references": [
            str(r.get("url") if isinstance(r, dict) else r)
            for r in _as_list(resource.get("references"))
        ][:50],
        "vendor_advisory": [],
        "published_date": (str(resource.get("publish_date") or "").strip()[:40] or None),
        "source": "intel",
    }


def merge_rows(existing: dict | None, new: dict) -> dict:
    """Combines two sightings of the same CVE. Spotlight repeats the CVE object on every host
    row, so the fields normally agree; where they do not, the more severe value is kept and
    list fields are unioned."""
    if existing is None:
        merged = dict(new)
        merged.setdefault("sensor_host_count", 0)
        return merged
    merged = dict(existing)
    if _EXPRT_RANK.get(new.get("exprt_rating") or "", 0) > _EXPRT_RANK.get(
        merged.get("exprt_rating") or "", 0
    ):
        merged["exprt_rating"] = new["exprt_rating"]
    for key in ("exploit_status", "base_score"):
        if new.get(key) is not None and (merged.get(key) is None or new[key] > merged[key]):
            merged[key] = new[key]
    merged["is_cisa_kev"] = bool(merged.get("is_cisa_kev") or new.get("is_cisa_kev"))
    for key in ("severity", "vector", "description", "published_date"):
        if not merged.get(key) and new.get(key):
            merged[key] = new[key]
    for key in ("actors", "remediation", "references", "vendor_advisory"):
        combined = list(merged.get(key) or [])
        for item in new.get(key) or []:
            if item not in combined:
                combined.append(item)
        merged[key] = combined
    details = dict(merged.get("details") or {})
    for key, value in (new.get("details") or {}).items():
        if isinstance(value, list):
            details[key] = list(dict.fromkeys([*(details.get(key) or []), *value]))[:20]
        elif details.get(key) in (None, ""):
            details[key] = value
    merged["details"] = details
    return merged


# Column names accepted in a CSV import, normalized (lower-case, alphanumerics only). The
# Spotlight console export has changed its headers over time, so several spellings map to
# each field; anything unrecognised is ignored.
_CSV_COLUMNS = {
    "cve_id": ("cveid", "cve", "vulnerabilityid", "cveids"),
    "exprt_rating": ("exprtrating", "exprt", "exprtairating", "exprtseverity"),
    "exploit_status": ("exploitstatus", "exploitstatusvalue", "exploitability"),
    "base_score": ("basescore", "cvssbasescore", "cvssscore", "cvss", "cvebasescore"),
    "severity": ("severity", "cveseverity", "cvssseverity"),
    "vector": ("vector", "cvssvector"),
    "is_cisa_kev": ("cisakev", "iscisakev", "cisaknownexploited", "kev"),
    "actors": ("actors", "adversaries", "threatactors"),
    "description": ("description", "cvedescription"),
    "remediation": ("remediation", "recommendedremediation", "remediationdetails",
                    "recommendedremediations"),
    "published_date": ("publisheddate", "cvepublisheddate", "publishdate"),
    "host": ("hostname", "host", "hostid", "aid", "sensorid"),
}


def _norm_header(header: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (header or "").lower())


def parse_csv_export(content: bytes | str) -> tuple[dict[str, dict], int]:
    """A Spotlight CSV export (or any CSV with a CVE column) -> ({cve_id: row}, rows_read).

    One CSV line is one host/vulnerability pair, so the same CVE repeats; rows are merged and
    distinct hosts counted. Raises CrowdStrikeError when no CVE column can be found.
    """
    text = content.decode("utf-8-sig", errors="replace") if isinstance(content, bytes) else content
    reader = csv.DictReader(io.StringIO(text))
    headers = {_norm_header(h): h for h in (reader.fieldnames or []) if h}
    column = {
        field_name: next((headers[a] for a in aliases if a in headers), None)
        for field_name, aliases in _CSV_COLUMNS.items()
    }
    if column["cve_id"] is None:
        raise CrowdStrikeError(
            "No CVE column found. Expected a header such as 'CVE ID'; got: "
            + ", ".join(list(reader.fieldnames or [])[:12])
        )

    def cell(row: dict, field_name: str) -> str:
        name = column[field_name]
        return str(row.get(name) or "").strip() if name else ""

    merged: dict[str, dict] = {}
    hosts: dict[str, set[str]] = {}
    rows_read = 0
    for row in reader:
        rows_read += 1
        for match in _CVE_RE.finditer(cell(row, "cve_id")):
            cve_id = match.group(0).upper()
            remediation_text = cell(row, "remediation")
            parsed = {
                "cve_id": cve_id,
                "exprt_rating": normalize_exprt(cell(row, "exprt_rating")),
                "exploit_status": normalize_exploit_status(cell(row, "exploit_status")),
                "base_score": _as_float(cell(row, "base_score")),
                "severity": cell(row, "severity").upper() or None,
                "vector": cell(row, "vector")[:128] or None,
                "is_cisa_kev": _as_bool(cell(row, "is_cisa_kev")),
                "actors": [
                    a.strip() for a in re.split(r"[;,|]", cell(row, "actors")) if a.strip()
                ],
                "description": cell(row, "description") or None,
                "remediation": [{"title": remediation_text}] if remediation_text else [],
                "references": [],
                "vendor_advisory": [],
                "published_date": cell(row, "published_date")[:40] or None,
                "source": "import",
            }
            merged[cve_id] = merge_rows(merged.get(cve_id), parsed)
            host = cell(row, "host")
            if host:
                hosts.setdefault(cve_id, set()).add(host)
    for cve_id, row in merged.items():
        row["sensor_host_count"] = len(hosts.get(cve_id, ()))
    return merged, rows_read


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------

_ROW_COLUMNS = (
    "exprt_rating", "exploit_status", "base_score", "severity", "vector", "is_cisa_kev",
    "actors", "description", "remediation", "references", "vendor_advisory",
    "published_date", "sensor_host_count", "source", "details",
)


def upsert_rows(db: Session, rows: dict[str, dict], keep_host_count: bool = False) -> int:
    """Writes merged rows. A row replaces what was stored for that CVE, except that a sync
    which carries no ExPRT rating (Intelligence, a sparse CSV) never erases one already held
    from Spotlight. keep_host_count: the rows saw only part of the estate (an incremental
    Spotlight ingestion), so the stored sensor host count is only ever raised."""
    if not rows:
        return 0
    now = datetime.now(timezone.utc)
    payload = [
        {"cve_id": cve_id, **{c: row.get(c) for c in _ROW_COLUMNS}, "synced_at": now}
        for cve_id, row in rows.items()
    ]
    for item in payload:
        item["sensor_host_count"] = int(item.get("sensor_host_count") or 0)
        item["is_cisa_kev"] = bool(item.get("is_cisa_kev"))
        item["source"] = item.get("source") or "spotlight"
        for key in ("actors", "remediation", "references", "vendor_advisory"):
            item[key] = item.get(key) or []
        item["details"] = item.get("details") or {}
    table = CrowdStrikeCve.__table__
    for start in range(0, len(payload), _UPSERT_BATCH):
        stmt = insert(table).values(payload[start:start + _UPSERT_BATCH])
        excluded = stmt.excluded
        updates = {c: getattr(excluded, c) for c in _ROW_COLUMNS}
        updates["synced_at"] = excluded.synced_at
        for keep in ("exprt_rating", "exploit_status", "base_score"):
            updates[keep] = _coalesce(getattr(excluded, keep), table.c[keep])
        # Merge, never erase: an Intelligence or CSV row carries no Spotlight details.
        updates["details"] = table.c.details.op("||")(excluded.details)
        if keep_host_count:
            from sqlalchemy import func

            updates["sensor_host_count"] = func.greatest(excluded.sensor_host_count, table.c.sensor_host_count)
        db.execute(stmt.on_conflict_do_update(index_elements=[table.c.cve_id], set_=updates))
    db.commit()
    return len(payload)


# The columns a score reads (pipeline.score_dedup_key, via get_cs_intel): a sync that leaves
# them as they were changes no score, so its CVEs need no rescore.
_SCORED_COLUMNS = (
    "exprt_rating", "exploit_status", "base_score", "vector", "is_cisa_kev", "actors",
    "description", "remediation", "references", "vendor_advisory",
)


def scoring_fingerprints(db: Session, cves: list[str]) -> dict[str, str]:
    """{cve: digest of the columns scoring reads} for the CVEs that have a row."""
    from sqlalchemy import text

    out: dict[str, str] = {}
    cols = ", ".join(f'c."{c}"' for c in _SCORED_COLUMNS)
    ordered = sorted(set(cves))
    for start in range(0, len(ordered), 5000):
        out.update(dict(db.execute(text(
            f"SELECT c.cve_id, md5(row({cols})::text) FROM crowdstrike_cve c WHERE c.cve_id = ANY(:cves)"),
            {"cves": ordered[start:start + 5000]}).all()))
    return out


def _coalesce(new, old):
    from sqlalchemy import func

    return func.coalesce(new, old)


@dataclass
class CsIntel:
    """What scoring needs from CrowdStrike for one finding's CVE set."""

    # CVEs CrowdStrike had a row for - empty means "no CrowdStrike data", not "low risk".
    covered: list[str] = field(default_factory=list)
    exprt_rating: str | None = None  # the most severe rating across the CVEs
    # CVSS of the CVE that set that rating (highest among ties) - places the score in the band.
    rating_cvss: float | None = None
    exploit_status: int | None = None  # the highest status across the CVEs
    is_cisa_kev: bool = False
    base_score: float | None = None
    # CVSS vector of the highest-scoring covered CVE.
    vector: str | None = None
    actors: list[str] = field(default_factory=list)
    remediation: list[dict] = field(default_factory=list)
    vendor_advisory: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    description: str | None = None

    @property
    def has_data(self) -> bool:
        return bool(self.covered)

    @property
    def exploit_status_label(self) -> str | None:
        return EXPLOIT_STATUS_LABELS.get(self.exploit_status) if self.exploit_status is not None else None


def get_cs_intel(db: Session, cve_ids: list[str]) -> CsIntel:
    """Aggregates the local CrowdStrike rows for a CVE set. Table read only - no network."""
    unique = sorted({c.strip().upper() for c in cve_ids if c and c.strip()})
    if not unique:
        return CsIntel()
    return aggregate_cs_rows(db.query(CrowdStrikeCve).filter(CrowdStrikeCve.cve_id.in_(unique)).all())


def aggregate_cs_rows(rows) -> CsIntel:
    """CsIntel of a CVE set from its crowdstrike_cve rows (ORM rows or any object with the same
    attributes - the scoring run reads a whole chunk's rows in one query and aggregates each
    finding's share here, rather than one query per finding)."""
    result = CsIntel()
    for row in sorted(rows, key=lambda r: r.cve_id):
        result.covered.append(row.cve_id)
        rank, best = _EXPRT_RANK.get(row.exprt_rating or "", 0), _EXPRT_RANK.get(result.exprt_rating or "", 0)
        if rank > best:
            result.exprt_rating = row.exprt_rating
            result.rating_cvss = row.base_score
        elif rank and rank == best and row.base_score is not None and (
            result.rating_cvss is None or row.base_score > result.rating_cvss
        ):
            result.rating_cvss = row.base_score
        if row.exploit_status is not None and (
            result.exploit_status is None or row.exploit_status > result.exploit_status
        ):
            result.exploit_status = row.exploit_status
        if row.base_score is not None and (
            result.base_score is None or row.base_score > result.base_score
        ):
            result.base_score = row.base_score
            result.vector = row.vector or result.vector
        elif result.vector is None and row.vector:
            result.vector = row.vector
        result.is_cisa_kev = result.is_cisa_kev or bool(row.is_cisa_kev)
        for actor in row.actors or []:
            if actor not in result.actors:
                result.actors.append(actor)
        for item in row.remediation or []:
            if item not in result.remediation:
                result.remediation.append(item)
        for url in row.vendor_advisory or []:
            if url not in result.vendor_advisory:
                result.vendor_advisory.append(url)
        for url in row.references or []:
            if url not in result.references:
                result.references.append(url)
        if result.description is None and row.description:
            result.description = row.description
    result.covered.sort()
    return result


def _actor_key(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (name or "").lower())


def watchlist_difference(before: list[str], after: list[str]) -> set[str]:
    """Normalised actor keys added to or removed from the telecom watch list."""
    a = {_actor_key(n) for n in before or [] if _actor_key(n)}
    b = {_actor_key(n) for n in after or [] if _actor_key(n)}
    return a ^ b


def cves_with_actors(db: Session, actor_keys: set[str]) -> set[str]:
    """CVEs whose CrowdStrike record attributes any of these (normalised) actors."""
    if not actor_keys:
        return set()
    rows = db.query(CrowdStrikeCve.cve_id, CrowdStrikeCve.actors).filter(CrowdStrikeCve.actors.isnot(None)).all()
    return {cve for cve, actors in rows if any(_actor_key(a) in actor_keys for a in (actors or []))}


def telecom_actors_in(actors: list[str], watchlist: list[str]) -> list[str]:
    """Which of a CVE's attributed adversaries are on the telecom watchlist. Compared with
    spacing and case removed, so "LightBasin" matches "LIGHT BASIN"."""
    wanted = {_actor_key(name) for name in watchlist if _actor_key(name)}
    return [actor for actor in actors if _actor_key(actor) in wanted]


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------


def _safe_error(exc: Exception) -> str:
    """Admin-facing text for a failure. Built from the status code and CrowdStrike's own
    error message only - never from the request, which carries the credentials."""
    if isinstance(exc, CrowdStrikeError):
        return str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        message = ""
        try:
            errors = exc.response.json().get("errors") or []
            message = "; ".join(str(e.get("message") or "") for e in errors if isinstance(e, dict))
        except Exception:  # noqa: BLE001 - a non-JSON error body just means no extra detail
            message = ""
        hint = {
            401: "the client ID or secret was rejected",
            403: "the API client lacks the required scope",
            404: "endpoint not found - check the API base URL matches your Falcon cloud",
            429: "rate limited by CrowdStrike - try again shortly",
        }.get(status, "")
        return " - ".join(part for part in (f"HTTP {status}", hint, message[:300]) if part)
    if isinstance(exc, httpx.HTTPError):
        return f"Could not reach CrowdStrike ({type(exc).__name__})"
    return f"Unexpected error ({type(exc).__name__})"


def _credentials(db: Session) -> tuple[str, str, str]:
    api_base = get_crowdstrike_settings(db)["api_base"]
    client_id = get_secret(db, "crowdstrike_client_id")
    client_secret = get_secret(db, "crowdstrike_client_secret")
    if not client_id or not client_secret:
        raise CrowdStrikeError("CrowdStrike API client ID and secret are not configured.")
    api_base = validate_api_base(api_base)
    return api_base, client_id, client_secret


@contextmanager
def _open_client(db: Session):
    """An httpx client holding a bearer token, renewed before it expires.

    A context manager rather than a returned client: httpx refuses to `with` a client that
    has already sent a request ("Cannot open a client instance more than once"), and the
    token request has to come first.

    Falcon tokens live ~30 minutes (expires_in); a full Spotlight ingestion of a large estate
    takes longer, so _request renews the token shortly before it runs out and, should one be
    revoked early, once more on a 401. One lock serialises renewals: the ingestion pages from
    several threads through the same client."""
    import threading
    import time

    api_base, client_id, client_secret = _credentials(db)
    with httpx.Client(base_url=api_base, timeout=httpx.Timeout(120.0, connect=30.0)) as client:
        lock = threading.Lock()

        def login(stale_token: str | None = None) -> None:
            with lock:
                if stale_token is not None and client.headers.get("Authorization") != stale_token:
                    return  # another thread has renewed it already
                client.headers.pop("Authorization", None)
                resp = client.post(
                    "/oauth2/token", data={"client_id": client_id, "client_secret": client_secret}
                )
                resp.raise_for_status()
                body = resp.json()
                token = body.get("access_token")
                if not token:
                    raise CrowdStrikeError("CrowdStrike returned no access token.")
                try:
                    lifetime = float(body.get("expires_in") or 1799)
                except (TypeError, ValueError):
                    lifetime = 1799.0
                client._cs_expires_at = time.monotonic() + max(60.0, lifetime - _TOKEN_RENEW_EARLY)  # type: ignore[attr-defined]
                client.headers["Authorization"] = f"Bearer {token}"

        login()
        client._cs_login = login  # type: ignore[attr-defined]  # renew before expiry / on a 401
        yield client


# Retries. A rate limit (429) is waited out as Falcon says (X-RateLimit-RetryAfter is the epoch
# second the bucket refills; Retry-After a number of seconds) and retried up to _RATE_RETRIES
# times. A server error (500/502/503/504) or a dropped connection / timeout is retried with
# exponential backoff up to _RETRIES times: a full ingestion of a large estate is thousands of
# requests over many minutes, and one transient failure used to abort the whole run.
_RATE_RETRIES = 10
_RETRY_STATUSES = (500, 502, 503, 504)
_MAX_WAIT = 60.0
_TOKEN_RENEW_EARLY = 120.0  # renew this many seconds before the token's expires_in


def _rate_limit_wait(resp: httpx.Response, attempt: int) -> float:
    import time

    wait = None
    reset = resp.headers.get("X-RateLimit-RetryAfter")
    if reset:
        try:
            value = float(reset)
            # An epoch timestamp (Falcon) or, from a proxy, a plain number of seconds.
            wait = value - time.time() if value > 1e9 else value
        except ValueError:
            wait = None
    if wait is None:
        try:
            wait = float(resp.headers.get("Retry-After") or 0)
        except ValueError:
            wait = 0.0
    return min(max(wait, 0.5 * 2 ** min(attempt, 6)), _MAX_WAIT)


def _request(client: httpx.Client, method: str, path: str, **kwargs) -> httpx.Response:
    """One API call that survives what a long sync meets: rate limits (429, waited out and
    retried), transient server errors and dropped connections (backoff, retried), and the
    30-minute token running out (renewed beforehand, or re-login once on a 401). Raises
    httpx.HTTPStatusError / httpx.TransportError when retries are exhausted."""
    import time

    reauthed = False
    throttled = failures = 0
    login = getattr(client, "_cs_login", None)
    while True:
        expires = getattr(client, "_cs_expires_at", None)
        if login is not None and isinstance(expires, (int, float)) and time.monotonic() >= expires:
            login(client.headers.get("Authorization"))
        token = client.headers.get("Authorization") if login is not None else None
        try:
            resp = client.request(method, path, **kwargs)
        except httpx.TransportError:
            failures += 1
            if failures > _RETRIES:
                raise
            time.sleep(min(2.0 ** failures, 30.0))
            continue
        status = resp.status_code
        if status == 429 and throttled < _RATE_RETRIES:
            time.sleep(_rate_limit_wait(resp, throttled))
            throttled += 1
            continue
        if status in _RETRY_STATUSES and failures < _RETRIES:
            failures += 1
            time.sleep(min(2.0 ** failures, 30.0))
            continue
        if status == 401 and not reauthed and login is not None:
            reauthed = True
            login(token)
            continue
        resp.raise_for_status()
        return resp


def _iter_spotlight(client: httpx.Client, fql: str, max_pages: int | None = None,
                    capped: dict | None = None):
    """Pages a Spotlight query, yielding resources. Stops after max_pages when given, and
    then sets capped["hit"] so the caller knows the result is incomplete."""
    after: str | None = None
    pages = 0
    while True:
        params: list[tuple[str, str]] = [
            ("filter", fql), ("limit", str(_PAGE_LIMIT)), ("facet", "cve"),
            ("facet", "remediation"),
        ]
        if after:
            params.append(("after", after))
        body = _request(client, "GET", _SPOTLIGHT_PATH, params=params).json()
        resources = body.get("resources") or []
        yield from resources
        pages += 1
        after = ((body.get("meta") or {}).get("pagination") or {}).get("after")
        if not after or not resources:
            return
        if max_pages and pages >= max_pages:
            if capped is not None:
                capped["hit"] = True
            return


def _collect_spotlight(client: httpx.Client, fql: str, merged: dict[str, dict],
                       wanted: set[str] | None = None) -> int:
    """Runs one Spotlight query into `merged`, counting distinct sensor hosts per CVE.

    With `wanted`, paging stops as soon as every wanted CVE has been seen: Spotlight returns
    one row per host, and a CVE on 10,000 hosts needs only one of them for its rating. If the
    page cap is hit first, the CVEs not yet seen are asked again on their own - the busy CVEs
    are out of that filter, so their rows no longer crowd the pages."""
    hosts: dict[str, set[str]] = {}
    seen = 0
    pending = set(wanted) if wanted else None
    query = fql
    while True:
        capped: dict = {}
        for resource in _iter_spotlight(client, query, _MAX_PAGES_PER_BATCH if wanted else None, capped):
            seen += 1
            row = parse_spotlight_row(resource)
            if row is None:
                continue
            cve_id = row["cve_id"]
            merged[cve_id] = merge_rows(merged.get(cve_id), row)
            if resource.get("aid"):
                hosts.setdefault(cve_id, set()).add(str(resource["aid"]))
            if pending is not None:
                pending.discard(cve_id)
                if not pending:
                    break
        if not pending or not capped.get("hit"):
            break  # all seen, or Spotlight ran out of rows: the rest are not in Spotlight
        query = "cve.id:[" + ",".join(f"'{c}'" for c in sorted(pending)) + "]"
    for cve_id, aids in hosts.items():
        merged[cve_id]["sensor_host_count"] = max(
            int(merged[cve_id].get("sensor_host_count") or 0), len(aids)
        )
    return seen


def _collect_intel(client: httpx.Client, cve_ids: list[str], merged: dict[str, dict]) -> int:
    """Falcon Intelligence lookup for specific CVEs. Returns how many it resolved."""
    found = 0
    for start in range(0, len(cve_ids), _CVE_FILTER_BATCH):
        batch = cve_ids[start:start + _CVE_FILTER_BATCH]
        fql = "cve:[" + ",".join(f"'{c}'" for c in batch) + "]"
        resp = _request(client, "GET", _INTEL_QUERY_PATH, params={"filter": fql, "limit": "500"})
        ids = resp.json().get("resources") or []
        if not ids:
            continue
        detail = _request(client, "POST", _INTEL_ENTITY_PATH, json={"ids": ids})
        for resource in detail.json().get("resources") or []:
            row = parse_intel_row(resource)
            if row is None:
                continue
            merged[row["cve_id"]] = merge_rows(merged.get(row["cve_id"]), row)
            found += 1
    return found


@_memo(namespaces=("data",), ttl=600)
def scan_cves(db: Session) -> list[str]:
    """Every CVE currently present in the platform's own vulnerability data. One DISTINCT over
    the unnested lists in the database (it used to pull every group's list into Python - the
    CrowdStrike status poll spent ~0.4 s on it at 34k groups), cached until the data changes."""
    from sqlalchemy import text

    rows = db.execute(text(
        "SELECT DISTINCT upper(btrim(c)) FROM vulnerability_group g, unnest(g.cve_list) AS c "
        "WHERE c IS NOT NULL AND btrim(c) <> ''"
    )).all()
    return sorted(c for (c,) in rows if _CVE_RE.fullmatch(c))


def check_connection(db: Session) -> tuple[bool, str]:
    """Authenticates and runs the smallest possible Spotlight query."""
    try:
        with _open_client(db) as client:
            resp = client.get(
                _SPOTLIGHT_PATH,
                params=[("filter", "status:'open'"), ("limit", "1"), ("facet", "cve")],
            )
            resp.raise_for_status()
            total = ((resp.json().get("meta") or {}).get("pagination") or {}).get("total")
        suffix = f" Spotlight reports {total:,} open vulnerability rows." if isinstance(total, int) else ""
        return True, "Authenticated and Spotlight is readable." + suffix
    except Exception as exc:  # noqa: BLE001 - every failure is a result for the UI
        return False, _safe_error(exc)


def _set_state(db: Session, **state) -> None:
    set_setting(db, CROWDSTRIKE_SYNC_STATE_KEY, state)


def cves_to_look_up(db: Session, full: bool = False,
                    since: datetime | None = None) -> tuple[list[str], int]:
    """(CVEs to ask CrowdStrike about, how many scan CVEs there are). Incremental skips any
    looked up within LOOKUP_FRESH_HOURS, found or not; full asks about every scan CVE, except
    those already done since `since` (resuming a full sync that stopped part way)."""
    from datetime import timedelta

    wanted = scan_cves(db)
    if not wanted or (full and since is None):
        return wanted, len(wanted)
    cutoff = since if full else datetime.now(timezone.utc) - timedelta(hours=LOOKUP_FRESH_HOURS)
    fresh = {
        cve for (cve,) in db.query(CrowdStrikeLookup.cve_id)
        .filter(CrowdStrikeLookup.checked_at >= cutoff).all()
    }
    return [c for c in wanted if c not in fresh], len(wanted)


def _record_lookups(db: Session, cves: list[str], found: set[str]) -> None:
    if not cves:
        return
    now = datetime.now(timezone.utc)
    table = CrowdStrikeLookup.__table__
    stmt = insert(table).values([{"cve_id": c, "checked_at": now, "found": c in found} for c in cves])
    db.execute(stmt.on_conflict_do_update(
        index_elements=[table.c.cve_id],
        set_={"checked_at": stmt.excluded.checked_at, "found": stmt.excluded.found},
    ))
    db.commit()


def _covered(db: Session, wanted: list[str]) -> int:
    if not wanted:
        return 0
    from sqlalchemy import func

    return db.query(func.count()).select_from(CrowdStrikeCve).filter(
        CrowdStrikeCve.cve_id.in_(wanted)).scalar() or 0


def sync(db: Session, *, full: bool = False, include_estate: bool | None = None) -> dict:
    """Looks up the platform's scan CVEs in CrowdStrike and stores what it knows.

    * Incremental (default): only scan CVEs not looked up in the last LOOKUP_FRESH_HOURS.
    * Full: every scan CVE again.
    * No scan CVEs, or none due: finishes at once without calling CrowdStrike.

    Works batch by batch - Spotlight first (stopping as soon as the batch's CVEs are seen),
    then Falcon Intelligence for what Spotlight did not rate - and saves each batch, so a
    failure part way keeps what was already fetched. It no longer pages the whole Falcon
    estate: CVEs that are not in the scans never affect a score.

    Never raises: the outcome is written to the sync-state setting and returned, because this
    runs on a background thread where an exception would simply vanish.
    """
    if include_estate is not None:  # older callers: "include estate" meant the big sync
        full = full or include_estate
    started = datetime.now(timezone.utc).isoformat()
    mode = "full" if full else "incremental"
    notes: list[str] = []
    # A full sync that failed or was interrupted is continued, not restarted: CVEs it already
    # looked up (since it began) are skipped. The incremental sync resumes by itself, because
    # every finished batch is recorded as looked up.
    resume_from = None
    previous = get_crowdstrike_sync_state(db) or {}
    if full and previous.get("mode") == "full" and previous.get("status") == "failed" \
            and previous.get("started_at"):
        try:
            resume_from = datetime.fromisoformat(previous["started_at"])
            started = previous["started_at"]
            notes.append("Continued the full sync that stopped part way.")
        except ValueError:
            resume_from = None
    todo, total_scan = cves_to_look_up(db, full, resume_from)
    base = {"mode": mode, "started_at": started, "scan_cves": total_scan}
    stats = {"looked_up": 0, "targeted_cves": 0, "intel_cves": 0, "cves_written": 0}

    if not todo:
        note = ("No CVEs in your scans yet - nothing to look up." if not total_scan else
                "Every CVE had already been looked up by the stopped full sync." if resume_from else
                f"All {total_scan} scan CVE(s) were looked up in the last {LOOKUP_FRESH_HOURS} h. "
                "Use Full sync to ask again.")
        state = {**base, "status": "complete", "finished_at": datetime.now(timezone.utc).isoformat(),
                 "scan_cves_covered": _covered(db, scan_cves(db)), "notes": notes + [note], "to_look_up": 0,
                 **stats}
        _set_state(db, **state)
        return state

    _set_state(db, status="running", to_look_up=len(todo), **base, **stats)
    before = scoring_fingerprints(db, todo)
    try:
        cfg = get_crowdstrike_settings(db)
        intel_on = cfg["use_intel_api"]
        with _open_client(db) as client:
            for start in range(0, len(todo), _CVE_FILTER_BATCH):
                batch = todo[start:start + _CVE_FILTER_BATCH]
                merged: dict[str, dict] = {}
                fql = "cve.id:[" + ",".join(f"'{c}'" for c in batch) + "]"
                _collect_spotlight(client, fql, merged, wanted=set(batch))
                stats["targeted_cves"] += sum(1 for c in batch if c in merged)

                unrated = [c for c in batch if not (merged.get(c) or {}).get("exprt_rating")]
                if intel_on and unrated:
                    try:
                        stats["intel_cves"] += _collect_intel(client, unrated, merged)
                    except Exception as exc:  # noqa: BLE001 - Intelligence is optional
                        intel_on = False  # no licence/scope: don't ask again for every batch
                        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 403:
                            notes.append(
                                "Falcon Intelligence not available to this API client (HTTP 403): "
                                "Spotlight results were still saved. CVEs Spotlight does not rate get "
                                "the public rating. To use Intelligence, add the Falcon Intelligence "
                                "vulnerabilities Read scope (needs the Intelligence licence), or turn "
                                "Intelligence off here to hide this note."
                            )
                        else:
                            notes.append(f"Falcon Intelligence lookup skipped: {_safe_error(exc)}")

                stats["cves_written"] += upsert_rows(db, merged)
                _record_lookups(db, batch, set(merged))
                stats["looked_up"] += len(batch)
                _set_state(db, status="running", to_look_up=len(todo), notes=notes, **base, **stats)

        state = {**base, "status": "complete", "finished_at": datetime.now(timezone.utc).isoformat(),
                 "scan_cves_covered": _covered(db, scan_cves(db)), "to_look_up": len(todo),
                 "notes": notes, **stats}
        # Not known to CrowdStrike (or known without an ExPRT rating): the public sources rate
        # these, in the rescore below and its background public lookups.
        rated = {r[0] for r in db.query(CrowdStrikeCve.cve_id).filter(
            CrowdStrikeCve.cve_id.in_(todo), CrowdStrikeCve.exprt_rating.isnot(None)).all()} if todo else set()
        state["crowdstrike_rated"] = len(rated)
        state["sent_to_public"] = len(todo) - len(rated)
        # The new ratings only reach the priorities when the vulnerabilities are rescored.
        _set_state(db, status="running", phase="rescoring", to_look_up=len(todo), notes=notes, **base, **stats)
        try:
            from app.db.session import SessionLocal
            from app.prioritization.pipeline import rescore_for_cves

            # Only the CVEs whose CrowdStrike data changed: a lookup that found nothing new (or
            # nothing at all) changes no score.
            after = scoring_fingerprints(db, todo)
            changed = {c for c in todo if after.get(c) != before.get(c)}
            state["cves_changed"] = len(changed)
            state["rescored"] = rescore_for_cves(db, changed, session_factory=SessionLocal) if changed else 0
        except Exception:  # noqa: BLE001 - the sync itself succeeded
            logger.exception("Rescore after CrowdStrike sync failed")
            db.rollback()
            notes.append("Rescore after the sync failed - use Rescore all.")
    except Exception as exc:  # noqa: BLE001 - see docstring
        db.rollback()
        logger.warning("CrowdStrike sync failed: %s", _safe_error(exc))
        state = {**base, "status": "failed", "finished_at": datetime.now(timezone.utc).isoformat(),
                 "error": _safe_error(exc), "to_look_up": len(todo), "notes": notes, **stats}
        from app.notifications import teams

        teams.notify_sync_failure(db, "CrowdStrike intelligence", state["error"])
    _set_state(db, **state)
    return state


def sync_if_due(db: Session) -> dict | None:
    """Scheduler hook (hourly): looks up new scan CVEs only - a no-op, with no API call, when
    CrowdStrike is not configured, a sync is running, or every scan CVE is fresh."""
    if not (get_secret(db, "crowdstrike_client_id") and get_secret(db, "crowdstrike_client_secret")):
        return None
    state = get_crowdstrike_sync_state(db) or {}
    if state.get("status") == "running":
        return None
    todo, _ = cves_to_look_up(db)
    if not todo:
        return None
    return sync(db)


def import_csv(db: Session, content: bytes, filename: str = "") -> dict:
    """Loads a Spotlight CSV export. Raises CrowdStrikeError on an unusable file."""
    rows, rows_read = parse_csv_export(content)
    if not rows:
        raise CrowdStrikeError("The file contained no CVE identifiers.")
    written = upsert_rows(db, rows)
    wanted = scan_cves(db)
    state = {
        "status": "complete",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "cves_written": written,
        "scan_cves": len(wanted),
        "scan_cves_covered": sum(1 for c in wanted if c in rows),
        "notes": [f"Imported {rows_read:,} row(s) from {filename or 'uploaded file'}."],
        "estate_rows": rows_read,
        "targeted_cves": 0,
        "intel_cves": 0,
    }
    _set_state(db, **state)
    return state
