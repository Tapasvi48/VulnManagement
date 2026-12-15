from datetime import date, datetime

from sqlalchemy import text as sa_text
from sqlalchemy import Boolean, Date, DateTime, Float, Index, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class EpssCache(Base):
    """Local mirror of FIRST.org EPSS scores, keyed by CVE, refreshed on a TTL."""

    __tablename__ = "epss_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    # The EPSS model date the score belongs to (the bulk file's score_date / the API's
    # "date"). Null for rows cached before it was recorded.
    score_date: Mapped[date | None] = mapped_column(Date, nullable=True)


class EpssHistory(Base):
    """One EPSS point per (CVE, model date), kept for the CVEs in our data so a score's
    trend can be shown. Written by the daily bulk load and by API lookups; pruned after
    epss_history_days. A point is only written when the score or percentile moved since
    the CVE's previous point, so a flat score costs one row, not one a day."""

    __tablename__ = "epss_history"
    __table_args__ = (Index("ix_epss_history_score_date", "score_date"),)

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score_date: Mapped[date] = mapped_column(Date, primary_key=True)
    score: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class KevEntry(Base):
    """Local mirror of the CISA Known Exploited Vulnerabilities catalog, keyed by CVE."""

    __tablename__ = "kev_entry"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    # The catalog's own fields, kept so a refresh can tell what changed for a CVE (not only
    # whether it is listed). Null for rows mirrored before they were recorded.
    vendor_project: Mapped[str | None] = mapped_column(String(255), nullable=True)
    product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vulnerability_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    # "Known" | "Unknown" - CISA's knownRansomwareCampaignUse.
    known_ransomware: Mapped[str | None] = mapped_column(String(16), nullable=True)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ExploitRef(Base):
    """Bulk 'a public exploit/PoC exists' + VulnCheck KEV membership, keyed by CVE.

    Refreshed wholesale on a TTL from ExploitDB + Metasploit (keyless) and VulnCheck KEV
    (when an API token is configured). Only CVEs present in at least one source get a row -
    absence of a row means "no known public exploit / not in VulnCheck KEV".
    """

    __tablename__ = "exploit_ref"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # e.g. ["exploitdb", "metasploit"] - which sources reference a working exploit/PoC.
    exploit_sources: Mapped[list] = mapped_column(JSONB, default=list)
    # Per-source URLs to the actual exploit entry, e.g.
    # {"exploitdb": ["https://www.exploit-db.com/exploits/12345"], "metasploit": [...]}.
    exploit_links: Mapped[dict] = mapped_column(JSONB, default=dict)
    in_vulncheck_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    refreshed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class GreyNoiseCache(Base):
    """Per-CVE GreyNoise active-exploitation telemetry, cached on a TTL (key required)."""

    __tablename__ = "greynoise_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    active_exploitation: Mapped[bool] = mapped_column(Boolean, default=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class IntelLookup(Base):
    """Cumulative per-feed lookup telemetry for the intel-feed table.

    One row per (source, CVE) ever searched by the scoring pipeline: whether the feed had a
    match (hit) or not (miss). "Unique CVEs searched" is the row count, hits the count with
    hit=True; misses = searched - hits. Upserted on every scoring run, so it accumulates.
    """

    __tablename__ = "intel_lookup"

    source_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    hit: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class CveEnrichment(Base):
    """Authoritative CVE metadata from NVD 2.0, keyed by CVE, refreshed on a TTL.

    Distinct from the exploit/EPSS caches because it answers a different question: not "is
    this being exploited" but "what IS this" - the canonical CVSS v3.1 base score/vector and
    the CWE weakness classes. CWE is the reason this exists: it is what lets the platform
    cluster findings by weakness (all the injection flaws, all the auth bypasses) so a
    systemic fix can be reasoned about once. Absence of a row means "not yet fetched", not
    "no data" - NVD has a record for essentially every published CVE.
    """

    __tablename__ = "cve_enrichment"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    cvss_v3_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_v3_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # Which CVSS version cvss_v3_score/cvss_v3_vector hold: "3.1", "3.0", or "2.0" when NVD
    # only has a v2 metric (older CVEs). Null when NVD has no metric at all yet.
    cvss_version: Mapped[str | None] = mapped_column(String(8), nullable=True)
    # e.g. ["CWE-89", "CWE-20"] - the weakness classes NVD assigns. Empty when NVD lists none
    # (some CVEs carry only NVD-CWE-noinfo).
    cwe_ids: Mapped[list] = mapped_column(JSONB, default=list)
    # URLs of NVD references tagged "Exploit" - a public PoC/exploit write-up exists. Distinct
    # from the exploit feeds: NVD only links it, so it feeds the weak nvd_poc evidence tier,
    # never the strong public_poc tier or the bucket floor.
    exploit_references: Mapped[list] = mapped_column(JSONB, default=list)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    # NVD's own lastModified for the record we hold and its vulnStatus (Analyzed, Modified,
    # Awaiting Analysis, Rejected, ...). A Rejected CVE keeps its row, flagged, so it is not
    # re-requested and the console can say why it has no score.
    nvd_last_modified: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # NVD's "published" (migration 0050): what "new this week" counts from.
    nvd_published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    vuln_status: Mapped[str | None] = mapped_column(String(32), nullable=True)


class PocGithubCache(Base):
    """Per-CVE PoC-in-GitHub (nomi-sec) check results, cached on a TTL.

    One row per CVE ever looked up: whether any public PoC repository is listed for it and the
    repo URLs. Negatives (found=False) are cached too so a CVE with no PoC repo is not
    re-fetched every scoring run - the 404 is the common case.
    """

    __tablename__ = "poc_github_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    found: Mapped[bool] = mapped_column(Boolean, default=False)
    urls: Mapped[list] = mapped_column(JSONB, default=list)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class PocRefCache(Base):
    """Per-(CVE, source) PoC-reference cache shared by the trickest/cve, Sploitus and AttackerKB
    layers - one table rather than one per source. Same TTL + negative-caching contract as
    PocGithubCache; `source` is the named exploit_sources tag (trickest/sploitus/attackerkb)."""

    __tablename__ = "poc_ref_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    found: Mapped[bool] = mapped_column(Boolean, default=False)
    urls: Mapped[list] = mapped_column(JSONB, default=list)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class CirclCache(Base):
    """Per-CVE reference-list cache from CIRCL's keyless CVE lookup (cve.circl.lu).

    Holds the full advisory/reference URL list for a CVE (vendor advisories, GitHub repos,
    GHSA, go.dev issue trackers, ...). Used to surface PoC/advisory links for CVEs the bulk
    feeds never see. Negatives (no references at all) are cached too - CIRCL 404s on CVEs it
    has no record for.
    """

    __tablename__ = "circl_cache"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    references: Mapped[list] = mapped_column(JSONB, default=list)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class CrowdStrikeCve(Base):
    """Local copy of CrowdStrike Falcon's per-CVE vulnerability intelligence, keyed by CVE.

    Filled by app/prioritization/crowdstrike_client.py from Falcon Spotlight (and, where the
    API client has that scope, Falcon Intelligence), or from a Spotlight CSV export. The
    scoring pipeline only ever reads this table - it never calls CrowdStrike while scoring -
    so a run costs nothing in API quota and works when the tenant is unreachable.

    Absence of a row means "CrowdStrike has told us nothing about this CVE", which is the
    normal case for CVEs that only occur on network elements with no Falcon sensor. Scoring
    then falls back to the public feeds (EPSS, CVSS, KEV, exploit feeds) for that CVE.
    """

    __tablename__ = "crowdstrike_cve"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    # ExPRT.AI rating: CRITICAL | HIGH | MEDIUM | LOW. CrowdStrike's own environment-aware
    # prioritization, recalculated daily on their side. Null when the source had none.
    exprt_rating: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    # 0 unproven, 30 exploit available, 60 easily accessible, 90 actively used in the wild.
    exploit_status: Mapped[int | None] = mapped_column(nullable=True)
    base_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    is_cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    # Adversary names CrowdStrike attributes use of this CVE to, e.g. ["LIMINAL PANDA"].
    actors: Mapped[list] = mapped_column(JSONB, default=list)
    description: Mapped[str | None] = mapped_column(String, nullable=True)
    # [{"title": ..., "action": ..., "reference": ..., "link": ...}] - CrowdStrike's
    # recommended fix(es), as shown in the Spotlight console.
    remediation: Mapped[list] = mapped_column(JSONB, default=list)
    references: Mapped[list] = mapped_column(JSONB, default=list)
    vendor_advisory: Mapped[list] = mapped_column(JSONB, default=list)
    published_date: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # The rest of Spotlight's record for the CVE: cisa_due_date, remediation_level,
    # exploitability_score, impact_score, cwes, types, products, spotlight_published,
    # exprt_updated. Shown on the vulnerability; not used for the rating itself.
    details: Mapped[dict] = mapped_column(JSONB, default=dict, server_default=sa_text("'{}'::jsonb"))
    # Sensor-managed hosts CrowdStrike sees this CVE on (0 when known only from intelligence).
    sensor_host_count: Mapped[int] = mapped_column(default=0)
    # spotlight | intel | import - where the row came from.
    source: Mapped[str] = mapped_column(String(16), default="spotlight")
    synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class CrowdStrikeLookup(Base):
    """When a scan CVE was last asked of CrowdStrike, and whether CrowdStrike knew it. The
    incremental sync skips CVEs checked within the last day; a full sync asks again."""

    __tablename__ = "crowdstrike_lookup"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    found: Mapped[bool] = mapped_column(Boolean, default=False)


class IntelFeedStatus(Base):
    """One row per public threat-intel feed the scheduled intel refresh pulls (CISA KEV,
    FIRST EPSS, NVD CVSS): when it was last tried, when it last worked, the error of the last
    failed try, how many items the feed returned, and what the refresh changed (CVEs whose
    KEV status / EPSS / CVSS moved and the open vulnerabilities rescored because of them).
    Written by app/prioritization/intel_refresh.py, read by GET /api/intel/status."""

    __tablename__ = "intel_feed_status"

    feed: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Error text of the most recent attempt; null when that attempt worked.
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Items the feed returned on the last successful pull (KEV catalog size, EPSS scores
    # received, NVD records fetched).
    item_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    cves_changed: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    vulns_rescored: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Incremental sync state: the point the next pull starts from (NVD lastModEndDate of the
    # last good pull, EPSS model date, VulnCheck last-modified date, ...), and the HTTP
    # validators of the last download (ETag / Last-Modified) for conditional GETs.
    watermark: Mapped[str | None] = mapped_column(String(64), nullable=True)
    etag: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Per-feed counters of the last attempt (added / removed / updated / rejected / pages /
    # not_modified ...), shown on the status page.
    details: Mapped[dict | None] = mapped_column(JSONB, nullable=True)


class IntelMiss(Base):
    """A feed was asked about a CVE and had nothing (EPSS has no score yet, NVD has no
    record). Lets the new-CVE enrichment skip it until checked_at + the feed's TTL instead of
    asking again on every pass. Removed when the feed later returns data."""

    __tablename__ = "intel_miss"

    feed: Mapped[str] = mapped_column(String(32), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ScannerKbEntry(Base):
    """Scanner knowledge-base records (Qualys QID, Rapid7 vulnerability id) fetched by the
    API importers: title, severity, CVEs, CVSS, description, solution. Host detections only
    carry the id, so the details are looked up once and cached here."""

    __tablename__ = "scanner_kb_entry"

    source: Mapped[str] = mapped_column(String(16), primary_key=True)
    ref: Mapped[str] = mapped_column(String(128), primary_key=True)
    data: Mapped[dict] = mapped_column(JSONB, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
