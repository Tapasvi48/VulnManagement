"""Per-feed lookup telemetry for the intel-feed table.

The scoring pipeline checks every CVE it sees against each intel source (KEV, EPSS, the
bulk exploit feeds, GreyNoise). This module records one row per (source, CVE) - did that
feed have a match or not - so the settings page can show "unique CVEs searched / hits /
misses" per feed. Rows accumulate: an upsert on every scoring run, hit flips if the source
later starts matching a CVE it previously missed.
"""

from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models.threat_intel import IntelLookup
from app.settings_store import get_secret

# Which bulk/KEV/EPSS checks are always run against a CVE, and the per-CVE signal that
# counts as "found" for each. GreyNoise is handled separately because a per-CVE lookup
# only happens (and only counts as searched) when an API key is configured.
_BULK_SOURCES = (
    ("cisa_kev", lambda cve, kev_set, _epss, i: cve in kev_set),
    ("epss", lambda cve, _kev, epss, _i: cve in epss),
    ("exploitdb", lambda _cve, _kev, _epss, i: bool(i and "exploitdb" in i.exploit_sources)),
    ("metasploit", lambda _cve, _kev, _epss, i: bool(i and "metasploit" in i.exploit_sources)),
    ("nuclei", lambda _cve, _kev, _epss, i: bool(i and "nuclei" in i.exploit_sources)),
    ("github_poc", lambda _cve, _kev, _epss, i: bool(i and "github_poc" in i.exploit_sources)),
    ("vulncheck_kev", lambda _cve, _kev, _epss, i: bool(i and i.in_vulncheck_kev)),
    ("nvd_poc", lambda _cve, _kev, _epss, i: bool(i and i.nvd_poc)),
)


def record_intel_lookups(
    db: Session,
    cve_list: list[str],
    *,
    kev_set: set[str],
    epss_scores: dict,
    intel: dict,
) -> None:
    """Upsert per-source hit/miss rows for every CVE the pipeline just consulted.

    Call once per scoring run, after the EPSS/KEV/exploit-intel lookups have happened.
    """
    unique = sorted({c.strip().upper() for c in cve_list if c and c.strip()})
    if not unique:
        return

    rows: list[dict] = []
    for cve in unique:
        i = intel.get(cve)
        for source_id, predicate in _BULK_SOURCES:
            rows.append(
                {
                    "source_id": source_id,
                    "cve_id": cve,
                    "hit": predicate(cve, kev_set, epss_scores, i),
                }
            )

    # GreyNoise lookups only happen when a key is configured; without one the feed is
    # skipped at scoring time, so there is no search to count.
    if get_secret(db, "greynoise_api_key"):
        for cve in unique:
            i = intel.get(cve)
            rows.append(
                {
                    "source_id": "greynoise",
                    "cve_id": cve,
                    "hit": bool(i and i.active_exploitation),
                }
            )

    if not rows:
        return

    _upsert(db, rows)
    db.commit()


def _upsert(db: Session, rows: list[dict]) -> None:
    """One INSERT ... SELECT FROM unnest(...) per 20,000 rows (three array parameters, one
    round trip), and a row is rewritten only when its hit flag flipped or it was last seen
    over an hour ago: a rescore of an unchanged estate used to rewrite every (source, CVE)
    row on every run - most of a second per 1,000 keys spent on telemetry."""
    from sqlalchemy import text

    for start in range(0, len(rows), 20000):
        part = rows[start:start + 20000]
        db.execute(
            text(
                "INSERT INTO intel_lookup (source_id, cve_id, hit) "
                "SELECT * FROM unnest(CAST(:sources AS varchar[]), CAST(:cves AS varchar[]), CAST(:hits AS boolean[])) "
                "ON CONFLICT (source_id, cve_id) DO UPDATE SET hit = excluded.hit, last_seen_at = now() "
                "WHERE intel_lookup.hit IS DISTINCT FROM excluded.hit "
                "OR intel_lookup.last_seen_at IS NULL OR intel_lookup.last_seen_at < now() - interval '1 hour'"
            ),
            {"sources": [r["source_id"] for r in part], "cves": [r["cve_id"] for r in part],
             "hits": [bool(r["hit"]) for r in part]},
        )


def record_crowdstrike_lookups(db: Session, cve_list: list[str], covered: list[str]) -> None:
    """Hit/miss rows for the local CrowdStrike table, so the feeds table can show how much of
    the estate's CVE set CrowdStrike actually knows - the number that says how often scoring
    is falling back to the public feeds."""
    unique = sorted({c.strip().upper() for c in cve_list if c and c.strip()})
    if not unique:
        return
    hits = {c.upper() for c in covered}
    _upsert(db, [{"source_id": "crowdstrike", "cve_id": cve, "hit": cve in hits} for cve in unique])
    db.commit()
