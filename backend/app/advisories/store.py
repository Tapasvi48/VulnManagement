"""Writing advisories and linking them to the estate's vulnerabilities.

upsert(): one advisory per (source, source_id); an unchanged record (same raw hash) is not
rewritten, so a second sync of the same data writes nothing and invalidates no cache.

link(): advisory <-> vulnerability_group
  * by CVE: a CVE on both (one set-based INSERT ... SELECT over the GIN indexes);
  * by product: the advisory's normalised vendor:product equals the vulnerability's scanned
    software (CPE vendor / product) and that software's version is affected (or unknown).
Never by IP or host address.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.advisories import normalize as nz
from app.models.advisory import Advisory, AdvisoryVulnerability

logger = logging.getLogger(__name__)


@dataclass
class AdvisoryRecord:
    source: str
    source_id: str
    title: str
    raw: object  # what the hash is taken over (the source record)
    feed: str | None = None
    vendor: str | None = None
    summary: str | None = None
    severity_text: str | None = None
    cvss: float | None = None
    published: datetime | None = None
    updated: datetime | None = None
    url: str | None = None
    cves: list[str] = field(default_factory=list)
    products: list[dict] = field(default_factory=list)
    extra_keys: list[str] = field(default_factory=list)  # estate keys from the OSV product map
    fix: str | None = None
    workaround: str | None = None
    exploited: bool = False


@dataclass
class UpsertResult:
    created: list[uuid.UUID] = field(default_factory=list)
    updated: list[uuid.UUID] = field(default_factory=list)
    unchanged: int = 0
    newly_exploited_cves: set[str] = field(default_factory=set)

    @property
    def changed(self) -> list[uuid.UUID]:
        return self.created + self.updated

    def merge(self, other: "UpsertResult") -> None:
        self.created += other.created
        self.updated += other.updated
        self.unchanged += other.unchanged
        self.newly_exploited_cves |= other.newly_exploited_cves


def _keys(rec: AdvisoryRecord) -> list[str]:
    keys: list[str] = []
    for p in rec.products:
        for k in nz.product_keys(p.get("vendor") or rec.vendor, p.get("product")):
            if k not in keys:
                keys.append(k)
    for k in rec.extra_keys:
        if k and k not in keys:
            keys.append(k)
    return keys[:500]


def upsert(db: Session, records: list[AdvisoryRecord]) -> UpsertResult:
    """Writes the records (flushes, does not commit)."""
    result = UpsertResult()
    if not records:
        return result
    by_key = {(r.source, r.source_id[:255]): r for r in records}
    existing = {}
    sources = {s for s, _ in by_key}
    for source in sources:
        ids = [sid for s, sid in by_key if s == source]
        for start in range(0, len(ids), 1000):
            for row in db.query(Advisory).filter(Advisory.source == source,
                                                 Advisory.source_id.in_(ids[start:start + 1000])):
                existing[(row.source, row.source_id)] = row
    now = datetime.now(timezone.utc)
    for key, rec in by_key.items():
        digest = nz.record_hash(rec.raw)
        cves = [c for c in dict.fromkeys(nz.valid_cve(c) for c in rec.cves) if c][:1000]
        severity = nz.normalize_severity(rec.severity_text, rec.cvss)
        values = dict(
            feed=(rec.feed or None) and rec.feed[:128],
            vendor=nz.clean_text(rec.vendor, 255),
            vendor_key=(nz.vendor_key(rec.vendor) or None) and nz.vendor_key(rec.vendor)[:128],
            title=nz.clean_text(rec.title, 2000) or key[1],
            summary=nz.clean_text(rec.summary, 20000),
            severity=severity,
            severity_text=nz.clean_text(rec.severity_text, 64),
            cvss=rec.cvss if rec.cvss is not None and 0 <= rec.cvss <= 10 else None,
            published=rec.published or rec.updated or now,
            updated=rec.updated or rec.published or now,
            url=nz.clean_text(rec.url, 1024),
            cves=cves,
            products=rec.products[:300],
            product_keys=_keys(rec),
            fix=nz.clean_text(rec.fix, 20000),
            workaround=nz.clean_text(rec.workaround, 20000),
            exploited=bool(rec.exploited),
            raw_hash=digest,
        )
        row = existing.get(key)
        if row is None:
            row = Advisory(id=uuid.uuid4(), source=key[0], source_id=key[1], fetched_at=now, **values)
            db.add(row)
            result.created.append(row.id)
            if row.exploited:
                result.newly_exploited_cves |= set(cves)
            continue
        if row.raw_hash == digest:
            result.unchanged += 1
            continue
        if values["exploited"] and not row.exploited:
            result.newly_exploited_cves |= set(cves)
        for attr, value in values.items():
            setattr(row, attr, value)
        row.fetched_at = now
        result.updated.append(row.id)
    db.flush()
    return result


# --- estate match ----------------------------------------------------------------------------


def estate_products(db: Session) -> dict[str, list[tuple[uuid.UUID | None, str | None]]]:
    """vendor:product key -> [(vulnerability group id, software version)] for the scanned
    software of every vulnerability, plus inventory products of hosts (group id None)."""
    index: dict[str, list[tuple[uuid.UUID | None, str | None]]] = {}
    rows = db.execute(text(
        "SELECT id, oem_vendor, software_product, software_version FROM vulnerability_group "
        "WHERE software_product IS NOT NULL AND software_product <> ''")).all()
    for gid, vendor, product, version in rows:
        for key in nz.product_keys(vendor, product):
            index.setdefault(key, []).append((gid, version))
    # Inventory: hosts whose imported fields name a vendor and product / software.
    host_rows = db.execute(text(
        "SELECT DISTINCT coalesce(custom_fields->>'oem_vendor', custom_fields->>'vendor', custom_fields->>'oem'), "
        "coalesce(custom_fields->>'software_product', custom_fields->>'product', custom_fields->>'software'), "
        "coalesce(custom_fields->>'software_version', custom_fields->>'version') "
        "FROM host_asset WHERE custom_fields ?| array['product','software','software_product']")).all()
    for vendor, product, version in host_rows:
        for key in nz.product_keys(vendor, product):
            index.setdefault(key, []).append((None, version))
    return index


def estate_keys(db: Session) -> set[str]:
    return set(estate_products(db))


def _versions_for(adv: Advisory, key: str) -> tuple[list[str], list[str]]:
    affected: list[str] = []
    fixed: list[str] = []
    for p in adv.products or []:
        if key in nz.product_keys(p.get("vendor") or adv.vendor, p.get("product")) or (
                p.get("estate_key") == key):
            affected += [str(v) for v in p.get("affected") or []]
            fixed += [str(v) for v in p.get("fixed") or []]
    return affected, fixed


def link(db: Session, advisory_ids: list[uuid.UUID] | None = None,
         index: dict | None = None) -> dict:
    """Links the given advisories (default: all) to the estate. Idempotent. Returns counts."""
    params: dict = {}
    where = ""
    if advisory_ids is not None:
        if not advisory_ids:
            return {"cve": 0, "product": 0}
        where = "AND a.id = ANY(:ids)"
        params["ids"] = list(advisory_ids)
    by_cve = db.execute(text(
        "INSERT INTO advisory_vulnerability (id, advisory_id, vulnerability_group_id, match_kind, matched_at) "
        "SELECT gen_random_uuid(), a.id, g.id, 'cve', now() FROM advisory a "
        "JOIN vulnerability_group g ON g.cve_list && a.cves "
        f"WHERE cardinality(a.cves) > 0 {where} "
        "ON CONFLICT (advisory_id, vulnerability_group_id) DO NOTHING"), params).rowcount or 0

    index = index if index is not None else estate_products(db)
    by_product = 0
    if index:
        query = db.query(Advisory).filter(Advisory.product_keys.overlap(sorted(index)))
        if advisory_ids is not None:
            query = query.filter(Advisory.id.in_(advisory_ids))
        have = set()
        pairs: list[tuple] = []
        for adv in query.yield_per(500):
            for key in set(adv.product_keys or []) & set(index):
                affected, fixed = _versions_for(adv, key)
                for gid, version in index[key]:
                    if gid is None or (adv.id, gid) in have:
                        continue
                    if nz.version_affected(version, affected, fixed):
                        have.add((adv.id, gid))
                        pairs.append((adv.id, gid))
        if pairs:
            existing = {
                (a, g) for a, g in db.query(AdvisoryVulnerability.advisory_id, AdvisoryVulnerability.vulnerability_group_id)
                .filter(AdvisoryVulnerability.advisory_id.in_({a for a, _ in pairs}))
            }
            for a, g in pairs:
                if (a, g) not in existing:
                    db.add(AdvisoryVulnerability(advisory_id=a, vulnerability_group_id=g, match_kind="product"))
                    by_product += 1
            db.flush()
    return {"cve": int(by_cve), "product": by_product}


def link_groups(db: Session, group_ids: list[uuid.UUID]) -> int:
    """After an ingestion: link the vulnerabilities it created to the advisories already held
    (by CVE). Cheap: the GIN index on advisory.cves does the work."""
    if not group_ids:
        return 0
    return db.execute(text(
        "INSERT INTO advisory_vulnerability (id, advisory_id, vulnerability_group_id, match_kind, matched_at) "
        "SELECT gen_random_uuid(), a.id, g.id, 'cve', now() FROM vulnerability_group g "
        "JOIN advisory a ON a.cves && g.cve_list WHERE g.id = ANY(:ids) AND cardinality(g.cve_list) > 0 "
        "ON CONFLICT (advisory_id, vulnerability_group_id) DO NOTHING"), {"ids": list(group_ids)}).rowcount or 0
