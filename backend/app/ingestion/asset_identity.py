"""Which asset a scanned host is, and the record that it was scanned.

Why not just key on IP
----------------------
In a telecom domain the same IP legitimately belongs to more than one thing: a KVM host and
its VM, a server's OS and its iLO, a virtual IP on a load-balancer pair. And the same asset
is reported differently between scans - by FQDN once, IP-only the next. So an asset is
matched on everything the scanner reports, strongest identifier first, and only within the
asset's domain (the LOB its scanner belongs to - each domain has its own scanner):

  1. scanner UUID (Tenable host / agent UUID)       - unique and stable; matched anywhere
     ("Host ID" in a Tenable.sc export)
  1b. Nessus Agent ID ("Agent ID")                  - unique to the agent; within the LOB
  2. FQDN                                           - within the LOB
  3. NetBIOS name                                   - within the LOB
  4. MAC address                                    - within the LOB
  5. IP                                             - within the LOB, and only if nothing
                                                      else contradicts it

"Contradicts" means the candidate already carries a different value for an identifier the
incoming host also reports (another UUID, FQDN, NetBIOS name or MAC). That is the VM-vs-host
and OS-vs-iLO case: same IP, different machine, so a new asset is created rather than two
machines being merged into one.

Hosts created before this existed have no LOB; they are still found (and adopt the LOB) so
history carries over.

Host scan record
----------------
Every host in a scan gets one host_scan row - even with nothing found - holding when the
scanner was on it, whether the checks were credentialed, and whether the result is complete
(see app/models/host_scan.py). The asset keeps last_scanned_at / last_credentialed so "when
was this node last looked at, and properly" is one column away.
"""

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.ingestion.nessus_xml_parser import ParsedHostFinding
from app.models.host_asset import HostAsset
from app.models.host_scan import HostScan

# HostProperties tags that carry the scanner's own host id. Several spellings exist across
# Nessus, Nessus Agent and Tenable.sc exports; the first present wins. All tags are kept on
# host_scan.properties, so this list can be corrected against a real export without
# re-importing anything.
UUID_TAGS = ("host-uuid", "tenable-uuid", "tenable_uuid", "agent-uuid", "host_uuid", "uuid")
SCAN_INFO_PLUGIN = "19506"  # "Nessus Scan Information": present when a host was fully scanned
_CRED_RE = re.compile(r"credentialed checks\s*:\s*(yes|no)", re.IGNORECASE)


def _norm(kind: str, value: str | None) -> str | None:
    if not value:
        return None
    value = str(value).strip()
    if not value:
        return None
    if kind == "mac":
        return value.lower().replace("-", ":")
    if kind in ("fqdn", "netbios", "scanner_uuid", "agent"):
        return value.lower()
    return value


def _macs(value: str | None) -> set[str]:
    """MAC tags list several addresses, newline- or comma-separated."""
    return {m for m in (_norm("mac", v) for v in re.split(r"[\s,;]+", value or "")) if m}


@dataclass
class HostIds:
    scanner_uuid: str | None = None
    agent: str | None = None
    fqdn: str | None = None
    netbios: str | None = None
    macs: set[str] = field(default_factory=set)
    ip: str | None = None

    @classmethod
    def from_item(cls, item: ParsedHostFinding) -> "HostIds":
        props = item.host_properties or {}
        uuid = next((props[t] for t in UUID_TAGS if props.get(t)), None) or item.host_id_ext
        return cls(
            scanner_uuid=_norm("scanner_uuid", uuid),
            agent=_norm("agent", getattr(item, "agent_id", None)),
            fqdn=_norm("fqdn", item.host_fqdn),
            netbios=_norm("netbios", item.netbios_name),
            macs=_macs(item.mac_address),
            ip=_norm("ip", item.host_ip),
        )

    def primary(self) -> str | None:
        if self.scanner_uuid:
            return f"uuid:{self.scanner_uuid}"
        if self.agent:
            return f"agent:{self.agent}"
        return self.fqdn or self.netbios or (sorted(self.macs)[0] if self.macs else None) or self.ip


def _host_ids(host: HostAsset) -> dict[str, set[str]]:
    """Everything an existing asset has been seen with, normalized."""
    known = host.identifiers or {}
    ids = {
        "scanner_uuid": {_norm("scanner_uuid", host.scanner_uuid)} - {None},
        "agent": {_norm("agent", v) for v in known.get("agent", [])} - {None},
        "fqdn": {_norm("fqdn", v) for v in [host.host_fqdn, *known.get("fqdn", [])]} - {None},
        "netbios": {_norm("netbios", v) for v in [host.netbios_name, *known.get("netbios", [])]} - {None},
        "mac": _macs(host.mac_address) | {m for v in known.get("mac", []) for m in _macs(v)},
        "ip": {_norm("ip", v) for v in [host.host_ip, *known.get("ip", [])]} - {None},
    }
    return ids


def _contradicts(existing: dict[str, set[str]], incoming: HostIds) -> bool:
    """True when both sides report an identifier of the same kind and the values differ."""
    pairs = (
        ("scanner_uuid", {incoming.scanner_uuid} - {None}),
        ("agent", {incoming.agent} - {None}),
        ("fqdn", {incoming.fqdn} - {None}),
        ("netbios", {incoming.netbios} - {None}),
        ("mac", incoming.macs),
    )
    return any(theirs and existing[kind] and not (theirs & existing[kind]) for kind, theirs in pairs)


# Identifiers that tell one device from another behind a shared IP.
_STRONG_KINDS = ("scanner_uuid", "agent", "fqdn", "netbios", "mac")


class AssetResolver:
    """Resolves scanned hosts to assets for one LOB, with an in-memory index built once per
    scan - a scan of thousands of hosts is not thousands of lookups."""

    def __init__(self, db: Session, lob: str | None):
        self.db = db
        self.lob = lob
        candidates = (
            db.query(HostAsset)
            .filter(or_(HostAsset.lob == lob, HostAsset.lob.is_(None)) if lob else HostAsset.lob.is_(None))
            .all()
        )
        self._ids: dict = {}
        self._index: dict[tuple[str, str], list[HostAsset]] = {}
        # A host contributes one row per finding; resolve each distinct identity once.
        self._seen: dict[tuple, HostAsset] = {}
        self._last: tuple | None = None
        for host in candidates:
            self._add(host)
        # Read once, not a query per new host: the host_keys already taken under this LOB's
        # prefix, and every scanner UUID in the estate (a UUID is matched across LOBs).
        prefix = f"{(lob or 'unassigned').lower()}|"
        self._taken_keys = {
            row[0] for row in db.query(HostAsset.host_key).filter(HostAsset.host_key.startswith(prefix, autoescape=True))
        }
        self._uuid_elsewhere: dict[str, object] = {}
        for host_id, scanner_uuid in (
            db.query(HostAsset.id, HostAsset.scanner_uuid).filter(HostAsset.scanner_uuid.isnot(None))
        ):
            self._uuid_elsewhere.setdefault(scanner_uuid, host_id)

    def _add(self, host: HostAsset) -> None:
        ids = _host_ids(host)
        self._ids[host.id] = ids
        for kind, values in ids.items():
            for value in values:
                bucket = self._index.setdefault((kind, value), [])
                if host not in bucket:
                    bucket.append(host)

    def _find(self, ids: HostIds) -> HostAsset | None:
        if ids.scanner_uuid:
            hit = self._index.get(("scanner_uuid", ids.scanner_uuid))
            if hit:
                return hit[0]
            # The UUID is unique across the whole estate, so look beyond this LOB too.
            other_id = self._uuid_elsewhere.get(ids.scanner_uuid)
            other = self.db.get(HostAsset, other_id) if other_id is not None else None
            if other is not None:
                return other
        lookups = [("agent", ids.agent), ("fqdn", ids.fqdn), ("netbios", ids.netbios), *(("mac", m) for m in sorted(ids.macs))]
        for kind, value in lookups:
            if not value:
                continue
            for host in self._index.get((kind, value), []):
                if not _contradicts(self._ids[host.id], ids):
                    return host
        if not ids.ip:
            return None
        # By IP, only when the IP points at one device. Several assets of this LOB can share
        # an address (a KVM host and its VMs): a result that reports nothing but that IP is
        # then the asset known by that IP alone (an earlier IP-only result), or a new one -
        # never whichever device happened to be listed first.
        fits = [h for h in self._index.get(("ip", ids.ip), []) if not _contradicts(self._ids[h.id], ids)]
        if len(fits) <= 1:
            return fits[0] if fits else None
        bare = [h for h in fits if not any(self._ids[h.id][k] for k in _STRONG_KINDS)]
        return bare[0] if len(bare) == 1 else None

    def _unique_key(self, ids: HostIds) -> str:
        base = f"{(self.lob or 'unassigned').lower()}|{ids.primary() or 'unidentified'}"
        key, n = base, 1
        while key in self._taken_keys or (
            # A key outside the preloaded prefix (an unusual LOB name) is still checked.
            not key.startswith(f"{(self.lob or 'unassigned').lower()}|")
            and self.db.query(HostAsset.id).filter(HostAsset.host_key == key).first() is not None
        ):
            n += 1
            key = f"{base}#{n}"
        self._taken_keys.add(key)
        return key

    def resolve(self, item: ParsedHostFinding) -> HostAsset:
        # Rows of one host arrive together: the same identity as the previous row (same
        # HostProperties block for a .nessus host) is the same asset, without re-deriving it.
        quick = (item.host_ip, item.host_fqdn, item.netbios_name, item.mac_address, item.host_id_ext, item.agent_id)
        last = self._last
        if last is not None and last[0] == quick and last[1] is item.host_properties:
            return last[2]
        host = self._resolve(item)
        self._last = (quick, item.host_properties, host)
        return host

    def _resolve(self, item: ParsedHostFinding) -> HostAsset:
        ids = HostIds.from_item(item)
        seen_key = (ids.scanner_uuid, ids.agent, ids.fqdn, ids.netbios, frozenset(ids.macs), ids.ip)
        cached = self._seen.get(seen_key)
        if cached is not None:
            return cached
        host = self._find(ids)
        if host is None:
            # Inserted with the next batch flush, not one round trip per new host.
            host = HostAsset(
                id=uuid.uuid4(),
                host_key=self._unique_key(ids),
                host_ip=item.host_ip,
                host_fqdn=item.host_fqdn,
                netbios_name=item.netbios_name,
                lob=self.lob,
                identifiers={},
                scan_count=0,
            )
            self.db.add(host)
        self._absorb(host, item, ids)
        self._add(host)
        self._seen[seen_key] = host
        return host

    def _absorb(self, host: HostAsset, item: ParsedHostFinding, ids: HostIds) -> None:
        """Keeps the asset's current identifiers up to date and remembers every past one."""
        known = {k: list(v) for k, v in (host.identifiers or {}).items()}
        for kind, value in (("ip", item.host_ip), ("fqdn", item.host_fqdn),
                            ("netbios", item.netbios_name), ("agent", ids.agent),
                            ("repository", getattr(item, "repository", None)),
                            *(("mac", m) for m in ids.macs)):
            if value and value not in known.setdefault(kind, []):
                known[kind] = (known[kind] + [value])[-20:]
        host.identifiers = known
        host.host_ip = item.host_ip or host.host_ip
        host.host_fqdn = item.host_fqdn or host.host_fqdn
        host.netbios_name = item.netbios_name or host.netbios_name
        host.mac_address = item.mac_address or host.mac_address
        if ids.scanner_uuid and not host.scanner_uuid:
            host.scanner_uuid = ids.scanner_uuid
        os_name = (item.host_properties or {}).get("operating-system")
        if os_name:
            host.operating_system = os_name[:512]
        if self.lob and not host.lob:
            host.lob = self.lob


def _parse_time(props: dict, name: str) -> datetime | None:
    """HOST_START_TIMESTAMP (epoch) when present, else HOST_START ("Thu Nov 13 10:00:00 2026")."""
    epoch = props.get(f"{name}_TIMESTAMP")
    if epoch:
        try:
            return datetime.fromtimestamp(int(epoch), tz=timezone.utc)
        except (TypeError, ValueError, OSError):
            pass
    text = props.get(name)
    if text:
        for fmt in ("%a %b %d %H:%M:%S %Y", "%Y/%m/%d %H:%M:%S"):
            try:
                return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        try:
            return parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
    return None


def _cred(value) -> bool | None:
    if value is None:
        return None
    return str(value).strip().lower() in ("true", "yes", "1")


class HostScanRecorder:
    """Collects one host_scan row per (host, scan) during ingestion and writes them at the end.

    When the scanner was on a host is taken from the scan data, in this order:
      1. HOST_START / HOST_END of the host (.nessus);
      2. the latest "Last Observed" among the host's rows (a Tenable.sc CSV / Excel export);
      3. the scan's own time (scan_import.scan_timestamp: a Tenable.sc result's finish time,
         or what the uploader gave);
      4. the upload time - only when the file says nothing at all.
    latest_file_time is the newest time read from the file itself (1 or 2), for a scan whose
    scan_timestamp is missing."""

    def __init__(self, scan_import_id, scan_time: datetime | None, complete_by_default: bool,
                 fallback_time: datetime | None = None):
        self.scan_import_id = scan_import_id
        self.scan_time = scan_time
        self.fallback_time = fallback_time
        self.complete_by_default = complete_by_default
        self.rows: dict = {}
        self._observed: dict = {}  # host id -> latest Last Observed among its rows
        self._from_file: set = set()  # hosts whose window came from HOST_START / HOST_END
        self.latest_file_time: datetime | None = None

    def observe(self, host: HostAsset, item: ParsedHostFinding) -> None:
        row = self.rows.get(host.id)
        if row is None:
            props = item.host_properties or {}
            ids = HostIds.from_item(item)
            started, ended = _parse_time(props, "HOST_START"), _parse_time(props, "HOST_END")
            if started or ended:
                self._from_file.add(host.id)
            row = HostScan(
                host_asset_id=host.id,
                scan_import_id=self.scan_import_id,
                scan_started_at=started or ended,
                scan_ended_at=ended or started,
                credentialed=_cred(props.get("Credentialed_Scan")),
                complete=self.complete_by_default,
                ip=item.host_ip,
                fqdn=item.host_fqdn,
                netbios_name=item.netbios_name,
                mac_address=item.mac_address,
                scanner_uuid=ids.scanner_uuid,
                operating_system=(props.get("operating-system") or None),
                finding_count=0,
                properties=props,
            )
            self.rows[host.id] = row
        observed = item.last_observed
        if observed is not None:
            prev = self._observed.get(host.id)
            if prev is None or observed > prev:
                self._observed[host.id] = observed
        if item.host_only:
            return
        row.finding_count += 1
        if item.plugin_id == SCAN_INFO_PLUGIN:
            # The scan-information plugin means the scan result covers this host fully (a CSV
            # that kept it was not filtered down), and its output says whether checks were
            # credentialed when the HostProperties tag is missing.
            row.complete = True
            match = _CRED_RE.search(item.plugin_output or "")
            if match and row.credentialed is None:
                row.credentialed = match.group(1).lower() == "yes"

    def _settle_times(self) -> None:
        default = self.scan_time or self.fallback_time
        for host_id, row in self.rows.items():
            if host_id in self._from_file:
                when = row.scan_ended_at or row.scan_started_at
            else:
                when = self._observed.get(host_id)
                if when is None:
                    row.scan_started_at = row.scan_ended_at = default
                    continue
                row.scan_started_at = row.scan_ended_at = when
            if when is not None and (self.latest_file_time is None or when > self.latest_file_time):
                self.latest_file_time = when

    def flush(self, db: Session, hosts: dict) -> int:
        self._settle_times()
        for host_id, row in self.rows.items():
            db.add(row)
            host = hosts.get(host_id)
            when = row.scan_ended_at or row.scan_started_at
            if host is not None and when is not None and (
                host.last_scanned_at is None or when >= host.last_scanned_at
            ):
                host.last_scanned_at = when
                host.last_scan_import_id = self.scan_import_id
                host.last_credentialed = row.credentialed
            if host is not None:
                host.scan_count = (host.scan_count or 0) + 1
        db.flush()
        refresh_asset_seen_dates(db, list(self.rows), hosts)
        return len(self.rows)


def refresh_asset_seen_dates(db: Session, host_ids: list, held: dict | None = None) -> int:
    """host_asset.first_seen_at / last_seen_at = the earliest / latest of its host_scan times,
    in one set-based UPDATE per 20,000 hosts (order-independent, so a scan imported late moves
    first seen back and never moves last seen back). Assets the session holds re-read them."""
    from sqlalchemy import bindparam, text
    from sqlalchemy.dialects.postgresql import ARRAY, UUID as PG_UUID

    stmt = text(
        "UPDATE host_asset h SET first_seen_at = a.f, last_seen_at = a.l FROM ("
        "  SELECT host_asset_id, min(coalesce(scan_started_at, scan_ended_at)) AS f, "
        "         max(coalesce(scan_ended_at, scan_started_at)) AS l "
        "  FROM host_scan WHERE host_asset_id = ANY(:ids) GROUP BY host_asset_id) a "
        "WHERE h.id = a.host_asset_id AND a.f IS NOT NULL "
        "AND (h.first_seen_at IS DISTINCT FROM a.f OR h.last_seen_at IS DISTINCT FROM a.l)"
    ).bindparams(bindparam("ids", type_=ARRAY(PG_UUID(as_uuid=True))))
    written = 0
    for start in range(0, len(host_ids), 20000):
        written += db.execute(stmt, {"ids": host_ids[start:start + 20000]}).rowcount or 0
    if held and written:
        for host_id in host_ids:
            host = held.get(host_id)
            if host is not None:
                db.expire(host, ["first_seen_at", "last_seen_at"])
    return written


__all__ = ["AssetResolver", "HostIds", "HostScanRecorder", "SCAN_INFO_PLUGIN", "UUID_TAGS", "refresh_asset_seen_dates"]
