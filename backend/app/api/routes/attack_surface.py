"""The host -> exposed service -> vulnerability view.

This is the missing middle of the attack-surface graph. Until now the graph drew host -> vuln
directly; the real question an analyst asks is "what is REACHABLE on this host, and what is
wrong with each of those things". Every scanned finding already carries the port/protocol it
was found on (raw_finding.raw_row, written by both the .nessus and CSV parsers), so that
service layer needs no new integration - it is a join away.

Two honest limits, stated so nobody reads more into the picture than the data supports:

  * This is what the SCANNER reached from where it sat. It is not a network reachability map -
    "open on this host" is not "reachable from the internet". Real reachability needs
    topology the scan does not carry (see the inventory-column / traceroute options discussed
    with the team).
  * Port 0 (and blank ports) are host-LOCAL findings - patch-level checks, local privilege
    issues - not network services. They are split into their own bucket precisely so
    "someone can reach this" is never conflated with "someone already on the box can use it".
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.lob_scope import get_scoped
from app.api.deps import get_db
from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.schemas.attack_surface import (
    AttackSurfaceOut,
    AttackSurfaceService,
    AttackSurfaceVuln,
)

router = APIRouter(prefix="/api/hosts", tags=["attack-surface"])

# Well-known ports -> a readable service label, used when the scan did not fill svc_name
# (Nessus often leaves it blank). Telco-relevant signalling ports are named explicitly
# because "3868" means nothing to most readers and "Diameter" means everything.
_WELL_KNOWN = {
    "21": "FTP", "22": "SSH", "23": "Telnet", "25": "SMTP", "53": "DNS",
    "80": "HTTP", "110": "POP3", "143": "IMAP", "161": "SNMP", "389": "LDAP",
    "443": "HTTPS", "445": "SMB", "636": "LDAPS", "830": "NETCONF", "993": "IMAPS",
    "1433": "MSSQL", "1521": "Oracle DB", "2123": "GTP-C", "2152": "GTP-U",
    "3306": "MySQL", "3389": "RDP", "3868": "Diameter", "5060": "SIP", "5061": "SIP-TLS",
    "5432": "PostgreSQL", "5900": "VNC", "6379": "Redis", "8080": "HTTP-alt",
    "8443": "HTTPS-alt", "9200": "Elasticsearch", "27017": "MongoDB",
}

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _service_label(port: str | None, svc_name: str | None) -> str:
    if svc_name and svc_name.strip():
        return svc_name.strip()
    if port and port in _WELL_KNOWN:
        return _WELL_KNOWN[port]
    return "service"


@router.get("/{host_id}/attack-surface", response_model=AttackSurfaceOut)
def get_attack_surface(host_id: uuid.UUID, db: Session = Depends(get_db)) -> AttackSurfaceOut:
    """Group this host's vulnerabilities by the port/service they were found on.

    One query walks raw_finding -> normalized_finding -> group_instance -> group, carrying the
    port/protocol/svc_name off raw_row. A vulnerability found on two ports of the same host
    shows under both - that is not double counting, it is two distinct exposures of the same
    flaw.
    """
    host = get_scoped(db, HostAsset, host_id)
    if host is None:
        raise HTTPException(status_code=404, detail="Host not found")

    rows = (
        db.query(RawFinding, VulnerabilityGroup)
        .join(NormalizedFinding, NormalizedFinding.raw_finding_id == RawFinding.id)
        .join(
            VulnerabilityGroupInstance,
            VulnerabilityGroupInstance.normalized_finding_id == NormalizedFinding.id,
        )
        .join(
            VulnerabilityGroup,
            VulnerabilityGroup.id == VulnerabilityGroupInstance.vulnerability_group_id,
        )
        .filter(RawFinding.host_asset_id == host_id)
        .all()
    )

    # Bucket by (port, protocol). Port 0 / blank is the host-local bucket, kept separate.
    buckets: dict[tuple[str, str], dict] = {}
    seen: dict[tuple[str, str], set[uuid.UUID]] = {}

    for raw, group in rows:
        raw_row = raw.raw_row or {}
        port = (str(raw_row.get("port") or "").strip()) or "0"
        protocol = (str(raw_row.get("protocol") or "").strip()) or "tcp"
        svc = raw_row.get("svc_name")
        is_local = port in ("0", "")
        key = ("local", "") if is_local else (port, protocol)

        bucket = buckets.get(key)
        if bucket is None:
            bucket = {
                "port": None if is_local else int(port) if port.isdigit() else None,
                "protocol": None if is_local else protocol,
                "service": "Host-local (not network-reachable)" if is_local
                else _service_label(port, svc),
                "is_local": is_local,
                "vulns": [],
            }
            buckets[key] = bucket
            seen[key] = set()

        if group.id in seen[key]:
            continue  # same group already listed for this exact port on this host
        seen[key].add(group.id)
        bucket["vulns"].append(
            AttackSurfaceVuln(
                id=group.id,
                vulnerability_name=group.vulnerability_name,
                max_severity=group.max_severity,
                priority_bucket=group.priority_bucket,
                is_kev=group.is_kev,
                risk_score=group.risk_score,
                cve_list=list(group.cve_list or []),
            )
        )

    def worst(vulns: list[AttackSurfaceVuln]) -> int:
        return min((_SEVERITY_RANK.get(v.max_severity, 9) for v in vulns), default=9)

    services = [
        AttackSurfaceService(
            port=b["port"],
            protocol=b["protocol"],
            service=b["service"],
            is_local=b["is_local"],
            vulnerabilities=sorted(
                b["vulns"], key=lambda v: (_SEVERITY_RANK.get(v.max_severity, 9))
            ),
        )
        for b in buckets.values()
    ]
    # Network services first (worst severity first), host-local bucket last - it is context,
    # not exposure.
    services.sort(key=lambda s: (s.is_local, worst(s.vulnerabilities), s.port or 1 << 30))

    return AttackSurfaceOut(
        host_id=host.id,
        host_name=host.host_fqdn or host.host_ip or host.netbios_name or "Unnamed host",
        lob=host.lob,
        node_type=host.node_type,
        owner=host.owner,
        criticality=host.criticality,
        services=services,
    )
