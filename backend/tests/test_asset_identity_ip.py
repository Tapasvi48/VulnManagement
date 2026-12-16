"""A scan result that reports nothing but an IP is never attached to one of several devices
that share that IP (a KVM host and its VM): it becomes, or stays, the asset known by that IP
alone."""

from app.models.host_asset import HostAsset
from tests.test_scan_lifecycle import X, host, ingest, nessus  # noqa: F401


def _core(db, ip):
    db.expire_all()
    return db.query(HostAsset).filter(HostAsset.lob == "Core", HostAsset.host_ip == ip).all()


def test_ip_only_result_is_not_matched_to_one_of_two_devices_sharing_the_ip(db, ingest):
    for name in ("kvm-host-01.cloud.local", "vnf-epdg-01.cloud.local"):
        db.add(HostAsset(host_key=f"core|{name}", host_ip="10.40.0.11", host_fqdn=name, lob="Core",
                         identifiers={}, scan_count=0))
    db.commit()

    ingest(nessus(host(ip="10.40.0.11", items=[X])))
    assets = _core(db, "10.40.0.11")
    assert len(assets) == 3
    bare = [h for h in assets if not h.host_fqdn]
    assert len(bare) == 1 and bare[0].scan_count == 1
    assert all((h.scan_count or 0) == 0 for h in assets if h.host_fqdn)  # neither device was claimed

    # The next IP-only result is that same asset; a result with the VM's name is the VM.
    ingest(nessus(host(ip="10.40.0.11", items=[X])))
    ingest(nessus(host("vnf-epdg-01.cloud.local", "10.40.0.11", [X])))
    assets = {h.host_fqdn or "": h for h in _core(db, "10.40.0.11")}
    assert len(assets) == 3
    assert assets[""].scan_count == 2
    assert assets["vnf-epdg-01.cloud.local"].scan_count == 1
    assert assets["kvm-host-01.cloud.local"].scan_count == 0


def test_ip_only_result_still_attaches_to_the_one_asset_with_that_ip(db, ingest):
    db.add(HostAsset(host_key="core|mme-01", host_ip="10.0.0.7", host_fqdn="mme-01.core", lob="Core",
                     identifiers={}, scan_count=0))
    db.commit()
    ingest(nessus(host(ip="10.0.0.7", items=[X])))
    (asset,) = _core(db, "10.0.0.7")
    assert asset.host_fqdn == "mme-01.core" and asset.scan_count == 1
