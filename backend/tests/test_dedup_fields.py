"""Deduplication-key helpers: identity composition and the template-field values they read."""
from __future__ import annotations

import uuid

from app.grouping.pipeline import compute_dedup_key
from app.ingestion.inventory_matcher import apply_template_fields
from app.models.host_asset import HostAsset


def _key(fields, custom=None, *, node_type=None, oem=None, product=None):
    return compute_dedup_key(
        vulnerability_name="CVE-2024-0001",
        node_type=node_type,
        oem_vendor=oem,
        software_product=product,
        host_id=uuid.uuid4(),
        host_custom_fields=custom or {},
        dedup_fields=fields,
    )


def test_builtins_read_from_arguments_in_sorted_order():
    assert _key(["oem_vendor", "node_type"], node_type="MME", oem="Nokia") == \
        "cve-2024-0001|mme|nokia"


def test_custom_field_reads_host_custom_fields():
    assert _key(["msp"], {"msp": "Acme"}) == "cve-2024-0001|acme"


def test_blank_segment_is_shared_dash_not_per_host():
    assert _key(["oem_vendor"]) == _key(["oem_vendor"])
    assert _key(["oem_vendor"]) == "cve-2024-0001|-"


def test_unclassified_node_type_is_blank_segment():
    assert _key(["node_type"], node_type="unclassified") == "cve-2024-0001|-"


def test_template_os_version_populates_custom_fields_for_dedup():
    host = HostAsset(id=uuid.uuid4(), host_key="lob|ne1", lob="LOB", identifiers={}, scan_count=0)
    apply_template_fields(host, {"os_version": "8.1"}, "LOB")
    assert host.software_version == "8.1"
    assert host.custom_fields["os_version"] == "8.1"
    assert _key(["os_version"], host.custom_fields) == "cve-2024-0001|8.1"


def test_template_domain_name_populates_custom_fields_for_dedup():
    from app.settings_store import TEMPLATE_DEDUP_FIELDS

    assert "domain_name" in TEMPLATE_DEDUP_FIELDS
    host = HostAsset(id=uuid.uuid4(), host_key="lob|ne2", lob="LOB", identifiers={}, scan_count=0)
    apply_template_fields(host, {"domain_name": "core.example.net", "ip": "10.0.0.1"}, "LOB")
    assert host.custom_fields["domain_name"] == "core.example.net"
    assert "ip" not in host.custom_fields
    assert _key(["domain_name", "node_type"], host.custom_fields, node_type="MME") == "cve-2024-0001|core.example.net|mme"
