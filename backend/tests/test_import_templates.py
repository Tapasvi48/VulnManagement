"""Editable upload templates: column names saved per field drive the mapping guess, custom
inventory fields join the template and land in custom_fields (usable for dedup)."""
from app.ingestion import import_mapping
from app.ingestion.inventory_matcher import apply_template_fields
from app.models.host_asset import HostAsset
from app.models.template import VulnFieldDefinition


def _custom_field(db, key="rack_site", label="Rack Site"):
    db.add(VulnFieldDefinition(field_key=key, label=label, field_type="text", source="inventory", options=[],
                               is_required=False, is_system=False, sort_order=50))
    db.commit()


def test_saved_column_names_win_over_builtin_guess(client, db):
    cols = ["Hostname", "NE Label", "Mgmt Address", "Vendor Name", "Rack Site"]
    _custom_field(db)
    before = import_mapping.guess_template_mapping(cols, import_mapping.inventory_template(db))
    assert before["node_name"] == "Hostname"
    assert before["rack_site"] == "Rack Site"  # a custom field is found by its own label

    r = client.put("/api/imports/templates/inventory", json={"aliases": {"node_name": ["NE Label"], "oem": "Vendor Name"}})
    assert r.status_code == 200, r.text
    inv = {f["key"]: f for f in r.json()["inventory"]}
    assert inv["node_name"]["aliases"] == ["NE Label"] and inv["oem"]["aliases"] == ["Vendor Name"]
    assert inv["rack_site"]["builtin"] is False

    after = import_mapping.guess_template_mapping(cols, import_mapping.inventory_template(db))
    assert after["node_name"] == "NE Label" and after["oem"] == "Vendor Name"
    clean, problems = import_mapping.check_template_mapping(cols, after, import_mapping.inventory_template(db))
    assert not problems and clean["rack_site"] == "Rack Site"

    bad = client.put("/api/imports/templates/inventory", json={"aliases": {"nope": ["x"]}})
    assert bad.status_code == 400


def test_scan_template_names_apply_to_the_guess(client, db):
    r = client.put("/api/imports/templates/scan", json={"aliases": {"plugin_id": ["Check Number"]}})
    assert r.status_code == 200, r.text
    scan = {f["key"]: f for f in r.json()["scan"]}
    assert scan["plugin_id"]["aliases"] == ["Check Number"]
    got = import_mapping.apply_scan_aliases(["IP Address", "Check Number"], {"IP Address": "host"},
                                            import_mapping.template_aliases(db, "scan"))
    assert got == {"Check Number": "plugin_id", "IP Address": "host"}


def test_custom_template_value_goes_to_custom_fields():
    h = HostAsset(custom_fields={})
    apply_template_fields(h, {"node_name": "mme01", "rack_site": "DC-2", "ip": "10.0.0.1"}, "Core")
    assert h.custom_fields["rack_site"] == "DC-2" and "ip" not in h.custom_fields
