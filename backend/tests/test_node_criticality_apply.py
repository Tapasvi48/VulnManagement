"""Node criticality set on the Node types page takes effect: a rule matches node types
whatever their spelling, OEM / support organization / LOB rules match the asset columns the
inventory writes, and a save rescores the vulnerabilities on the matched assets at once (it
used to wait for a manual Re-prioritize, so a new level looked as if it did nothing)."""

import app.prioritization.pipeline as prio
from app.grouping.pipeline import regroup_lob
from app.models.host_asset import HostAsset
from app.models.vulnerability_group import VulnerabilityGroup
from app.prioritization.pipeline import (
    best_rule_for_host,
    changed_rule_values,
    host_node_criticality,
    normalized_rules,
)
from app.prioritization.telecom_catalog import TelecomCatalog
from app.settings_store import get_criticality_rules, get_telecom_profile
from tests.test_incremental_rescore import PLUGINS, _row, _scan, env  # noqa: F401


def test_rules_match_case_insensitively_and_on_asset_columns():
    rules = normalized_rules({"node_type": {"mme": 9}, "oem": {"Huawei ": 8}, "lob": {"Packet Core": 7}})
    assert best_rule_for_host("MME", {}, {}, rules) == (9, "node_type", "MME")
    assert best_rule_for_host("SGW", {}, {"oem": "HUAWEI"}, rules) == (8, "oem", "HUAWEI")
    assert best_rule_for_host("SGW", {"oem": "huawei"}, {}, rules)[0] == 8  # inventory field fallback
    assert best_rule_for_host("SGW", {}, {"lob": "packet  core"}, rules)[0] == 7
    assert best_rule_for_host("SGW", {}, {"oem": "Nokia"}, rules) is None
    assert changed_rule_values({"node_type": {"MME": 9}}, {"node_type": {"mme": 9, "HSS": 8}}) == {"node_type": {"hss"}}

    host = HostAsset(host_key="h", node_type="Mme", oem="huawei", lob="Other", custom_fields={})
    crit = host_node_criticality(host, {"oem": {"Huawei": 8}, "node_type": {"MME": 6}}, TelecomCatalog({}))
    assert (crit.value, crit.source) == (8, "rule")


def _node_crit(db, name_prefix: str) -> dict:
    db.expire_all()
    return {g.node_type: g.score_breakdown["node_criticality"] for g in db.query(VulnerabilityGroup)
            if g.vulnerability_name.startswith(name_prefix)}


def test_saving_a_level_rescores_the_matched_assets_at_once(client, db, env):  # noqa: F811
    lob = env
    _scan(client, lob, "scan.csv", [_row(i, p) for i in range(4) for p in PLUGINS[:2]])
    db.expire_all()
    hosts = sorted(db.query(HostAsset), key=lambda h: h.netbios_name)
    for h in hosts[:2]:
        h.node_type, h.oem = "MME", "Ericsson"
    for h in hosts[2:]:
        h.node_type, h.oem = "HSS", "Huawei"
    db.commit()
    prio.prioritize_dedup_keys(db, regroup_lob(db, lob.id), max_workers=1)

    # A node type override, typed in another case than the inventory's.
    r = client.put("/api/settings/telecom-criticality", json={"node_type_rules": {"mme": 9}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rescore"] == {"hosts": 2, "vulnerabilities": 2, "background": False}
    mme = next(row for row in body["inventory"] if row["value"] == "MME")
    assert mme["rule_weight"] == 9 and mme["effective_criticality"] == 9
    crit = _node_crit(db, "SSL Certificate")
    assert crit["MME"]["value"] == 9 and crit["MME"]["source"] == "rule"

    # An OEM rule: listed with its asset count, applied to the HSS boxes, rescored.
    r = client.put("/api/settings/telecom-criticality", json={"field_rules": {"oem": {"HUAWEI": 10}}})
    assert r.status_code == 200, r.text
    body = r.json()
    oem = next(f for f in body["rule_fields"] if f["field_key"] == "oem")
    assert {v["value"]: (v["host_count"], v["weight"]) for v in oem["values"]} == {"Huawei": (2, 10), "Ericsson": (2, None)}
    assert body["rescore"]["hosts"] == 2 and body["rescore"]["vulnerabilities"] == 2
    assert get_criticality_rules(db)["oem"] == {"HUAWEI": 10}
    crit = _node_crit(db, "SSL Certificate")
    assert crit["HSS"]["value"] == 10 and crit["HSS"]["reason"] == "rule oem = Huawei"

    # Saving the same thing again changes nothing and rescores nothing.
    r = client.put("/api/settings/telecom-criticality", json={"field_rules": {"oem": {"huawei": 10}}})
    assert r.json()["rescore"] is None
    # Removing a rule takes the level back to the catalog / default, rescored too.
    r = client.put("/api/settings/telecom-criticality", json={"field_rules": {"oem": {"Huawei": None}}})
    assert r.json()["rescore"]["hosts"] == 2
    assert _node_crit(db, "SSL Certificate")["HSS"]["source"] != "rule"
    assert client.put("/api/settings/telecom-criticality",
                      json={"field_rules": {"colour": {"x": 3}}}).status_code == 400

    # Switching the telecom catalog off changes every catalog-rated node type: rescored.
    assert get_telecom_profile(db)["enabled"] is True
    r = client.put("/api/settings/telecom-criticality", json={"enabled": False})
    assert r.json()["rescore"]["hosts"] == 4  # both catalog-rated node types
    assert _node_crit(db, "SSL Certificate")["HSS"]["source"] == "default"


def test_node_criticality_rules_endpoint_rescores_too(client, db, env):  # noqa: F811
    lob = env
    _scan(client, lob, "scan.csv", [_row(i, PLUGINS[1]) for i in range(2)])
    db.expire_all()
    for h in db.query(HostAsset):
        h.node_type = "router"
    db.commit()
    prio.prioritize_dedup_keys(db, regroup_lob(db, lob.id), max_workers=1)
    r = client.put("/api/settings/node-criticality", json={"rules": {"node_type": {"Router": 8}}})
    assert r.status_code == 200, r.text
    assert r.json()["rescore"]["hosts"] == 2
    assert _node_crit(db, "SSL Certificate")["router"]["value"] == 8


def test_rating_a_node_type_on_its_factors_sets_its_level(client, db, env):  # noqa: F811
    """Click a node type, rate customer impact, PII data and exposure: the catalog level
    comes from those ratings (the rest keep the catalog's), an old fixed level for it is
    cleared, its assets are rescored, and clearing the ratings goes back to the catalog."""
    lob = env
    _scan(client, lob, "scan.csv", [_row(i, p) for i in range(4) for p in PLUGINS[:2]])
    db.expire_all()
    hosts = sorted(db.query(HostAsset), key=lambda h: h.netbios_name)
    for h in hosts[:2]:
        h.node_type = "Billing Mediation"
    for h in hosts[2:]:
        h.node_type = "Lab Server XYZ"
    db.commit()
    prio.prioritize_dedup_keys(db, regroup_lob(db, lob.id), max_workers=1)
    client.put("/api/settings/telecom-criticality", json={"node_type_rules": {"Lab Server XYZ": 4}})

    low = {"service_impact": 1, "data_sensitivity": 1, "exposure": 1, "control_reach": 1, "regulatory": 1}
    r = client.put("/api/settings/telecom-criticality", json={"node_type_factors": {"Lab Server XYZ": low}})
    assert r.status_code == 200, r.text
    lab = next(row for row in r.json()["inventory"] if row["value"] == "Lab Server XYZ")
    assert lab["rated"] and lab["factors"] == low and lab["rule_weight"] is None
    assert lab["effective_criticality"] == 1 and r.json()["rescore"]["hosts"] == 2
    assert _node_crit(db, "SSL Certificate")["Lab Server XYZ"]["value"] == 1

    # Only three factors given: customer impact and PII data high, the rest from the catalog.
    r = client.put("/api/settings/telecom-criticality", json={"node_type_factors": {
        "Lab Server XYZ": {"service_impact": 5, "data_sensitivity": 5, "exposure": 4}}})
    lab = next(row for row in r.json()["inventory"] if row["value"] == "Lab Server XYZ")
    base = TelecomCatalog({}).match("Lab Server XYZ")
    rest = {k: (base.factors[k] if base else 3) for k in ("control_reach", "regulatory")}
    assert lab["factors"] == {"service_impact": 5, "data_sensitivity": 5, "exposure": 4, **rest}
    assert lab["effective_criticality"] >= 8
    assert _node_crit(db, "SSL Certificate")["Lab Server XYZ"]["value"] == lab["effective_criticality"]

    # Back to the catalog: the ratings and their mapping go, the level goes back to default.
    r = client.put("/api/settings/telecom-criticality", json={"node_type_factors": {"Lab Server XYZ": None}})
    lab = next(row for row in r.json()["inventory"] if row["value"] == "Lab Server XYZ")
    assert not lab["rated"] and lab["match"] in ("none", "auto")
    assert not any(c["id"].startswith("custom_nt_") for c in get_telecom_profile(db)["custom_entries"])
    assert client.put("/api/settings/telecom-criticality",
                      json={"node_type_factors": {"Lab Server XYZ": {"colour": 3}}}).status_code == 400
