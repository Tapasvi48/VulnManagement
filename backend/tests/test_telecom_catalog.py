"""The telecom node catalog: free-text matching, the criticality formula, the admin profile
(factor weights, re-ratings, custom node types), and its place in the node_criticality
precedence (asset label > rule > catalog > default)."""

import pytest

from app.models.finding import NormalizedFinding, RawFinding
from app.models.host_asset import HostAsset
from app.models.scan_import import ScanImport
from app.models.vulnerability_group import VulnerabilityGroup, VulnerabilityGroupInstance
from app.prioritization.pipeline import resolve_node_criticality_detail
from app.prioritization.telecom_catalog import (
    BUILTIN_CATALOG,
    FACTOR_KEYS,
    TelecomCatalog,
    criticality_from_factors,
    normalize_profile,
)
from app.settings_store import set_telecom_profile


@pytest.mark.parametrize(
    "node_type, expected",
    [
        ("HSS", "hss"),
        ("vHSS-FE", "hss"),
        ("Ericsson MME", "mme"),
        ("vMME", "mme"),
        ("P-CSCF", "cscf"),
        ("PCSCF", "cscf"),
        ("eNodeB", "base_station"),
        ("Core Router", "core_router"),
        ("Router", "router"),
        ("Signalling Firewall", "sig_fw"),
        ("Firewall", "firewall"),
        ("PGW-U", "packet_gw"),
        ("Lawful Intercept", "li"),
        ("NetAct", "ems"),
        ("iLO", "bmc"),
    ],
)
def test_node_type_matching(node_type, expected):
    entry = TelecomCatalog().match(node_type)
    assert entry is not None and entry.id == expected


@pytest.mark.parametrize("node_type", ["", None, "Quantum Flux Capacitor", "---"])
def test_unknown_node_type_does_not_match(node_type):
    assert TelecomCatalog().match(node_type) is None


def test_longest_alias_wins_over_generic_one():
    # "router" alone is the generic entry; a more specific phrase must not fall back to it.
    catalog = TelecomCatalog()
    assert catalog.match("Core Router - P").id == "core_router"
    assert catalog.match("Cell Site Router").id == "agg_router"


def test_builtin_catalog_is_well_formed():
    ids = [e.id for e in BUILTIN_CATALOG]
    assert len(ids) == len(set(ids))
    for entry in BUILTIN_CATALOG:
        assert len(entry.ratings) == len(FACTOR_KEYS)
        assert all(1 <= r <= 5 for r in entry.ratings)
        assert entry.aliases and entry.rationale


def test_formula_bounds_and_ordering():
    weights = normalize_profile(None)["factor_weights"]
    lowest = criticality_from_factors(dict.fromkeys(FACTOR_KEYS, 1), weights)
    highest = criticality_from_factors(dict.fromkeys(FACTOR_KEYS, 5), weights)
    assert (lowest, highest) == (1, 10)
    catalog = TelecomCatalog()
    rating = {e.id: e.criticality for e in catalog.entries}
    assert rating["hss"] > rating["router"] > rating["peripheral"]
    assert rating["li"] >= 8  # a specialist node: extreme on two factors, ordinary elsewhere


def test_peak_share_zero_is_a_plain_weighted_average():
    weights = normalize_profile(None)["factor_weights"]
    factors = {"service_impact": 5, "data_sensitivity": 1, "exposure": 1,
               "control_reach": 1, "regulatory": 1}
    # 30% of the weight at the top of the scale -> 1 + 9 * 0.30 = 3.7 -> 4.
    assert criticality_from_factors(factors, weights, peak_share=0.0) == 4
    assert criticality_from_factors(factors, weights, peak_share=1.0) == 10


def test_factor_weights_change_the_rating():
    base = TelecomCatalog().match("lawful intercept").criticality
    service_only = TelecomCatalog(
        {"factor_weights": {"service_impact": 100, "data_sensitivity": 0, "exposure": 0,
                            "control_reach": 0, "regulatory": 0}, "peak_share": 0}
    ).match("lawful intercept").criticality
    assert service_only < base


def test_override_rerates_a_builtin_entry_and_is_flagged():
    catalog = TelecomCatalog({"factor_overrides": {"base_station": {"service_impact": 5}}})
    entry = catalog.match("gNodeB")
    assert entry.overridden and entry.factors["service_impact"] == 5
    assert entry.criticality > TelecomCatalog().match("gNodeB").criticality


def test_override_equal_to_builtin_is_dropped():
    profile = normalize_profile({"factor_overrides": {"hss": {"service_impact": 5}, "nope": {}}})
    assert profile["factor_overrides"] == {}


def test_custom_entry_matches_and_beats_builtin_on_the_same_alias():
    catalog = TelecomCatalog(
        {
            "custom_entries": [
                {"name": "Mobile money core", "aliases": ["mmoney", "Mobile-Money"],
                 "factors": {k: 5 for k in FACTOR_KEYS}, "rationale": "Holds customer funds."},
                {"name": "Our HSS", "aliases": ["hss"], "factors": {k: 1 for k in FACTOR_KEYS}},
            ]
        }
    )
    assert catalog.match("mobile money platform").criticality == 10
    assert catalog.match("HSS").name == "Our HSS"
    assert not catalog.match("HSS").builtin


def test_custom_entry_without_a_name_is_dropped():
    assert normalize_profile({"custom_entries": [{"aliases": ["x"]}, "junk"]})["custom_entries"] == []


@pytest.fixture()
def group_on(db):
    def make(node_type: str, criticality: str | None = None):
        host = HostAsset(host_key=f"h-{node_type}", node_type=node_type, criticality=criticality)
        scan = ScanImport(filename="t.nessus", file_format="nessus_xml", storage_path="/tmp/t")
        db.add_all([host, scan])
        db.flush()
        raw = RawFinding(scan_import_id=scan.id, plugin_id="1", plugin_name="p", severity=3)
        db.add(raw)
        db.flush()
        normalized = NormalizedFinding(
            raw_finding_id=raw.id, vulnerability_name="v", normalized_severity="high"
        )
        db.add(normalized)
        db.flush()
        group = VulnerabilityGroup(
            dedup_key=f"dk-{node_type}", group_key=f"dk-{node_type}::L", node_type=node_type,
            vulnerability_name="v", lob="L", max_severity="high",
        )
        db.add(group)
        db.flush()
        db.add(VulnerabilityGroupInstance(
            vulnerability_group_id=group.id, normalized_finding_id=normalized.id,
            host_asset_id=host.id,
        ))
        db.flush()
        return group
    return make


def test_catalog_supplies_criticality_when_no_rule_is_set(db, group_on):
    result = resolve_node_criticality_detail(db, [group_on("vHSS").id], {})
    assert result.source == "telecom_catalog"
    assert result.value == 9
    assert result.catalog_entry["id"] == "hss"
    assert "customer impact 5/5" in result.reason


def test_explicit_rule_beats_catalog(db, group_on):
    result = resolve_node_criticality_detail(db, [group_on("HSS").id], {"node_type": {"HSS": 3}})
    assert (result.source, result.value) == ("rule", 3)


def test_asset_label_beats_rule_and_catalog(db, group_on):
    group = group_on("HSS", criticality="low")
    result = resolve_node_criticality_detail(db, [group.id], {"node_type": {"HSS": 9}})
    assert (result.source, result.value) == ("asset_label", 4)


def test_unknown_node_type_scores_the_default(db, group_on):
    result = resolve_node_criticality_detail(db, [group_on("Mystery Box").id], {})
    assert (result.source, result.value) == ("default", 5)


def test_disabled_catalog_falls_through_to_default(db, group_on):
    set_telecom_profile(db, {"enabled": False})
    result = resolve_node_criticality_detail(db, [group_on("HSS").id], {})
    assert (result.source, result.value) == ("default", 5)


def test_profile_api_round_trip(client, db, group_on):
    group_on("HSS")
    group_on("Mystery Box")
    body = client.get("/api/settings/telecom-criticality").json()
    hss = next(e for e in body["entries"] if e["id"] == "hss")
    assert [m["value"] for m in hss["matched_values"]] == ["HSS"]
    assert [m["value"] for m in body["unmatched_values"]] == ["Mystery Box"]

    saved = client.put(
        "/api/settings/telecom-criticality",
        json={"custom_entries": [{"name": "Mystery", "aliases": ["mystery box"],
                                  "factors": {"service_impact": 5}}]},
    ).json()
    assert saved["unmatched_values"] == []
    custom = next(e for e in saved["entries"] if not e["builtin"])
    assert custom["matched_values"][0]["value"] == "Mystery Box"

    resolved = client.get(
        "/api/settings/telecom-criticality/resolve", params={"node_type": "vMME pool 2"}
    ).json()
    assert resolved["matched"] and resolved["entry_id"] == "mme"


def test_manual_mapping_wins_and_is_keyed_loosely():
    catalog = TelecomCatalog({"mappings": {"USN-9810": "mme", "Router": "core_router",
                                           "ghost": "no_such_entry"}})
    assert catalog.match("usn 9810").id == "mme"
    assert catalog.manual_match("USN9810").id == "mme"  # letters and digits split: the same key
    assert catalog.match("Router").id == "core_router"  # manual beats the automatic "router"
    assert "ghost" not in catalog.profile["mappings"]


@pytest.mark.parametrize(
    "value, expected",
    [("HHS", "hss"), ("eNodB", "base_station"), ("USN9810", "mme"), ("Firewal", "firewall")],
)
def test_suggestions_for_near_misses(value, expected):
    catalog = TelecomCatalog()
    # A close, unambiguous spelling now matches by itself; a short one ("HHS") is only suggested.
    found = catalog.match(value)
    assert found is None or found.id == expected
    if found is None:
        assert expected in [e.id for e in catalog.suggest(value)]


def test_no_suggestions_for_something_unrelated():
    assert TelecomCatalog().suggest("Quantum Flux Capacitor") == []


def test_inventory_rows_mapping_and_override_via_api(client, db, group_on):
    group_on("HSS")
    group_on("HHS")
    rows = {r["value"]: r for r in client.get("/api/settings/telecom-criticality").json()["inventory"]}
    assert rows["HSS"]["match"] == "auto" and rows["HSS"]["effective_criticality"] == 9
    assert rows["HHS"]["match"] == "none" and rows["HHS"]["effective_criticality"] == 5
    assert rows["HHS"]["suggestions"][0]["id"] == "hss"

    saved = client.put(
        "/api/settings/telecom-criticality",
        json={"mappings": {"HHS": "hss"}, "node_type_rules": {"HSS": 10}},
    ).json()
    rows = {r["value"]: r for r in saved["inventory"]}
    assert rows["HHS"]["match"] == "manual" and rows["HHS"]["effective_criticality"] == 9
    assert rows["HSS"]["rule_weight"] == 10 and rows["HSS"]["effective_criticality"] == 10

    cleared = client.put(
        "/api/settings/telecom-criticality",
        json={"mappings": {"HHS": None}, "node_type_rules": {"HSS": None}},
    ).json()
    rows = {r["value"]: r for r in cleared["inventory"]}
    assert rows["HHS"]["match"] == "none" and rows["HSS"]["rule_weight"] is None


def test_workbook_round_trip(client, db, group_on):
    import io

    from openpyxl import load_workbook

    group_on("HSS")
    group_on("HHS")
    group_on("Mystery Box")
    wb = load_workbook(io.BytesIO(client.get("/api/settings/telecom-criticality/export").content))
    ws = wb["Inventory node types"]
    rows = {r[0].value: r for r in ws.iter_rows(min_row=2) if r[0].value}
    assert set(rows) == {"HSS", "HHS", "Mystery Box"}
    assert rows["HSS"][2].value.startswith("HSS") and rows["HSS"][4].value.startswith("5 - Over 10 million")
    assert "Rating guide" in wb.sheetnames and wb["Lists"].sheet_state == "hidden"
    assert ws.data_validations.dataValidation  # dropdown + number checks are in the file

    rows["HHS"][2].value = "HSS (Home Subscriber Server)"  # map the typo
    rows["Mystery Box"][3].value = 7  # override
    rows["HSS"][4].value = "2 - 10k to 100k subscribers"  # re-rate just this value's customer impact
    buf = io.BytesIO()
    wb.save(buf)
    result = client.post("/api/settings/telecom-criticality/import",
                         files={"file": ("n.xlsx", buf.getvalue(), "application/octet-stream")}).json()
    assert result["errors"] == [] and result["overrides"] == 1 and result["rated"] == 1

    inv = {r["value"]: r for r in client.get("/api/settings/telecom-criticality").json()["inventory"]}
    assert inv["HHS"]["entry_id"] == "hss" and inv["HHS"]["match"] == "manual"
    assert inv["Mystery Box"]["effective_criticality"] == 7
    assert inv["HSS"]["rated"] and inv["HSS"]["factors"]["service_impact"] == 2
    assert inv["HSS"]["effective_criticality"] < 9

    # Uploading the same file again changes nothing.
    again = client.post("/api/settings/telecom-criticality/import",
                        files={"file": ("n.xlsx", buf.getvalue(), "application/octet-stream")}).json()
    assert again["errors"] == [] and again["unchanged"] == 3

    bad = client.post("/api/settings/telecom-criticality/import",
                      files={"file": ("x.csv", b"a,b\n", "text/csv")})
    assert bad.status_code == 400


def test_numbered_and_glued_node_types_match_by_name():
    from app.prioritization.telecom_catalog import TelecomCatalog
    c = TelecomCatalog(None)
    expect = {"HLR01": "hlr", "DRA01": "dra", "UDM01": "udm", "MMEPOOL1": "mme",
              "Huawei USN9810": "mme", "eNodB": "base_station", "RHEL": "server", "vEPC": "mme"}
    for name, want in expect.items():
        got = c.match(name)
        assert got is not None, name
        assert got.id == want or (want == "base_station" and "Base station" in got.name), (name, got.id)
    # A glued suffix is only split off a real node type, and nonsense stays unmatched.
    assert c.match("Prod-App-01") is None and c.match("Unknown") is None
