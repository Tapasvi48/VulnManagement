"""Every inventory row becomes an asset: a row whose name or IP several assets share, and a
row that repeats an earlier row's identifiers, are kept as assets of their own and marked
for review instead of being dropped, and applying the same file again adds nothing."""

import json

from app.ingestion.inventory_matcher import REVIEW_COLUMN
from app.models.host_asset import HostAsset
from tests.test_scale_imports import INV_FIELDS, INV_HEADERS, env  # noqa: F401


def _csv(rows: list[str]) -> bytes:
    return (",".join(INV_HEADERS) + "\n" + "\n".join(rows) + "\n").encode()


ROWS = [
    # IP, Domain name, Node type, Node name, OEM, MSP, OS, Rack, Serial, Site
    "10.9.0.1,,KVM,kvm01,Dell,TechM,ESXi 8,R1,SN1,S1",
    "10.9.0.1,,VM,vm01,Dell,TechM,RHEL 9,R1,SN2,S1",
    "10.9.0.1,,VM,vm02,Dell,TechM,RHEL 9,R1,SN3,S1",
    "10.9.0.1,,,,Dell,TechM,,R1,SN4,S1",            # only the shared IP: could be any of the three
    "10.9.0.5,,MME,mme01,Ericsson,TechM,R22,R2,SN5,S2",
    "10.9.0.5,,MME,mme01,Ericsson,TechM,R22,R2,SN6,S2",  # same identifiers as the row above
]


def _apply(client, lob, rows):
    r = client.post(f"/api/lobs/{lob.id}/inventory/upload", files={"file": ("cmdb.csv", _csv(rows))},
                    data={"fields": json.dumps(INV_FIELDS)})
    assert r.status_code == 200, r.text
    inv = client.get(f"/api/inventory/{r.json()['id']}", params={"sample": "false"}).json()
    assert inv["status"] == "complete", inv["error_message"]
    return inv


def test_no_inventory_row_is_skipped_and_reapplying_adds_nothing(client, db, env):
    lob = env["lob"]
    inv = _apply(client, lob, ROWS)
    db.expire_all()
    hosts = db.query(HostAsset).filter(HostAsset.lob == lob.name).all()
    assert len(hosts) == len(ROWS)
    flagged = [h for h in hosts if (h.inventory_attributes or {}).get(REVIEW_COLUMN)]
    assert len(flagged) == 2
    assert {h.inventory_attributes["Serial number"] for h in flagged} == {"SN4", "SN6"}
    assert "kept as an asset of its own" in (inv["error_message"] or "")
    assert inv["progress"]["ambiguous_rows"] == 2 and inv["progress"]["missing_ids"] == 0

    # The same file again: the same six assets, each with its own row.
    _apply(client, lob, ROWS)
    db.expire_all()
    again = db.query(HostAsset).filter(HostAsset.lob == lob.name).all()
    assert {h.id for h in again} == {h.id for h in hosts}
    assert sorted(h.inventory_attributes["Serial number"] for h in again) == ["SN1", "SN2", "SN3", "SN4", "SN5", "SN6"]
    assert len([h for h in again if (h.inventory_attributes or {}).get(REVIEW_COLUMN)]) == 2
