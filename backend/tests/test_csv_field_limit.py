"""Tenable "Plugin Output" cells larger than csv's default 131072-character field limit.

A 500 KB cell used to fail the whole file with "field larger than field limit (131072)". Every
csv reader path must read it, and the stored text is capped (64 KB) with a truncated flag.
"""
import csv
import io

from app.csv_limits import PLUGIN_OUTPUT_MAX_CHARS, cap_text, raise_field_limit
from app.ingestion.nessus_csv_parser import parse_nessus_csv_file
from app.ingestion.tabular import open_table
from app.models.finding import RawFinding
from tests.test_scale_imports import _stage, _tenable_csv, _tenable_row, env  # noqa: F401

BIG = "x" * (500 * 1024)


def test_field_limit_is_raised_for_every_reader():
    assert raise_field_limit() > 131072
    assert csv.field_size_limit() > 500 * 1024
    rows = list(csv.reader(io.StringIO(f'a,b\n1,"{BIG}"\n')))
    assert len(rows[1][1]) == len(BIG)


def test_cap_text():
    assert cap_text("abc") == ("abc", None)
    text, full = cap_text(BIG)
    assert len(text) == PLUGIN_OUTPUT_MAX_CHARS and full == len(BIG)


def test_parsers_and_preview_read_a_500kb_plugin_output(tmp_path):
    path = tmp_path / "tenable.csv"
    path.write_bytes(_tenable_csv([_tenable_row(**{"Plugin Output": BIG}), _tenable_row(**{"IP Address": "10.30.0.2"})]))
    findings = list(parse_nessus_csv_file(str(path)))
    assert len(findings) == 2 and len(findings[0].plugin_output) == len(BIG)
    table = open_table(str(path), fmt="csv")  # the preview / inventory path
    try:
        rows = list(table.records())
    finally:
        table.close()
    assert len(rows) == 2 and len(rows[0][1]["Plugin Output"]) == len(BIG)


def test_import_keeps_64kb_with_a_truncated_flag(client, db, env):  # noqa: F811
    lob = env["lob"]
    content = _tenable_csv([_tenable_row(**{"Plugin Output": BIG}), _tenable_row(**{"IP Address": "10.30.0.2",
                                                                                     "Host ID": ""})])
    staged = _stage(client, "big.csv", content, "scan")
    r = client.post("/api/scans/upload", data={"upload_id": staged["upload_id"], "lob_id": str(lob.id)})
    assert r.status_code == 200, r.text
    job = client.get(f"/api/scans/{r.json()['id']}").json()
    assert job["status"] == "complete", job
    raws = db.query(RawFinding).all()
    assert len(raws) == 2
    big = next(f for f in raws if (f.raw_row or {}).get("plugin_output_truncated"))
    assert len(big.plugin_output) == PLUGIN_OUTPUT_MAX_CHARS
    assert big.raw_row["plugin_output_length"] == len(BIG)
