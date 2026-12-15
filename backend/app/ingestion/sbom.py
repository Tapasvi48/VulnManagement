"""Read component inventories without executing vendor content or fetching references."""
from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from urllib.parse import unquote

from defusedxml import ElementTree

from app.ingestion.tabular import open_table

MAX_ROWS = 100_000
ALIASES = {
    "name": ("name", "componentname", "packagename", "libraryname", "softwarename", "modulename",
             "productname", "artifactid", "component", "package", "product", "library", "module"),
    "version": ("version", "versioninfo", "packageversion", "componentversion", "installedversion",
                "softwareversion", "release", "revision", "ver"),
    "supplier": ("suppliername", "supplier", "vendorname", "vendor", "manufacturername", "manufacturer",
                 "publisher", "organization", "originator", "author"),
    "license": ("licenseexpression", "licenseconcluded", "licensedeclared", "licenses", "license",
                "licenseid", "licence", "licensename"),
    "purl": ("purl", "packageurl", "packageuri"),
    "ecosystem": ("ecosystem", "packagemanager", "packagetype", "language"),
    "group": ("group", "groupid", "namespace", "scope"),
    "reference": ("bomref", "spdxid", "id", "ref"),
}
EMPTY = {"", "noassertion", "unknown", "n/a", "null", "none"}


def norm(key):
    return re.sub("[^a-z0-9]", "", key.lower())


def value(v):
    if isinstance(v, dict):
        return next((result for k in ("expression", "license", "id", "name", "value")
                     if (result := value(v.get(k)))), "")
    if isinstance(v, list):
        return " | ".join(dict.fromkeys(x for item in v if (x := value(item))))
    if v is None or isinstance(v, bool):
        return ""
    s = str(v).strip()
    return "" if s.lower() in EMPTY else s


def flatten(row, prefix="", depth=0):
    out = {}
    for k, v in row.items():
        key = prefix + str(k)
        if isinstance(v, dict) and depth < 5:
            out.update(flatten(v, key + ".", depth + 1))
        elif not isinstance(v, (dict, list)) or norm(k) in {"licenses", "license"}:
            out[key] = value(v)
    return out


def json_components(data, selected):
    if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        rows = []
        def collect(nodes):
            if not isinstance(nodes, list):
                raise ValueError("CycloneDX components must be an array.")
            for item in nodes:
                rows.append(item)
                if isinstance(item, dict) and item.get("components"):
                    collect(item["components"])
        collect(data.get("components", []))
        return "CycloneDX JSON", rows, [], ""
    if isinstance(data, dict) and "spdxVersion" in data and isinstance(data.get("packages"), list):
        rows = data["packages"]
        for item in rows:
            if not isinstance(item, dict):
                continue
            refs = item.get("externalRefs") or []
            if not isinstance(refs, list):
                raise ValueError("SPDX externalRefs must be a list.")
            for ref in refs:
                if isinstance(ref, dict) and str(ref.get("referenceType")).lower().endswith("purl"):
                    item["purl"] = ref.get("referenceLocator")
        return "SPDX JSON", rows, [], ""
    if isinstance(data, list):
        return "Vendor JSON", data, [], ""
    if not isinstance(data, dict):
        raise ValueError("Choose a JSON document containing a component list.")
    choices = {}
    def visit(obj, path="", depth=0):
        for key, child in obj.items():
            label = path + key
            if isinstance(child, list) and any(isinstance(x, dict) for x in child):
                choices[label] = child
            elif isinstance(child, dict) and depth < 6:
                visit(child, label + ".", depth + 1)
    visit(data)
    if not choices:
        if any(norm(key) in ALIASES["name"] for key in data):
            return "Vendor JSON", [data], [], ""
        raise ValueError("No component objects found. Use an array or a JSON object containing an array.")
    def rank(key):
        return (norm(key.split(".")[-1]) in {"components", "packages", "artifacts", "software",
                                            "libraries", "dependencies", "items", "modules"}, len(choices[key]))
    key = selected or max(choices, key=rank)
    if key not in choices:
        raise ValueError("Choose a component list from this file.")
    return ("Syft JSON" if key == "artifacts" and "descriptor" in data else "Vendor JSON",
            choices[key], list(choices), key)


def read_source(raw, filename, selected):
    suffix = Path(filename).suffix.lower()
    if suffix in {".xlsx", ".csv", ".tsv", ".xlsm"}:
        if suffix in {".xlsx", ".xlsm"}:
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                if sum(f.file_size for f in z.infolist()) > 256 * 1024 * 1024:
                    raise ValueError("Expanded workbook exceeds 256 MB. Export the component sheet as CSV.")
        fmt = "csv" if suffix in {".csv", ".tsv"} else "xlsx"
        table = open_table(content=raw, fmt=fmt, sheet=selected or None,
                           known=lambda c: any(norm(c) in aliases for aliases in ALIASES.values()))
        try:
            rows = []
            for _, row in table.records():
                if len(rows) >= MAX_ROWS:
                    raise ValueError("Split the file into lists of at most 100,000 rows.")
                rows.append(row)
            return fmt.upper(), rows, table.sheets, table.sheet or ""
        finally:
            table.close()
    if suffix == ".xml" or raw.lstrip().startswith(b"<"):
        root = ElementTree.fromstring(raw)
        for node in root.iter():
            node.tag = node.tag.split("}")[-1]
        if root.tag != "bom":
            raise ValueError("XML imports require a CycloneDX bom document.")
        rows = []
        for node in root.findall(".//components/component"):
            row = {k: node.findtext(k) for k in ("name", "version", "group", "purl")}
            row["supplier"] = node.findtext("supplier/name") or node.findtext("manufacturer/name")
            row["bom-ref"] = node.get("bom-ref")
            row["licenses"] = [e.text for e in node.findall("licenses//*") if e.tag in {"name", "id", "expression"}]
            rows.append(row)
        return "CycloneDX XML", rows, [], ""
    content = raw.decode("utf-8-sig")
    if suffix == ".spdx" and not content.lstrip().startswith("{"):
        rows = []
        current = None
        for line in content.splitlines():
            tag, _, field = line.partition(":")
            if tag == "PackageName":
                current = {"name": field}
                rows.append(current)
            elif current is not None and tag in {"PackageVersion", "PackageSupplier", "PackageLicenseDeclared",
                                 "PackageLicenseConcluded", "SPDXID"}:
                rows[-1][tag.removeprefix("Package")] = field
            elif current is not None and tag == "ExternalRef" and " purl " in field:
                rows[-1]["purl"] = field.split()[-1]
            elif tag == "FileName" and rows:
                # File-level SPDX identifiers and licenses belong to files, not packages.
                current = None
        return "SPDX tag-value", rows, [], ""
    if suffix in {".ndjson", ".jsonl"}:
        return "JSON Lines", [json.loads(x) for x in content.splitlines() if x.strip()], [], ""
    return json_components(json.loads(content), selected)


def parse(raw: bytes, filename: str, selected: str, mapping: dict):
    fmt, rows, choices, chosen = read_source(raw, filename, selected)
    if not rows or len(rows) > MAX_ROWS:
        raise ValueError("Expected between 1 and 100,000 component rows.")
    columns = {}
    for row in rows:
        if isinstance(row, dict):
            for key, example in flatten(row).items():
                if len(key) > 256 or len(columns) > 512:
                    raise ValueError("Too many fields or excessively long column names. Select a narrower export.")
                if not columns.get(key):
                    columns[key] = example[:100]
    if any("\0" in key for key in columns) or "\0" in chosen:
        raise ValueError("Invalid field name.")
    if not columns:
        raise ValueError("No readable component fields found.")
    keys = {norm(k): k for k in columns}
    guessed = {field: next((keys[k] for k in aliases if k in keys), "") for field, aliases in ALIASES.items()}
    if not isinstance(mapping, dict) or any(k not in ALIASES or not isinstance(v, str) or (v and v not in columns)
                                            for k, v in mapping.items()):
        raise ValueError("Check the selected columns against this file.")
    fields = {**guessed, **mapping}
    seen, components, skipped, duplicates = set(), [], [], 0
    for number, row in enumerate(rows, 1):
        flat = flatten(row) if isinstance(row, dict) else {}
        c = {k: flat.get(col, "") if col else "" for k, col in fields.items()}
        if not c["license"] and fields["license"] in {"licenseConcluded", "LicenseConcluded"}:
            c["license"] = value(flat.get("licenseDeclared") or flat.get("LicenseDeclared"))
        purl = c["purl"]
        if purl.startswith("pkg:") and "/" in purl:
            eco, _, rest = purl[4:].split("?", 1)[0].split("#", 1)[0].partition("/")
            pkg, sep, ver = rest.rpartition("@")
            group, _, name = (pkg if sep and pkg else rest).rpartition("/")
            c["ecosystem"] = c["ecosystem"] or eco
            c["group"] = c["group"] or unquote(group)
            c["name"] = c["name"] or unquote(name)
            c["version"] = c["version"] or (unquote(ver) if sep and pkg else "")
        if fmt == "Syft JSON" and not c["ecosystem"]:
            c["ecosystem"] = flat.get("type", "")
        if not c["name"]:
            skipped.append(number)
            continue
        if any(len(s) > 4096 or "\0" in s for s in c.values()):
            raise ValueError(f"Component {number} has an invalid or oversized field. Check your mapping.")
        identity = tuple(c.values())
        if identity in seen:
            duplicates += 1
            continue
        seen.add(identity)
        components.append(c)
    report = dict(format=fmt, choices=choices, selected=chosen, columns=columns, mapping=fields,
                  rows=len(rows), count=len(components), duplicates=duplicates, skipped=len(skipped),
                  skipped_rows=skipped[:10], missing_version=sum(not c["version"] for c in components),
                  missing_license=sum(not c["license"] for c in components))
    return report, components
