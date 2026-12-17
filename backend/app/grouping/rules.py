"""Dedup rules: what makes two findings of one line of business (LOB) the same vulnerability.

A rule is an AND of terms; each term is an ordered OR-fallback list of fields:

    {"terms": [["domain_name"], ["node_type", "node_type_2"], ["oem_vendor", "oem_application"]]}

reads "same vulnerability name AND same domain AND same (node type, or node type 2 where the
node type is blank) AND same (OEM vendor, or OEM application where the vendor is blank)". The
vulnerability name is always part of the identity and is never listed.

dedup_key = normalised vulnerability name, then one segment per term: the first field of the
term with a non-blank value, normalised (trimmed, lower case). A term none of whose fields
has a value contributes the shared "-" segment, so a host missing node type and OEM still
deduplicates on domain + vulnerability (never one group per host). A node type of
"Unclassified" counts as blank, as it always did.

Terms are taken in a canonical (sorted) order whatever order they were saved in, so the key
does not depend on how the rule was written. A rule of single-field terms gives exactly the
keys the old global ``dedup_fields`` setting gave (it sorted its fields too): converting that
setting into the default rule changes no existing dedup_key.

Each LOB has its own rule; a LOB without one uses the default rule. group_key stays
dedup_key + "::" + lob. Prioritization stays keyed by dedup_key (shared across LOBs): LOBs on
the same rule share keys exactly as before; LOBs on rules with a different number of terms can
never produce the same key.

Field values (see :func:`host_value`):

* ``node_type``                     the asset's node type column
* ``oem_vendor``, ``software_product``  from the finding (what the scanner reported)
* ``domain_name``                   the Domain name field of the inventory template (as
                                    uploaded). A scanner's FQDN is not used: a host whose
                                    inventory gave no domain has a blank domain, and the rule
                                    falls back as for any other blank field.
* ``oem``, ``msp``, ``os_version``  the inventory template fields (custom_fields, as
                                    apply_template_fields writes them, next to the asset's
                                    oem / support_org / software_version columns; edits and
                                    renames write both). Read from custom_fields only, as the
                                    old setting did, so no existing key changes.
* ``node_name``                     the inventory's node name (custom_fields)
* any custom template field key     custom_fields[key]
* ``attr:<header>``                 an extra inventory column kept on the asset
                                    (inventory_attributes[header])
"""

from __future__ import annotations

import json

ATTR_PREFIX = "attr:"
FINDING_FIELDS = frozenset({"oem_vendor", "software_product"})
BUILTIN_FIELDS = ("node_type", "oem_vendor", "software_product", "domain_name")
TEMPLATE_FIELDS = ("oem", "msp", "os_version", "node_name")
# Template fields that are also asset columns (written together by the inventory match, an
# asset edit and a rename).
COLUMN_OF = {"oem": "oem", "msp": "support_org", "os_version": "software_version"}

FIELD_LABELS = {
    "node_type": "Node type",
    "oem_vendor": "OEM vendor (scan)",
    "software_product": "Software product (scan)",
    "domain_name": "Domain name",
    "oem": "OEM",
    "msp": "MSP",
    "os_version": "OS / software version",
    "node_name": "Node name",
}
FIELD_SOURCES = {
    "node_type": "inventory", "oem_vendor": "scan", "software_product": "scan", "domain_name": "inventory",
    "oem": "inventory", "msp": "inventory", "os_version": "inventory", "node_name": "inventory",
}


class RuleError(ValueError):
    """An invalid rule (unknown field, empty term); the message is for the user."""


def normalize_rule(rule) -> dict:
    """{"terms": [[field, ...], ...]} with blank / repeated fields dropped (order kept).
    Accepts a bare list of terms. Raises RuleError on an empty term."""
    terms = rule.get("terms") if isinstance(rule, dict) else rule
    if terms is None:
        terms = []
    if not isinstance(terms, list):
        raise RuleError("A dedup rule is {\"terms\": [[field, ...], ...]}.")
    out: list[list[str]] = []
    seen_terms: set[tuple] = set()
    for term in terms:
        if isinstance(term, str):
            term = [term]
        if not isinstance(term, list):
            raise RuleError("Each term of a dedup rule is a list of fields.")
        fields: list[str] = []
        for field in term:
            field = str(field or "").strip()
            if field and field not in fields:
                fields.append(field)
        if not fields:
            raise RuleError("A dedup rule term cannot be empty: pick at least one field for it, or remove it.")
        if tuple(fields) in seen_terms:
            continue
        seen_terms.add(tuple(fields))
        out.append(fields)
    return {"terms": out}


def rule_from_fields(fields) -> dict:
    """The old global setting (a list of fields) as a rule: one single-field term per field."""
    return {"terms": [[f] for f in sorted(dict.fromkeys(str(f) for f in (fields or []) if f))]}


def canonical_terms(rule: dict) -> tuple[tuple[str, ...], ...]:
    return tuple(sorted(tuple(t) for t in (rule or {}).get("terms") or []))


# Bumped when what a field means changes, so every LOB built under the old meaning reads as
# stale (needs a rebuild). 2: dedup fields are the inventory template's fields only (the
# domain no longer falls back to the scanned FQDN).
FIELD_SEMANTICS = 2


def signature(rule: dict) -> str:
    """A stable text form of a rule (what a LOB was last regrouped with)."""
    return f"v{FIELD_SEMANTICS}:" + json.dumps([list(t) for t in canonical_terms(rule)])


def rule_fields(rule: dict) -> list[str]:
    out: list[str] = []
    for term in (rule or {}).get("terms") or []:
        for field in term:
            if field not in out:
                out.append(field)
    return out


def fields_of_rule_flat(rule: dict) -> list[str]:
    """The rule as the old dedup_fields list (every field once)."""
    return rule_fields(rule)


def validate_rule(rule: dict, valid: set[str]) -> None:
    unknown = [f for f in rule_fields(rule) if f not in valid and not is_attr(f)]
    if unknown:
        raise RuleError(f"Unknown dedup field(s): {sorted(set(unknown))}")
    for f in rule_fields(rule):
        if is_attr(f) and not f[len(ATTR_PREFIX):].strip():
            raise RuleError("An inventory attribute field needs its column name (attr:<column>).")


def is_attr(field: str) -> bool:
    return field.startswith(ATTR_PREFIX)


def _norm(value) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def blank(field: str, normalized: str) -> bool:
    return not normalized or (field == "node_type" and normalized == "unclassified")


def host_value(field: str, *, node_type=None, custom: dict | None = None, host_fqdn=None,
               columns: dict | None = None, attributes: dict | None = None):
    """The raw value of a host-side field for one asset (None when it has none)."""
    if field == "node_type":
        return node_type
    if is_attr(field):
        return (attributes or {}).get(field[len(ATTR_PREFIX):])
    return (custom or {}).get(field)


class KeyBuilder:
    """Computes dedup keys for one rule, fast: the host-side values are normalised once per
    asset (:meth:`host_signature`), the finding-side ones (oem_vendor / software_product) per
    finding."""

    def __init__(self, rule: dict):
        self.rule = normalize_rule(rule)
        self.terms = canonical_terms(self.rule)
        self.host_fields = [f for f in rule_fields({"terms": self.terms}) if f not in FINDING_FIELDS]
        self._host_index = {f: i for i, f in enumerate(self.host_fields)}
        self.uses_finding = any(f in FINDING_FIELDS for t in self.terms for f in t)
        self.uses_attributes = any(is_attr(f) for f in self.host_fields)
        self.by_domain = "domain_name" in self.host_fields
        self.signature = signature(self.rule)

    def host_signature(self, *, node_type=None, custom=None, host_fqdn=None, columns=None, attributes=None) -> tuple:
        out = []
        for field in self.host_fields:
            normalized = _norm(host_value(field, node_type=node_type, custom=custom, host_fqdn=host_fqdn,
                                          columns=columns, attributes=attributes))
            out.append("" if blank(field, normalized) else normalized)
        return tuple(out)

    def key(self, vulnerability_name, host_sig: tuple, oem_vendor=None, software_product=None) -> str:
        segments = [_norm(vulnerability_name) or "unknown"]
        finding = None
        for term in self.terms:
            seg = ""
            for field in term:
                if field in FINDING_FIELDS:
                    if finding is None:
                        finding = {"oem_vendor": _norm(oem_vendor), "software_product": _norm(software_product)}
                    seg = finding[field]
                else:
                    seg = host_sig[self._host_index[field]]
                if seg:
                    break
            segments.append(seg or "-")
        return "|".join(segments)
