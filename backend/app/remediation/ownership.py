"""Who fixes an asset: the responsible party a case's vendor tickets are split by.

Order, first answer wins:
  1. host_asset.support_org - the partner organization (OEM or MSP) the inventory names for the
     asset ("MSP" / support_org column);
  2. the ownership rules (app_setting "asset_ownership_rules"), in order: a rule names a field
     (oem, node_type or lob), a value and the organization, e.g.
     {"field": "oem", "value": "Ericsson", "organization": "Ericsson (OEM)"};
     oem matches when the asset's OEM contains the value, node_type and lob on equality
     (case-insensitive). An optional "lob" on a rule limits it to that LOB;
  3. nobody: the asset is the LOB's own (an internal ticket, assigned to the LOB owner).

The organization is the name partner portal accounts carry (user.organization), so a ticket
assigned to it shows in that partner's portal. Assets are identified by LOB + device identity
upstream; nothing here looks at an IP.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from app.settings_store import get_setting_json, set_setting

SETTINGS_KEY = "asset_ownership_rules"
RULE_FIELDS = ("oem", "node_type", "lob")
INTERNAL = "internal"


class OwnershipError(ValueError):
    """A rule set that cannot be stored; the message is safe to show."""


def get_rules(db: Session) -> list[dict]:
    stored = get_setting_json(db, SETTINGS_KEY)
    rules = stored.get("rules") if isinstance(stored, dict) else stored
    return _clean(rules or [], strict=False)


def set_rules(db: Session, rules: list[dict]) -> list[dict]:
    cleaned = _clean(rules, strict=True)
    set_setting(db, SETTINGS_KEY, {"rules": cleaned})
    return cleaned


def _clean(rules, strict: bool) -> list[dict]:
    out: list[dict] = []
    if not isinstance(rules, list):
        if strict:
            raise OwnershipError("rules must be a list")
        return out
    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            if strict:
                raise OwnershipError(f"Rule {i + 1} is not an object")
            continue
        field = str(rule.get("field") or "").strip().lower()
        value = str(rule.get("value") or "").strip()[:255]
        org = str(rule.get("organization") or "").strip()[:255]
        lob = str(rule.get("lob") or "").strip()[:128] or None
        if field not in RULE_FIELDS or not value or not org:
            if strict:
                raise OwnershipError(f"Rule {i + 1} needs a field ({', '.join(RULE_FIELDS)}), a value and an organization")
            continue
        if org.lower() == INTERNAL:
            if strict:
                raise OwnershipError(f"Rule {i + 1}: \"internal\" is not an organization name")
            continue
        out.append({"field": field, "value": value, "organization": org, "lob": lob})
    if len(out) > 500:
        raise OwnershipError("At most 500 ownership rules")
    return out


def party_for(host, rules: list[dict]) -> str:
    """The organization responsible for `host` (a HostAsset or any object with support_org,
    oem, node_type and lob), or INTERNAL."""
    explicit = (getattr(host, "support_org", None) or "").strip()
    if explicit and explicit.lower() != INTERNAL:
        return explicit
    oem = (getattr(host, "oem", None) or "").strip().lower()
    node_type = (getattr(host, "node_type", None) or "").strip().lower()
    lob = (getattr(host, "lob", None) or "").strip().lower()
    for rule in rules:
        if rule.get("lob") and rule["lob"].lower() != lob:
            continue
        value = rule["value"].lower()
        if rule["field"] == "oem" and oem and value in oem:
            return rule["organization"]
        if rule["field"] == "node_type" and node_type and value == node_type:
            return rule["organization"]
        if rule["field"] == "lob" and lob and value == lob:
            return rule["organization"]
    return INTERNAL
