"""Runtime, DB-backed settings with app/config.py defaults as the fallback.

Values are stored in the app_setting table (key -> JSONB) so the AI Settings UI can change
the Ollama provider/model/base URL without a redeploy. Anything not set in the DB falls back
to the env-driven Settings in app/config.py.
"""

from sqlalchemy.orm import Session

from app.cache import memo
from app.config import settings
from app.models.app_setting import AppSetting
from app.models.template import VulnFieldDefinition

# Setting key -> app/config.py attribute providing the default.
_DEFAULTS = {
    "ai_provider": "ai_provider",
    "ai_model": "ai_model",
    "ollama_base_url": "ollama_base_url",
    "environment_context": "environment_context",
    # Exploitability / threat-intel feeds - see EXPLOIT_INTEL_KEYS below.
    "vulncheck_api_key": "vulncheck_api_key",
    "greynoise_api_key": "greynoise_api_key",
    "attackerkb_api_key": "attackerkb_api_key",
    "exploitdb_csv_url": "exploitdb_csv_url",
    "metasploit_modules_url": "metasploit_modules_url",
    "nuclei_templates_url": "nuclei_templates_url",
    "github_poc_url": "github_poc_url",
    "trickest_cve_url": "trickest_cve_url",
    "sploitus_search_url": "sploitus_search_url",
    "attackerkb_api_base": "attackerkb_api_base",
    "vulncheck_kev_url": "vulncheck_kev_url",
    "greynoise_api_base": "greynoise_api_base",
    "kev_feed_url": "kev_feed_url",
    "epss_api_base": "epss_api_base",
    "epss_bulk_url": "epss_bulk_url",
    "epss_refresh_mode": "epss_refresh_mode",
    "epss_bulk_min_cves": "epss_bulk_min_cves",
    "epss_history_days": "epss_history_days",
    "vulncheck_index_url": "vulncheck_index_url",
    "vulncheck_full_sync_days": "vulncheck_full_sync_days",
    "qualys_username": "qualys_username",
    "qualys_password": "qualys_password",
    "rapid7_username": "rapid7_username",
    "rapid7_password": "rapid7_password",
    "tenable_io_access_key": "tenable_io_access_key",
    "tenable_io_secret_key": "tenable_io_secret_key",
    "nvd_api_base": "nvd_api_base",
    "circl_api_base": "circl_api_base",
    "nvd_api_key": "nvd_api_key",
    "nvd_cache_ttl_hours": "nvd_cache_ttl_hours",
    "circl_cache_ttl_hours": "circl_cache_ttl_hours",
    "epss_cache_ttl_hours": "epss_cache_ttl_hours",
    "kev_cache_ttl_hours": "kev_cache_ttl_hours",
    "intel_refresh_interval_hours": "intel_refresh_interval_hours",
    "exploit_ref_cache_ttl_hours": "exploit_ref_cache_ttl_hours",
    "greynoise_cache_ttl_hours": "greynoise_cache_ttl_hours",
    "github_poc_cache_ttl_hours": "github_poc_cache_ttl_hours",
    "poc_ref_cache_ttl_hours": "poc_ref_cache_ttl_hours",
    "crowdstrike_api_base": "crowdstrike_api_base",
    "crowdstrike_client_id": "crowdstrike_client_id",
    "crowdstrike_client_secret": "crowdstrike_client_secret",
    # Jira remediation channel - see get_jira_config() below.
    "jira_server": "jira_server",
    "jira_email": "jira_email",
    "jira_api_token": "jira_api_token",
    "jira_project_key": "jira_project_key",
    "jira_issue_type": "jira_issue_type",
    "jira_sync_interval_seconds": "jira_sync_interval_seconds",
    "remediation_channel": "remediation_channel",
    "teams_webhook_url": "teams_webhook_url",
}

DEDUP_FIELDS_KEY = "dedup_fields"
# Node type + OEM, both from the inventory template (dedup fields are the template's fields);
# vulnerability_name is always included and is not configurable. An install that saved its
# own fields keeps them.
DEFAULT_DEDUP_FIELDS = ["node_type", "oem"]
# Always-available dedup segments, backed by first-class columns (node_type on HostAsset,
# oem_vendor/software_product on NormalizedFinding/VulnerabilityGroup).
BUILTIN_DEDUP_FIELDS = {"node_type", "oem_vendor", "software_product"}
# Inventory template fields that inventory uploads write to host custom_fields
# (app/ingestion/inventory_matcher.apply_template_fields), so they can be dedup segments too.
TEMPLATE_DEDUP_FIELDS = {"oem", "msp", "os_version", "node_name", "domain_name"}


# Read on every scoring run and many API requests; cached per settings version (app/cache.py).
@memo(namespaces=("settings",))
def get_valid_dedup_fields(db: Session) -> set[str]:
    """Built-ins plus every admin-defined custom template field (system fields like
    owner/status/solution_status are workflow/assignment, not identity, so they're excluded
    even though they're "fields" - see app/models/template.py::SYSTEM_FIELD_KEYS)."""
    custom_keys = {
        row[0]
        for row in db.query(VulnFieldDefinition.field_key)
        .filter(VulnFieldDefinition.is_system.is_(False))
        .all()
    }
    return BUILTIN_DEDUP_FIELDS | TEMPLATE_DEDUP_FIELDS | custom_keys


def get_setting(db: Session, key: str) -> str:
    row = db.get(AppSetting, key)
    if row is not None and row.value not in (None, ""):
        return row.value
    attr = _DEFAULTS.get(key)
    return getattr(settings, attr) if attr else ""


def get_ai_config(db: Session) -> dict[str, str]:
    return {
        "ai_provider": get_setting(db, "ai_provider"),
        "ai_model": get_setting(db, "ai_model"),
        "ollama_base_url": get_setting(db, "ollama_base_url"),
        "environment_context": get_setting(db, "environment_context"),
    }


def set_setting(db: Session, key: str, value: object) -> None:
    row = db.get(AppSetting, key)
    if row is None:
        row = AppSetting(key=key, value=value)
        db.add(row)
    else:
        row.value = value
    db.commit()


OLLAMA_LAST_ERROR_KEY = "ollama_last_error"


def get_ollama_last_error(db: Session) -> dict | None:
    row = db.get(AppSetting, OLLAMA_LAST_ERROR_KEY)
    if row is not None and row.value:
        return dict(row.value)
    return None


REPRIORITIZE_PROGRESS_KEY = "reprioritize_progress"


def get_reprioritize_progress(db: Session) -> dict | None:
    row = db.get(AppSetting, REPRIORITIZE_PROGRESS_KEY)
    if row is not None and row.value:
        return dict(row.value)
    return None


# Read on every scoring run and many API requests; cached per settings version (app/cache.py).
@memo(namespaces=("settings",))
def get_dedup_fields(db: Session) -> list[str]:
    row = db.get(AppSetting, DEDUP_FIELDS_KEY)
    if row is not None and row.value:
        return list(row.value)
    return list(DEFAULT_DEDUP_FIELDS)


def set_dedup_fields(db: Session, fields: list[str]) -> None:
    row = db.get(AppSetting, DEDUP_FIELDS_KEY)
    if row is None:
        row = AppSetting(key=DEDUP_FIELDS_KEY, value=fields)
        db.add(row)
    else:
        row.value = fields
    db.commit()


# Per-LOB dedup rules (app/grouping/rules.py): {"default": Rule, "per_lob": {lob_id: Rule}}.
# Absent: the default rule is the old dedup_fields list, one single-field term per field.
DEDUP_RULES_KEY = "dedup_rules"
# {lob_id: rule signature} - the rule each LOB's groups were last built with, so a rule saved
# since then shows the LOB as stale (needs a rebuild). Written by app/grouping/pipeline.py.
DEDUP_RULES_APPLIED_KEY = "dedup_rules_applied"


def get_stored_dedup_rules(db: Session) -> dict | None:
    row = db.get(AppSetting, DEDUP_RULES_KEY)
    if row is not None and isinstance(row.value, dict) and row.value.get("default") is not None:
        return dict(row.value)
    return None


# Read on every grouping run and the dedup settings page; cached per settings version.
@memo(namespaces=("settings",))
def get_dedup_rules(db: Session) -> dict:
    """{"default": Rule, "per_lob": {lob_id (text): Rule}} - normalised."""
    from app.grouping.rules import normalize_rule, rule_from_fields

    stored = get_stored_dedup_rules(db)
    if stored is None:
        return {"default": rule_from_fields(get_dedup_fields(db)), "per_lob": {}}
    per_lob = {}
    for lob_id, rule in (stored.get("per_lob") or {}).items():
        try:
            per_lob[str(lob_id)] = normalize_rule(rule)
        except ValueError:
            continue
    try:
        default = normalize_rule(stored.get("default"))
    except ValueError:
        default = rule_from_fields(get_dedup_fields(db))
    return {"default": default, "per_lob": per_lob}


def set_dedup_rules(db: Session, default: dict, per_lob: dict) -> None:
    """Saves the rules, and the default as the old dedup_fields list (for readers of that)."""
    from app.grouping.rules import fields_of_rule_flat

    set_setting(db, DEDUP_RULES_KEY, {"default": default, "per_lob": {str(k): v for k, v in per_lob.items()}})
    set_dedup_fields(db, fields_of_rule_flat(default))


def get_dedup_rules_applied(db: Session) -> dict[str, str]:
    row = db.get(AppSetting, DEDUP_RULES_APPLIED_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) else {}


def set_dedup_rules_applied(db: Session, applied: dict[str, str]) -> None:
    set_setting(db, DEDUP_RULES_APPLIED_KEY, applied)


# Automatic prioritization: off by default - imports, edits, regroups and feed refreshes queue
# what they touched (rescore_pending) and an admin runs prioritization when ready.
AUTO_PRIORITIZE_KEY = "auto_prioritize"


def get_auto_prioritize(db: Session) -> bool:
    row = db.get(AppSetting, AUTO_PRIORITIZE_KEY)
    return bool(row is not None and row.value is True)


def set_auto_prioritize(db: Session, value: bool) -> None:
    set_setting(db, AUTO_PRIORITIZE_KEY, bool(value))


PRIORITIZATION_TIERS_KEY = "prioritization_tiers"
DEFAULT_PRIORITIZATION_TIERS = {"sop": True, "public_exploit": True, "ai_reasoning": True}


# Read on every scoring run and many API requests; cached per settings version (app/cache.py).
@memo(namespaces=("settings",))
def get_prioritization_tiers(db: Session) -> dict[str, bool]:
    row = db.get(AppSetting, PRIORITIZATION_TIERS_KEY)
    if row is not None and row.value:
        merged = dict(DEFAULT_PRIORITIZATION_TIERS)
        merged.update(row.value)
        return merged
    return dict(DEFAULT_PRIORITIZATION_TIERS)


def set_prioritization_tiers(db: Session, tiers: dict[str, bool]) -> None:
    set_setting(db, PRIORITIZATION_TIERS_KEY, tiers)


PRIORITIZATION_CANCEL_KEY = "prioritization_cancel_requested"


def is_prioritization_cancelled(db: Session) -> bool:
    row = db.get(AppSetting, PRIORITIZATION_CANCEL_KEY)
    return bool(row is not None and row.value)


def request_prioritization_cancel(db: Session) -> None:
    set_setting(db, PRIORITIZATION_CANCEL_KEY, True)


def clear_prioritization_cancel(db: Session) -> None:
    set_setting(db, PRIORITIZATION_CANCEL_KEY, False)


# Last (or currently running) Prioritization Test batch run: progress while scoring, then
# the full ranked results - written by app/prioritization/test_run.py, read by the Ranked
# Results page. One slot: a new run overwrites the previous one.
PRIORITIZATION_TEST_RESULT_KEY = "prioritization_test_result"


# Last (or running) AI backfill: scores only the groups the AI never reached, then re-ranks.
# Its own slot rather than sharing reprioritize_progress, because the two answer different
# questions and the coverage panel shows the backfill's outcome counters (how many actually
# came back with an AI score) long after a full reprioritize has since run.
AI_BACKFILL_PROGRESS_KEY = "ai_backfill_progress"


def get_ai_backfill_progress(db: Session) -> dict | None:
    row = db.get(AppSetting, AI_BACKFILL_PROGRESS_KEY)
    if row is not None and row.value:
        return dict(row.value)
    return None


def get_prioritization_test_result(db: Session) -> dict | None:
    row = db.get(AppSetting, PRIORITIZATION_TEST_RESULT_KEY)
    if row is not None and row.value:
        return dict(row.value)
    return None


# Criticality weights keyed by inventory field value: {field_key: {value: weight}}.
# field_key is a HostAsset column (node_type) or an inventory template field key stored in
# host_asset.custom_fields (hardware_make_oem, msp, ...). Weights are 1-10; any value without
# an explicit rule scores the 5/10 default - see app/prioritization/pipeline.py.
NODE_TYPE_CRITICALITY_KEY = "node_type_criticality"


# Read on every scoring run and many API requests; cached per settings version (app/cache.py).
@memo(namespaces=("settings",))
def get_criticality_rules(db: Session) -> dict[str, dict[str, int]]:
    """The stored criticality rules, normalized to the {field_key: {value: weight}} shape.

    The JSONB blob once held a flat {node_type: weight} map (no field key); a store written
    before field-scoped rules is treated as the node_type field so existing weights survive.
    """
    row = db.get(AppSetting, NODE_TYPE_CRITICALITY_KEY)
    value = dict(row.value) if row is not None and row.value else {}
    if value and all(isinstance(w, int) for w in value.values()):
        return {"node_type": value}
    return {field: dict(weights) for field, weights in value.items()}


def set_criticality_rules(db: Session, rules: dict[str, dict[str, int]]) -> None:
    set_setting(db, NODE_TYPE_CRITICALITY_KEY, rules)


# Telecom criticality profile: whether the built-in telecom node catalog is used, the factor
# weights of its method, admin re-ratings of built-in entries and admin-authored node types.
# Shape and validation live in app/prioritization/telecom_catalog.py::normalize_profile.
TELECOM_PROFILE_KEY = "telecom_criticality_profile"


# Read on every scoring run and many API requests; cached per settings version (app/cache.py).
@memo(namespaces=("settings",))
def get_telecom_profile(db: Session) -> dict:
    from app.prioritization.telecom_catalog import normalize_profile

    row = db.get(AppSetting, TELECOM_PROFILE_KEY)
    return normalize_profile(dict(row.value) if row is not None and row.value else None)


def set_telecom_profile(db: Session, profile: dict) -> None:
    from app.prioritization.telecom_catalog import normalize_profile

    set_setting(db, TELECOM_PROFILE_KEY, normalize_profile(profile))


# CrowdStrike Falcon integration - non-secret settings and the last sync's outcome. The API
# client id/secret are secrets (EXPLOIT_INTEL_SECRET_KEYS) and go through get_secret().
CROWDSTRIKE_SETTINGS_KEY = "crowdstrike_settings"
CROWDSTRIKE_SYNC_STATE_KEY = "crowdstrike_sync_state"

# CrowdStrike adversary names known for intrusions into telecom operators. A CVE CrowdStrike
# attributes to one of these earns the telecom_threat_actor evidence tier. Editable on the
# CrowdStrike settings panel - this is a starting list, not a complete one.
DEFAULT_TELECOM_ACTORS = [
    "LIGHTBASIN",
    "LIMINAL PANDA",
    "OPERATOR PANDA",
    "VANGUARD PANDA",
    "SCATTERED SPIDER",
    "REMIX KITTEN",
]


def get_crowdstrike_settings(db: Session) -> dict:
    row = db.get(AppSetting, CROWDSTRIKE_SETTINGS_KEY)
    stored = dict(row.value) if row is not None and row.value else {}
    actors = stored.get("telecom_actors")
    if not isinstance(actors, list):
        actors = list(DEFAULT_TELECOM_ACTORS)
    return {
        "api_base": str(get_setting(db, "crowdstrike_api_base") or "").rstrip("/"),
        # Falcon Intelligence lookup for CVEs Spotlight does not know. Needs the Intel: Read
        # scope; switched off it is simply never attempted.
        "use_intel_api": bool(stored.get("use_intel_api", True)),
        "telecom_actors": [str(a).strip() for a in actors if str(a).strip()],
    }


def set_crowdstrike_settings(db: Session, values: dict) -> None:
    current = get_crowdstrike_settings(db)
    if values.get("api_base"):
        set_setting(db, "crowdstrike_api_base", str(values["api_base"]).strip().rstrip("/"))
    stored = {
        "use_intel_api": bool(values.get("use_intel_api", current["use_intel_api"])),
        "telecom_actors": (
            [str(a).strip() for a in values["telecom_actors"] if str(a).strip()]
            if isinstance(values.get("telecom_actors"), list)
            else current["telecom_actors"]
        ),
    }
    set_setting(db, CROWDSTRIKE_SETTINGS_KEY, stored)


def get_crowdstrike_sync_state(db: Session) -> dict | None:
    row = db.get(AppSetting, CROWDSTRIKE_SYNC_STATE_KEY)
    if row is not None and row.value:
        return dict(row.value)
    return None


# Deterministic risk-scoring configuration - the signal weights, evidence tiers, bucket
# thresholds and options consumed by app/prioritization/scoring.py. Stored as one blob so a
# save is atomic: a half-applied weight change would silently re-rank the whole estate.
SCORING_CONFIG_KEY = "scoring_config"


# Read on every scoring run and many API requests; cached per settings version (app/cache.py).
@memo(namespaces=("settings",))
def get_scoring_config(db: Session) -> dict:
    """The stored config merged over the defaults in app/prioritization/scoring.py.

    Always returns a complete, validated config - callers never have to defend against a
    missing key or a value an admin fat-fingered into the JSONB.
    """
    from app.prioritization.scoring import (
        DEFAULT_NO_EVIDENCE_WEIGHTS,
        normalize_evidence_tiers,
        normalize_options,
        normalize_thresholds,
        normalize_weights,
    )

    row = db.get(AppSetting, SCORING_CONFIG_KEY)
    stored = dict(row.value) if row is not None and row.value else {}
    return {
        "weights": normalize_weights(stored.get("weights")),
        "no_evidence_weights": normalize_weights(
            stored.get("no_evidence_weights"), base=DEFAULT_NO_EVIDENCE_WEIGHTS
        ),
        "evidence_tiers": normalize_evidence_tiers(stored.get("evidence_tiers")),
        "thresholds": normalize_thresholds(stored.get("thresholds")),
        "options": normalize_options(stored.get("options")),
    }


# ---------------------------------------------------------------------------
# Exploitability / threat-intel feed configuration
# ---------------------------------------------------------------------------
# Endpoint URLs, cache TTLs and the two API keys (VulnCheck, GreyNoise) used by
# app/prioritization/{exploit_intel,kev_client,epss_client}.py. Same rule as everything else
# in this module: a non-empty DB value wins, otherwise the env-driven app/config.py value.
# Storing an empty string is therefore "unset" - it reverts the setting to its env default,
# which is exactly what "clear this key" means here.

EXPLOIT_INTEL_URL_KEYS = (
    "exploitdb_csv_url",
    "metasploit_modules_url",
    "nuclei_templates_url",
    "github_poc_url",
    "trickest_cve_url",
    "sploitus_search_url",
    "attackerkb_api_base",
    "vulncheck_kev_url",
    "vulncheck_index_url",
    "greynoise_api_base",
    "kev_feed_url",
    "epss_api_base",
    "epss_bulk_url",
    "nvd_api_base",
    "circl_api_base",
)
# Free-text choices on the same page, validated against their allowed values.
EXPLOIT_INTEL_CHOICE_KEYS = {"epss_refresh_mode": ("auto", "bulk", "api")}
EXPLOIT_INTEL_TTL_KEYS = (
    "epss_cache_ttl_hours",
    "kev_cache_ttl_hours",
    "exploit_ref_cache_ttl_hours",
    "greynoise_cache_ttl_hours",
    "github_poc_cache_ttl_hours",
    "poc_ref_cache_ttl_hours",
    "nvd_cache_ttl_hours",
    "circl_cache_ttl_hours",
    # Not a cache TTL, but the same kind of value (hours, >= 0, float) on the same page: how
    # often the scheduled threat-intel refresh runs. 0 = off.
    "intel_refresh_interval_hours",
    # Same shape again (numbers >= 0): EPSS bulk threshold and history retention, VulnCheck
    # full re-sync period.
    "epss_bulk_min_cves",
    "epss_history_days",
    "vulncheck_full_sync_days",
)
EXPLOIT_INTEL_SECRET_KEYS = (
    "vulncheck_api_key",
    "greynoise_api_key",
    "attackerkb_api_key",
    "nvd_api_key",
    "crowdstrike_client_id",
    "crowdstrike_client_secret",
    "servicenow_password",
    "servicenow_ticket_password",
    "servicenow_client_secret",
    "tenable_sc_access_key",
    "tenable_sc_secret_key",
    "jira_api_token",
    "teams_webhook_url",
    "qualys_username",
    "qualys_password",
    "rapid7_username",
    "rapid7_password",
    "tenable_io_access_key",
    "tenable_io_secret_key",
)


def get_secret(db: Session, key: str) -> str:
    """Raw secret value for server-side use only - never put this in a response or a log."""
    if key not in EXPLOIT_INTEL_SECRET_KEYS:
        raise ValueError(f"Not a known secret setting: {key}")
    return str(get_setting(db, key) or "")


def secret_is_from_db(db: Session, key: str) -> bool:
    """True when the effective value comes from the DB rather than the environment."""
    row = db.get(AppSetting, key)
    return bool(row is not None and row.value)


def set_secret(db: Session, key: str, value: str) -> None:
    if key not in EXPLOIT_INTEL_SECRET_KEYS:
        raise ValueError(f"Not a known secret setting: {key}")
    set_setting(db, key, value.strip())


def clear_secret(db: Session, key: str) -> None:
    """Drops the DB-stored key. The env value (if any) becomes effective again."""
    set_secret(db, key, "")


def get_float_setting(db: Session, key: str, minimum: float = 0.0) -> float:
    """get_setting() coerced to float, falling back to the config.py default on junk input."""
    raw = get_setting(db, key)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = float(getattr(settings, _DEFAULTS[key]))
    return max(minimum, value)


def get_exploit_intel_config(db: Session) -> dict:
    """Every non-secret exploitability feed setting, DB value over env default.

    Secrets are deliberately excluded - fetch those one at a time via get_secret() so a key
    can never be swept into a dict that some caller later logs or serializes.
    """
    config: dict = {key: str(get_setting(db, key) or "") for key in EXPLOIT_INTEL_URL_KEYS}
    config.update({key: get_float_setting(db, key) for key in EXPLOIT_INTEL_TTL_KEYS})
    for key, allowed in EXPLOIT_INTEL_CHOICE_KEYS.items():
        value = str(get_setting(db, key) or "").strip().lower()
        config[key] = value if value in allowed else allowed[0]
    return config


def set_exploit_intel_config(db: Session, values: dict) -> None:
    """Persists non-secret feed settings. Unknown keys and blank URLs are ignored (blank =
    keep using the env default rather than pointing a feed at an empty URL)."""
    for key, value in values.items():
        if key in EXPLOIT_INTEL_URL_KEYS and value is not None:
            set_setting(db, key, str(value).strip())
        elif key in EXPLOIT_INTEL_TTL_KEYS and value is not None:
            set_setting(db, key, max(0.0, float(value)))
        elif key in EXPLOIT_INTEL_CHOICE_KEYS and value is not None:
            choice = str(value).strip().lower()
            if choice not in EXPLOIT_INTEL_CHOICE_KEYS[key]:
                raise ValueError(f"{key} must be one of {', '.join(EXPLOIT_INTEL_CHOICE_KEYS[key])}")
            set_setting(db, key, choice)


def set_scoring_config(db: Session, config: dict) -> None:
    """Persists a scoring config, normalizing first so invalid input can never reach scoring."""
    from app.prioritization.scoring import (
        DEFAULT_NO_EVIDENCE_WEIGHTS,
        normalize_evidence_tiers,
        normalize_options,
        normalize_thresholds,
        normalize_weights,
    )

    set_setting(
        db,
        SCORING_CONFIG_KEY,
        {
            "weights": normalize_weights(config.get("weights")),
            "no_evidence_weights": normalize_weights(
                config.get("no_evidence_weights"), base=DEFAULT_NO_EVIDENCE_WEIGHTS
            ),
            "evidence_tiers": normalize_evidence_tiers(config.get("evidence_tiers")),
            "thresholds": normalize_thresholds(config.get("thresholds")),
            "options": normalize_options(config.get("options")),
        },
    )


def get_setting_json(db: Session, key: str):
    """The raw stored value of an app_setting (dict/list/scalar), or None."""
    row = db.get(AppSetting, key)
    return row.value if row is not None else None


# ---------------------------------------------------------------------------
# Jira remediation channel
# ---------------------------------------------------------------------------
# Connection settings (server, account email, project, issue type, sync interval), the active
# remediation channel and the Jira-status -> ticket-status-option mapping. The API token is a
# secret: it goes through get_secret()/set_secret() under "jira_api_token" and is never part
# of get_jira_config().

JIRA_TEXT_KEYS = ("jira_server", "jira_email", "jira_project_key", "jira_issue_type")
JIRA_STATUS_MAP_KEY = "jira_status_map"
JIRA_SYNC_STATE_KEY = "jira_sync_state"
REMEDIATION_CHANNELS = ("email", "jira")


def get_remediation_channel(db: Session) -> str:
    """The active remediation channel: the DB value set on the Jira settings page, falling
    back to the REMEDIATION_CHANNEL env value."""
    value = str(get_setting(db, "remediation_channel") or "").strip().lower()
    return value or "email"


def get_jira_status_map(db: Session) -> dict[str, str]:
    """{jira status name (lower-case): ticket status option key}. Empty when not configured -
    jira_sync then matches by option label/key and the built-in fallback for standard names."""
    row = db.get(AppSetting, JIRA_STATUS_MAP_KEY)
    raw = row.value if row is not None and isinstance(row.value, dict) else {}
    return {
        str(k).strip().lower(): str(v).strip()
        for k, v in raw.items()
        if str(k).strip() and str(v or "").strip()
    }


def set_jira_status_map(db: Session, mapping: dict[str, str]) -> None:
    clean = {
        str(k).strip(): str(v).strip()
        for k, v in (mapping or {}).items()
        if str(k).strip() and str(v or "").strip()
    }
    set_setting(db, JIRA_STATUS_MAP_KEY, clean)


def get_jira_config(db: Session) -> dict:
    """Every non-secret Jira setting, DB value over env default."""
    config: dict = {key: str(get_setting(db, key) or "").strip() for key in JIRA_TEXT_KEYS}
    config["jira_server"] = config["jira_server"].rstrip("/")
    config["jira_issue_type"] = config["jira_issue_type"] or "Task"
    try:
        interval = int(get_setting(db, "jira_sync_interval_seconds") or 600)
    except (TypeError, ValueError):
        interval = 600
    config["jira_sync_interval_seconds"] = max(30, interval)
    config["remediation_channel"] = get_remediation_channel(db)
    config["jira_status_map"] = get_jira_status_map(db)
    return config


def get_jira_secret(db: Session) -> str:
    """Raw Jira API token for server-side use only - never put it in a response or a log."""
    return get_secret(db, "jira_api_token")


def set_jira_secret(db: Session, token: str) -> None:
    set_secret(db, "jira_api_token", token)


def clear_jira_secret(db: Session) -> None:
    clear_secret(db, "jira_api_token")


def jira_secret_is_from_db(db: Session) -> bool:
    return secret_is_from_db(db, "jira_api_token")
