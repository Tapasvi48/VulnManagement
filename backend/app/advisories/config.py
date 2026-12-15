"""Advisory source settings (app_setting "advisory_sources") and the GitHub token (write-only).

Every source has `enabled` and `interval_hours` (default 24: one sync a day, run by the intel
scheduler loop next to the daily KEV / EPSS / NVD refresh); the rest is per source. Every URL is checked
with net_guard.validate_outbound_url (https only, no user:password@, no fragment) before it is
stored, and a CSAF provider is only ever read inside its configured `base_urls`.
"""

from __future__ import annotations

import copy
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app import net_guard
from app.models.app_setting import AppSetting
from app.settings_store import get_setting_json, set_setting

SETTINGS_KEY = "advisory_sources"
MASTER_KEY = "advisory_sync_enabled"
GITHUB_TOKEN_KEY = "advisory_github_token"

DEFAULTS: dict = {
    "csaf": {
        "enabled": True,
        "interval_hours": 24.0,
        # First run of a distribution: only documents changed in the last N days.
        "initial_days": 30,
        # Documents fetched per provider per run; the next run goes on from the watermark.
        "max_documents": 300,
        "providers": [
            {"name": "Cisco", "enabled": True,
             "metadata_url": "https://www.cisco.com/.well-known/csaf/provider-metadata.json",
             "base_urls": ["https://www.cisco.com/"]},
            {"name": "Siemens ProductCERT", "enabled": True,
             "metadata_url": "https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json",
             "base_urls": ["https://cert-portal.siemens.com/productcert/csaf/"]},
            {"name": "Red Hat", "enabled": True,
             "metadata_url": "https://security.access.redhat.com/data/csaf/v2/provider-metadata.json",
             "base_urls": ["https://security.access.redhat.com/data/csaf/v2/"]},
            # Telecom OEMs: add the provider-metadata.json URL your account team or PSIRT gives you.
            {"name": "Nokia", "enabled": False, "metadata_url": "", "base_urls": []},
            {"name": "Ericsson", "enabled": False, "metadata_url": "", "base_urls": []},
            {"name": "Huawei", "enabled": False, "metadata_url": "", "base_urls": []},
            {"name": "Juniper", "enabled": False, "metadata_url": "", "base_urls": []},
        ],
    },
    "osv": {
        # Off by default: OSV covers open-source packages, which a telecom estate scanned by
        # Tenable rarely needs, and it is the source most often blocked by a TLS proxy.
        "enabled": False,
        "interval_hours": 24.0,
        "api_base": "https://api.osv.dev",
        "export_base": "https://osv-vulnerabilities.storage.googleapis.com",
        # Ecosystems whose modified_id.csv is followed (new / changed advisories since the
        # watermark, kept when they touch a tracked package).
        "export_ecosystems": ["Packagist", "npm", "PyPI", "Maven"],
        "initial_days": 7,
        "max_per_run": 500,
        # Packages to query besides those derived from scanned software.
        "packages": [],
        # Scanned software (CPE vendor / product) -> OSV package, for querybatch.
        "product_map": [
            {"vendor": "php", "product": "php", "ecosystem": "Debian", "package": "php8.2"},
            {"vendor": "laravel", "product": "laravel", "ecosystem": "Packagist", "package": "laravel/framework"},
            {"vendor": "symfony", "product": "symfony", "ecosystem": "Packagist", "package": "symfony/symfony"},
            {"vendor": "vmware", "product": "spring_framework", "ecosystem": "Maven",
             "package": "org.springframework:spring-core"},
            {"vendor": "apache", "product": "log4j", "ecosystem": "Maven", "package": "org.apache.logging.log4j:log4j-core"},
            {"vendor": "apache", "product": "struts", "ecosystem": "Maven", "package": "org.apache.struts:struts2-core"},
            {"vendor": "djangoproject", "product": "django", "ecosystem": "PyPI", "package": "django"},
            {"vendor": "openjsf", "product": "express", "ecosystem": "npm", "package": "express"},
            {"vendor": "openssl", "product": "openssl", "ecosystem": "Debian", "package": "openssl"},
            {"vendor": "openbsd", "product": "openssh", "ecosystem": "Debian", "package": "openssh"},
        ],
    },
    "ghsa": {
        "enabled": True,
        "interval_hours": 24.0,
        "api_base": "https://api.github.com",
        "initial_days": 30,
        "max_pages": 10,
        # Empty: every ecosystem. e.g. ["composer", "npm", "pip", "maven"].
        "ecosystems": [],
    },
    "msrc": {
        "enabled": True,
        "interval_hours": 24.0,
        "api_base": "https://api.msrc.microsoft.com/cvrf/v3.0",
        # First run: the last N monthly documents.
        "initial_months": 3,
    },
    "rss": {
        "enabled": True,
        "interval_hours": 24.0,
        # [{name, url, vendor}] - OEM PSIRT pages that publish RSS or Atom.
        "feeds": [],
    },
    # Built from the CrowdStrike Spotlight data already synced (remediations and vendor
    # advisory links per CVE) - no request leaves the backend.
    "crowdstrike": {
        "enabled": True,
        "interval_hours": 6.0,
    },
}
SOURCE_KEYS = tuple(DEFAULTS)


class ConfigError(ValueError):
    """A setting that cannot be stored. The message is safe to show an admin."""


def get_config(db: Session) -> dict:
    stored = get_setting_json(db, SETTINGS_KEY)
    merged = copy.deepcopy(DEFAULTS)
    if isinstance(stored, dict):
        for source, values in stored.items():
            if source in merged and isinstance(values, dict):
                merged[source].update({k: v for k, v in values.items() if k in merged[source]})
    return merged


def source_config(db: Session, source: str) -> dict:
    return get_config(db)[source]


def _url(value: str, label: str) -> str:
    try:
        return net_guard.validate_outbound_url(value, label=label)
    except net_guard.UnsafeUrlError as exc:
        raise ConfigError(str(exc)) from exc


def default_bases(url: str) -> list[str]:
    """The base a provider is read under when none is configured: the metadata file's own
    directory (scheme + host + path up to the last /)."""
    parts = urlsplit(url)
    path = parts.path.rsplit("/", 1)[0] + "/"
    if path.startswith("/.well-known/"):
        path = "/"
    return [f"https://{parts.netloc}{path}"]


def _clean_source(source: str, values: dict) -> dict:
    base = DEFAULTS[source]
    out: dict = {}
    for key, value in values.items():
        if key not in base or value is None:
            continue
        if key == "enabled":
            out[key] = bool(value)
        elif key == "interval_hours":
            hours = float(value)
            if not 0 <= hours <= 24 * 30:
                raise ConfigError("interval_hours must be between 0 (off) and 720")
            out[key] = hours
        elif key in ("initial_days", "max_documents", "max_per_run", "max_pages", "initial_months"):
            number = int(value)
            if not 0 <= number <= 100000:
                raise ConfigError(f"{key} is out of range")
            out[key] = number
        elif key in ("api_base", "export_base"):
            out[key] = _url(str(value), f"{source} {key}")
        elif key in ("export_ecosystems", "ecosystems"):
            out[key] = [str(v).strip()[:64] for v in value if str(v).strip()][:30]
        elif key == "providers":
            providers = []
            for p in value:
                name = str(p.get("name") or "").strip()[:128]
                if not name:
                    raise ConfigError("Every CSAF provider needs a name")
                metadata = str(p.get("metadata_url") or "").strip()
                enabled = bool(p.get("enabled", True))
                if metadata:
                    metadata = _url(metadata, f"{name} provider metadata URL")
                elif enabled:
                    raise ConfigError(f"{name}: a provider-metadata.json URL is needed to enable it")
                bases = [_url(str(b), f"{name} base URL") for b in (p.get("base_urls") or []) if str(b).strip()]
                bases = [b if b.endswith("/") else b + "/" for b in bases]
                if metadata and not bases:
                    bases = default_bases(metadata)
                if metadata and not _within(metadata, bases):
                    raise ConfigError(f"{name}: the metadata URL must be inside one of its base URLs")
                providers.append({"name": name, "enabled": enabled and bool(metadata),
                                  "metadata_url": metadata, "base_urls": bases})
            out[key] = providers
        elif key == "feeds":
            feeds = []
            names, urls = set(), set()
            for f in value:
                name = str(f.get("name") or "").strip()[:128]
                url = _url(str(f.get("url") or ""), f"{name or 'RSS'} feed URL")
                name = name or urlsplit(url).netloc
                if name.casefold() in names or url in urls:
                    raise ConfigError("Give each RSS or Atom feed a unique name and URL.")
                names.add(name.casefold())
                urls.add(url)
                feeds.append({"name": name, "url": url,
                              "vendor": str(f.get("vendor") or "").strip()[:128] or None})
            out[key] = feeds
        elif key == "packages":
            out[key] = [{"ecosystem": str(p["ecosystem"]).strip()[:64], "name": str(p["name"]).strip()[:255],
                         **({"version": str(p["version"]).strip()[:64]} if p.get("version") else {})}
                        for p in value if p.get("ecosystem") and p.get("name")]
        elif key == "product_map":
            out[key] = [{k: str(m.get(k) or "").strip()[:255] for k in ("vendor", "product", "ecosystem", "package")}
                        for m in value if m.get("product") and m.get("ecosystem") and m.get("package")]
    return out


def set_config(db: Session, values: dict) -> dict:
    """Stores the given sources' settings (unknown keys ignored, URLs validated)."""
    stored = get_setting_json(db, SETTINGS_KEY)
    stored = dict(stored) if isinstance(stored, dict) else {}
    for source, source_values in (values or {}).items():
        if source not in DEFAULTS or not isinstance(source_values, dict):
            continue
        cleaned = _clean_source(source, source_values)
        stored[source] = {**(stored.get(source) or {}), **cleaned}
    set_setting(db, SETTINGS_KEY, stored)
    return get_config(db)


def _within(url: str, bases: list[str]) -> bool:
    from app.advisories.fetch import within

    return within(url, bases)


# --- GitHub token (write-only) -----------------------------------------------------------------


def github_token(db: Session) -> str:
    """Server-side use only; never returned or logged."""
    import os

    row = db.get(AppSetting, GITHUB_TOKEN_KEY)
    if row is not None and row.value:
        return str(row.value)
    return os.environ.get("GITHUB_ADVISORY_TOKEN", "").strip()


def set_github_token(db: Session, token: str | None) -> None:
    set_setting(db, GITHUB_TOKEN_KEY, (token or "").strip())


def github_token_status(db: Session) -> dict:
    token = github_token(db)
    row = db.get(AppSetting, GITHUB_TOKEN_KEY)
    return {"configured": bool(token), "hint": f"…{token[-4:]}" if len(token) >= 8 else None,
            "source": "settings" if row is not None and row.value else ("env" if token else "none")}


def master_enabled(db: Session) -> bool:
    """The one switch for every advisory source: off, nothing syncs (on a schedule or by hand)
    and the advisories already held stay as they are."""
    value = get_setting_json(db, MASTER_KEY)
    return True if value is None else bool(value.get("enabled", True) if isinstance(value, dict) else value)


def set_master_enabled(db: Session, enabled: bool) -> None:
    set_setting(db, MASTER_KEY, {"enabled": bool(enabled)})
