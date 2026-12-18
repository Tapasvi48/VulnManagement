"""EASM alert delivery — fan an alert out to the channels you have configured.

Channels (each independent, each fail-soft — a bad URL never blocks a scan):
  * generic webhook   POST {text, kind, severity, ip, port, detail, at}  (Slack-compatible: it reads `text`)
  * Microsoft Teams   POST an Office 365 MessageCard the Teams connector renders as a colour-coded card
  * Splunk HEC        POST one event to the HTTP Event Collector with `Authorization: Splunk <token>`

Routing is in `dispatch()`, which uses a channel only when it is configured *and* its switch on the Connectors page is
on (`channel_state()` is the single answer for both, so the page can never show a switch the send path ignores). It is
called once per raised alert. `test()` sends a single sample so the Settings page can prove a channel works before a
real alert fires.
"""
import json
import urllib.error
import urllib.request

from . import db

_THEME = {"critical": "b3261e", "high": "d1702a", "medium": "c99a1e", "low": "2f6fb0", "info": "5a6273", "unknown": "5a6273"}

# (channel, settings key(s) that configure it, the Connectors switch that turns it off — None when the card has no switch,
# because then "a URL is set" is the whole meaning of "on"). `notify_teams` / `notify_splunk` used to be read by nothing:
# switching Teams off on the Connectors page left the card showing "off" while every alert kept posting to it.
CHANNELS = (("webhook", "webhook_url", None), ("teams", "teams_webhook_url", "notify_teams"),
            ("splunk", ("splunk_hec_url", "splunk_hec_token"), "notify_splunk"))


def _configured(s, keys):
    if isinstance(keys, tuple):
        return all(str(s.get(k) or "").strip() for k in keys)
    return bool(str(s.get(keys) or "").strip())


def channel_state(s, channel):
    """"ready" (configured and switched on), "off" (configured, but the Connectors switch is off), "not_configured"."""
    for name, keys, switch in CHANNELS:
        if name == channel:
            if not _configured(s, keys):
                return "not_configured"
            return "ready" if (not switch or s.get(switch, "1") == "1") else "off"
    return "not_configured"


def channels(s):
    """The channels dispatch will actually use."""
    return [name for name, _, _ in CHANNELS if channel_state(s, name) == "ready"]


def _post(url, body, headers=None, verify=True, timeout=10):
    """POST JSON. Returns (ok, detail). TLS verification can be turned off for an on-box Splunk with a self-signed cert."""
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    ctx = None
    if url.lower().startswith("https") and not verify:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 - user-configured endpoint
            return (200 <= r.status < 300), f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}: {e.read()[:160].decode(errors='ignore')}"
    except Exception as e:  # noqa: BLE001
        return False, str(e)[:160]


def _generic(url, a):
    where = f"{a['ip']}{':' + str(a['port']) if a.get('port') else ''}"
    return _post(url, {"text": f"[EASM {a['severity'].upper()}] {a['title']} — {where}\n{a.get('detail', '')}",
                       "kind": a.get("kind"), "severity": a["severity"], "ip": a["ip"], "port": a.get("port"),
                       "title": a["title"], "detail": a.get("detail"), "at": a.get("at")})


def _teams(url, a):
    where = f"{a['ip']}{':' + str(a['port']) if a.get('port') else ''}"
    facts = [{"name": "Severity", "value": a["severity"].upper()}, {"name": "Asset", "value": where},
             {"name": "Type", "value": a.get("kind", "")}, {"name": "When", "value": a.get("at", "")}]
    card = {"@type": "MessageCard", "@context": "http://schema.org/extensions",
            "themeColor": _THEME.get(a["severity"], "5a6273"), "summary": a["title"],
            "title": f"[{a['severity'].upper()}] {a['title']}",
            "sections": [{"activityTitle": "External attack-surface alert", "facts": facts,
                          "text": a.get("detail", ""), "markdown": True}]}
    return _post(url, card)


def _splunk(url, token, a, s):
    url = url.rstrip("/")
    if not url.endswith("/services/collector") and "/services/collector" not in url:
        url += "/services/collector/event"
    event = {"event": {"source_type": "easm:alert", **a}, "sourcetype": s.get("splunk_sourcetype") or "easm:alert",
             "source": "external-asm", "index": s.get("splunk_index") or "main"}
    return _post(url, event, headers={"Authorization": f"Splunk {token}"}, verify=s.get("splunk_verify") == "1")


def dispatch(kind, severity, ip, port, title, detail, at=None):
    """Send one alert to every configured channel that is switched on.
    Returns {channel: (ok, detail)} for the channels it actually used (also useful for tests)."""
    s = db.get_settings()
    a = {"kind": kind, "severity": severity, "ip": ip, "port": port, "title": title, "detail": detail, "at": at or db.iso()}
    out = {}
    if channel_state(s, "webhook") == "ready":
        out["webhook"] = _generic(s["webhook_url"], a)
    if channel_state(s, "teams") == "ready":
        out["teams"] = _teams(s["teams_webhook_url"], a)
    if channel_state(s, "splunk") == "ready":
        out["splunk"] = _splunk(s["splunk_hec_url"], s["splunk_hec_token"], a, s)
    return out


def test(channel, s=None):
    """Send a single sample alert to one channel. Returns (ok, detail).

    Deliberately not gated on the channel's switch: the Test button is how an operator proves the wiring before
    turning the channel on, and a switched-off channel should still answer."""
    s = s or db.get_settings()
    a = {"kind": "test", "severity": "medium", "ip": "203.0.113.10", "port": 443,
         "title": "EASM test alert", "detail": "If you can see this, the channel is wired correctly.", "at": db.iso()}
    if channel == "webhook":
        if not s.get("webhook_url"):
            return False, "No webhook URL set"
        return _generic(s["webhook_url"], a)
    if channel == "teams":
        if not s.get("teams_webhook_url"):
            return False, "No Teams webhook URL set"
        return _teams(s["teams_webhook_url"], a)
    if channel == "splunk":
        if not (s.get("splunk_hec_url") and s.get("splunk_hec_token")):
            return False, "Splunk HEC URL and token are required"
        return _splunk(s["splunk_hec_url"], s["splunk_hec_token"], a, s)
    return False, "Unknown channel"
