"""Outside integrations: ticketing (Jira, ServiceNow), SIEM export (Splunk HEC, generic JSON webhook), a scheduled
inventory export and a scheduled summary report.

Configuration lives in the shared settings table (db.DEFAULT_SETTINGS); credentials are in db.SECRET_SETTINGS, so
they are sealed at rest and masked by the API. Every outbound call goes through `_http()` — one seam, mocked in tests.

Ticketing
  create_ticket(ref_kind, ref_id)    ref_kind is 'vuln' (a finding) or 'alert'. The ticket key, link and status are
                                     stored in `tickets` and copied onto the finding / alert row (ticket_key, ticket_url,
                                     ticket_status). One ticket per item per system: a second request returns the first.
  sync_tickets()                     pull each ticket's status back on demand.
  auto-rule (ticket_auto_enabled)    new confirmed findings at or above ticket_auto_min_severity get a ticket. It starts
                                     from the moment the rule is first seen on, so the backlog is never mass-ticketed.
SIEM export
  siem_push()                        new changes and new findings since the last push, to Splunk HEC (reusing the
                                     splunk_hec_* settings) and/or a generic JSON webhook (HMAC-signed when a secret is
                                     set). Each destination keeps its own cursor, advanced only after a 2xx answer.
Scheduled jobs (start_scheduler)     SIEM push every siem_push_minutes, inventory export every export_hours into
                                     <data>/exports, summary report every report_hours delivered by notify.dispatch.
"""
import base64
import calendar
import csv
import hashlib
import hmac
import io
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import timedelta

from . import db, evidence, notify

SCHEMA = """
CREATE TABLE IF NOT EXISTS tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, system TEXT NOT NULL, ref_kind TEXT NOT NULL, ref_id INTEGER NOT NULL,
  ticket_key TEXT, ticket_id TEXT, url TEXT, status TEXT, title TEXT, severity TEXT, auto INTEGER DEFAULT 0,
  error TEXT, created_at TEXT, synced_at TEXT, UNIQUE(ref_kind, ref_id, system));
CREATE TABLE IF NOT EXISTS integration_state (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS integration_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job TEXT, at TEXT, ok INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_integration_runs_job ON integration_runs(job, id);
"""
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "unknown": 0}
SYSTEMS = ("jira", "servicenow")
# connector names served by /api/easm/connectors/test/{name} -> what a passing check proves
CONNECTORS = {"jira": "connected", "servicenow": "connected", "siem_splunk": "delivered", "siem_webhook": "delivered",
              "inventory_export": "written", "summary_report": "delivered"}
_ready = set()


def ensure():
    if db.DB_PATH in _ready:
        return
    c = db.get_conn()
    c.executescript(SCHEMA)
    for table in ("vulns", "alerts"):
        cols = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
        for col in ("ticket_key", "ticket_url", "ticket_status"):
            if col not in cols:
                c.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT")
    c.commit()
    _ready.add(db.DB_PATH)


def _state(key, default=None):
    r = db.one("SELECT value FROM integration_state WHERE key=?", (key,))
    return r["value"] if r else default


def _set_state(key, value):
    c = db.get_conn()
    c.execute("INSERT INTO integration_state(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (key, str(value)))
    c.commit()


def _log(job, ok, detail):
    c = db.get_conn()
    c.execute("INSERT INTO integration_runs(job, at, ok, detail) VALUES (?,?,?,?)", (job, db.iso(), 1 if ok else 0, str(detail)[:500]))
    c.execute("DELETE FROM integration_runs WHERE id < (SELECT COALESCE(MAX(id),0) - 1000 FROM integration_runs)")
    c.commit()


# ------------------------------------------------------------------ HTTP (the single outbound seam)
def _http(method, url, body=None, headers=None, auth=None, verify=True, timeout=15):
    """One HTTP request. Returns (status, data) — data is parsed JSON when the answer is JSON, else text.
    status 0 means no answer (DNS / connect / TLS error) and data holds the reason."""
    hdrs = {"Accept": "application/json", **(headers or {})}
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    if auth:
        hdrs["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = None
    if url.lower().startswith("https") and isinstance(verify, str) and verify:
        import ssl   # verify against a private CA bundle (e.g. AD FS behind an internal PKI), hostname still checked
        ctx = ssl.create_default_context(cafile=verify)
    elif url.lower().startswith("https") and not verify:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 - admin-configured endpoint
            raw = r.read(2_000_000)
            status = r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(20000), e.code
    except Exception as e:  # noqa: BLE001
        return 0, f"{type(e).__name__}: {str(e)[:200]}"
    txt = raw.decode(errors="ignore")
    try:
        return status, json.loads(txt) if txt.strip() else {}
    except ValueError:
        return status, txt


def _err(status, data):
    """A short, human error for a non-2xx answer (Jira errorMessages/errors, ServiceNow error.message, HEC text)."""
    if status == 0:
        return f"unreachable ({data})"
    msg = ""
    if isinstance(data, dict):
        if data.get("errorMessages") or data.get("errors"):
            msg = "; ".join(data.get("errorMessages") or []) or json.dumps(data.get("errors"))
        elif isinstance(data.get("error"), dict):
            msg = str(data["error"].get("message") or data["error"].get("detail") or "")
        else:
            msg = str(data.get("text") or data.get("message") or data.get("error") or "")
    else:
        msg = re.sub(r"\s+", " ", str(data))
    msg = msg[:200]
    if status in (401, 403):
        return f"HTTP {status}: authentication rejected — check the user and token" + (f" ({msg})" if msg else "")
    return f"HTTP {status}" + (f": {msg}" if msg else "")


# ------------------------------------------------------------------ referenced items (finding / alert)
def _item(ref_kind, ref_id):
    if ref_kind == "vuln":
        r = db.one("""SELECT v.id, v.ip, v.port, v.vuln_id, v.name, v.severity, v.cvss, v.epss, v.kev, v.category, v.source,
                      v.status, v.remediation, v.first_seen, v.last_seen, h.hostname, h.owner FROM vulns v
                      LEFT JOIN hosts h ON h.ip=v.ip WHERE v.id=?""", (ref_id,))
        if not r:
            return None
        where = f"{r['ip']}{':' + str(r['port']) if r['port'] else ''}"
        lines = [f"Finding: {r['name'] or r['vuln_id']} ({r['vuln_id']})", f"Asset: {where}" + (f" ({r['hostname']})" if r["hostname"] else ""),
                 f"Severity: {(r['severity'] or 'info').upper()}" + (f"  CVSS {r['cvss']}" if r["cvss"] else "") +
                 (f"  EPSS {round((r['epss'] or 0) * 100)}%" if r["epss"] else "") + ("  CISA KEV: yes" if r["kev"] else ""),
                 f"Category: {r['category'] or '—'}", f"Evidence: {evidence.classify(r['source'])} (engines: {r['source'] or '—'})",
                 f"First seen: {r['first_seen']}  Last seen: {r['last_seen']}"]
        if r["remediation"]:
            lines.append(f"Remediation: {r['remediation']}")
        lines.append(f"Source: External ASM finding #{r['id']}")
        return {"title": f"[EASM {(r['severity'] or 'info').upper()}] {r['name'] or r['vuln_id']} — {where}"[:250],
                "severity": (r["severity"] or "info").lower(), "description": "\n".join(lines), "ip": r["ip"], "port": r["port"],
                "owner": r["owner"] or ""}
    if ref_kind == "alert":
        r = db.one("SELECT id, at, kind, severity, ip, port, title, detail, status FROM alerts WHERE id=?", (ref_id,))
        if not r:
            return None
        where = f"{r['ip']}{':' + str(r['port']) if r['port'] else ''}"
        lines = [f"Alert: {r['title']}", f"Asset: {where}", f"Severity: {(r['severity'] or 'info').upper()}", f"Type: {r['kind']}",
                 f"Raised: {r['at']}", f"Detail: {r['detail'] or '—'}", f"Source: External ASM alert #{r['id']}"]
        return {"title": f"[EASM {(r['severity'] or 'info').upper()}] {r['title']} — {where}"[:250],
                "severity": (r["severity"] or "info").lower(), "description": "\n".join(lines), "ip": r["ip"], "port": r["port"], "owner": ""}
    return None


# ------------------------------------------------------------------ Jira
def _jira_auth(s):
    """Jira Cloud: e-mail + API token (basic). Jira Server / Data Center: personal access token (bearer), no e-mail."""
    if s.get("jira_email"):
        return {"auth": (s["jira_email"], s.get("jira_token") or "")}
    return {"headers": {"Authorization": f"Bearer {s.get('jira_token') or ''}"}}


def _jira_base(s):
    return str(s.get("jira_url") or "").rstrip("/")


def jira_create(s, item):
    base = _jira_base(s)
    if not (base and s.get("jira_token") and s.get("jira_project")):
        return None, "Jira URL, token and project key are required"
    body = {"fields": {"project": {"key": s["jira_project"].strip()}, "summary": item["title"],
                       "description": item["description"], "issuetype": {"name": s.get("jira_issue_type") or "Task"},
                       "labels": ["easm", f"easm-{item['severity']}"]}}
    st, data = _http("POST", f"{base}/rest/api/2/issue", body, verify=s.get("jira_verify", "1") == "1", **_jira_auth(s))
    if st in (200, 201) and isinstance(data, dict) and data.get("key"):
        return {"key": data["key"], "id": str(data.get("id") or ""), "url": f"{base}/browse/{data['key']}", "status": "Created"}, None
    return None, _err(st, data)


def jira_status(s, key):
    st, data = _http("GET", f"{_jira_base(s)}/rest/api/2/issue/{urllib.request.quote(key)}?fields=status",
                     verify=s.get("jira_verify", "1") == "1", **_jira_auth(s))
    if st == 200 and isinstance(data, dict):
        return (((data.get("fields") or {}).get("status") or {}).get("name") or "unknown"), None
    return None, _err(st, data)


def jira_test(s):
    base = _jira_base(s)
    if not (base and s.get("jira_token")):
        return False, "Jira URL and API token are required"
    kw = dict(verify=s.get("jira_verify", "1") == "1", **_jira_auth(s))
    st, data = _http("GET", f"{base}/rest/api/2/myself", **kw)
    if st != 200:
        return False, _err(st, data)
    who = (data.get("displayName") or data.get("emailAddress") or data.get("name") or "user") if isinstance(data, dict) else "user"
    if s.get("jira_project"):
        st, pdata = _http("GET", f"{base}/rest/api/2/project/{urllib.request.quote(s['jira_project'].strip())}", **kw)
        if st != 200:
            return False, f"Authenticated as {who}, but project {s['jira_project']}: {_err(st, pdata)}"
        return True, f"Authenticated as {who}; project {s['jira_project']} is visible"
    return True, f"Authenticated as {who} (set a project key to create tickets)"


# ------------------------------------------------------------------ ServiceNow
_SN_URGENCY = {"critical": ("1", "1"), "high": ("1", "2"), "medium": ("2", "2"), "low": ("3", "3"), "info": ("3", "3")}


def _sn_table(s):
    t = str(s.get("servicenow_table") or "incident").strip()
    return t if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", t) else ""


def _sn_kw(s):
    return {"auth": (s.get("servicenow_user") or "", s.get("servicenow_pass") or ""), "verify": s.get("servicenow_verify", "1") == "1"}


def servicenow_create(s, item, ref):
    base, table = str(s.get("servicenow_url") or "").rstrip("/"), _sn_table(s)
    if not (base and table and s.get("servicenow_user") and s.get("servicenow_pass")):
        return None, "ServiceNow URL, table, user and password are required"
    urg, imp = _SN_URGENCY.get(item["severity"], ("3", "3"))
    body = {"short_description": item["title"][:160], "description": item["description"], "urgency": urg, "impact": imp,
            "correlation_id": f"aether-easm-{ref}", "correlation_display": "External ASM"}
    st, data = _http("POST", f"{base}/api/now/table/{table}", body, **_sn_kw(s))
    res = (data or {}).get("result") if isinstance(data, dict) else None
    if st in (200, 201) and isinstance(res, dict) and res.get("sys_id"):
        number = res.get("number") or res["sys_id"]
        return {"key": number, "id": res["sys_id"], "url": f"{base}/nav_to.do?uri={table}.do?sys_id={res['sys_id']}",
                "status": str(res.get("state") or "New")}, None
    return None, _err(st, data)


_SN_STATE = {"1": "New", "2": "In Progress", "3": "On Hold", "6": "Resolved", "7": "Closed", "8": "Canceled"}


def servicenow_status(s, sys_id):
    base, table = str(s.get("servicenow_url") or "").rstrip("/"), _sn_table(s)
    st, data = _http("GET", f"{base}/api/now/table/{table}/{urllib.request.quote(sys_id)}?sysparm_fields=state,number&sysparm_display_value=true",
                     **_sn_kw(s))
    res = (data or {}).get("result") if isinstance(data, dict) else None
    if st == 200 and isinstance(res, dict):
        v = str(res.get("state") or "unknown")
        return _SN_STATE.get(v, v), None
    return None, _err(st, data)


def servicenow_test(s):
    base, table = str(s.get("servicenow_url") or "").rstrip("/"), _sn_table(s)
    if not (base and s.get("servicenow_user") and s.get("servicenow_pass")):
        return False, "ServiceNow URL, user and password are required"
    if not table:
        return False, "ServiceNow table must be a table name such as incident"
    st, data = _http("GET", f"{base}/api/now/table/{table}?sysparm_limit=1&sysparm_fields=sys_id", **_sn_kw(s))
    if st == 200:
        return True, f"Authenticated as {s['servicenow_user']}; table {table} is readable"
    return False, _err(st, data)


# ------------------------------------------------------------------ tickets
def enabled_systems(s):
    return [x for x in SYSTEMS if s.get(f"{x}_enabled") == "1"]


def _ticket_view(r):
    return r and {k: r[k] for k in ("id", "system", "ref_kind", "ref_id", "ticket_key", "url", "status", "title", "severity",
                                     "auto", "error", "created_at", "synced_at")}


def _stamp_ref(ref_kind, ref_id, key, url, status):
    table = {"vuln": "vulns", "alert": "alerts"}[ref_kind]
    db.get_conn().execute(f"UPDATE {table} SET ticket_key=?, ticket_url=?, ticket_status=? WHERE id=?", (key, url, status, ref_id))


def create_ticket(ref_kind, ref_id, system=None, s=None, auto=False):
    """Open a ticket for a finding ('vuln') or an alert. Returns {ok, ticket, existing?, detail?}."""
    ensure()
    s = s or db.get_settings()
    if ref_kind not in ("vuln", "alert"):
        return {"ok": False, "detail": "ref_kind must be vuln or alert"}
    systems = enabled_systems(s)
    system = system or (systems[0] if systems else "")
    if system not in SYSTEMS:
        return {"ok": False, "detail": "No ticketing system is turned on (Connectors → Jira or ServiceNow)"}
    if system not in systems:
        return {"ok": False, "detail": f"{system} is turned off on the Connectors page"}
    prev = db.one("SELECT * FROM tickets WHERE ref_kind=? AND ref_id=? AND system=?", (ref_kind, ref_id, system))
    if prev and prev.get("ticket_key"):
        return {"ok": True, "existing": True, "ticket": _ticket_view(prev)}
    item = _item(ref_kind, ref_id)
    if not item:
        return {"ok": False, "detail": f"No such {ref_kind}"}
    if system == "jira":
        res, err = jira_create(s, item)
    else:
        res, err = servicenow_create(s, item, f"{ref_kind}-{ref_id}")
    c = db.get_conn()
    t = db.iso()
    c.execute("""INSERT INTO tickets(system, ref_kind, ref_id, ticket_key, ticket_id, url, status, title, severity, auto, error, created_at, synced_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(ref_kind, ref_id, system) DO UPDATE SET ticket_key=excluded.ticket_key, ticket_id=excluded.ticket_id,
                 url=excluded.url, status=excluded.status, error=excluded.error, created_at=excluded.created_at, synced_at=excluded.synced_at""",
              (system, ref_kind, ref_id, (res or {}).get("key"), (res or {}).get("id"), (res or {}).get("url"), (res or {}).get("status"),
               item["title"], item["severity"], 1 if auto else 0, err, t, t if res else None))
    if res:
        _stamp_ref(ref_kind, ref_id, res["key"], res["url"], res["status"])
    c.commit()
    row = db.one("SELECT * FROM tickets WHERE ref_kind=? AND ref_id=? AND system=?", (ref_kind, ref_id, system))
    return {"ok": bool(res), "ticket": _ticket_view(row), **({"detail": err} if err else {})}


def sync_tickets(ids=None, s=None, limit=200):
    """Pull the current status of tickets (all with a key, or the given ticket ids) back from the ticketing system."""
    ensure()
    s = s or db.get_settings()
    w, p = ["COALESCE(ticket_key,'')!=''"], []
    if ids:
        w.append(f"id IN ({','.join('?' * len(ids))})")
        p += [int(i) for i in ids]
    rows = db.rows(f"SELECT * FROM tickets WHERE {' AND '.join(w)} ORDER BY COALESCE(synced_at,'') LIMIT ?", p + [limit])
    out = {"synced": 0, "failed": 0, "changed": 0, "errors": []}
    c = db.get_conn()
    for r in rows:
        if r["system"] == "jira":
            status, err = jira_status(s, r["ticket_key"])
        else:
            status, err = servicenow_status(s, r["ticket_id"] or r["ticket_key"])
        if err:
            out["failed"] += 1
            out["errors"].append(f"{r['ticket_key']}: {err}")
            c.execute("UPDATE tickets SET error=? WHERE id=?", (err, r["id"]))
            continue
        out["synced"] += 1
        if status != r["status"]:
            out["changed"] += 1
        c.execute("UPDATE tickets SET status=?, synced_at=?, error=NULL WHERE id=?", (status, db.iso(), r["id"]))
        _stamp_ref(r["ref_kind"], r["ref_id"], r["ticket_key"], r["url"], status)
    c.commit()
    out["errors"] = out["errors"][:20]
    return out


def auto_ticket_tick(s=None, cap=20):
    """The auto-rule: ticket new confirmed findings at or above the minimum severity. The first pass only records
    where 'new' starts, so switching the rule on never opens tickets for the existing backlog."""
    ensure()
    s = s or db.get_settings()
    if s.get("ticket_auto_enabled") != "1":
        return {"skipped": "auto-rule off"}
    system = s.get("ticket_auto_system") or "jira"
    if system not in enabled_systems(s):
        return {"skipped": f"{system} is not turned on"}
    top = db.one("SELECT COALESCE(MAX(id),0) n FROM vulns")["n"]
    cur = _state("auto_ticket_vuln_cursor")
    if cur is None:
        _set_state("auto_ticket_vuln_cursor", top)
        return {"started_at": top, "created": 0}
    floor = SEV_RANK.get(s.get("ticket_auto_min_severity") or "critical", 4)
    sevs = [k for k, v in SEV_RANK.items() if v >= floor and k != "unknown"]
    rows = db.rows(f"""SELECT id FROM vulns WHERE id>? AND status='open' AND vuln_id NOT LIKE 'telco-exposure-%'
                       AND lower(severity) IN ({','.join('?' * len(sevs))}) AND {evidence.counted_sql('source')}
                       ORDER BY id LIMIT ?""", [int(cur)] + sevs + [cap])
    created, failed = 0, 0
    last = int(cur)
    for r in rows:
        res = create_ticket("vuln", r["id"], system, s, auto=True)
        if res.get("ok") and not res.get("existing"):
            created += 1
        elif not res.get("ok"):
            failed += 1
        last = r["id"]
    # nothing left above the floor between the cursor and the newest row: move the cursor to the top
    if len(rows) < cap:
        last = max(last, top)
    _set_state("auto_ticket_vuln_cursor", last)
    return {"created": created, "failed": failed, "cursor": last}


# ------------------------------------------------------------------ SIEM export
def _hec_url(s):
    url = str(s.get("splunk_hec_url") or "").rstrip("/")
    if url and "/services/collector" not in url:
        url += "/services/collector/event"
    return url


def _events_since(change_cursor, vuln_cursor, limit):
    changes = db.rows("""SELECT id, at, ip, port, kind, severity, detail, scan_id FROM changes WHERE id>? ORDER BY id LIMIT ?""",
                      (change_cursor, limit))
    vulns = db.rows("""SELECT id, ip, port, vuln_id, name, severity, cvss, epss, kev, category, source, status, first_seen, last_seen,
                       remediation FROM vulns WHERE id>? AND vuln_id NOT LIKE 'telco-exposure-%' ORDER BY id LIMIT ?""", (vuln_cursor, limit))
    for v in vulns:
        v["evidence"] = evidence.classify(v["source"])
    return changes, vulns


def _hec_send(s, events):
    """events: [(sourcetype, epoch, payload)] -> (ok, detail). HEC accepts concatenated JSON objects in one POST."""
    url, token = _hec_url(s), s.get("splunk_hec_token")
    if not (url and token):
        return False, "Splunk HEC URL and token are required (Connectors → Splunk)"
    body = "\n".join(json.dumps({"time": ts, "event": ev, "sourcetype": st, "source": "vuln-console-easm",
                                 "index": s.get("splunk_index") or "main"}) for st, ts, ev in events).encode()
    st, data = _http("POST", url, body, headers={"Authorization": f"Splunk {token}"}, verify=s.get("splunk_verify") == "1")
    return (200 <= st < 300), (f"HTTP {st}" if 200 <= st < 300 else _err(st, data))


def _webhook_send(s, events):
    url = s.get("siem_webhook_url")
    if not url:
        return False, "Webhook URL is required"
    payload = json.dumps({"source": "vuln-console-easm", "sent_at": db.iso(), "count": len(events),
                          "events": [{"type": st.split(":")[-1], "at": ts, **ev} for st, ts, ev in events]}).encode()
    headers = {}
    if s.get("siem_webhook_secret"):
        sig = hmac.new(s["siem_webhook_secret"].encode(), payload, hashlib.sha256).hexdigest()
        headers["X-EASM-Signature"] = f"sha256={sig}"
    st, data = _http("POST", url, payload, headers=headers)
    return (200 <= st < 300), (f"HTTP {st}" if 200 <= st < 300 else _err(st, data))


def _epoch(iso):
    try:
        return calendar.timegm(time.strptime(str(iso), db.ISO))
    except (TypeError, ValueError):
        return int(time.time())


def siem_destinations(s):
    out = []
    if s.get("siem_splunk_enabled") == "1":
        out.append("splunk")
    if s.get("siem_webhook_enabled") == "1":
        out.append("webhook")
    return out


def siem_push(s=None, limit=500, chunk=100):
    """Push new changes and new findings to every enabled SIEM destination. Returns {dest: {ok, sent, detail}}.
    The first push to a destination starts from 'now' (it does not replay the whole history)."""
    ensure()
    s = s or db.get_settings()
    out = {}
    for dest in siem_destinations(s):
        ck, vk = f"siem_{dest}_change_cursor", f"siem_{dest}_vuln_cursor"
        if _state(ck) is None:
            _set_state(ck, db.one("SELECT COALESCE(MAX(id),0) n FROM changes")["n"])
            _set_state(vk, db.one("SELECT COALESCE(MAX(id),0) n FROM vulns")["n"])
            out[dest] = {"ok": True, "sent": 0, "detail": "cursor initialised; new events from now on are pushed"}
            continue
        changes, vulns = _events_since(int(_state(ck)), int(_state(vk)), limit)
        events = [("easm:change", _epoch(c["at"]), {"kind": "change", **c}) for c in changes] + \
                 [("easm:finding", _epoch(v["first_seen"]), {"kind": "finding", **v}) for v in vulns]
        sent, ok, detail = 0, True, "nothing new"
        send = _hec_send if dest == "splunk" else _webhook_send
        for i in range(0, len(events), chunk):
            part = events[i:i + chunk]
            ok, detail = send(s, part)
            if not ok:
                break
            sent += len(part)
            # advance each cursor past what this chunk delivered
            cmax = max([e[2]["id"] for e in part if e[0] == "easm:change"] or [0])
            vmax = max([e[2]["id"] for e in part if e[0] == "easm:finding"] or [0])
            if cmax:
                _set_state(ck, max(int(_state(ck)), cmax))
            if vmax:
                _set_state(vk, max(int(_state(vk)), vmax))
        out[dest] = {"ok": ok, "sent": sent, "detail": detail if not ok else f"{sent} events delivered" if sent else "nothing new"}
    return out or {"skipped": "no SIEM destination is turned on"}


def siem_test(dest, s):
    ev = [("easm:test", int(time.time()), {"kind": "test", "title": "External ASM SIEM export test",
                                           "detail": "If you can see this, the export is wired correctly."})]
    if dest == "siem_splunk":
        return _hec_send(s, ev)
    return _webhook_send(s, ev)


# ------------------------------------------------------------------ inventory export
def export_dir():
    return os.environ.get("EASM_EXPORT_DIR") or os.path.join(os.path.dirname(db.DB_PATH), "exports")


_HOST_COLS = ["ip", "hostname", "seed", "up", "os_guess", "open_ports", "services", "open_vulns", "worst_severity", "risk",
              "attribution", "owner", "lob", "tags", "asn", "asn_holder", "org", "country", "cdn", "ticketed", "first_seen", "last_seen"]
_DOMAIN_COLS = ["name", "type", "seed", "ips", "attribution", "source", "first_seen", "last_seen"]


def inventory():
    hosts = db.rows("""SELECT h.ip, h.hostname, t.value seed, h.up, h.os_guess, h.open_ports, h.risk, h.attribution, h.owner, h.lob,
                       h.tags, h.asn, h.asn_holder, h.org, h.country, h.cdn, h.first_seen, h.last_seen,
                       (SELECT GROUP_CONCAT(p.port || '/' || p.proto || COALESCE(' ' || NULLIF(p.service,''), ''), '; ')
                          FROM ports p WHERE p.ip=h.ip AND p.state='open') services,
                       (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND v.status='open') open_vulns,
                       (SELECT v.severity FROM vulns v WHERE v.ip=h.ip AND v.status='open' ORDER BY CASE v.severity
                          WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC LIMIT 1) worst_severity,
                       (SELECT COUNT(*) FROM vulns v WHERE v.ip=h.ip AND COALESCE(v.ticket_key,'')!='') ticketed
                       FROM hosts h LEFT JOIN targets t ON t.id=h.target_id ORDER BY h.risk DESC, h.ip""")
    domains = [{"name": t["value"], "type": "seed", "seed": t["value"], "ips": "", "attribution": "owned", "source": "seed",
                "first_seen": t["created_at"], "last_seen": t["last_scan_at"]}
               for t in db.rows("SELECT value, created_at, last_scan_at FROM targets WHERE kind='host'")]
    for r in db.rows("""SELECT s.host, t.value seed, s.ips, s.attribution, s.source, s.first_seen, s.last_seen FROM subdomains s
                        LEFT JOIN targets t ON t.id=s.target_id ORDER BY s.host"""):
        from .attribution import split_ips
        domains.append({"name": r["host"], "type": "subdomain", "seed": r["seed"], "ips": ", ".join(split_ips(r["ips"])),
                        "attribution": r["attribution"], "source": r["source"], "first_seen": r["first_seen"], "last_seen": r["last_seen"]})
    return hosts, domains


def _csv(rows, cols):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    for r in rows:
        # neutralise spreadsheet formula injection from scanned text (titles, banners, hostnames)
        w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@") else v) for k, v in r.items()})
    return buf.getvalue()


_EXPORT_NAME = re.compile(r"^easm-inventory-(hosts|domains|all)-\d{8}T\d{6}Z\.(csv|json)$")


def export_inventory(s=None, fmt=None, keep=None):
    """Write the inventory to <data>/exports. Returns {ok, files:[name], detail}."""
    ensure()
    s = s or db.get_settings()
    fmt = fmt or s.get("export_format") or "csv"
    keep = int(keep or s.get("export_keep") or 30)
    d = export_dir()
    os.makedirs(d, exist_ok=True)
    hosts, domains = inventory()
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    files = []
    if fmt in ("csv", "both"):
        for name, rows, cols in (("hosts", hosts, _HOST_COLS), ("domains", domains, _DOMAIN_COLS)):
            fn = f"easm-inventory-{name}-{stamp}.csv"
            with open(os.path.join(d, fn), "w", encoding="utf-8", newline="") as fh:
                fh.write(_csv(rows, cols))
            files.append(fn)
    if fmt in ("json", "both"):
        fn = f"easm-inventory-all-{stamp}.json"
        with open(os.path.join(d, fn), "w", encoding="utf-8") as fh:
            json.dump({"generated": db.iso(), "hosts": hosts, "domains": domains}, fh, default=str)
        files.append(fn)
    # retention: keep the newest `keep` files of each kind
    for kind in ("hosts", "domains", "all"):
        mine = sorted(f for f in os.listdir(d) if _EXPORT_NAME.match(f) and f.startswith(f"easm-inventory-{kind}-"))
        for old in mine[:-keep] if keep > 0 else []:
            os.remove(os.path.join(d, old))
    return {"ok": True, "files": files, "detail": f"{len(hosts)} hosts, {len(domains)} domains → {', '.join(files)}"}


def list_exports():
    d = export_dir()
    if not os.path.isdir(d):
        return []
    out = []
    for f in sorted(os.listdir(d), reverse=True):
        if _EXPORT_NAME.match(f):
            st = os.stat(os.path.join(d, f))
            out.append({"name": f, "size": st.st_size, "at": time.strftime(db.ISO, time.gmtime(st.st_mtime))})
    return out


def export_path(name):
    if not _EXPORT_NAME.match(name or ""):
        return None
    p = os.path.join(export_dir(), name)
    return p if os.path.isfile(p) else None


def export_test(s):
    d = export_dir()
    try:
        os.makedirs(d, exist_ok=True)
        probe = os.path.join(d, ".write-test")
        with open(probe, "w") as fh:
            fh.write("ok")
        os.remove(probe)
    except OSError as e:
        return False, f"Export folder {d} is not writable: {e}"
    hosts, domains = inventory()
    return True, f"Export folder {d} is writable; the next export holds {len(hosts)} hosts and {len(domains)} domains"


# ------------------------------------------------------------------ summary report
def build_report(hours=168):
    ensure()
    since = db.iso(db.now() - timedelta(hours=hours))
    one = lambda sql, p=(): (db.one(sql, p) or {}).get("n") or 0  # noqa: E731
    sev = {r["severity"]: r["n"] for r in db.rows(
        f"SELECT lower(severity) severity, COUNT(*) n FROM vulns WHERE status='open' AND vuln_id NOT LIKE 'telco-exposure-%' AND {evidence.counted_sql('source')} GROUP BY 1")}
    new_sev = {r["severity"]: r["n"] for r in db.rows(
        "SELECT lower(severity) severity, COUNT(*) n FROM vulns WHERE first_seen>=? AND vuln_id NOT LIKE 'telco-exposure-%' GROUP BY 1", (since,))}
    changes = {r["kind"]: r["n"] for r in db.rows("SELECT kind, COUNT(*) n FROM changes WHERE at>=? GROUP BY kind ORDER BY n DESC", (since,))}
    rep = {
        "period_hours": hours, "since": since, "generated": db.iso(),
        "seeds": one("SELECT COUNT(*) n FROM targets WHERE enabled=1"),
        "hosts_up": one("SELECT COUNT(*) n FROM hosts WHERE up=1"),
        "open_ports": one("SELECT COUNT(*) n FROM ports WHERE state='open'"),
        "open_findings": sev, "new_findings": new_sev, "changes": changes,
        "open_alerts": one("SELECT COUNT(*) n FROM alerts WHERE status='open'"),
        "scans": one("SELECT COUNT(*) n FROM scans WHERE started_at>=?", (since,)),
        "tickets_opened": one("SELECT COUNT(*) n FROM tickets WHERE created_at>=? AND COALESCE(ticket_key,'')!=''", (since,)),
        "top_hosts": db.rows("SELECT ip, hostname, risk, open_ports FROM hosts WHERE up=1 ORDER BY risk DESC LIMIT 5"),
    }
    try:
        from . import attribution
        attribution.ensure()
        rep["attribution_pending"] = one("SELECT COUNT(*) n FROM attribution_candidates WHERE status='pending'")
    except Exception:  # noqa: BLE001
        rep["attribution_pending"] = 0
    return rep


def report_text(rep):
    order = ["critical", "high", "medium", "low", "info"]
    fmt = lambda d: ", ".join(f"{d[k]} {k}" for k in order if d.get(k)) or "none"  # noqa: E731
    days = rep["period_hours"] / 24
    lines = [f"Surface: {rep['seeds']} seeds, {rep['hosts_up']} live hosts, {rep['open_ports']} open ports.",
             f"Open confirmed findings: {fmt(rep['open_findings'])}.",
             f"New findings in the last {days:g} days: {fmt(rep['new_findings'])}.",
             "Changes: " + (", ".join(f"{n} {k}" for k, n in list(rep["changes"].items())[:8]) or "none") + ".",
             f"Open alerts: {rep['open_alerts']}. Scans run: {rep['scans']}. Tickets opened: {rep['tickets_opened']}. "
             f"Attribution candidates awaiting review: {rep.get('attribution_pending', 0)}."]
    if rep["top_hosts"]:
        lines.append("Riskiest hosts: " + "; ".join(f"{h['ip']}{' (' + h['hostname'] + ')' if h['hostname'] else ''} risk {h['risk']}"
                                                   for h in rep["top_hosts"]) + ".")
    return "\n".join(lines)


def _channels(s):
    """The alert channels the summary can travel on — the same answer notify.dispatch uses, so the report never
    claims a channel that the Connectors switch has turned off."""
    return notify.channels(s)


def send_report(s=None):
    """Deliver the summary through the existing alert channels (notify.dispatch). Returns (ok, detail)."""
    s = s or db.get_settings()
    if not _channels(s):
        off = [n for n, _, _ in notify.CHANNELS if notify.channel_state(s, n) == "off"]
        if off:
            return False, ("Configured but switched off on the Connectors page: " + ", ".join(off))
        return False, "No delivery channel configured — set a webhook, Teams or Splunk HEC on the Connectors page"
    hours = int(s.get("report_hours") or 168)
    rep = build_report(hours)
    res = notify.dispatch("report", "info", "summary", None, f"External ASM summary — last {hours // 24 or hours} "
                          f"{'days' if hours >= 24 else 'hours'}", report_text(rep))
    ok = any(v[0] for v in res.values())
    return ok, "; ".join(f"{k}: {'delivered' if v[0] else v[1]}" for k, v in res.items())


# ------------------------------------------------------------------ self-tests (Connectors page)
def self_test(name, s=None):
    ensure()
    s = s or db.get_settings()
    try:
        if name == "jira":
            ok, detail = jira_test(s)
        elif name == "servicenow":
            ok, detail = servicenow_test(s)
        elif name in ("siem_splunk", "siem_webhook"):
            if name == "siem_webhook" and not s.get("siem_webhook_url"):
                ok, detail = False, "Webhook URL is required"
            else:
                ok, detail = siem_test(name, s)
        elif name == "inventory_export":
            ok, detail = export_test(s)
        elif name == "summary_report":
            ok, detail = send_report(s)
        else:
            return {"ok": False, "detail": f"Unknown connector: {name}", "proves": "unconfigured", "quota": None}
    except Exception as e:  # noqa: BLE001
        ok, detail = False, f"Test failed: {str(e)[:300]}"
    unconfigured = not ok and re.search(r"required|not configured|No delivery channel", detail or "")
    return {"ok": ok, "detail": detail, "quota": None,
            "proves": CONNECTORS[name] if ok else ("unconfigured" if unconfigured else "unreachable")}


# ------------------------------------------------------------------ scheduler
_sched = {"thread": None, "stop": threading.Event()}


def _due(job, minutes):
    last = _state(f"last_run_{job}")
    return minutes > 0 and (not last or last <= db.iso(db.now() - timedelta(minutes=minutes)))


def tick(s=None):
    """One scheduler pass. Each job runs when it is switched on and its interval has passed."""
    ensure()
    s = s or db.get_settings()
    ran = {}
    jobs = [
        ("siem", siem_destinations(s) and int(s.get("siem_push_minutes") or 0), lambda: siem_push(s)),
        ("export", s.get("export_enabled") == "1" and int(s.get("export_hours") or 24) * 60, lambda: export_inventory(s)),
        ("report", s.get("report_enabled") == "1" and int(s.get("report_hours") or 168) * 60, lambda: send_report(s)),
        ("auto_ticket", s.get("ticket_auto_enabled") == "1" and 1, lambda: auto_ticket_tick(s)),
    ]
    for job, minutes, fn in jobs:
        if not minutes or not _due(job, int(minutes)):
            continue
        _set_state(f"last_run_{job}", db.iso())
        try:
            res = fn()
            if isinstance(res, tuple):
                ok, detail = res
            elif isinstance(res, dict):
                ok = res.get("ok", all(v.get("ok", True) for v in res.values() if isinstance(v, dict)))
                detail = res.get("detail") or json.dumps(res, default=str)[:400]
            else:
                ok, detail = True, str(res)
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"{type(e).__name__}: {str(e)[:300]}"
        _log(job, ok, detail)
        ran[job] = {"ok": ok, "detail": detail}
    return ran


def _loop():
    while not _sched["stop"].wait(60):
        try:
            tick()
        except Exception:  # noqa: BLE001 — a broken integration must never take the app down
            pass


def start_scheduler():
    if os.environ.get("EASM_INTEGRATIONS_SCHEDULER", "1") == "0":
        return
    if _sched["thread"] and _sched["thread"].is_alive():
        return
    _sched["stop"].clear()
    _sched["thread"] = threading.Thread(target=_loop, name="easm-integrations", daemon=True)
    _sched["thread"].start()


def status(s=None):
    ensure()
    s = s or db.get_settings()
    last = {r["job"]: r for r in db.rows("""SELECT job, at, ok, detail FROM integration_runs WHERE id IN
                                            (SELECT MAX(id) FROM integration_runs GROUP BY job)""")}
    return {
        "ticketing": {"systems": enabled_systems(s), "auto": s.get("ticket_auto_enabled") == "1",
                      "auto_system": s.get("ticket_auto_system"), "auto_min_severity": s.get("ticket_auto_min_severity"),
                      "open": (db.one("SELECT COUNT(*) n FROM tickets WHERE COALESCE(ticket_key,'')!=''") or {}).get("n", 0)},
        "siem": {"destinations": siem_destinations(s), "every_minutes": int(s.get("siem_push_minutes") or 0)},
        "export": {"enabled": s.get("export_enabled") == "1", "every_hours": int(s.get("export_hours") or 24),
                   "format": s.get("export_format") or "csv", "dir": export_dir(), "files": list_exports()[:10]},
        "report": {"enabled": s.get("report_enabled") == "1", "every_hours": int(s.get("report_hours") or 168),
                   "channels": _channels(s)},
        "last_runs": last,
    }


# ------------------------------------------------------------------ HTTP routes
def _router():
    from fastapi import APIRouter, Body, HTTPException, Request
    from fastapi.responses import FileResponse

    r = APIRouter()

    def admin_only(request):
        """Pushing data out of the platform is an admin action, like the alert-channel tests (auth.py policy)."""
        try:
            from . import auth
            who = auth.principal(request)
            if who and auth.RANK.get(who.get("role"), 0) < auth.RANK["admin"]:
                raise HTTPException(403, "Admin role required")
        except ImportError:
            pass

    @r.get("/api/easm/integrations/status")
    def integrations_status():
        return status()

    @r.get("/api/easm/integrations/runs")
    def integration_runs(job: str = "", limit: int = 100):
        ensure()
        w, p = ("WHERE job=?", [job]) if job else ("", [])
        return {"rows": db.rows(f"SELECT * FROM integration_runs {w} ORDER BY id DESC LIMIT ?", p + [min(max(limit, 1), 1000)])}

    @r.get("/api/easm/tickets")
    def tickets(ref_kind: str = "", ref_id: int = 0, system: str = "", limit: int = 500):
        ensure()
        w, p = ["1=1"], []
        if ref_kind:
            w.append("ref_kind=?"); p.append(ref_kind)
        if ref_id:
            w.append("ref_id=?"); p.append(ref_id)
        if system:
            w.append("system=?"); p.append(system)
        rows = db.rows(f"SELECT * FROM tickets WHERE {' AND '.join(w)} ORDER BY id DESC LIMIT ?", p + [min(max(limit, 1), 5000)])
        return {"rows": [_ticket_view(x) for x in rows], "total": len(rows), "systems": enabled_systems(db.get_settings())}

    @r.post("/api/easm/tickets")
    def new_ticket(data: dict = Body(default={})):
        ref_kind = str(data.get("ref_kind") or "")
        try:
            ref_id = int(data.get("ref_id"))
        except (TypeError, ValueError):
            raise HTTPException(400, "ref_id must be a number")
        system = str(data.get("system") or "") or None
        if system and system not in SYSTEMS:
            raise HTTPException(400, "system must be jira or servicenow")
        res = create_ticket(ref_kind, ref_id, system)
        if not res["ok"] and not res.get("ticket"):
            raise HTTPException(404 if (res.get("detail") or "").startswith("No such") else 400, res.get("detail") or "Ticket not created")
        return res

    @r.post("/api/easm/tickets/sync")
    def sync(data: dict = Body(default={})):
        ids = data.get("ids") or ([data["id"]] if data.get("id") else None)
        return {"ok": True, **sync_tickets(ids)}

    @r.post("/api/easm/siem/push")
    def push_now(request: Request):
        admin_only(request)
        res = siem_push()
        _log("siem", all(v.get("ok", True) for v in res.values() if isinstance(v, dict)), json.dumps(res, default=str)[:400])
        return res

    @r.get("/api/easm/exports")
    def exports():
        return {"rows": list_exports(), "dir": export_dir()}

    @r.post("/api/easm/exports/run")
    def export_now(request: Request, data: dict = Body(default={})):
        admin_only(request)
        fmt = data.get("format")
        if fmt and fmt not in ("csv", "json", "both"):
            raise HTTPException(400, "format must be csv, json or both")
        res = export_inventory(fmt=fmt)
        _log("export", res["ok"], res["detail"])
        return res

    @r.get("/api/easm/exports/{name}")
    def export_file(name: str):
        p = export_path(name)
        if not p:
            raise HTTPException(404, "No such export")
        return FileResponse(p, filename=name, media_type="application/json" if name.endswith(".json") else "text/csv")

    @r.get("/api/easm/report/preview")
    def report_preview(hours: int = 0):
        h = hours or int(db.get_settings().get("report_hours") or 168)
        rep = build_report(min(max(h, 1), 24 * 365))
        return {"report": rep, "text": report_text(rep)}

    @r.post("/api/easm/report/send")
    def report_send(request: Request):
        admin_only(request)
        ok, detail = send_report()
        _log("report", ok, detail)
        return {"ok": ok, "detail": detail}

    return r


router = _router()
