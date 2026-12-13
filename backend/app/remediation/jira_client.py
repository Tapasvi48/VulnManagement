"""Minimal Jira REST API v3 client for the Jira remediation channel.

Authentication is the Atlassian API-token flow: the account email plus a token generated at
https://id.atlassian.com/manage-profile/security/api-tokens, sent as HTTP Basic. Only the
endpoints this platform needs are wrapped (myself, create-meta, issue CRUD, transitions and
search); everything else stays in plain httpx calls made by the sync layer.

Every call funnels through _request() so the base URL, auth header, timeout and error
text live in one place. JiraError's message never contains the token (the caller in
routes/jira_settings.py scrubs it again as a last line of defence).
"""

import base64
import logging
import re
from urllib.parse import quote

import httpx

from app.config import settings

logger = logging.getLogger(__name__)

_TIMEOUT = 30.0
_API_BASE = "/rest/api/3"


class JiraError(Exception):
    """Raised for non-2xx responses and network failures. str(exc) is safe to show."""


# Jira issue keys are PROJECT-123; project keys are upper-case letters/digits/underscore.
_ISSUE_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*-\d+$")


def _issue_path(key: str) -> str:
    """The /issue/{key} path segment. A key comes back from Jira and is stored, but it is
    still validated so a corrupt value can never steer the request to another endpoint."""
    key = str(key or "").strip()
    if not _ISSUE_KEY_RE.match(key):
        raise JiraError(f"Not a Jira issue key: {key[:40]!r}")
    return "/issue/" + quote(key, safe="")


def _safe_detail(resp: httpx.Response) -> str:
    """Best-effort human text from a Jira error body, truncated."""
    try:
        payload = resp.json()
        text = payload.get("errorMessages") or []
        errors = payload.get("errors") or {}
        parts = [*text, *[f"{k}: {v}" for k, v in errors.items()]]
        return ("; ".join(parts) if parts else f"HTTP {resp.status_code}").strip()[:500]
    except Exception:
        return f"HTTP {resp.status_code}"

class JiraClient:
    def __init__(self, server: str, email: str, api_token: str,
                 project_key: str = "", issue_type: str = "Task") -> None:
        self.server = (server or "").rstrip("/")
        self.email = email
        self.project_key = project_key
        self.issue_type = issue_type or "Task"
        self._headers = {
            "Authorization": "Basic " + base64.b64encode(f"{email}:{api_token}".encode()).decode(),
            "Accept": "application/json",
        }

    # -- plumbing ------------------------------------------------------------

    def _url(self, path: str) -> str:
        return f"{self.server}{_API_BASE}{path}"

    def _request(self, method: str, path: str, **kwargs) -> dict | list:
        url = self._url(path)
        try:
            resp = httpx.request(method, url, headers=self._headers, timeout=_TIMEOUT, **kwargs)
        except httpx.HTTPError as exc:
            raise JiraError(f"Could not reach Jira at {self.server}: {exc}") from exc
        if resp.status_code >= 400:
            raise JiraError(f"Jira {method} {path} failed: {_safe_detail(resp)}")
        if resp.status_code in (200, 201):
            try:
                return resp.json()
            except ValueError as exc:  # e.g. an HTML login/proxy page answered with 200
                raise JiraError(f"Jira {method} {path} returned a non-JSON response") from exc
        return {}

    def issue_url(self, key: str) -> str:
        return f"{self.server}/browse/{key}"

    # -- connection / metadata ------------------------------------------------

    def test_connection(self) -> str:
        """Returns the authenticated user's display name, proving server + credentials work."""
        me = self._request("GET", "/myself")
        return str(me.get("displayName") or me.get("name") or "authenticated")

    def _issue_type_id(self) -> str | None:
        """Resolve the configured issue-type name to the project's type id.

        Uses the per-project create-meta endpoint (/issue/createmeta/{project}/issuetypes);
        Atlassian removed the old ?projectKeys=...&expand= form from Jira Cloud. All three
        response shapes are understood (Cloud "issueTypes", Data Center "values", and the
        legacy "projects[].issuetypes"), so the same code serves Cloud and Data Center."""
        if not self.project_key:
            return None
        try:
            meta = self._request(
                "GET", f"/issue/createmeta/{quote(self.project_key, safe='')}/issuetypes",
                params={"maxResults": 200},
            )
        except JiraError:
            # Older Data Center releases only have the legacy endpoint.
            meta = self._request(
                "GET", "/issue/createmeta",
                params={"projectKeys": self.project_key, "expand": "projects.issuetypes"},
            )
        types: list[dict] = []
        if isinstance(meta, dict):
            types.extend(meta.get("issueTypes") or [])
            types.extend(meta.get("values") or [])
            for project in meta.get("projects") or []:
                types.extend(project.get("issuetypes") or [])
        types = [t for t in types if isinstance(t, dict) and t.get("id") is not None]
        for itype in types:
            if str(itype.get("name", "")).lower() == self.issue_type.lower():
                return str(itype["id"])
        non_subtask = [t for t in types if not t.get("subtask")]
        if non_subtask:
            return str(non_subtask[0]["id"])
        return None

    # -- issues ----------------------------------------------------------------

    def create_issue(self, *, summary: str, description: str, priority_name: str,
                     labels: list[str] | None = None) -> tuple[str, str]:
        """Create an issue in the configured project. Returns (key, browse_url)."""
        if not self.project_key:
            raise JiraError("Jira project key is not configured")
        issue_type_id = self._issue_type_id()
        fields: dict = {
            "project": {"key": self.project_key},
            "summary": summary[:255],
            "description": _plain_to_adf(description),
            "issuetype": {"id": issue_type_id} if issue_type_id else {"name": self.issue_type},
        }
        if priority_name:
            fields["priority"] = {"name": priority_name}
        if labels:
            fields["labels"] = labels
        created = self._request("POST", "/issue", json={"fields": fields})
        key = str(created.get("key") or "")
        if not key:
            raise JiraError("Jira created an issue but returned no key")
        return key, self.issue_url(key)


    def get_issue(self, key: str) -> dict:
        """Fetch an issue's summary/status/priority/labels/created fields."""
        return self._request(
            "GET", _issue_path(key),
            params={"fields": "summary,status,priority,labels,created,updated"},
        )

    def get_status(self, key: str) -> str:
        """The issue's current workflow status name ("To Do", "Done", ...)."""
        issue = self.get_issue(key)
        return str(((issue.get("fields") or {}).get("status") or {}).get("name") or "")

    def update_issue(self, key: str, *, summary: str | None = None, description: str | None = None,
                     priority_name: str | None = None, labels: list[str] | None = None) -> None:
        """Edit the issue's fields (only the ones given)."""
        fields: dict = {}
        if summary is not None:
            fields["summary"] = summary[:255]
        if description is not None:
            fields["description"] = _plain_to_adf(description)
        if priority_name:
            fields["priority"] = {"name": priority_name}
        if labels is not None:
            fields["labels"] = labels
        if fields:
            self._request("PUT", _issue_path(key), json={"fields": fields})

    def add_comment(self, key: str, text: str) -> None:
        self._request("POST", _issue_path(key) + "/comment", json={"body": _plain_to_adf(text)})

    def list_transitions(self, key: str) -> list[dict]:
        """Available transitions for an issue: [{id, name, to: {name, ...}}, ...]."""
        payload = self._request("GET", _issue_path(key) + "/transitions")
        return payload.get("transitions", []) if isinstance(payload, dict) else []

    def transition(self, key: str, transition_id: str) -> None:
        self._request("POST", _issue_path(key) + "/transitions",
                      json={"transition": {"id": str(transition_id)}})

    def search(self, jql: str, *, max_results: int = 200) -> list[dict]:
        """Search issues by JQL, returning each issue's key + summary + status.

        Uses /search/jql (token-paged) - Atlassian retired GET /rest/api/3/search on Jira
        Cloud. Pages until max_results issues are collected or the result ends."""
        issues: list[dict] = []
        token: str | None = None
        while len(issues) < max_results:
            params: dict = {"jql": jql, "maxResults": min(100, max_results - len(issues)),
                            "fields": "summary,status"}
            if token:
                params["nextPageToken"] = token
            payload = self._request("GET", "/search/jql", params=params)
            if not isinstance(payload, dict):
                break
            page = payload.get("issues") or []
            issues.extend(page)
            token = payload.get("nextPageToken")
            if not token or not page or payload.get("isLast"):
                break
        return issues[:max_results]


    def statuses(self, keys: list[str], batch: int = 100) -> dict[str, str]:
        """{issue key: status name} for many issues, one JQL search per `batch` keys instead
        of one GET per issue. A batch Jira rejects (a key that no longer exists or is not
        visible makes the whole JQL fail) is split in halves until the bad key is alone, so one
        deleted issue costs a few extra searches, not a GET per issue. Keys missing from the
        result (deleted, moved to another project) are absent and the caller falls back to
        get_status, which reports the real error."""
        wanted = sorted({str(k).strip().upper() for k in keys if _ISSUE_KEY_RE.match(str(k).strip())})
        found: dict[str, str] = {}
        for start in range(0, len(wanted), batch):
            self._status_chunk(wanted[start:start + batch], found)
        return found

    def _status_chunk(self, chunk: list[str], found: dict[str, str]) -> None:
        try:
            issues = self.search("key in (" + ",".join(chunk) + ")", max_results=len(chunk))
        except JiraError:
            if len(chunk) > 1:
                half = len(chunk) // 2
                self._status_chunk(chunk[:half], found)
                self._status_chunk(chunk[half:], found)
            return
        for issue in issues:
            key = str(issue.get("key") or "").upper()
            status = ((issue.get("fields") or {}).get("status") or {}).get("name")
            if key and status is not None:
                found[key] = str(status)


def _plain_to_adf(text: str) -> dict:
    """Wrap plain text as an Atlassian Document Format document (one paragraph per line)."""
    lines = [ln for ln in (text or "").splitlines()]
    return {
        "type": "doc",
        "version": 1,
        "content": [{
            "type": "paragraph",
            "content": [{"type": "text", "text": ln}] if ln else [{"type": "hardBreak"}],
        } for ln in lines] or [{"type": "paragraph", "content": []}],
    }


def get_jira_client() -> JiraClient:
    """Client from the env-driven config. Runtime DB settings are resolved by
    jira_sync.get_jira_client(db); this is the fallback for startup paths."""
    return JiraClient(
        server=settings.jira_server,
        email=settings.jira_email,
        api_token=settings.jira_api_token,
        project_key=settings.jira_project_key,
        issue_type=settings.jira_issue_type,
    )
