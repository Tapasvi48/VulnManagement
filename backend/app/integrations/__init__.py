"""Outbound integrations with external trackers and chat (ServiceNow ticketing, ...).

Jira lives in app/remediation/jira_client.py (it predates this package), CrowdStrike in
app/prioritization/crowdstrike_client.py and app/ingestion/crowdstrike_spotlight.py, and
Microsoft Teams in app/notifications/teams.py. Tickets are pushed to either tracker through
app/remediation/external_tickets.py.
"""
