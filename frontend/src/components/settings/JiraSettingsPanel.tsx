import { useEffect, useState } from "react";
import {
  Alert,
  Button,
  Checkbox,
  FormControl,
  FormControlLabel,
  FormHelperText,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SaveRow, SettingsPanel } from "./SettingsPanel";
import { Icon } from "../uvm/Icon";
import {
  type JiraLinkedIssue,
  type JiraSettings,
  type JiraSettingsUpdate,
  type JiraTestResult,
  type JiraSyncResult,
  getJiraLinkedIssues,
  getJiraSettings,
  syncJiraIssues,
  testJiraConnection,
  updateJiraSettings,
} from "../../api/client";

/** Masked representation of the write-only token, mirroring the backend ApiKeyStatus. */
function TokenStatus({ token }: { token: JiraSettings["token"] }) {
  if (!token.configured) {
    return <FormHelperText>Not set. Enter a token below and save to enable.</FormHelperText>;
  }
  return (
    <FormHelperText>
      Configured token ends in <code>{token.hint}</code> ({token.source}). Leave the field blank to
      keep it unchanged; tick "Clear" to remove it.
    </FormHelperText>
  );
}

/**
 * Jira remediation channel settings.
 *
 * Mirrors the security model of the backend: the API token is write-only (it is never sent back,
 * only its masked hint/source is), and the active remediation channel (email | jira) can be
 * toggled here at runtime - switching it stops the other channel's scheduler loops.
 */
export function JiraSettingsPanel() {
  const queryClient = useQueryClient();
  const settingsQuery = useQuery({ queryKey: ["jira-settings"], queryFn: getJiraSettings });
  const linkedQuery = useQuery({
    queryKey: ["jira-linked"],
    queryFn: getJiraLinkedIssues,
    // Only fetch linked issues once Jira is actually configured.
    enabled: !!settingsQuery.data?.token.configured,
  });

  const [server, setServer] = useState("");
  const [email, setEmail] = useState("");
  const [projectKey, setProjectKey] = useState("");
  const [issueType, setIssueType] = useState("");
  const [syncInterval, setSyncInterval] = useState(600);
  const [channel, setChannel] = useState<"email" | "jira">("email");
  const [apiToken, setApiToken] = useState("");
  const [clearToken, setClearToken] = useState(false);

  useEffect(() => {
    const s = settingsQuery.data;
    if (!s) return;
    setServer(s.server);
    setEmail(s.email);
    setProjectKey(s.project_key);
    setIssueType(s.issue_type);
    setSyncInterval(s.sync_interval_seconds);
    setChannel(s.channel === "jira" ? "jira" : "email");
  }, [settingsQuery.data]);

  const channelMutation = useMutation({
    mutationFn: updateJiraSettings,
    onSuccess: (result) => queryClient.setQueryData(["jira-settings"], result),
    onError: () => setChannel(settingsQuery.data?.channel === "jira" ? "jira" : "email"),
  });

  const saveMutation = useMutation({
  mutationFn: async () => {
    const patch: JiraSettingsUpdate = {
      server,
      email,
      project_key: projectKey,
      issue_type: issueType,
      sync_interval_seconds: syncInterval,
      channel,
      clear_api_token: clearToken,
    };
    if (apiToken) {
      patch.api_token = apiToken;
    }
    const updated = await updateJiraSettings(patch);
    setApiToken("");
    setClearToken(false);
    return updated;
  },
  onSuccess: () => {
    queryClient.invalidateQueries({ queryKey: ["jira-settings"] });
  },
});

  const testMutation = useMutation<JiraTestResult>({ mutationFn: testJiraConnection });
  const syncMutation = useMutation<JiraSyncResult>({
    mutationFn: syncJiraIssues,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["jira-linked"] });
      queryClient.invalidateQueries({ queryKey: ["jira-settings"] });
    },
  });

  const s = settingsQuery.data;
  const configured = !!s?.token.configured;
  const jiraActive = channel === "jira";

  return (
    <Stack spacing={3}>
      <SettingsPanel
        title="Jira connection"
        description="Connect the platform to Jira Cloud so remediation tickets are created per contact and status syncs both ways. The API token is write-only: only a masked hint is ever returned."
        actions={
          <SaveRow
            mutation={saveMutation}
            successMessage="Jira settings saved."
            disabled={saveMutation.isPending || settingsQuery.isFetching}
            extra={
              <Tooltip title={s ? "Connection settings" : "Loading…"}>
                <span>
                  <Button
                    variant="outlined"
                    disabled={!configured || testMutation.isPending}
                    onClick={() => testMutation.mutate()}
                  >
                    {testMutation.isPending ? "Testing…" : "Test connection"}
                  </Button>
                </span>
              </Tooltip>
            }
          />
        }
      >
        <Stack spacing={3}>
          <TextField
            label="Jira server"
            value={server}
            onChange={(e) => setServer(e.target.value)}
            placeholder="https://your-domain.atlassian.net"
            fullWidth
            helperText="Base URL of your Jira Cloud instance (no trailing /)."
          />
          <TextField
            label="Email address"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="bot@company.com"
            fullWidth
          />
          <TextField
            label="Project key"
            value={projectKey}
            onChange={(e) => setProjectKey(e.target.value)}
            placeholder="e.g. VULN"
            fullWidth
          />
          <TextField
            label="Issue type"
            value={issueType}
            onChange={(e) => setIssueType(e.target.value)}
            placeholder="Task"
            fullWidth
          />
          <TextField
            label="Sync interval (seconds)"
            type="number"
            value={syncInterval}
            onChange={(e) => setSyncInterval(Math.max(30, parseInt(e.target.value, 10) || 30))}
            fullWidth
            inputProps={{ min: 30, step: 30 }}
          />
          <TextField
            label="API token"
            type="password"
            value={apiToken}
            onChange={(e) => setApiToken(e.target.value)}
            fullWidth
            placeholder={configured ? "Leave blank to keep the current token" : "Paste a Jira API token"}
          />
          <FormControl fullWidth>
            <TokenStatus token={s?.token ?? { configured: false, hint: null, source: "none" }} />
            <Stack direction="row" alignItems="center" spacing={1} sx={{ mt: 1, flexWrap: "wrap" }}>
              <FormControlLabel
                control={<Checkbox checked={clearToken} onChange={() => setClearToken((c) => !c)} />}
                label="Clear API token on save"
              />
            </Stack>
          </FormControl>
        </Stack>
      </SettingsPanel>

      <SettingsPanel
        title="Active remediation channel"
        description="Only one channel runs at a time. Switching to Jira disables email sends; switching back re-enables them."
        actions={
          <Button
            variant="contained"
            disabled={channelMutation.isPending}
            onClick={() => {
              const next: "email" | "jira" = channel === "jira" ? "email" : "jira";
              setChannel(next);
              channelMutation.mutate({ channel: next });
            }}
          >
            Switch to {channel === "jira" ? "email" : "Jira"}
          </Button>
        }
      >
        {channelMutation.isError && <Alert severity="error">Could not switch the remediation channel.</Alert>}
        <FormControl fullWidth>
          <InputLabel id="remediation-channel-label">Channel</InputLabel>
          <Select
            labelId="remediation-channel-label"
            label="Channel"
            disabled={channelMutation.isPending}
            value={channel}
            onChange={(e) => {
              const next = e.target.value as "email" | "jira";
              setChannel(next);
              channelMutation.mutate({ channel: next });
            }}
          >
            <MenuItem value="email">Email</MenuItem>
            <MenuItem value="jira">Jira</MenuItem>
          </Select>
          <FormHelperText>
            {channel === "jira"
              ? "Jira is active: tickets are created in Jira and status is synced both ways."
              : "Email is active: digests are sent via SMTP and replies are ingested by mail."}
          </FormHelperText>
        </FormControl>
      </SettingsPanel>

      {testMutation.isSuccess && (
        <Alert severity={testMutation.data?.ok ? "success" : "error"}>
          {testMutation.data?.detail}
        </Alert>
      )}

      <SettingsPanel
        title="Sync"
        description="Run the bidirectional sync now: it creates missing issues and reconciles status both ways (platform to Jira, then Jira back to the platform)."
        actions={
          <Tooltip title={!configured ? "Configure and test the connection first" : ""}>
            <span>
              <Button
                variant="contained"
                disabled={!configured || syncMutation.isPending}
                onClick={() => syncMutation.mutate()}
              >
                {syncMutation.isPending ? "Syncing…" : "Run sync now"}
              </Button>
            </span>
          </Tooltip>
        }
      >
        {syncMutation.isSuccess && (
          <Alert severity="success">
            Synced {syncMutation.data?.tickets ?? 0} tickets for{" "}
            {syncMutation.data?.contacts ?? 0} contacts — {syncMutation.data?.created ?? 0} created,{" "}
            {syncMutation.data?.pushed ?? 0} pushed, {syncMutation.data?.pulled ?? 0} pulled.
          </Alert>
        )}
        {syncMutation.isError && (
          <Alert severity="error">{(syncMutation.error as Error).message}</Alert>
        )}
      </SettingsPanel>

      {jiraActive && (
        <Alert severity="info" icon={<Icon name="bell" size={18} />}>
          Jira channel is active. Email-based remediation sends (SMTP digests and the{" "}
          <code>/api/remediation/send</code>, <code>/api/remediation/ingest/run</code> endpoints)
          are currently inactive until the channel is switched back to email.
        </Alert>
      )}

      <SettingsPanel
        title="Linked issues"
        description="Tickets with a Jira issue linked to them, most recently synced first."
      >
        {s && (
          <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
            {s.linked_issues} tickets have a linked Jira issue.
          </Typography>
        )}
        <TableContainer>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Ticket</TableCell>
                <TableCell>Vulnerability</TableCell>
                <TableCell>LOB</TableCell>
                <TableCell>Status</TableCell>
                <TableCell>Jira</TableCell>
                <TableCell>Last status</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {linkedQuery.isFetching && (
                <TableRow>
                  <TableCell colSpan={6}>
                    <Typography>Loading…</Typography>
                  </TableCell>
                </TableRow>
              )}
              {linkedQuery.data?.map((row: JiraLinkedIssue) => (
                <TableRow key={row.ticket_id}>
                  <TableCell>{row.ticket_id.slice(0, 8)}</TableCell>
                  <TableCell>{row.vulnerability_name}</TableCell>
                  <TableCell>{row.lob}</TableCell>
                  <TableCell>{row.current_status_key}</TableCell>
                  <TableCell>
                    {row.jira_issue_url ? (
                      <a href={row.jira_issue_url} target="_blank" rel="noopener noreferrer">
                        {row.jira_issue_key}
                      </a>
                    ) : (
                      row.jira_issue_key ?? "—"
                    )}
                  </TableCell>
                  <TableCell>{row.jira_last_status ?? "—"}</TableCell>
                </TableRow>
              ))}
              {linkedQuery.data?.length === 0 && !linkedQuery.isFetching && (
                <TableRow>
                  <TableCell colSpan={6}>No linked Jira issues yet.</TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
                </TableContainer>
      </SettingsPanel>
    </Stack>
  );
}
