/** Users & roles (/configure/users), plus LDAP / SSO authentication settings. */
import { useState } from "react";
import { ago, lobsSlice, logActivity, sessionSlice, usersSlice, type Role, type User } from "../../data/core";
import { authSettingsSlice, type AuthSettings } from "../../data/settings";
import { isLiveMode, patch, remove, uid, upsert } from "../../data/store";
import { consoleUrl } from "../../data/notifications";
import { Icon } from "../../ui/icons";
import { Avatar, Badge, ConfirmDialog, DataTable, Field, FilterChip, Menu, Modal, SearchInput, Seg, Select, Toggle, copyText, cx, toCsv, useToast, type Column } from "../../ui/kit";
import { MultiPicker, SettingsFrame, isEmail } from "./common";

export const ROLES: { value: Role; label: string; desc: string; tone: string }[] = [
  { value: "admin", label: "Admin", desc: "Full access, including settings, integrations and users", tone: "violet" },
  { value: "analyst", label: "Analyst", desc: "Triage vulnerabilities, create cases, tickets and exceptions", tone: "info" },
  { value: "viewer", label: "Viewer", desc: "Read-only dashboards and inventory, scoped by LOB", tone: "neutral" },
  { value: "oem", label: "OEM partner", desc: "Partner portal: sees only tickets assigned to their organization", tone: "pink" },
  { value: "msp", label: "MSP partner", desc: "Partner portal for managed service providers", tone: "high" },
];
const roleLabel = (r: Role) => ROLES.find((x) => x.value === r)?.label ?? r;
const AUTH_LABEL: Record<User["authSource"], string> = { local: "Local", ldap: "LDAP / AD", sso: "SSO" };

export function UsersPage() {
  const users = usersSlice.use();
  const lobs = lobsSlice.use();
  const me = sessionSlice.useSelect((s) => s.userEmail);
  const toast = useToast();
  const [q, setQ] = useState("");
  const [roles, setRoles] = useState<string[]>([]);
  const [auth, setAuth] = useState<string[]>([]);
  const [status, setStatus] = useState<string[]>([]);
  const [edit, setEdit] = useState<User | "new" | null>(null);
  const [del, setDel] = useState<User | null>(null);

  const rows = users.filter((u) => (!roles.length || roles.includes(u.role)) && (!auth.length || auth.includes(u.authSource))
    && (!status.length || status.includes(u.active ? (u.lastLogin ? "active" : "invited") : "disabled"))
    && (!q || `${u.name} ${u.email} ${u.organization ?? ""}`.toLowerCase().includes(q.toLowerCase())));

  const setRole = (u: User, role: Role) => {
    if (u.email === me && role !== "admin" && users.filter((x) => x.role === "admin" && x.active).length <= 1) { toast("You are the last active admin — add another admin first", "alert"); return; }
    patch(usersSlice, u.id, { role, organization: role === "oem" || role === "msp" ? u.organization : u.organization });
    logActivity(`changed ${u.name}'s role to ${roleLabel(role)}`);
    toast(`${u.name} is now ${roleLabel(role)}`);
  };
  const setActive = (u: User, active: boolean) => {
    if (u.email === me && !active) { toast("You can't deactivate your own account", "alert"); return; }
    patch(usersSlice, u.id, { active });
    logActivity(`${active ? "reactivated" : "deactivated"} ${u.name}`);
    toast(`${u.name} ${active ? "reactivated" : "deactivated"}`);
  };

  const cols: Column<User>[] = [
    { key: "name", header: "User", sort: (u) => u.name.toLowerCase(), render: (u) => (
      <span className="row" style={{ gap: 10 }}><Avatar size="sm" name={u.name} /><span className="col" style={{ gap: 0, minWidth: 0 }}><span className="strong ellipsis">{u.name}{u.email === me && <span className="faint small"> (you)</span>}</span><span className="muted small ellipsis">{u.email}</span></span></span>
    ) },
    { key: "role", header: "Role", sort: (u) => u.role, width: 160, render: (u) => (
      <span onClick={(e) => e.stopPropagation()}><Select size="sm" value={u.role} onChange={(v) => setRole(u, v)} options={ROLES.map((r) => ({ value: r.value, label: r.label }))} style={{ width: 140 }} /></span>
    ) },
    { key: "org", header: "Organization", sort: (u) => u.organization ?? "", render: (u) => u.organization ?? <span className="faint">TelecomSec</span> },
    { key: "lob", header: "LOB scope", render: (u) => u.lobScope.length ? <span className="row" style={{ gap: 4 }}>{u.lobScope.slice(0, 2).map((l) => <Badge key={l} tone="neutral">{l}</Badge>)}{u.lobScope.length > 2 && <span className="faint small">+{u.lobScope.length - 2}</span>}</span> : <span className="faint">All lines of business</span> },
    { key: "auth", header: "Auth source", sort: (u) => u.authSource, render: (u) => <Badge outline>{AUTH_LABEL[u.authSource]}</Badge> },
    { key: "active", header: "Active", sort: (u) => (u.active ? 1 : 0), width: 80, render: (u) => <span onClick={(e) => e.stopPropagation()}><Toggle label={`${u.name} active`} on={u.active} onChange={(v) => setActive(u, v)} /></span> },
    { key: "login", header: "Last login", sort: (u) => u.lastLogin ?? "", render: (u) => u.lastLogin ? <span className="muted">{ago(u.lastLogin)}</span> : <Badge tone="med">Invitation pending</Badge> },
    { key: "menu", header: "", width: 44, render: (u) => (
      <span onClick={(e) => e.stopPropagation()}>
        <Menu items={[
          { label: "Edit user", icon: "pencil", onClick: () => setEdit(u) },
          ...(!u.lastLogin ? [{ label: "Resend invitation", icon: "send", onClick: () => toast(`Invitation re-sent to ${u.email}`, "send") }] : []),
          ...(u.authSource === "local" ? [{ label: "Send password reset", icon: "key", onClick: () => toast(`Password reset link sent to ${u.email}`, "mail") }] : []),
          { label: "Reset MFA enrolment", icon: "shield", onClick: () => { logActivity(`reset MFA for ${u.name}`); toast(`${u.name} will enrol MFA at next sign-in`, "shield"); } },
          { sep: true, label: "" },
          { label: "Remove user", icon: "trash", danger: true, disabled: u.email === me, onClick: () => setDel(u) },
        ]} />
      </span>
    ) },
  ];

  return (
    <SettingsFrame id="users" title="Users & roles" sub="Who can sign in, what they can do, and which lines of business they see"
      actions={<>
        <button className="btn" onClick={async () => { const ok = await copyText(toCsv(rows.map((u) => ({ name: u.name, email: u.email, role: u.role, organization: u.organization ?? "", lob_scope: u.lobScope.join("; "), auth: u.authSource, active: u.active, last_login: u.lastLogin ?? "" })))); toast(ok ? `Copied ${rows.length} users as CSV` : "Copy is blocked in this frame", ok ? "copy" : "alert"); }}><Icon name="copy" size={15} /> Copy as CSV</button>
        <button className="btn primary" onClick={() => setEdit("new")}><Icon name="plus" size={15} /> Invite user</button>
      </>}>
      <div className="st-roles">
        {ROLES.map((r) => {
          const n = users.filter((u) => u.role === r.value).length;
          const on = roles.length === 1 && roles[0] === r.value;
          return (
            <button key={r.value} className={cx("card pad hover")} style={{ textAlign: "left", cursor: "pointer", borderColor: on ? "var(--ink-3)" : undefined, padding: "14px 16px" }} onClick={() => setRoles(on ? [] : [r.value])}>
              <div className="row"><Badge tone={r.tone}>{r.label}</Badge><span className="spacer" /><span className="mono strong">{n}</span></div>
              <div className="muted small" style={{ marginTop: 8, lineHeight: 1.4 }}>{r.desc}</div>
            </button>
          );
        })}
      </div>

      <DataTable rows={rows} columns={cols} rowKey={(u) => u.id} onRowClick={(u) => setEdit(u)} initialSort={{ key: "name", dir: "asc" }} pageSize={15}
        toolbar={<>
          <SearchInput value={q} onChange={setQ} placeholder="Search name, email, organization" />
          <FilterChip label="Role" options={ROLES.map((r) => ({ value: r.value, label: r.label, count: users.filter((u) => u.role === r.value).length }))} selected={roles} onChange={setRoles} />
          <FilterChip label="Auth source" options={(["local", "ldap", "sso"] as const).map((a) => ({ value: a, label: AUTH_LABEL[a] }))} selected={auth} onChange={setAuth} />
          <FilterChip label="Status" options={[{ value: "active", label: "Active" }, { value: "invited", label: "Invitation pending" }, { value: "disabled", label: "Deactivated" }]} selected={status} onChange={setStatus} />
        </>}
        empty={<div className="empty"><div className="strong">No users match</div><button className="btn sm" onClick={() => { setQ(""); setRoles([]); setAuth([]); setStatus([]); }}>Clear filters</button></div>} />

      <AuthCard />

      {edit && <UserModal user={edit === "new" ? undefined : edit} lobs={lobs.map((l) => l.name)} onClose={() => setEdit(null)} />}
      <ConfirmDialog open={!!del} onClose={() => setDel(null)} danger confirmLabel="Remove user" title={`Remove ${del?.name}?`}
        body="They lose access immediately. Tickets, comments and audit history keep their name."
        onConfirm={() => { if (!del) return; remove(usersSlice, del.id); logActivity(`removed user ${del.name}`); toast(`Removed ${del.name}`, "trash"); }} />
    </SettingsFrame>
  );
}

function UserModal({ user, lobs, onClose }: { user?: User; lobs: string[]; onClose: () => void }) {
  const users = usersSlice.use();
  const toast = useToast();
  const [d, setD] = useState<User>(user ?? { id: uid("u"), name: "", email: "", role: "analyst", lobScope: [], authSource: "sso", active: true });
  const partner = d.role === "oem" || d.role === "msp";
  const dup = !user && users.some((u) => u.email.toLowerCase() === d.email.trim().toLowerCase());
  const valid = d.name.trim() && isEmail(d.email) && !dup && (!partner || (d.organization ?? "").trim());
  const save = () => {
    upsert(usersSlice, { ...d, name: d.name.trim(), email: d.email.trim().toLowerCase(), organization: d.organization?.trim() || undefined, authSource: partner ? "local" : d.authSource });
    logActivity(user ? `updated user ${d.name}` : `invited ${d.name} as ${roleLabel(d.role)}`);
    toast(user ? `Saved ${d.name}` : `Invitation sent to ${d.email}`, user ? "checkCircle" : "send");
    onClose();
  };
  return (
    <Modal open onClose={onClose} title={user ? "Edit user" : "Invite user"}
      footer={<><span className="spacer" /><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!valid} onClick={save}>{user ? "Save" : "Send invitation"}</button></>}>
      <div className="grid g2">
        <Field label="Full name"><input className="input" autoFocus value={d.name} onChange={(e) => setD({ ...d, name: e.target.value })} placeholder="Jordan Lee" /></Field>
        <Field label="Email" hint={dup ? "A user with this email already exists." : undefined}><input className="input" type="email" value={d.email} disabled={!!user} onChange={(e) => setD({ ...d, email: e.target.value })} placeholder={isLiveMode() ? "name@company.com" : "jordan.lee@telecomsec.io"} /></Field>
      </div>
      <Field label="Role">
        <div className="col" style={{ gap: 6 }}>
          {ROLES.map((r) => (
            <label key={r.value} className="row" style={{ gap: 10, padding: "8px 12px", border: "1px solid", borderColor: d.role === r.value ? "var(--ink-3)" : "var(--line)", borderRadius: 10, cursor: "pointer", fontWeight: 400 }}>
              <input type="radio" name="role" checked={d.role === r.value} onChange={() => setD({ ...d, role: r.value })} />
              <span className="strong" style={{ width: 110 }}>{r.label}</span><span className="muted small">{r.desc}</span>
            </label>
          ))}
        </div>
      </Field>
      {partner && <Field label="Partner organization" hint="Partners only see tickets assigned to this organization in the partner portal."><input className="input" value={d.organization ?? ""} onChange={(e) => setD({ ...d, organization: e.target.value })} placeholder={d.role === "oem" ? "Ericsson (OEM)" : "Accenture (MSP)"} /></Field>}
      {!partner && <Field label="Sign-in method"><Seg value={d.authSource} onChange={(v) => setD({ ...d, authSource: v })} options={[{ value: "sso", label: "SSO" }, { value: "ldap", label: "LDAP / AD" }, { value: "local", label: "Local password" }]} /></Field>}
      <Field label="Line-of-business scope" hint="Leave empty for access to every line of business.">
        <MultiPicker value={d.lobScope} onChange={(v) => setD({ ...d, lobScope: v })} placeholder="All lines of business" options={lobs.map((l) => ({ value: l, label: l }))} />
      </Field>
    </Modal>
  );
}

type TestState = { state: "idle" | "run" | "ok" | "bad"; message?: string };
function AuthCard() {
  const saved = authSettingsSlice.use();
  const [d, setD] = useState<AuthSettings>(saved);
  const [ldapTest, setLdapTest] = useState<TestState>({ state: "idle" });
  const [ssoTest, setSsoTest] = useState<TestState>({ state: "idle" });
  const [bindPw, setBindPw] = useState("");
  const toast = useToast();
  const strip = (a: AuthSettings) => JSON.stringify({ ...a, ldap: { ...a.ldap, lastTest: undefined }, sso: { ...a.sso, lastTest: undefined } });
  const dirty = strip(d) !== strip(saved);
  const L = d.ldap, S = d.sso;
  const setL = (c: Partial<AuthSettings["ldap"]>) => setD({ ...d, ldap: { ...L, ...c } });
  const setS = (c: Partial<AuthSettings["sso"]>) => setD({ ...d, sso: { ...S, ...c } });
  const noLogin = !d.localLogin && !L.enabled && !S.enabled;

  const testLdap = () => {
    setLdapTest({ state: "run" });
    setTimeout(() => {
      const ok = /^ldaps?:\/\/[^\s/]+/.test(L.url) && /DC=/i.test(L.baseDn) && L.bindDn.trim().length > 0;
      const r = ok
        ? { ok: true, message: `Bound as ${L.bindDn.split(",")[0].replace(/^CN=/i, "")} · found 1,284 users in 37 groups · ${L.url.startsWith("ldaps") || L.startTls ? "TLS" : "plaintext"} · 142 ms` }
        : { ok: false, message: !/^ldaps?:\/\//.test(L.url) ? "Server URL must start with ldap:// or ldaps://" : !/DC=/i.test(L.baseDn) ? "Base DN must contain at least one DC= component" : "Bind DN is required" };
      setLdapTest({ state: r.ok ? "ok" : "bad", message: r.message });
      authSettingsSlice.set((s) => ({ ...s, ldap: { ...s.ldap, lastTest: { at: new Date().toISOString(), ...r } } }));
    }, 1100);
  };
  const testSso = () => {
    setSsoTest({ state: "run" });
    setTimeout(() => {
      const ok = /^https:\/\//.test(S.issuer) && /^https:\/\//.test(S.ssoUrl) && (S.protocol === "OIDC" ? S.clientId.trim().length > 0 : S.certFingerprint.replace(/[^0-9A-F]/gi, "").length >= 40);
      const r = ok
        ? { ok: true, message: S.protocol === "SAML" ? "Metadata fetched · signing certificate matches fingerprint · valid until 14 Mar 2028" : "Discovery document fetched · token endpoint reachable · scopes openid email profile" }
        : { ok: false, message: !/^https:\/\//.test(S.issuer) || !/^https:\/\//.test(S.ssoUrl) ? "Issuer and sign-in URL must use https://" : S.protocol === "OIDC" ? "Client ID is required" : "Certificate fingerprint must be a 40-digit SHA-1" };
      setSsoTest({ state: r.ok ? "ok" : "bad", message: r.message });
      authSettingsSlice.set((s) => ({ ...s, sso: { ...s.sso, lastTest: { at: new Date().toISOString(), ...r } } }));
    }, 1300);
  };
  const save = () => {
    const keep = authSettingsSlice.get();
    authSettingsSlice.set({ ...d, ldap: { ...d.ldap, lastTest: keep.ldap.lastTest }, sso: { ...d.sso, lastTest: keep.sso.lastTest } });
    setD(authSettingsSlice.get());
    logActivity("updated authentication settings");
    toast("Authentication settings saved");
  };
  const TestLine = ({ t, last }: { t: TestState; last?: { at: string; ok: boolean; message: string } }) => {
    if (t.state === "run") return <div className="st-test run"><span className="st-spin" /> Testing connection…</div>;
    if (t.state === "ok" || t.state === "bad") return <div className={cx("st-test", t.state)}><Icon name={t.state === "ok" ? "checkCircle" : "alert"} size={16} />{t.message}</div>;
    if (last) return <div className="muted small">Last test {ago(last.at)}: {last.ok ? "succeeded" : "failed"} — {last.message}</div>;
    return null;
  };

  return (
    <div className="col" style={{ gap: 12, marginTop: 12 }}>
      <div className="row"><div className="grow"><div className="st-h2">Authentication</div><div className="st-sub">Directory sign-in, single sign-on and session policy for the console</div></div>
        {dirty && <button className="btn ghost" onClick={() => setD(saved)}>Discard</button>}
        <button className="btn primary" disabled={!dirty || noLogin} onClick={save}>Save authentication</button></div>
      {noLogin && <div className="st-bad small"><Icon name="alert" size={15} /> Keep at least one sign-in method enabled.</div>}
      <div className="card pad">
        <div className="grid g3">
          <div className="row" style={{ gap: 12 }}><Toggle label="Local passwords" on={d.localLogin} onChange={(v) => setD({ ...d, localLogin: v })} /><div><div className="strong">Local passwords</div><div className="muted small">Required for OEM and MSP partner accounts</div></div></div>
          <div className="row" style={{ gap: 12 }}><Toggle label="Require MFA" on={d.mfaRequired} onChange={(v) => setD({ ...d, mfaRequired: v })} /><div><div className="strong">Require MFA for local accounts</div><div className="muted small">TOTP or WebAuthn at sign-in</div></div></div>
          <Field label="Session length"><Select value={String(d.sessionHours)} onChange={(v) => setD({ ...d, sessionHours: Number(v) })} options={["1", "4", "8", "12", "24"].map((h) => ({ value: h, label: `${h} hours` }))} /></Field>
        </div>
      </div>
      <div className="st-auth">
        <div className="card pad col" style={{ gap: 14 }}>
          <div className="row"><Icon name="database" size={18} /><span className="strong grow" style={{ fontSize: 15 }}>LDAP / Active Directory</span><Toggle label="Enable LDAP" on={L.enabled} onChange={(v) => setL({ enabled: v })} /></div>
          <div className="col" style={{ gap: 12, opacity: L.enabled ? 1 : 0.5 }}>
            <Field label="Server URL"><input className="input mono" value={L.url} onChange={(e) => setL({ url: e.target.value })} /></Field>
            <Field label="Bind DN"><input className="input mono" value={L.bindDn} onChange={(e) => setL({ bindDn: e.target.value })} /></Field>
            <Field label="Bind password" hint="Stored encrypted; leave empty to keep the current password."><input className="input" type="password" autoComplete="new-password" value={bindPw} onChange={(e) => setBindPw(e.target.value)} placeholder="••••••••" /></Field>
            <div className="grid g2">
              <Field label="Base DN"><input className="input mono" value={L.baseDn} onChange={(e) => setL({ baseDn: e.target.value })} /></Field>
              <Field label="Group attribute"><input className="input mono" value={L.groupAttr} onChange={(e) => setL({ groupAttr: e.target.value })} /></Field>
            </div>
            <Field label="User filter"><input className="input mono" value={L.userFilter} onChange={(e) => setL({ userFilter: e.target.value })} /></Field>
            <div className="row"><Toggle label="StartTLS" on={L.startTls} onChange={(v) => setL({ startTls: v })} /><span>Use StartTLS on ldap://</span></div>
            <Field label="Group → role mapping">
              <div className="col" style={{ gap: 6 }}>
                {L.groupRoleMap.map((g, i) => (
                  <div key={i} className="row">
                    <input className="input sm mono grow" value={g.group} onChange={(e) => setL({ groupRoleMap: L.groupRoleMap.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)) })} />
                    <Select size="sm" style={{ width: 130 }} value={g.role} onChange={(v) => setL({ groupRoleMap: L.groupRoleMap.map((x, j) => (j === i ? { ...x, role: v } : x)) })} options={ROLES.filter((r) => r.value !== "oem" && r.value !== "msp").map((r) => ({ value: r.value, label: r.label }))} />
                    <button className="icon-btn sm" aria-label="Remove mapping" onClick={() => setL({ groupRoleMap: L.groupRoleMap.filter((_, j) => j !== i) })}><Icon name="x" size={14} /></button>
                  </div>
                ))}
                <button className="btn sm ghost" style={{ alignSelf: "flex-start" }} onClick={() => setL({ groupRoleMap: [...L.groupRoleMap, { group: "New-Group", role: "viewer" }] })}><Icon name="plus" size={14} /> Add mapping</button>
              </div>
            </Field>
            <div className="row"><button className="btn" disabled={!L.enabled || ldapTest.state === "run"} onClick={testLdap}><Icon name="plug" size={15} /> Test connection</button></div>
            <TestLine t={ldapTest} last={saved.ldap.lastTest} />
          </div>
        </div>
        <div className="card pad col" style={{ gap: 14 }}>
          <div className="row"><Icon name="key" size={18} /><span className="strong grow" style={{ fontSize: 15 }}>Single sign-on</span><Toggle label="Enable SSO" on={S.enabled} onChange={(v) => setS({ enabled: v })} /></div>
          <div className="col" style={{ gap: 12, opacity: S.enabled ? 1 : 0.5 }}>
            <Field label="Protocol"><Seg value={S.protocol} onChange={(v) => setS({ protocol: v })} options={[{ value: "SAML", label: "SAML 2.0" }, { value: "OIDC", label: "OpenID Connect" }]} /></Field>
            <Field label={S.protocol === "SAML" ? "IdP entity ID" : "Issuer URL"}><input className="input mono" value={S.issuer} onChange={(e) => setS({ issuer: e.target.value })} /></Field>
            <Field label={S.protocol === "SAML" ? "Single sign-on URL" : "Authorization endpoint"}><input className="input mono" value={S.ssoUrl} onChange={(e) => setS({ ssoUrl: e.target.value })} /></Field>
            {S.protocol === "OIDC"
              ? <Field label="Client ID"><input className="input mono" value={S.clientId} onChange={(e) => setS({ clientId: e.target.value })} /></Field>
              : <Field label="Signing certificate SHA-1 fingerprint"><input className="input mono" value={S.certFingerprint} onChange={(e) => setS({ certFingerprint: e.target.value })} /></Field>}
            <div className="kv" style={{ gridTemplateColumns: "150px 1fr" }}>
              <dt>{S.protocol === "SAML" ? "ACS URL" : "Redirect URI"}</dt><dd className="mono small">{consoleUrl() || "https://<console host>"}/auth/{S.protocol === "SAML" ? "saml/acs" : "oidc/callback"}</dd>
              <dt>{S.protocol === "SAML" ? "SP entity ID" : "Scopes"}</dt><dd className="mono small">{S.protocol === "SAML" ? `${consoleUrl() || "https://<console host>"}/saml` : "openid email profile groups"}</dd>
            </div>
            <div className="grid g2">
              <Field label="Default role for new users"><Select value={S.defaultRole} onChange={(v) => setS({ defaultRole: v })} options={ROLES.filter((r) => r.value !== "oem" && r.value !== "msp").map((r) => ({ value: r.value, label: r.label }))} /></Field>
              <Field label="Just-in-time provisioning"><div className="row" style={{ height: 36 }}><Toggle label="Just-in-time provisioning" on={S.jit} onChange={(v) => setS({ jit: v })} /><span className="muted small">Create users at first sign-in</span></div></Field>
            </div>
            <div className="row"><button className="btn" disabled={!S.enabled || ssoTest.state === "run"} onClick={testSso}><Icon name="plug" size={15} /> Test connection</button></div>
            <TestLine t={ssoTest} last={saved.sso.lastTest} />
          </div>
        </div>
      </div>
    </div>
  );
}
