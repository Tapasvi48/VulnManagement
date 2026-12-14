/** OWNER: remediation area. Request a risk exception (SOD) for vulnerabilities. */
import { useEffect, useMemo, useState } from "react";
import { sessionSlice, usersSlice, vulnsSlice, currentUser } from "../data/core";
import { isLive, liveRequestException } from "../live/writes";
import { requestException } from "../data/remediation";
import { CvssPill, Modal, SearchInput, SeverityBadge, useToast } from "../ui/kit";
import { Icon } from "../ui/icons";
import "../pages/remediation/remediation.css";

export interface CreateExceptionProps { open: boolean; onClose: () => void; vulnIds: string[]; onCreated?: () => void }

const isoDay = (d: Date) => d.toISOString().slice(0, 10);

export function CreateExceptionModal({ open, onClose, vulnIds, onCreated }: CreateExceptionProps) {
  const toast = useToast();
  const vulns = vulnsSlice.use();
  const users = usersSlice.use();
  const [picked, setPicked] = useState<string[]>([]);
  const [q, setQ] = useState("");
  const [justification, setJustification] = useState("");
  const [control, setControl] = useState("");
  const [expiry, setExpiry] = useState("");
  const [approver, setApprover] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const live = isLive();
  const approvers = users.filter((u) => u.active && (u.role === "admin" || u.role === "analyst"));

  useEffect(() => {
    if (!open) return;
    setPicked(vulnIds); setQ(""); setJustification(""); setControl(""); setTouched(false); setError(""); setBusy(false);
    setExpiry(isoDay(new Date(Date.now() + 90 * 86_400_000)));
    setApprover(approvers.find((u) => u.email !== currentUser())?.email ?? "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, vulnIds.join(",")]);

  const fixedScope = vulnIds.length > 0;
  const chosen = useMemo(() => vulns.filter((v) => picked.includes(v.id)), [vulns, picked]);
  const assetIds = useMemo(() => [...new Set(chosen.flatMap((v) => v.assetIds))], [chosen]);
  const candidates = useMemo(() => {
    const s = q.trim().toLowerCase();
    return vulns.filter((v) => v.status !== "resolved" && (!s || v.cve.toLowerCase().includes(s) || v.title.toLowerCase().includes(s) || v.product.toLowerCase().includes(s)))
      .sort((a, b) => b.cvss - a.cvss).slice(0, 80);
  }, [vulns, q]);

  if (!open) return null;
  const expiryInPast = expiry && new Date(expiry).getTime() < Date.now();
  const valid = chosen.length > 0 && justification.trim().length >= 10 && !!expiry && !expiryInPast && !!approver;
  const submit = () => {
    setTouched(true);
    if (!valid) return;
    const title = chosen.length === 1 ? `${chosen[0].cve} · ${chosen[0].title}` : `${chosen.length} vulnerabilities · ${[...new Set(chosen.map((v) => v.product))].slice(0, 2).join(", ")}`;
    const req = { title, vulnIds: chosen.map((v) => v.id), assetIds, justification: justification.trim(), compensatingControl: control.trim(), approver, expiresAt: new Date(expiry + "T23:59:00").toISOString() };
    if (live) {
      setBusy(true); setError("");
      void liveRequestException(req, sessionSlice.get().userEmail ?? "").then((e) => {
        toast(`${e.id} sent to ${users.find((u) => u.email === approver)?.name ?? approver} for approval`, "shieldCheck");
        onCreated?.();
        onClose();
      }, (err) => setError(err instanceof Error ? err.message : String(err))).finally(() => setBusy(false));
      return;
    }
    const e = requestException(req);
    toast(`${e.id} sent to ${users.find((u) => u.email === approver)?.name ?? approver} for approval`, "shieldCheck");
    onCreated?.();
    onClose();
  };

  return (
    <Modal open={open} onClose={onClose} title="Request risk exception"
      footer={<><button className="btn lg" onClick={onClose}>Cancel</button><div className="spacer" /><button className="btn primary lg" onClick={submit} disabled={(touched && !valid) || busy}>{busy ? "Sending…" : "Request exception"}</button></>}>
      <div className="muted small" style={{ marginTop: -6 }}>
        {error && <div className="lv-status error" role="alert" style={{ marginBottom: 8 }}><span className="lv-status-msg"><b>Exception not requested.</b> {error}</span></div>}
        Exceptions (segregation-of-duties approvals) accept the risk of leaving vulnerabilities unpatched until a date. Approved exceptions mark the vulnerabilities as risk accepted and sync to ServiceNow.
      </div>
      <div className="field">
        <label>Scope</label>
        {fixedScope ? (
          <div className="card flat" style={{ padding: "10px 14px", background: "var(--surface-2)" }}>
            <div className="row small"><Icon name="bug" size={15} /><b>{chosen.length}</b> vulnerabilit{chosen.length === 1 ? "y" : "ies"} · <Icon name="server" size={15} /><b>{assetIds.length}</b> asset{assetIds.length === 1 ? "" : "s"}</div>
            <div className="col rm-scope" style={{ gap: 4, marginTop: 8, maxHeight: 120, overflow: "auto" }}>
              {chosen.map((v) => <div key={v.id} className="row small"><SeverityBadge severity={v.severity} /><span className="mono">{v.cve}</span><span className="ellipsis muted">{v.title}</span></div>)}
            </div>
          </div>
        ) : (
          <>
            <SearchInput value={q} onChange={setQ} placeholder="Search open vulnerabilities by CVE, title or product" style={{ width: "100%" }} />
            <div className="rm-pick">
              {candidates.map((v) => (
                <label key={v.id}>
                  <input type="checkbox" className="checkbox" checked={picked.includes(v.id)} onChange={() => setPicked((p) => (p.includes(v.id) ? p.filter((x) => x !== v.id) : [...p, v.id]))} />
                  <CvssPill score={v.cvss} />
                  <span className="mono small">{v.cve}</span>
                  <span className="ellipsis grow">{v.title}</span>
                  <span className="faint xs">{v.assetIds.length} assets</span>
                </label>
              ))}
              {candidates.length === 0 && <div className="muted small" style={{ padding: 12 }}>No open vulnerabilities match.</div>}
            </div>
            <div className="hint small muted">{chosen.length} selected · {assetIds.length} assets in scope</div>
          </>
        )}
        {touched && chosen.length === 0 && <div className="small" style={{ color: "var(--crit)" }}>Pick at least one vulnerability.</div>}
      </div>
      <div className="field">
        <label htmlFor="ex-just">Business justification</label>
        <textarea id="ex-just" className="textarea" value={justification} onChange={(e) => setJustification(e.target.value)} placeholder="Why can't this be remediated now? Include vendor ETAs or change-freeze details." />
        {touched && justification.trim().length < 10 && <div className="small" style={{ color: "var(--crit)" }}>Add a justification (at least 10 characters).</div>}
      </div>
      <div className="field">
        <label htmlFor="ex-ctrl">Compensating control (optional)</label>
        <textarea id="ex-ctrl" className="textarea" style={{ minHeight: 70 }} value={control} onChange={(e) => setControl(e.target.value)} placeholder="e.g. WAF virtual patch, network isolation, EDR prevent mode" />
      </div>
      <div className="grid g2" style={{ gap: 12 }}>
        <div className="field">
          <label htmlFor="ex-exp">Expiry date</label>
          <input id="ex-exp" type="date" className="input" value={expiry} min={isoDay(new Date())} onChange={(e) => setExpiry(e.target.value)} />
          {expiryInPast && <div className="small" style={{ color: "var(--crit)" }}>Pick a future date.</div>}
        </div>
        <div className="field">
          <label htmlFor="ex-appr">Approver</label>
          {live && approvers.length === 0 ? <input id="ex-appr" className="input" type="email" value={approver} onChange={(e) => setApprover(e.target.value)} placeholder="Approver email" /> : <select id="ex-appr" className="select rm-sel" value={approver} onChange={(e) => setApprover(e.target.value)}>
            <option value="">Select approver…</option>
            {approvers.map((u) => <option key={u.id} value={u.email}>{u.name}</option>)}
          </select>}
        </div>
      </div>
    </Modal>
  );
}
