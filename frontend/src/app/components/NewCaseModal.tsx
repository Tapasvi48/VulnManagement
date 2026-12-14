/**
 * OWNER: remediation area. New remediation case, by hand: from selected vulnerabilities, from CVE
 * ids to watch (e.g. a new PHP CVE no scan has found yet) or from a vendor advisory.
 * Demo mode writes casesSlice; live mode POSTs /api/cases (data/cases.ts).
 */
import { useEffect, useMemo, useState } from "react";
import { lobsSlice, usersSlice, vulnsSlice, type CasePriority, type RemediationCase } from "../data/core";
import { createManualCase, parseCves, priorityOf } from "../data/cases";
import { slaSlice } from "../data/governance";
import { Modal, useToast } from "../ui/kit";

export interface NewCaseAdvisory { id: string; liveId?: string; sourceId: string; title: string; vendor?: string; product?: string; cves: string[]; severity?: string }
export interface NewCaseProps {
  open: boolean;
  onClose: () => void;
  vulnIds?: string[];
  advisory?: NewCaseAdvisory;
  /** Prefilled fields, e.g. from a "New this week" item: a CVE no case covers yet. */
  prefill?: { title?: string; product?: string; vendor?: string; cves?: string[]; lob?: string; severity?: string };
  onCreated?: (c: RemediationCase) => void;
}

const PRIOS: CasePriority[] = ["Critical", "High", "Medium", "Low"];
const iso = (d: Date) => d.toISOString().slice(0, 10);

export function NewCaseModal({ open, onClose, vulnIds = [], advisory, prefill, onCreated }: NewCaseProps) {
  const toast = useToast();
  const lobs = lobsSlice.use();
  const users = usersSlice.use();
  const sla = slaSlice.use();
  const picked = useMemo(() => (open ? vulnsSlice.get().filter((v) => vulnIds.includes(v.id)) : []), // eslint-disable-next-line react-hooks/exhaustive-deps
    [open, vulnIds.join(",")]);
  const [title, setTitle] = useState("");
  const [product, setProduct] = useState("");
  const [vendor, setVendor] = useState("");
  const [lob, setLob] = useState("");
  const [priority, setPriority] = useState<CasePriority>("High");
  const [owner, setOwner] = useState("");
  const [due, setDue] = useState("");
  const [cveText, setCveText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    const lobsOf = [...new Set(picked.map((v) => v.lob))];
    const sevPrio = (s?: string) => ({ critical: "Critical", high: "High", medium: "Medium", low: "Low" } as Record<string, CasePriority>)[(s ?? "").toLowerCase()];
    const prio: CasePriority = (prefill?.severity && sevPrio(prefill.severity)) || (advisory
      ? sevPrio(advisory.severity) ?? "High"
      : picked.length ? priorityOf(picked) : "High");
    setTitle(prefill?.title ?? advisory?.title ?? (picked.length === 1 ? picked[0].title : picked.length ? `${picked[0].product || picked[0].vendor || "Fix"}: ${picked.length} vulnerabilities` : ""));
    setProduct(prefill?.product ?? advisory?.product ?? (new Set(picked.map((v) => v.product)).size === 1 ? picked[0]?.product ?? "" : ""));
    setVendor(prefill?.vendor ?? advisory?.vendor ?? (new Set(picked.map((v) => v.vendor)).size === 1 ? picked[0]?.vendor ?? "" : ""));
    setLob(prefill?.lob ?? (lobsOf.length === 1 ? lobsOf[0] : ""));
    setPriority(prio);
    const days = sla[prio.toLowerCase() as "critical" | "high" | "medium" | "low"] ?? 30;
    setDue(iso(new Date(Date.now() + days * 86400000)));
    setOwner(""); setCveText([...new Set([...(prefill?.cves ?? []), ...(advisory?.cves ?? [])])].join(", ")); setError(""); setBusy(false);
  }, [open, picked, advisory, prefill, sla]);

  if (!open) return null;
  const { cves, invalid } = parseCves(cveText);
  const needsTarget = !picked.length && !cves.length && !advisory;
  const ok = !!title.trim() && !invalid.length && !needsTarget && !!due && !busy;
  const people = users.filter((u) => u.active && u.role !== "oem" && u.role !== "msp");

  const submit = async () => {
    if (!ok) return;
    setBusy(true); setError("");
    try {
      const c = await createManualCase({
        title, product, vendor, lob, priority, owner, dueDate: due, vulnIds: picked.map((v) => v.id),
        cves,
        advisory: advisory ? { id: advisory.id, liveId: advisory.liveId, sourceId: advisory.sourceId } : undefined,
      });
      toast(`${c.id} opened${cves.length ? ` · watching ${cves.length} CVE${cves.length === 1 ? "" : "s"}` : ""}`, "folderOpen");
      onCreated?.(c);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally { setBusy(false); }
  };

  return (
    <Modal open={open} onClose={onClose} title="New case"
      footer={<><button className="btn lg" onClick={onClose}>Cancel</button><div className="spacer" /><button className="btn primary lg" disabled={!ok} onClick={() => void submit()}>{busy ? "Creating…" : "Create case"}</button></>}>
      {error && <div className="lv-status error" role="alert"><span className="lv-status-msg"><b>Case not created.</b> {error}</span></div>}
      {(picked.length > 0 || advisory) && (
        <div className="faint small">
          {advisory ? <>From <span className="mono">{advisory.sourceId}</span>{picked.length ? " · " : ""}</> : null}
          {picked.length > 0 && <>{picked.length} selected vulnerabilit{picked.length === 1 ? "y" : "ies"} · {new Set(picked.flatMap((v) => v.assetIds)).size} assets</>}
        </div>
      )}
      <div className="field">
        <label htmlFor="nc-title">Title</label>
        <input id="nc-title" className="input lg" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="e.g. PHP 8.3 CGI argument injection" />
      </div>
      <div className="grid g2" style={{ gap: 12 }}>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="nc-product">Product</label>
          <input id="nc-product" className="input lg" value={product} onChange={(e) => setProduct(e.target.value)} placeholder="PHP" />
        </div>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="nc-vendor">Vendor</label>
          <input id="nc-vendor" className="input lg" value={vendor} onChange={(e) => setVendor(e.target.value)} placeholder="The PHP Group" />
        </div>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="nc-lob">Line of business</label>
          <select id="nc-lob" className={`select lg rm-sel${lob ? "" : " rm-placeholder"}`} value={lob} onChange={(e) => setLob(e.target.value)}>
            <option value="">All lines of business</option>
            {lobs.map((l) => <option key={l.id} value={l.name}>{l.name}</option>)}
          </select>
        </div>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="nc-prio">Priority</label>
          <select id="nc-prio" className="select lg rm-sel" value={priority} onChange={(e) => setPriority(e.target.value as CasePriority)}>
            {PRIOS.map((p) => <option key={p}>{p}</option>)}
          </select>
        </div>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="nc-owner">Owner</label>
          <input id="nc-owner" className="input lg" list="nc-owners" value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="Team or person" />
          <datalist id="nc-owners">{people.map((u) => <option key={u.id} value={u.email}>{u.name}</option>)}</datalist>
        </div>
        <div className="field" style={{ minWidth: 0 }}>
          <label htmlFor="nc-due">Due date</label>
          <input id="nc-due" type="date" className="input lg" value={due} onChange={(e) => setDue(e.target.value)} />
        </div>
      </div>
      <div className="field">
        <label htmlFor="nc-cves">CVEs to watch{picked.length ? " (optional)" : ""}</label>
        <textarea id="nc-cves" className="input" rows={2} value={cveText} onChange={(e) => setCveText(e.target.value)} placeholder="CVE-2024-4577, CVE-2024-8926" style={{ fontFamily: "var(--mono)", resize: "vertical" }} />
        {invalid.length > 0
          ? <span className="xs" style={{ color: "var(--crit)" }}>Not a CVE id: {invalid.slice(0, 4).join(", ")}{invalid.length > 4 ? ` +${invalid.length - 4}` : ""}</span>
          : <span className="faint xs">{cves.length ? `${cves.length} CVE${cves.length === 1 ? "" : "s"}: a scan that finds one on this product${lob ? ` in ${lob}` : ""} links it to the case.` : needsTarget ? "Select vulnerabilities, or give the CVEs to watch." : "Format CVE-YYYY-NNNN."}</span>}
      </div>
    </Modal>
  );
}
