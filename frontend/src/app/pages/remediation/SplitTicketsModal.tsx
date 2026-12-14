import { useEffect, useMemo, useState } from "react";
import { partyLabel, personName, INTERNAL_PARTY, type RemediationCase } from "../../data/core";
import { applySplit, planSplit } from "../../data/remediation";
import { Callout, Modal, Tag, cx, useToast } from "../../ui/kit";
import { Icon } from "../../ui/icons";
import { isLive, reportLiveError } from "../../live/writes";
import * as api from "../../live/api";
import { consoleOrg } from "../../live/map";
import { liveSplitCase } from "../../live/cases";

/** One preview row, the same shape for the demo plan and the backend's. */
interface Row {
  key: string; party: string; /** The backend's own party name (live). */ raw: string; lob: string; assets: number; vulns: number; pairs: number; newPairs: number;
  action: "create" | "add" | "none"; ticketRef?: string; assignee?: string;
}

/**
 * Split a case into one ticket per responsible party (OEM / MSP) per LOB, plus an internal ticket for
 * the nodes nobody else maintains. The preview shows what each party gets; re-running only adds the
 * work no open ticket covers yet.
 */
export function SplitTicketsModal({ open, onClose, kase }: { open: boolean; onClose: () => void; kase: RemediationCase }) {
  const toast = useToast();
  const live = isLive() && !!kase.liveId;
  const [liveRows, setLiveRows] = useState<Row[] | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [off, setOff] = useState<string[]>([]);

  const demoPlan = useMemo(() => (open && !live ? planSplit(kase) : []), [open, live, kase]);
  useEffect(() => {
    if (!open) return;
    setOff([]); setLoadError("");
    if (!live) return;
    setLiveRows(null);
    api.cases.splitPreview(kase.liveId!).then((p) => setLiveRows(p.parties.map((x) => ({
      key: `${x.party}|${x.lob ?? ""}`, raw: x.party, party: x.party === INTERNAL_PARTY ? INTERNAL_PARTY : consoleOrg(x.party) ?? x.party, lob: x.lob ?? "—",
      assets: x.assets, vulns: x.vulnerabilities, pairs: x.pairs, newPairs: x.new_pairs, action: x.action, ticketRef: x.ticket?.ref, assignee: x.assignee ?? undefined,
    }))), (e) => setLoadError(e instanceof Error ? e.message : String(e)));
  }, [open, live, kase.liveId]);

  const rows: Row[] = live ? liveRows ?? [] : demoPlan.map((e) => ({
    key: `${e.party}|${e.lob}`, party: e.party, raw: e.party, lob: e.lob, assets: e.assetIds.length, vulns: e.vulnIds.length, pairs: e.pairs,
    newPairs: e.newPairs, action: e.action, ticketRef: e.ticket?.id, assignee: e.assignee,
  }));
  const todo = rows.filter((r) => r.action !== "none" && !off.includes(r.key));
  const parties = [...new Set(rows.map((r) => r.party))];

  const run = async () => {
    setBusy(true);
    try {
      if (live) {
        // The backend splits by party; LOBs of a party come together.
        const chosen = [...new Set(todo.map((r) => r.raw))];
        const keepAll = chosen.length === new Set(rows.filter((r) => r.action !== "none").map((r) => r.raw)).size;
        const out = await liveSplitCase(kase, keepAll ? undefined : chosen);
        toast(`${kase.id}: ${out.created.length} ticket${out.created.length === 1 ? "" : "s"} created${out.updated.length ? `, ${out.updated.length} updated` : ""}`, "ticket");
      } else {
        const out = applySplit(kase, demoPlan.filter((e) => !off.includes(`${e.party}|${e.lob}`)));
        toast(`${kase.id}: ${out.created.length} ticket${out.created.length === 1 ? "" : "s"} created${out.updated.length ? `, ${out.updated.length} updated` : ""}`, "ticket");
      }
      onClose();
    } catch (e) {
      reportLiveError(`${kase.id} not split`, e);
    } finally { setBusy(false); }
  };

  const toggle = (key: string) => setOff((l) => (l.includes(key) ? l.filter((x) => x !== key) : [...l, key]));
  return (
    <Modal open={open} onClose={onClose} size="wide" title={`Split ${kase.id} into vendor tickets`}
      footer={<><span className="muted small">{todo.filter((r) => r.action === "create").length} to create · {todo.filter((r) => r.action === "add").length} to update</span><div className="spacer" />
        <button className="btn" onClick={onClose}>Cancel</button>
        <button className="btn primary" disabled={busy || !todo.length} onClick={() => void run()}>{busy ? <span className="pf-spin" /> : <Icon name="ticket" size={14} />} {todo.length ? `Create ${todo.length} ticket${todo.length === 1 ? "" : "s"}` : "Nothing to do"}</button></>}>
      <div className="muted small" style={{ marginTop: -6 }}>
        One ticket per responsible party and line of business: the OEM or MSP that maintains the node (its support organization, else the OEM ownership rule), and an internal ticket for the LOB owner for the rest. Each vendor sees only its own ticket and nodes in the partner portal.
      </div>
      {loadError && <Callout tone="warn" title="Could not load the preview">{loadError}</Callout>}
      {live && !liveRows && !loadError && <div className="muted small row" style={{ gap: 8 }}><span className="pf-spin" /> Loading the preview…</div>}
      {rows.length === 0 && (live ? !!liveRows : true) && <Callout tone="info" title="Nothing to split">The case has no open vulnerability on any node. Add vulnerabilities or wait for the next scan.</Callout>}
      {rows.length > 0 && (
        <div className="table-wrap" style={{ maxHeight: 360, overflow: "auto" }}>
          <table className="table dense">
            <thead><tr><th style={{ width: 28 }} /><th>Responsible party</th><th>LOB</th><th className="num">Nodes</th><th className="num">Vulns</th><th className="num">Pairs</th><th>Ticket</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key} className={cx(r.action === "none" && "muted")}>
                  <td><input type="checkbox" className="checkbox" disabled={r.action === "none"} checked={r.action !== "none" && !off.includes(r.key)} onChange={() => toggle(r.key)} aria-label={`Include ${partyLabel(r.party)} ${r.lob}`} /></td>
                  <td><span className="row" style={{ gap: 6 }}><span className="strong small">{partyLabel(r.party)}</span>{r.party === INTERNAL_PARTY ? <span className="faint xs">{r.assignee ? personName(r.assignee) : "LOB owner"}</span> : <Tag tone={r.party.includes("MSP") ? "high" : "violet"}>{r.party.includes("MSP") ? "MSP" : "OEM"}</Tag>}</span></td>
                  <td className="small">{r.lob}</td>
                  <td className="num">{r.assets}</td>
                  <td className="num">{r.vulns}</td>
                  <td className="num">{r.newPairs < r.pairs ? <span title={`${r.newPairs} new of ${r.pairs}`}>{r.newPairs}/{r.pairs}</span> : r.pairs}</td>
                  <td className="small">{r.action === "create" ? <Tag tone="info">New ticket</Tag> : r.action === "add" ? <span>Add {r.newPairs} to <span className="mono">{r.ticketRef}</span></span> : <span className="faint">Up to date{r.ticketRef ? ` · ${r.ticketRef}` : ""}</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {live && parties.length > 0 && <div className="faint xs">Live: the backend creates or updates the tickets of the parties you keep ticked, for every LOB of that party.</div>}
    </Modal>
  );
}
