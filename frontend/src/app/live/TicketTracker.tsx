/**
 * Live mode: the ticket's link to Jira / ServiceNow. Raise the ticket in a tracker (the backend
 * calls it), open the linked issue, or sync its status both ways. Errors show the server's text.
 */
import { useState } from "react";
import type { Ticket } from "../data/core";
import { Icon } from "../ui/icons";
import { BrandIcon } from "../ui/brands";
import { Spinner, useToast } from "../ui/kit";
import { livePushTicket, liveSyncTicket } from "./writes";

const NAME = { jira: "Jira", servicenow: "ServiceNow" } as const;
const msg = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function TicketTracker({ t }: { t: Ticket }) {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (key: string, fn: () => Promise<string>) => {
    setBusy(key);
    try { toast(await fn(), "checkCircle"); } catch (e) { toast(msg(e), "alert"); } finally { setBusy(null); }
  };
  const sys = t.externalSystem as keyof typeof NAME | undefined;
  if (sys && t.externalRef) {
    return (
      <>
        {t.externalUrl
          ? <a className="btn sm pill" href={t.externalUrl} target="_blank" rel="noreferrer noopener"><BrandIcon name={NAME[sys] ?? sys} size={14} /> {t.externalRef}{t.externalStatus ? ` · ${t.externalStatus}` : ""} <Icon name="external" size={12} /></a>
          : <span className="btn sm pill" style={{ cursor: "default" }}><BrandIcon name={NAME[sys] ?? sys} size={14} /> {t.externalRef}{t.externalStatus ? ` · ${t.externalStatus}` : ""}</span>}
        <button className="btn sm" disabled={!!busy} onClick={() => run("sync", async () => {
          const r = await liveSyncTicket(t);
          const x = r.sync_result;
          const ext = x?.external_status ?? r.external_status;
          // sync_result (newer backends): whether a status moved, and which way.
          if (x?.changed) return `Synced with ${NAME[sys] ?? sys}: ${t.id} moved from ${x.from.replace(/_/g, " ")} to ${x.to.replace(/_/g, " ")}${ext ? ` (${ext})` : ""}`;
          if (x?.outcome === "pushed") return `Synced: ${NAME[sys] ?? sys} now shows ${ext ?? "our status"}`;
          return `Synced with ${NAME[sys] ?? sys}${ext ? `: ${ext}` : ""}${x ? ", already in step" : ""}`;
        })}>{busy === "sync" ? <Spinner size="sm" /> : <Icon name="refresh" size={14} />} {busy === "sync" ? "Syncing…" : "Sync status"}</button>
      </>
    );
  }
  return (
    <>
      {(["jira", "servicenow"] as const).map((s) => (
        <button key={s} className="btn sm" disabled={!!busy} title={`Create the issue in ${NAME[s]} through the backend's ${NAME[s]} connection`}
          onClick={() => run(s, async () => { const d = await livePushTicket(t, s); return `${t.id} raised in ${NAME[s]} as ${d.external_ref ?? "a new issue"}`; })}>
          <BrandIcon name={NAME[s]} size={14} /> {busy === s ? "Raising…" : `Raise in ${NAME[s]}`}
        </button>
      ))}
    </>
  );
}
