/**
 * Team-shared External ASM configuration. Saved queries, reference lists, workflows, alert rules, exposure policies,
 * report definitions, saved views, the tag library, integration settings and remediation notes used to live in each
 * browser. With the console connected they are kept by the backend (/api/easm/config) so everyone sees the same set:
 * loaded once when an EASM page opens, and saved a moment after each change.
 */
import type { Slice } from "../data/store";
import {
  savedQueriesSlice, refListsSlice, workflowsSlice, rulesSlice, exposurePoliciesSlice, reportsSlice, viewsSlice,
  tagLibrarySlice, integrationsSlice, remediationSlice,
} from "../data/easm";
import { easmFetch, isRemote } from "./easm";

const SLICES: Record<string, Slice<unknown>> = {
  queries: savedQueriesSlice as Slice<unknown>,
  reflists: refListsSlice as Slice<unknown>,
  workflows: workflowsSlice as Slice<unknown>,
  rules: rulesSlice as Slice<unknown>,
  exposurePolicies: exposurePoliciesSlice as Slice<unknown>,
  reports: reportsSlice as Slice<unknown>,
  views: viewsSlice as Slice<unknown>,
  tags: tagLibrarySlice as Slice<unknown>,
  integrations: integrationsSlice as Slice<unknown>,
  remediation: remediationSlice as Slice<unknown>,
};

let started = false;
let applying = false;
const timers = new Map<string, ReturnType<typeof setTimeout>>();
const failed = new Set<string>();

function save(key: string) {
  const t = timers.get(key);
  if (t) clearTimeout(t);
  timers.set(key, setTimeout(async () => {
    timers.delete(key);
    const r = await easmFetch(`/config/${key}`, { method: "PUT", body: { value: SLICES[key].get() }, background: true });
    if (r.ok) failed.delete(key); else failed.add(key);
  }, 800));
}

/** Keys whose last save failed (shown by Settings → Service). */
export const configSaveFailures = () => [...failed];

/** Loads the shared configuration once and keeps it saved. Safe to call on every EASM page. */
export async function startConfigSync() {
  if (started || !isRemote()) return;
  started = true;
  const r = await easmFetch<{ values: Record<string, { value: unknown }> }>("/config", { background: true });
  if (!r.ok) { started = false; return; }
  const values = r.data?.values ?? {};
  applying = true;
  try {
    for (const [k, s] of Object.entries(SLICES)) {
      const v = values[k]?.value;
      if (v !== undefined && v !== null) s.set(v);
    }
  } finally { applying = false; }
  for (const [k, s] of Object.entries(SLICES)) {
    // a browser that already had its own list (from before the move) shares it once, if the server has none yet
    if (values[k] === undefined) save(k);
    s.subscribe(() => { if (!applying && isRemote()) save(k); });
  }
}
