import { InventoryProgress } from "./InventoryProgress";
import { ChangeEvent, ReactNode, useMemo, useRef, useState } from "react";
import {
  Alert,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Menu,
  MenuItem,
  Typography,
} from "@mui/material";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, Donut, Ring, SIGNAL, TopRisks } from "../uvm/CisoOverview";
import { useNavigate } from "react-router-dom";
import { CvssPill, Icon, SeverityPill } from "../uvm/Icon";
import { ConsoleDrawer } from "../uvm/ConsoleDrawer";
import { ColumnMappingForm } from "../inventory/ColumnMappingForm";
import { ACCENT } from "../../theme/stitch";
import {
  AssetSummary,
  ColumnMapping,
  CountBucket,
  DashboardSummary,
  Finding,
  InventoryImport,
  LineOfBusiness,
  ScanImport,
  applyInventoryMapping,
  deleteInventory,
  deleteScan,
  getDashboardSummary,
  getInventory,
  listFindings,
  listHosts,
  listInventory,
  listScans,
  uploadInventory,
  uploadScan,
  getCisoOverview,
} from "../../api/client";

/**
 * The LOB detail drawer, ported from designs/uvm/lob.html.
 *
 * Four sections in the header, not the body: Overview / Vulnerabilities / Inventory /
 * Contacts. Overview leads with the three big numbers and the solution-status meter,
 * because "is this getting better" is the question a LOB owner opens this for.
 *
 * Scans and inventory imports are deletable from here — an import that mapped the wrong
 * columns, or a scan uploaded to the wrong LOB, would otherwise be stuck in the workspace
 * forever. Both are destructive and both confirm first.
 */

function initials(name: string): string {
  const words = name.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  if (words.length === 0) return "?";
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase();
  return (words[0][0] + words[1][0]).toUpperCase();
}

function severityCount(summary: DashboardSummary | undefined, sev: string): number {
  const hit = summary?.by_severity?.find((b) => b.key.toLowerCase() === sev.toLowerCase());
  return hit?.count ?? 0;
}

/** A 0–10 severity-weighted score derived from the LOB's severity breakdown, so the
 *  "risk score" KPI and Overview have a real, meaningful number (the platform stores no
 *  LOB-level risk field). */
export function riskScoreOf(summary: DashboardSummary | undefined): number | null {
  if (!summary) return null;
  const crit = severityCount(summary, "critical");
  const high = severityCount(summary, "high");
  const med = severityCount(summary, "medium");
  const low = severityCount(summary, "low");
  const total = crit + high + med + low;
  if (total === 0) return null;
  // Per-finding weights are already on the 0–10 scale the label promises, so the mean of
  // them is the score. (Dividing by total*10 as well returned a 0–1 ratio — an all-critical
  // estate scored 1.0 on a dial the UI presents as going to 10.)
  const weighted = crit * 10 + high * 7 + med * 4 + low * 1;
  return Math.round((weighted / total) * 10) / 10;
}

/** Owner buckets that name an actual person. The platform has no contacts table, so the
 *  inventory's owner column stands in for one — but its placeholder buckets ("Unassigned",
 *  "Unknown", blank) are the *absence* of a contact, and counting them as one is what makes
 *  a LOB with nobody accountable read as covered. */
export function contactOwners(summary: DashboardSummary | undefined): CountBucket[] {
  const PLACEHOLDER = new Set(["", "-", "n/a", "na", "none", "null", "unassigned", "unknown"]);
  return (summary?.by_owner ?? []).filter(
    (b: CountBucket) => !PLACEHOLDER.has((b.key ?? "").trim().toLowerCase())
  );
}



function titleCase(s: string): string {
  return s ? s[0].toUpperCase() + s.slice(1).toLowerCase() : s;
}

/** One destructive confirm, shared by the scan and inventory deletes. */
function ConfirmDelete({
  target,
  title,
  description,
  pending,
  error,
  onCancel,
  onConfirm,
}: {
  target: string | null;
  title: string;
  description: ReactNode;
  pending: boolean;
  error: Error | null;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <Dialog open={target !== null} onClose={pending ? undefined : onCancel} maxWidth="sm" fullWidth>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <DialogContentText>{description}</DialogContentText>
        {error && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {error.message}
          </Alert>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel} disabled={pending}>
          Cancel
        </Button>
        <Button color="error" variant="contained" disabled={pending} onClick={onConfirm}>
          {pending ? "Deleting…" : "Delete"}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

/** Upload control, styled as the mock's ghost button rather than a MUI one. */
function UploadButton({
  label,
  accept,
  busy,
  onPick,
}: {
  label: string;
  accept: string;
  busy: boolean;
  onPick: (file: File) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <>
      <button className="btn" disabled={busy} onClick={() => inputRef.current?.click()}>
        <Icon name="upload" size={15} strokeWidth={1.9} />
        {busy ? "Uploading…" : label}
      </button>
      <input
        ref={inputRef}
        type="file"
        accept={accept}
        hidden
        onChange={(e: ChangeEvent<HTMLInputElement>) => {
          const f = e.target.files?.[0];
          if (f) onPick(f);
          e.target.value = "";
        }}
      />
    </>
  );
}

/**
 * Column mapping for one import, centered modal.
 *
 * Uploading used to end at "awaiting_mapping" here with no way forward — the mapping step
 * existed only in the LOB workspace's Inventory tab, so an inventory uploaded from this
 * drawer silently classified nothing. Re-mapping an already-applied import re-runs the
 * match, which is how a wrong column choice gets corrected.
 */
function MappingDialog({
  inventoryId,
  lobId,
  lobName,
  onDone,
}: {
  inventoryId: string | null;
  lobId: string;
  lobName: string;
  onDone: () => void;
}) {
  const queryClient = useQueryClient();
  const { data: upload, isLoading } = useQuery({
    queryKey: ["inventory-upload", inventoryId],
    queryFn: () => getInventory(inventoryId!),
    enabled: Boolean(inventoryId),
  });

  const applyMutation = useMutation({
    mutationFn: (mapping: ColumnMapping) => applyInventoryMapping(inventoryId!, mapping),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
      queryClient.invalidateQueries({ queryKey: ["hosts", lobName] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
      onDone();
    },
  });

  return (
    <Dialog open={inventoryId !== null} onClose={onDone} maxWidth="md" fullWidth>
      <DialogTitle>Map columns — {upload?.filename ?? ""}</DialogTitle>
      <DialogContent>
        {isLoading || !upload ? (
          <p className="hint" style={{ marginTop: 8 }}>
            Loading columns…
          </p>
        ) : (
          <>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
              {upload.row_count} rows detected. Until columns are mapped, this import
              classifies nothing.
            </Typography>
            {applyMutation.isError && (
              <Alert severity="error" sx={{ mb: 2 }}>
                {(applyMutation.error as Error).message}
              </Alert>
            )}
            <ColumnMappingForm
              upload={upload}
              isApplying={applyMutation.isPending}
              onApply={(mapping) => applyMutation.mutate(mapping)}
            />
          </>
        )}
      </DialogContent>
      <DialogActions>
        <Button onClick={onDone} disabled={applyMutation.isPending}>
          Close
        </Button>
      </DialogActions>
    </Dialog>
  );
}

/** A file row inside one of the import panels: name, one-line stats, delete. */
function FileRow({
  name,
  detail,
  extra,
  onDelete,
  deleteLabel,
  warn,
}: {
  name: string;
  detail: string;
  extra?: ReactNode;
  onDelete: () => void;
  deleteLabel: string;
  /** Outline the row when it needs attention (an import that was never mapped). */
  warn?: boolean;
}) {
  return (
    <div
      className="arow"
      style={{
        alignItems: "flex-start",
        ...(warn ? { boxShadow: "inset 0 0 0 1px #6b5307" } : null),
      }}
    >
      <span className="ic">
        <Icon name="clipboard" size={14} strokeWidth={1.7} />
      </span>
      <span className="nm" style={{ whiteSpace: "normal" }}>
        <span className="mono" style={{ fontSize: 13 }}>
          {name}
        </span>
        <br />
        <span style={{ color: "var(--fg-3)", fontSize: 12 }}>{detail}</span>
        {extra}
      </span>
      <button className="iconbtn" onClick={onDelete} aria-label={deleteLabel} title={deleteLabel}>
        <Icon name="trash" size={15} strokeWidth={1.8} />
      </button>
    </div>
  );
}

const TABS = ["Overview", "Vulnerabilities", "Inventory", "Contacts"];

export function LobDetailDrawer({
  lob,
  onClose,
  onToggleActive,
  onDelete,
}: {
  lob: LineOfBusiness | null;
  onClose: () => void;
  onToggleActive?: (lob: LineOfBusiness) => void;
  onDelete?: (lob: LineOfBusiness) => void;
}) {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [tab, setTab] = useState("Overview");
  const [mappingOpen, setMappingOpen] = useState<string | null>(null);
  const [menuAnchor, setMenuAnchor] = useState<HTMLElement | null>(null);
  const [scanTarget, setScanTarget] = useState<ScanImport | null>(null);
  const [invTarget, setInvTarget] = useState<InventoryImport | null>(null);

  const lobName = lob?.name;
  const lobId = lob?.id;
  const tone = ACCENT.pink;

  const cisoQuery = useQuery({
    queryKey: ["ciso", "lob", lob?.name ?? ""],
    queryFn: () => getCisoOverview("node_type", lob!.name),
    enabled: Boolean(lob),
  });
  const ciso = cisoQuery.data;
  const summaryQuery = useQuery({
    queryKey: ["dashboard-summary", lobName],
    queryFn: () => getDashboardSummary(lobName!),
    enabled: Boolean(lobName),
  });
  const scansQuery = useQuery({
    queryKey: ["scans", lobId],
    queryFn: () => listScans(lobId!),
    enabled: Boolean(lobId),
  });
  const invQuery = useQuery({
    queryKey: ["inventory", lobId],
    queryFn: () => listInventory(lobId!),
    refetchInterval: (q) => q.state.data?.some((i) => ["matching", "queued"].includes(i.status)) ? 1500 : false,
    enabled: Boolean(lobId),
  });
  const findingsQuery = useQuery({
    queryKey: ["findings", lobName],
    queryFn: () => listFindings(50, 0, lobName!),
    enabled: Boolean(lobName) && tab === "Vulnerabilities",
  });
  const hostsQuery = useQuery({
    queryKey: ["hosts", lobName],
    queryFn: () => listHosts({ lob: lobName! }, 200, 0),
    enabled: Boolean(lobName),
  });

  /** Everything a scan feeds — findings, groups and the summary numbers — has to be
   *  refetched after a delete, not just the scan list. */
  const invalidateAll = () => {
    queryClient.invalidateQueries({ queryKey: ["scans", lobId] });
    queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
    queryClient.invalidateQueries({ queryKey: ["findings", lobName] });
    queryClient.invalidateQueries({ queryKey: ["hosts"] });
    queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
    queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
  };

  const upScan = useMutation({
    mutationFn: (file: File) => uploadScan(file, lobId!),
    onSuccess: invalidateAll,
  });
  const [inventoryPct, setInventoryPct] = useState(0);
  const upInv = useMutation({
    mutationFn: (file: File) => {
      setInventoryPct(0);
      return uploadInventory(lobId!, file, setInventoryPct);
    },
    // An upload lands in "awaiting_mapping" and does nothing until columns are mapped, so
    // go straight to the mapping step rather than leaving the reader to find it.
    onSuccess: (upload) => {
      invalidateAll();
      setMappingOpen(upload.id);
    },
  });
  const delScan = useMutation({
    mutationFn: (id: string) => deleteScan(id),
    onSuccess: () => {
      setScanTarget(null);
      invalidateAll();
    },
  });
  const delInv = useMutation({
    mutationFn: (id: string) => deleteInventory(id),
    onSuccess: () => {
      setInvTarget(null);
      invalidateAll();
    },
  });

  const summary = summaryQuery.data;
  const risk = riskScoreOf(summary);
  const owners = contactOwners(summary);
  const contacts = owners.length;

  const hostItems = useMemo(() => hostsQuery.data?.items ?? [], [hostsQuery.data]);
  const oems = useMemo(() => {
    const set = new Set<string>();
    hostItems.forEach((h: AssetSummary) => {
      const oem =
        (h.custom_fields?.oem_application as string | undefined) ||
        (h.custom_fields?.hardware_make_oem as string | undefined);
      if (oem) set.add(oem);
    });
    return Array.from(set).sort();
  }, [hostItems]);

  const scans = scansQuery.data ?? [];
  const imports = invQuery.data ?? [];

  return (
    <>
      <ConsoleDrawer
        open={lob !== null}
        onClose={onClose}
        iconClassName="lobmark"
        icon={
          <span
            style={{
              display: "grid",
              placeItems: "center",
              width: "100%",
              height: "100%",
              borderRadius: 9,
              background: `${tone}22`,
              color: tone,
              boxShadow: `inset 0 0 0 1px ${tone}44`,
            }}
          >
            {initials(lob?.name ?? "")}
          </span>
        }
        title={lob?.name ?? ""}
        tabs={TABS}
        activeTab={tab}
        onTabChange={setTab}
        actions={
          <>
            {/* The drawer is a glance; the full inventory table and vulnerability explorer
                live on the workspace page, so make that reachable from here. */}
            <button
              className="btn btn-ghost"
              style={{ height: 34 }}
              onClick={() => lob && navigate(`/lobs/${lob.id}`)}
              aria-label={`Open ${lob?.name} workspace`}
            >
              <Icon name="ext" size={15} strokeWidth={1.9} />
              Open workspace
            </button>
            {(onToggleActive || onDelete) && (
              <button
                className="iconbtn"
                onClick={(e) => setMenuAnchor(e.currentTarget)}
                aria-label="Line of business actions"
              >
                <Icon name="kebab" size={17} strokeWidth={1.8} />
              </button>
            )}
          </>
        }
        chips={
          <>
            {lob?.description && <span className="sub" style={{ marginRight: 4 }}>{lob.description}</span>}
            <span className={`tagline ${contacts === 0 ? "t-warn" : "t-ok"}`}>
              {contacts === 0
                ? "No contact configured"
                : `${contacts} contact${contacts === 1 ? "" : "s"}`}
            </span>
            {oems.length > 0 && (
              <span className="tagline t-info">
                {oems.length} OEM{oems.length === 1 ? "" : "s"}
              </span>
            )}
            {lob && !lob.is_active && <span className="tagline t-off">Inactive</span>}
          </>
        }
      >
        {/* ---------------- Overview ---------------- */}
        {tab === "Overview" && (
          <>
            <section className="pb-progress" aria-label="Summary">
              <div className="pb-stat"><span className="num">{risk == null ? "—" : risk.toFixed(1)}</span><span>risk score</span></div>
              <div className="pb-stat"><span className="num">{(ciso?.open_total ?? 0).toLocaleString()}</span><span>open</span></div>
              <div className="pb-stat"><span className="num" style={{ color: ciso?.overdue ? SIGNAL.critical : undefined }}>{(ciso?.overdue ?? 0).toLocaleString()}</span><span>overdue</span></div>
              <div className="pb-stat"><span className="num">{hostItems.length.toLocaleString()}</span><span>assets</span></div>
            </section>

            <div className="db-row" style={{ gridTemplateColumns: "minmax(0,1.2fr) minmax(0,1fr)" }}>
              <Card title="By priority">
                {ciso ? <Donut counts={ciso.open_by_priority} /> : <div className="db-empty">Loading…</div>}
              </Card>
              <Card title="Remediation">
                <div className="db-sla">
                  <Ring pct={ciso && ciso.overdue + ciso.within_sla > 0 ? Math.round((ciso.within_sla / (ciso.overdue + ciso.within_sla)) * 100) : null} />
                  <dl>
                    <div><dt>Rollout pending</dt><dd>{(ciso?.status_counts?.solution_available ?? 0).toLocaleString()}</dd></div>
                    <div><dt>No solution</dt><dd>{(ciso?.status_counts?.solution_not_available ?? 0).toLocaleString()}</dd></div>
                    <div><dt>No remark</dt><dd>{(ciso?.status_counts?.no_remark ?? 0).toLocaleString()}</dd></div>
                  </dl>
                </div>
              </Card>
            </div>

            <Card title="Top risks">
              <TopRisks lob={lob?.name} />
            </Card>

            {contacts === 0 && (
              <div className="panel panel-p" style={{ boxShadow: "inset 0 0 0 1px #6b5307" }}>
                <b style={{ fontSize: 13.5 }}>Nobody would receive a digest for this LOB</b>
                <p className="hint" style={{ marginTop: 6 }}>
                  A notification run addressed to {lob?.name} resolves to zero recipients and will
                  be rejected before sending. The platform reads contacts from the owner field on
                  this LOB's inventory, so mapping an owner column fixes it.
                </p>
              </div>
            )}
          </>
        )}

        {/* ---------------- Vulnerabilities ---------------- */}
        {tab === "Vulnerabilities" && (
          <>
            <div className="panel panel-p">
              <span className="cap" style={{ display: "block", marginBottom: 10 }}>
                Scans
              </span>
              {scans.length === 0 ? (
                <p className="hint">No scans uploaded to this LOB yet.</p>
              ) : (
                scans.map((s: ScanImport) => (
                  <FileRow
                    key={s.id}
                    name={s.filename}
                    detail={`${s.finding_count.toLocaleString()} findings · ${s.status.replace(
                      /_/g,
                      " "
                    )} · uploaded ${new Date(s.uploaded_at).toLocaleString()}`}
                    onDelete={() => setScanTarget(s)}
                    deleteLabel={`Delete scan ${s.filename}`}
                  />
                ))
              )}
              {upScan.isError && (
                <Alert severity="error" sx={{ my: 1.5 }}>
                  {(upScan.error as Error).message}
                </Alert>
              )}
              <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                <UploadButton
                  label="Upload scan"
                  accept=".nessus,.xml,.csv"
                  busy={upScan.isPending}
                  onPick={(f) => upScan.mutate(f)}
                />
              </div>
            </div>

            <span className="cap" style={{ display: "block" }}>
              Top findings
            </span>
            {findingsQuery.data && findingsQuery.data.items.length > 0 ? (
              <section className="tablewrap">
                <div className="tscroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Vulnerability</th>
                        <th>CVSS</th>
                        <th>Severity</th>
                        <th>Host</th>
                      </tr>
                    </thead>
                    <tbody>
                      {findingsQuery.data.items.slice(0, 12).map((f: Finding) => (
                        <tr key={f.id}>
                          <td>{f.vulnerability_name}</td>
                          <td>
                            {f.cvss_v3_score != null ? (
                              <CvssPill value={f.cvss_v3_score} />
                            ) : (
                              <span className="dash">—</span>
                            )}
                          </td>
                          <td>
                            <SeverityPill value={titleCase(f.normalized_severity)} />
                          </td>
                          <td className="muted">{f.host_ip ?? f.host_fqdn ?? "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            ) : (
              <div className="empty">No findings yet — upload a scan above.</div>
            )}
          </>
        )}

        {/* ---------------- Inventory ---------------- */}
        {tab === "Inventory" && (
          <>
            <div className="panel panel-p">
              <span className="cap" style={{ display: "block", marginBottom: 10 }}>
                Imports
              </span>
              {imports.length === 0 ? (
                <p className="hint">No inventory uploaded to this LOB yet.</p>
              ) : (
                imports.map((inv: InventoryImport) => {
                  // The mapped-field count is field_map's size, not the envelope's — the
                  // envelope always has three keys, so counting it reported "3 fields" for
                  // every import regardless of how many were actually mapped.
                  const mapped = Object.keys(inv.column_mapping?.field_map ?? {}).length;
                  return (
                    <FileRow
                      key={inv.id}
                      name={inv.filename}
                      detail={`${inv.row_count.toLocaleString()} rows · ${inv.matched_count.toLocaleString()} matched · ${inv.unmatched_count.toLocaleString()} unmatched · mapped ${mapped} field${
                        mapped === 1 ? "" : "s"
                      } · ${inv.status.replace(/_/g, " ")}`}
                      onDelete={() => setInvTarget(inv)}
                      deleteLabel={`Delete inventory import ${inv.filename}`}
                      warn={inv.status === "awaiting_mapping"}
                      extra={
                        <>
                          <div style={{ display: "flex", gap: 12, marginTop: 6 }}>
                            <button
                              className="link"
                              style={{ fontSize: 12 }}
                              onClick={() => setMappingOpen(inv.id)}
                            >
                              {mapped > 0 ? "Edit column mapping" : "Map columns"}
                            </button>
                          </div>
                          {inv.status === "awaiting_mapping" && (
                            <p className="hint" style={{ marginTop: 6, color: "#facc15" }}>
                              Not applied yet — until columns are mapped this import
                              classifies nothing.
                            </p>
                          )}
                        </>
                      }
                    />
                  );
                })
              )}
              <InventoryProgress imports={imports} transfer={upInv.isPending ? inventoryPct : null} />
              {upInv.isError && (
                <Alert severity="error" sx={{ my: 1.5 }}>
                  {(upInv.error as Error).message}
                </Alert>
              )}
              <div style={{ display: "flex", gap: 8, marginTop: 12 }}>
                <UploadButton
                  label="Upload inventory"
                  accept=".csv,.xlsx"
                  busy={upInv.isPending}
                  onPick={(f) => upInv.mutate(f)}
                />
              </div>
            </div>

            <span className="cap" style={{ display: "block" }}>
              OEMs found in this inventory
            </span>
            {oems.length > 0 ? (
              oems.map((o) => (
                <div className="arow" key={o}>
                  <span className="ic">
                    <Icon name="building" size={14} strokeWidth={1.7} />
                  </span>
                  <span className="nm">{o}</span>
                  <span className="tagline t-ok">In inventory</span>
                </div>
              ))
            ) : (
              <div className="empty">No OEM names found in this LOB's inventory yet.</div>
            )}
          </>
        )}

        {/* ---------------- Contacts ---------------- */}
        {tab === "Contacts" && (
          <>
            {contacts === 0 ? (
              <div className="empty">
                No contacts for {lob?.name}. A digest to this LOB would reach nobody.
              </div>
            ) : (
              owners.map((o: CountBucket) => (
                <div className="arow" key={o.key}>
                  <span className="ic">
                    <Icon name="user" size={14} strokeWidth={1.7} />
                  </span>
                  <span className="nm">{o.key}</span>
                  <span className="chip chip-out">{o.count.toLocaleString()} assets</span>
                </div>
              ))
            )}
            <p className="hint">
              Contacts come from the owner column of this LOB's inventory. Map an owner field on
              an import to populate this list.
            </p>
          </>
        )}
      </ConsoleDrawer>

      <Menu
        open={Boolean(menuAnchor)}
        anchorEl={menuAnchor}
        onClose={() => setMenuAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "right" }}
      >
        {onToggleActive && lob && (
          <MenuItem
            onClick={() => {
              onToggleActive(lob);
              setMenuAnchor(null);
            }}
          >
            {lob.is_active ? "Deactivate" : "Activate"}
          </MenuItem>
        )}
        {onDelete && lob && (
          <MenuItem
            sx={{ color: "error.main" }}
            onClick={() => {
              setMenuAnchor(null);
              onDelete(lob);
            }}
          >
            Delete line of business
          </MenuItem>
        )}
      </Menu>

      <ConfirmDelete
        target={scanTarget?.id ?? null}
        title="Delete scan?"
        description={`This permanently deletes "${scanTarget?.filename}" and all findings derived from it, then rebuilds this LOB's vulnerability groups. This cannot be undone.`}
        pending={delScan.isPending}
        error={(delScan.error as Error) ?? null}
        onCancel={() => {
          delScan.reset();
          setScanTarget(null);
        }}
        onConfirm={() => scanTarget && delScan.mutate(scanTarget.id)}
      />

      <ConfirmDelete
        target={invTarget?.id ?? null}
        title="Delete inventory import?"
        description={`This permanently deletes "${invTarget?.filename}" and its match history. Node type, owner and custom fields already written onto hosts are NOT reverted. This cannot be undone.`}
        pending={delInv.isPending}
        error={(delInv.error as Error) ?? null}
        onCancel={() => {
          delInv.reset();
          setInvTarget(null);
        }}
        onConfirm={() => invTarget && delInv.mutate(invTarget.id)}
      />

      <MappingDialog
        inventoryId={mappingOpen}
        lobId={lobId!}
        lobName={lobName!}
        onDone={() => setMappingOpen(null)}
      />
    </>
  );
}
