import { InventoryProgress } from "../components/lob/InventoryProgress";
import { Crit, RescoreButton, Pager, usePaged } from "../components/uvm/kit";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Box,
  Breadcrumbs,
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  Link,
  Menu,
  MenuItem,
  Stack,
  Tab,
  Tabs,
  Typography,
} from "@mui/material";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import BugReportOutlinedIcon from "@mui/icons-material/BugReportOutlined";
import CategoryOutlinedIcon from "@mui/icons-material/CategoryOutlined";
import FileUploadOutlinedIcon from "@mui/icons-material/FileUploadOutlined";
import DescriptionOutlinedIcon from "@mui/icons-material/DescriptionOutlined";
import Inventory2OutlinedIcon from "@mui/icons-material/Inventory2Outlined";
import ViewColumnOutlinedIcon from "@mui/icons-material/ViewColumnOutlined";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "react-router-dom";
import { PageHeader } from "../components/layout/PageHeader";
import {
  ASSET_CRITICALITY_LEVELS,
  AssetSummary,
  ColumnMapping,
  InventoryImport,
  InventoryRecord,
  ScanImport,
  UnmatchedScanHost,
  VulnFieldDefinition,
  applyInventoryMapping,
  deleteInventory,
  deleteScan,
  getDashboardSummary,
  getInventory,
  getLob,
  listHosts,
  listInventory,
  listInventoryRecords,
  listScans,
  listTemplateFields,
  listUnmatchedScanHosts,
  updateHostCriticality,
  uploadInventory,
  uploadScan,
} from "../api/client";
import { Icon, IconName } from "../components/uvm/Icon";
import {
  UploadEvent,
  UploadHistoryDrawer,
} from "../components/lob/UploadHistoryDrawer";
import { ColumnMappingForm } from "../components/inventory/ColumnMappingForm";
import { AssetDetailDrawer } from "../components/assets/AssetDetailDrawer";
import { SelectFilterDef, useTableFilters } from "../components/tables/useTableFilters";
import { badgeInk, COLOR } from "../theme/stitch";
import { VulnerabilityExplorer } from "../components/uvm/VulnerabilityExplorer";
import { LobContactsTab } from "../components/lob/LobContactsTab";

// Pipeline states are tonal, not hued: in-flight is the mid neutral, done is the darkest
// ink, and only a genuine failure is allowed to be red.
const SCAN_STATUS_COLOR: Record<string, string> = {
  pending: COLOR.outline,
  parsing: COLOR.surfaceTint,
  normalizing: COLOR.surfaceTint,
  deduping: COLOR.surfaceTint,
  prioritizing: COLOR.surfaceTint,
  complete: COLOR.primaryContainer,
  failed: COLOR.error,
};

const INV_STATUS_COLOR: Record<string, string> = {
  awaiting_mapping: COLOR.onSecondaryContainer,
  matching: COLOR.surfaceTint,
  complete: COLOR.primaryContainer,
  failed: COLOR.error,
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

/** console.css abbreviates two of the pill classes (.s-crit/.s-med); without this the
 *  critical and medium pills fall through to an unstyled `.pill` beside styled siblings. */
const SEVERITY_PILL_CLASS: Record<string, string> = {
  critical: "s-crit",
  high: "s-high",
  medium: "s-med",
  low: "s-low",
  info: "s-info",
};

/** Every tabular tab reads its columns off this. */
function useTemplateFields(): VulnFieldDefinition[] {
  const { data } = useQuery({ queryKey: ["template-fields"], queryFn: listTemplateFields });
  return data ?? [];
}

/** Collapse upload events to one row per filename, keeping the most recent. */
function latestPerFile<T extends { filename: string; uploaded_at: string }>(rows: T[]): T[] {
  const latest = new Map<string, T>();
  for (const row of rows) {
    const prev = latest.get(row.filename);
    if (!prev || new Date(row.uploaded_at).getTime() > new Date(prev.uploaded_at).getTime()) {
      latest.set(row.filename, row);
    }
  }
  return [...latest.values()].sort(
    (a, b) => new Date(b.uploaded_at).getTime() - new Date(a.uploaded_at).getTime()
  );
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleString();
}

/** A tonal pipeline chip: white or near-black ink chosen by the fill's luminance. */
function StatusChip({ status, color }: { status: string; color: string }) {
  return (
    <span className="chip" style={{ background: color, color: badgeInk(color) }}>
      {status.replace(/_/g, " ")}
    </span>
  );
}

function SeverityPills({ counts }: { counts: { key: string; count: number }[] }) {
  if (!counts || counts.length === 0) return <span className="dash">—</span>;
  return (
    <>
      {[...counts]
        .sort((a, b) => SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key))
        .map((c) => (
          <span
            key={c.key}
            className={`pill ${SEVERITY_PILL_CLASS[c.key] ?? "s-info"}`}
            style={{ marginRight: 6 }}
          >
            {c.key} {c.count}
          </span>
        ))}
    </>
  );
}

/** One figure in a compact summary line (icon and badge kept for call-site compatibility). */
function Kpi({ value, label }: { value: string; label: string; icon?: IconName; badge?: string }) {
  return (
    <div className="pb-stat">
      <span className="num">{value}</span>
      <span>{label}</span>
    </div>
  );
}

/** A `.sel` dropdown that reads as its own label when nothing is chosen. */
function SelectFilter({
  label,
  value,
  options,
  onChange,
  format = (v: string) => v.replace(/_/g, " "),
}: {
  label: string;
  value: string | undefined;
  options: string[];
  onChange: (value: string | undefined) => void;
  format?: (v: string) => string;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return (
    <>
      <button className="sel" onClick={(e) => setAnchor(e.currentTarget)}>
        {value ? `${label}: ${format(value)}` : label}
        <Icon name="chevD" size={14} strokeWidth={1.9} />
      </button>
      <Menu
        open={Boolean(anchor)}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
      >
        <MenuItem
          selected={!value}
          onClick={() => {
            onChange(undefined);
            setAnchor(null);
          }}
        >
          All
        </MenuItem>
        {options.map((o) => (
          <MenuItem
            key={o}
            selected={value === o}
            onClick={() => {
              onChange(o);
              setAnchor(null);
            }}
          >
            {format(o)}
          </MenuItem>
        ))}
      </Menu>
    </>
  );
}

function ConfirmDeleteDialog({
  open,
  title,
  description,
  onCancel,
  onConfirm,
  pending,
}: {
  open: boolean;
  title: string;
  description: string;
  onCancel: () => void;
  onConfirm: () => void;
  pending: boolean;
}) {
  return (
    <Dialog open={open} onClose={onCancel}>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <DialogContentText>{description}</DialogContentText>
      </DialogContent>
      <DialogActions>
        <Button onClick={onCancel}>Cancel</Button>
        <Button color="error" variant="contained" disabled={pending} onClick={onConfirm}>
          Delete
        </Button>
      </DialogActions>
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Scan tab
// ---------------------------------------------------------------------------

function ScanTab({ lobId }: { lobId: string }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();
  const [historyOpen, setHistoryOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; filename: string } | null>(
    null
  );

  const scansQuery = useQuery({
    queryKey: ["scans", lobId],
    queryFn: () => listScans(lobId),
    refetchInterval: 3000,
  });
  const uploadMutation = useMutation({
    mutationFn: (file: File) => uploadScan(file, lobId),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["scans", lobId] }),
  });
  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteScan(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["scans", lobId] });
      queryClient.invalidateQueries({ queryKey: ["vulnerabilities"] });
      queryClient.invalidateQueries({ queryKey: ["dashboard-summary"] });
    },
  });

  const scans: ScanImport[] = scansQuery.data ?? [];
  const files = useMemo(() => latestPerFile(scans), [scans]);
  const rawFindings = useMemo(() => scans.reduce((sum, s) => sum + s.finding_count, 0), [scans]);
  const historyEvents = useMemo<UploadEvent[]>(
    () =>
      [...scans]
        .sort((a, b) => new Date(b.uploaded_at).getTime() - new Date(a.uploaded_at).getTime())
        .map((s) => ({
          id: s.id,
          filename: s.filename,
          uploadedAt: s.uploaded_at,
          status: s.status,
          statusColor: SCAN_STATUS_COLOR[s.status] ?? "#5c6470",
          detail: `${s.finding_count.toLocaleString()} findings`,
          error: s.error_message,
        })),
    [scans]
  );

  return (
    <Stack spacing={3}>
      <input
        ref={inputRef}
        type="file"
        accept=".nessus,.csv,.xlsx"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) uploadMutation.mutate(file);
        }}
      />
      {uploadMutation.isError && (
        <Alert severity="error">{(uploadMutation.error as Error).message}</Alert>
      )}

      <section className="pb-progress" aria-label="Scan summary">
        <Kpi
          value={scansQuery.isLoading ? "—" : String(files.length)}
          label="Scan files"
          icon="folder"
          badge="b-blue"
        />
        <Kpi value={rawFindings.toLocaleString()} label="Raw findings" icon="alertc" badge="b-pink" />
        <Kpi
          value={files[0] ? new Date(files[0].uploaded_at).toLocaleDateString() : "—"}
          label="Last upload"
          icon="clock"
          badge="b-emerald"
        />
      </section>

      <section className="tablewrap">
        <div className="tbar">
          <span className="h2">Scans</span>
          <span style={{ marginLeft: "auto", display: "flex", gap: 8 }}>
            <button className="btn btn-ghost" onClick={() => setHistoryOpen(true)}>
              <Icon name="clock" size={15} strokeWidth={1.9} /> Upload history
            </button>
            <button className="btn btn-primary" onClick={() => inputRef.current?.click()}>
              <Icon name="upload" size={15} strokeWidth={1.9} /> Upload scan
            </button>
          </span>
        </div>
        <div className="tscroll">
          <table>
            <thead>
              <tr>
                <th>Filename</th>
                <th>Status</th>
                <th style={{ textAlign: "right" }}>Findings</th>
                <th>Last upload</th>
                <th style={{ textAlign: "right" }}></th>
              </tr>
            </thead>
            <tbody>
              {scansQuery.isLoading ? (
                <tr>
                  <td colSpan={5} className="empty">
                    Loading…
                  </td>
                </tr>
              ) : files.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty">
                    No scans uploaded to this LOB yet. Upload a .nessus or .csv export to get
                    started.
                  </td>
                </tr>
              ) : (
                files.map((scan) => (
                  <tr key={scan.id}>
                    <td>
                      <div className="cellname">
                        <span style={{ color: "var(--fg-3)" }}>
                          <Icon name="folder" size={15} strokeWidth={1.8} />
                        </span>
                        <span className="t mono" style={{ fontSize: 13 }}>
                          {scan.filename}
                        </span>
                      </div>
                    </td>
                    <td>
                      <StatusChip status={scan.status} color={SCAN_STATUS_COLOR[scan.status] ?? "#5c6470"} />
                      {scan.status === "prioritizing" && scan.groups_total ? (
                        <span className="muted" style={{ fontSize: 12, marginLeft: 8 }}>
                          {scan.groups_prioritized ?? 0}/{scan.groups_total} groups
                        </span>
                      ) : null}
                    </td>
                    <td style={{ textAlign: "right" }} className="muted">
                      {scan.finding_count.toLocaleString()}
                    </td>
                    <td className="muted">{formatDate(scan.uploaded_at)}</td>
                    <td style={{ textAlign: "right" }}>
                      <button
                        className="iconbtn"
                        aria-label={`Delete ${scan.filename}`}
                        onClick={() => setDeleteTarget({ id: scan.id, filename: scan.filename })}
                      >
                        <Icon name="trash" size={15} strokeWidth={1.8} />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        <div className="tfoot">
          <span>
            {files.length} file{files.length === 1 ? "" : "s"} · {scans.length} upload
            event{scans.length === 1 ? "" : "s"}
          </span>
          <span className="r">
            <button className="link" onClick={() => setHistoryOpen(true)}>
              View full history
            </button>
          </span>
        </div>
      </section>

      <UploadHistoryDrawer
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        title="Scan upload history"
        events={historyEvents}
        empty="No scans uploaded to this LOB yet."
        onDelete={(id, filename) => {
          setDeleteTarget({ id, filename });
          setHistoryOpen(false);
        }}
      />

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title="Delete scan?"
        description={`This permanently deletes "${deleteTarget?.filename}" and all findings derived from it, then rebuilds this LOB's vulnerability groups. This cannot be undone.`}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />
    </Stack>
  );
}

// ---------------------------------------------------------------------------
// Inventory tab
// ---------------------------------------------------------------------------

/** Column mapping for one import, centered modal. Shown for a just-uploaded import (still
 *  awaiting_mapping) and again for any import via its "Map columns" action. */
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
      queryClient.invalidateQueries({ queryKey: ["hosts", { lob: lobName }] });
      onDone();
    },
  });

  return (
    <Dialog open={inventoryId !== null} onClose={onDone} maxWidth="md" fullWidth>
      <DialogTitle>Map columns — {upload?.filename ?? ""}</DialogTitle>
      <DialogContent>
        {isLoading || !upload ? (
          <p className="hint" style={{ padding: "4px 2px" }}>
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

/** Inline per-asset criticality editor on the inventory table. Optimistic on the row, then
 *  the hosts query refetches so the dialog and any other surface agree. */
function CriticalitySelect({ host }: { host: AssetSummary }) {
  const queryClient = useQueryClient();
  const [value, setValue] = useState<string | null>(host.criticality);

  useEffect(() => {
    setValue(host.criticality);
  }, [host.criticality]);

  const mutation = useMutation({
    mutationFn: (criticality: string | null) =>
      updateHostCriticality(host.id, criticality),
    onSuccess: (updated) => {
      setValue(updated.criticality);
      queryClient.invalidateQueries({ queryKey: ["hosts"] });
    },
  });

  const criticalityColor: Record<string, string> = {
    critical: "#b3261e",
    high: "#e46962",
    medium: "#f2b8b5",
    low: "#8e918f",
    info: "#8e918f",
  };

  return (
    <select
      className="sel"
      value={value ?? ""}
      aria-label={`Criticality for ${host.host_fqdn ?? host.host_ip ?? host.id}`}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
      onChange={(e) => mutation.mutate(e.target.value === "" ? null : e.target.value)}
      style={value ? { color: criticalityColor[value], fontWeight: 600 } : undefined}
    >
      <option value="">—</option>
      {ASSET_CRITICALITY_LEVELS.map((level) => (
        <option key={level} value={level}>
          {level}
        </option>
      ))}
    </select>
  );
}

/** The inventory's main surface, styled after the All Assets table: search + dropdown
 *  filters up top, one row per classified host, row click opens the host detail. */
function InventoryHostsTable({
  hosts,
  onSelect,
}: {
  hosts: AssetSummary[];
  onSelect: (hostId: string) => void;
}) {
  const fields = useTemplateFields();

  const inventoryFields = useMemo(
    () =>
      fields
        .filter((f) => f.source === "inventory" && f.field_key !== "node_type")
        .sort((a, b) => a.sort_order - b.sort_order),
    [fields]
  );

  const filterDefs = useMemo<SelectFilterDef<AssetSummary>[]>(
    () => [
      { key: "node_type", label: "Node type", get: (h) => h.node_type },
      { key: "scanned", label: "Scan status", get: (h) => ((h.scan_count ?? 0) > 0 || h.last_scanned_at ? "Scanned" : "Never scanned") },
      { key: "criticality", label: "Criticality", get: (h) => h.criticality },
      {
        key: "hardware_make_oem",
        label: "Hardware OEM",
        get: (h) => (h.custom_fields?.hardware_make_oem as string | undefined) ?? null,
      },
      {
        key: "oem_application",
        label: "OEM (Application)",
        get: (h) => (h.custom_fields?.oem_application as string | undefined) ?? null,
      },
      {
        key: "domain_name",
        label: "Domain",
        get: (h) => (h.custom_fields?.domain_name as string | undefined) ?? null,
      },
      {
        key: "circle",
        label: "Circle",
        get: (h) => (h.custom_fields?.circle as string | undefined) ?? null,
      },
    ],
    []
  );

  const searchText = useMemo(
    () => (h: AssetSummary) =>
      [h.host_ip, h.host_fqdn, h.netbios_name, h.node_type, h.owner, h.criticality]
        .concat(Object.values(h.custom_fields ?? {}).map((v) => (v == null ? "" : String(v))))
        .filter(Boolean)
        .join(" "),
    []
  );

  const filters = useTableFilters(hosts, filterDefs, searchText);
  const { pageRows, pager } = usePaged(filters.rows, filters.rows.length);

  const [columnMenu, setColumnMenu] = useState<HTMLElement | null>(null);
  const [hiddenCols, setHiddenCols] = useState<Record<string, boolean>>({});

  // The toggleable columns, in display order. Host is always shown; everything else can
  // be hidden from the Columns menu so a dense inventory only shows what matters.
  const columnDefs = useMemo<{ key: string; label: string }[]>(
    () => [
      { key: "node_type", label: "Node type" },
      { key: "node_criticality", label: "Criticality" },
      { key: "criticality", label: "Override" },
      { key: "owner", label: "Owner" },
      ...inventoryFields.map((f) => ({ key: f.field_key, label: f.label })),
      { key: "severity", label: "Vulnerabilities" },
    ],
    [inventoryFields]
  );
  const visibleCols = columnDefs.filter((c) => !hiddenCols[c.key]);
  const toggleColumn = (key: string) =>
    setHiddenCols((prev) => ({ ...prev, [key]: !prev[key] }));

  const cellFor = (h: AssetSummary, col: { key: string; label: string }) => {
    switch (col.key) {
      case "node_type":
        return h.node_type ? (
          <span className="chip chip-out">{h.node_type}</span>
        ) : (
          <span className="dash">—</span>
        );
      case "node_criticality":
        return h.node_criticality != null ? (
          <span title={`${h.node_criticality_reason ?? ""}`} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <Crit value={h.node_criticality} />
            <span className="sub">
              {h.node_criticality_source === "telecom_catalog" ? "catalog" : h.node_criticality_source === "rule" ? "rule" : h.node_criticality_source === "asset_label" ? "set here" : "default"}
            </span>
          </span>
        ) : (
          <span className="dash">—</span>
        );
      case "criticality":
        return <CriticalitySelect host={h} />;
      case "owner":
        return h.owner ?? <span className="dash">—</span>;
      case "severity":
        return <SeverityPills counts={h.severity_counts} />;
      default:
        return (h.custom_fields?.[col.key] as string | undefined) ?? <span className="dash">—</span>;
    }
  };

  return (
    <section className="tablewrap">
      <div className="filters" style={{ padding: "10px 12px", borderBottom: "1px solid var(--line)" }}>
        <label className="search">
          <Icon name="search" size={16} strokeWidth={1.8} />
          <input
            type="search"
            value={filters.search}
            onChange={(e) => filters.setSearch(e.target.value)}
            placeholder="Search hosts or OEMs"
            aria-label="Search hosts"
          />
        </label>
        {filterDefs.map((def) => (
          <SelectFilter
            key={def.key}
            label={def.label}
            value={filters.selected[def.key] || undefined}
            options={filters.options[def.key] ?? []}
            onChange={(v) => filters.setSelected(def.key, v ?? "")}
          />
        ))}
        {filters.activeChips.length > 0 && (
          <button className="link" onClick={filters.clearAll}>
            Clear filters
          </button>
        )}
        <button
          className="btn btn-ghost"
          style={{ marginLeft: filters.activeChips.length > 0 ? 0 : "auto" }}
          onClick={(e) => setColumnMenu(e.currentTarget)}
        >
          <ViewColumnOutlinedIcon sx={{ fontSize: 15 }} /> Columns
        </button>
        <Menu
          open={Boolean(columnMenu)}
          anchorEl={columnMenu}
          onClose={() => setColumnMenu(null)}
          anchorOrigin={{ vertical: "bottom", horizontal: "right" }}
          transformOrigin={{ vertical: "top", horizontal: "right" }}
        >
          {columnDefs.map((c) => (
            <MenuItem key={c.key} dense onClick={() => toggleColumn(c.key)}>
              <Checkbox
                size="small"
                checked={!hiddenCols[c.key]}
                onClick={(e) => e.stopPropagation()}
                tabIndex={-1}
              />
              {c.label}
            </MenuItem>
          ))}
        </Menu>
      </div>

      <div className="tscroll">
        <table>
          <thead>
            <tr>
              <th>Host</th>
              {visibleCols.map((c) => (
                <th key={c.key}>{c.label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {filters.rows.length === 0 ? (
              <tr>
                <td colSpan={1 + visibleCols.length} className="empty">
                  {hosts.length === 0
                    ? "No hosts in this LOB yet. Upload a scan, then map an inventory to classify them."
                    : "No hosts match these filters."}
                </td>
              </tr>
            ) : (
              pageRows.map((h) => (
                <tr
                  key={h.id}
                  className="clickable"
                  tabIndex={0}
                  onClick={() => onSelect(h.id)}
                  onKeyDown={(e) => e.key === "Enter" && onSelect(h.id)}
                >
                  <td>
                    <div className="cellname" style={{ maxWidth: 360 }}>
                      <span
                        className="vicon"
                        style={{
                          background: "rgba(96,165,250,.15)",
                          color: "#93c5fd",
                          flex: "none",
                        }}
                      >
                        <Icon name="server" size={13} strokeWidth={1.9} />
                      </span>
                      <span className="t">
                        <span style={{ display: "block" }}>
                          {h.host_fqdn ?? h.host_ip ?? h.netbios_name ?? <span className="dash">—</span>}
                        </span>
                        {h.host_ip && h.host_fqdn && (
                          <span
                            className="mono"
                            style={{ display: "block", color: "var(--fg-3)", fontSize: 12 }}
                          >
                            {h.host_ip}
                          </span>
                        )}
                      </span>
                    </div>
                  </td>
                  {visibleCols.map((c) => (
                    <td
                      key={c.key}
                      className={
                        c.key === "node_type" || c.key === "criticality" || c.key === "severity"
                          ? undefined
                          : "muted"
                      }
                    >
                      {cellFor(h, c)}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <div className="tfoot">
        <Pager {...pager} label={filters.rows.length !== hosts.length ? `hosts (filtered from ${hosts.length})` : "hosts"} />
      </div>
    </section>
  );
}

/** Inventory rows that claimed a host the scans never saw. The matched rows are already the
 *  "Classified hosts" table above, so only the leftovers need their own listing. */
function UnmatchedInventoryRows({ inventoryId, filename }: { inventoryId: string; filename: string }) {
  const { data, isLoading } = useQuery({
    queryKey: ["inventory-records", inventoryId, "unmatched"],
    queryFn: () => listInventoryRecords(inventoryId, false),
  });
  const records: InventoryRecord[] = data ?? [];
  if (isLoading || records.length === 0) return null;
  const columns = Object.keys(records[0].row);

  return (
    <section className="tablewrap">
      <div className="tbar">
        <span className="cap">Unmatched inventory rows — {filename}</span>
      </div>
      <Alert severity="info" sx={{ m: 2, mb: 0 }}>
        No scan in this LOB has reported these hosts yet. They are listed in Assets as never
        scanned, and their node type applies as soon as a scan reports them.
      </Alert>
      <div className="tscroll" style={{ maxHeight: 360 }}>
        <table>
          <thead>
            <tr>
              <th>Identifier</th>
              {columns.map((col) => (
                <th key={col}>{col}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {records.map((rec) => (
              <tr key={rec.id}>
                <td className="mono">{rec.host_identifier ?? "—"}</td>
                {columns.map((col) => (
                  <td key={col} className="muted">
                    {rec.row[col] ?? <span className="dash">—</span>}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function UnmatchedScanHostsSection({
  lobId,
  onSelect,
}: {
  lobId: string;
  onSelect: (hostId: string) => void;
}) {
  const hostsQuery = useQuery({
    queryKey: ["unmatched-scan-hosts", lobId],
    queryFn: () => listUnmatchedScanHosts(lobId),
    refetchInterval: 10000,
  });
  const hosts: UnmatchedScanHost[] = hostsQuery.data ?? [];
  if (hosts.length === 0) return null;

  return (
    <section className="tablewrap">
      <div className="tbar">
        <span className="cap">Scan hosts not in inventory</span>
        <span className="r" style={{ marginLeft: "auto", color: "var(--fg-3)", fontSize: 12 }}>
          {hosts.length}
        </span>
      </div>
      <Alert severity="warning" sx={{ m: 2, mb: 0 }}>
        These hosts showed up in this LOB's scans but were not matched by any inventory row —
        they have vulnerabilities, but no node type/owner from inventory.
      </Alert>
      <div className="tscroll" style={{ maxHeight: 360 }}>
        <table>
          <thead>
            <tr>
              <th>Host IP</th>
              <th>FQDN</th>
              <th>NetBIOS</th>
              <th>Vulnerabilities</th>
            </tr>
          </thead>
          <tbody>
            {hosts.map((h) => (
              <tr
                key={h.id}
                className="clickable"
                tabIndex={0}
                onClick={() => onSelect(h.id)}
                onKeyDown={(e) => e.key === "Enter" && onSelect(h.id)}
              >
                <td className="mono">{h.host_ip ?? "—"}</td>
                <td className="muted">{h.host_fqdn ?? "—"}</td>
                <td className="muted">{h.netbios_name ?? "—"}</td>
                <td>
                  <SeverityPills counts={h.severity_counts} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function InventoryTab({ lobId, lobName }: { lobId: string; lobName: string }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();
  const [historyOpen, setHistoryOpen] = useState(false);
  const [mappingId, setMappingId] = useState<string | null>(null);
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<{ id: string; filename: string } | null>(
    null
  );

  const importsQuery = useQuery({
    queryKey: ["inventory", lobId],
    queryFn: () => listInventory(lobId),
    refetchInterval: 3000,
  });
  const hostsQuery = useQuery({
    queryKey: ["hosts", { lob: lobName }],
    queryFn: () => listHosts({ lob: lobName }, 50000, 0),
    enabled: Boolean(lobName),
  });

  const [inventoryPct, setInventoryPct] = useState(0);
  const uploadMutation = useMutation({
    mutationFn: (file: File) => {
      setInventoryPct(0);
      return uploadInventory(lobId, file, setInventoryPct);
    },
    onSuccess: (upload) => {
      setMappingId(upload.id);
      queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteInventory(id),
    onSuccess: () => {
      setDeleteTarget(null);
      queryClient.invalidateQueries({ queryKey: ["inventory", lobId] });
    },
  });

  const imports: InventoryImport[] = importsQuery.data ?? [];
  const hosts: AssetSummary[] = hostsQuery.data?.items ?? [];
  const historyEvents = useMemo<UploadEvent[]>(
    () =>
      [...imports]
        .sort((a, b) => new Date(b.uploaded_at).getTime() - new Date(a.uploaded_at).getTime())
        .map((imp) => ({
          id: imp.id,
          filename: imp.filename,
          uploadedAt: imp.uploaded_at,
          status: imp.status,
          statusColor: INV_STATUS_COLOR[imp.status] ?? "#5c6470",
          detail: `${imp.row_count.toLocaleString()} rows · ${imp.matched_count.toLocaleString()} matched · ${imp.unmatched_count.toLocaleString()} unmatched`,
          error: imp.error_message,
        })),
    [imports]
  );

  const unmatchedHostsQuery = useQuery({
    queryKey: ["unmatched-scan-hosts", lobId],
    queryFn: () => listUnmatchedScanHosts(lobId),
    refetchInterval: 10000,
  });
  const unmatchedHosts: UnmatchedScanHost[] = unmatchedHostsQuery.data ?? [];

  return (
    <Stack spacing={3}>
      <input
        ref={inputRef}
        type="file"
        accept=".csv,.xlsx"
        hidden
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) uploadMutation.mutate(file);
          e.target.value = "";
        }}
      />
      <InventoryProgress imports={imports} transfer={uploadMutation.isPending ? inventoryPct : null} />
      {uploadMutation.isError && (
        <Alert severity="error">{(uploadMutation.error as Error).message}</Alert>
      )}

      <MappingDialog
        inventoryId={mappingId}
        lobId={lobId}
        lobName={lobName}
        onDone={() => setMappingId(null)}
      />

      <section className="pb-progress" aria-label="Inventory summary">
        <Kpi
          value={hostsQuery.isLoading ? "—" : String(hosts.length)}
          label="Classified hosts"
          icon="server"
          badge="b-blue"
        />
        <Kpi
          value={importsQuery.isLoading ? "—" : String(imports.length)}
          label="Inventory imports"
          icon="clipboard"
          badge="b-emerald"
        />
        <Kpi
          value={unmatchedHostsQuery.isLoading ? "—" : String(unmatchedHosts.length)}
          label="Scan hosts not in inventory"
          icon="binoc"
          badge="b-pink"
        />
      </section>

      <section className="tablewrap">
        <div className="tbar">
          <span className="cap">Classified hosts</span>
          <span style={{ marginLeft: "auto", display: "flex", gap: 8 }}>
            <button className="btn btn-ghost" onClick={() => setHistoryOpen(true)}>
              <Icon name="clock" size={15} strokeWidth={1.9} /> Upload history
            </button>
            <button className="btn btn-primary" disabled={uploadMutation.isPending} onClick={() => inputRef.current?.click()}>
              <Icon name="upload" size={15} strokeWidth={1.9} /> Upload inventory
            </button>
          </span>
        </div>
        <InventoryHostsTable hosts={hosts} onSelect={setSelectedHostId} />
      </section>

      {imports
        .filter((imp) => imp.status === "complete" && imp.unmatched_count > 0)
        .map((imp) => (
          <UnmatchedInventoryRows key={imp.id} inventoryId={imp.id} filename={imp.filename} />
        ))}

      <UnmatchedScanHostsSection lobId={lobId} onSelect={setSelectedHostId} />

      <ConfirmDeleteDialog
        open={deleteTarget !== null}
        title="Delete inventory import?"
        description={`This permanently deletes "${deleteTarget?.filename}" and its match history. Node type/owner/custom fields already written onto hosts are NOT reverted. This cannot be undone.`}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
        pending={deleteMutation.isPending}
      />

      <UploadHistoryDrawer
        open={historyOpen}
        onClose={() => setHistoryOpen(false)}
        title="Inventory upload history"
        events={historyEvents}
        empty="No inventory uploaded to this LOB yet."
        onMapColumns={(id) => {
          setMappingId(id);
          setHistoryOpen(false);
        }}
        onDelete={(id, filename) => {
          setDeleteTarget({ id, filename });
          setHistoryOpen(false);
        }}
      />

      <AssetDetailDrawer hostId={selectedHostId} onClose={() => setSelectedHostId(null)} />
    </Stack>
  );
}

// ---------------------------------------------------------------------------

/** A tonal stat chip for the page header: tinted pill with an icon and a mono count. */
function StatBadge({
  icon,
  value,
  unit,
  bg,
  fg,
}: {
  icon: ReactNode;
  value: number | null | undefined;
  unit: string;
  bg: string;
  fg: string;
}) {
  return (
    <span className="chip" style={{ background: bg, color: fg, padding: "4px 11px" }}>
      {icon}
      <span className="mono" style={{ fontSize: 12, color: fg }}>
        {value == null ? "—" : value.toLocaleString()} {unit}
      </span>
    </span>
  );
}

// Report links are plain <a href> (browser download), not axios, so they need the
// same base the API client uses.
const API_BASE = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000";

export function LobWorkspacePage() {
  const { lobId = "" } = useParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState(0);

  const lobQuery = useQuery({
    queryKey: ["lob", lobId],
    queryFn: () => getLob(lobId),
    enabled: Boolean(lobId),
  });
  // The template drives every tab's columns, so load it once for the whole workspace.
  useQuery({ queryKey: ["template-fields"], queryFn: listTemplateFields });

  const lobName = lobQuery.data?.name ?? "";

  // The three counts under the title - the same numbers the dashboard reports, scoped to
  // this LOB, so a reader never has to reconcile two different totals.
  const summaryQuery = useQuery({
    queryKey: ["dashboard-summary", lobName],
    queryFn: () => getDashboardSummary(lobName),
    enabled: Boolean(lobName),
  });
  const hostsQuery = useQuery({
    queryKey: ["lob-host-count", lobName],
    queryFn: () => listHosts({ lob: lobName }, 1, 0),
    enabled: Boolean(lobName),
  });
  const inventoryQuery = useQuery({
    queryKey: ["inventory", lobId],
    queryFn: () => listInventory(lobId),
    enabled: Boolean(lobId),
  });
  const inventoryImports: InventoryImport[] = inventoryQuery.data ?? [];

  const stats = [
    {
      icon: <DnsOutlinedIcon sx={{ fontSize: 13 }} />,
      value: hostsQuery.data?.total,
      unit: "hosts",
      bg: "rgba(96,165,250,.12)",
      fg: "#93c5fd",
    },
    {
      icon: <Inventory2OutlinedIcon sx={{ fontSize: 13 }} />,
      value: inventoryImports.length,
      unit: "inventory imports",
      bg: "rgba(34,197,94,.12)",
      fg: "#5fae86",
    },
    {
      icon: <BugReportOutlinedIcon sx={{ fontSize: 13 }} />,
      value: summaryQuery.data?.total_raw_findings,
      unit: "raw findings",
      bg: "rgba(236,72,153,.13)",
      fg: "#f472b6",
    },
    {
      icon: <CategoryOutlinedIcon sx={{ fontSize: 13 }} />,
      value: summaryQuery.data?.total_groups,
      unit: "groups",
      bg: "rgba(167,139,250,.15)",
      fg: "#a78bfa",
    },
  ];

  return (
    <Stack spacing={3}>
      <Box>
        <Breadcrumbs sx={{ mb: 1 }} aria-label="Breadcrumb">
          <Link
            component="button"
            underline="hover"
            color="inherit"
            variant="body2"
            onClick={() => navigate("/lobs")}
          >
            Lines of business
          </Link>
          <Typography variant="body2" color="text.primary">
            {lobName || "…"}
          </Typography>
        </Breadcrumbs>

        <PageHeader
          title={lobName || "Loading…"}
          description={
            <Stack
              direction="row"
              alignItems="center"
              flexWrap="wrap"
              useFlexGap
              spacing={1}
            >
              {stats.map((stat) => (
                <StatBadge
                  key={stat.unit}
                  icon={stat.icon}
                  value={stat.value}
                  unit={stat.unit}
                  bg={stat.bg}
                  fg={stat.fg}
                />
              ))}
            </Stack>
          }
          actions={
            <>
              <Button
                variant="outlined"
                startIcon={<FileUploadOutlinedIcon sx={{ fontSize: 16 }} />}
                onClick={() => setTab(0)}
              >
                Upload scan
              </Button>
              {/* Opens the live PDF in a new tab (the endpoint sets Content-Disposition:
                  attachment, so the browser downloads it). Built on request from current
                  data, so it always matches the latest prioritization run. */}
              <Button
                variant="outlined"
                startIcon={<DescriptionOutlinedIcon sx={{ fontSize: 16 }} />}
                component="a"
                href={`${API_BASE}/api/lobs/${lobId}/report.pdf`}
                target="_blank"
                rel="noreferrer"
              >
                Download report
              </Button>
            </>
          }
        />

        <Tabs
          value={tab}
          onChange={(_, v) => setTab(v)}
          variant="scrollable"
          aria-label="Workspace sections"
          sx={{ mt: 2, borderBottom: 1, borderColor: "divider" }}
        >
          <Tab label="Scan" />
          <Tab label="Inventory" />
          <Tab label="Vulnerabilities" />
          <Tab label="Contacts" />
        </Tabs>
      </Box>

      {/* The run control AND its progress/error, in one place - a background job you can watch
          rather than a header button that silently flips label. */}
      {lobName && (
        <div className="panel panel-p row">
          <span className="sub grow">Scores and deadlines update on every scan upload or pull. Rescore after changing settings.</span>
          <RescoreButton />
        </div>
      )}

      {tab === 0 && <ScanTab lobId={lobId} />}
      {tab === 1 && <InventoryTab lobId={lobId} lobName={lobName} />}
      {/* The same explorer /vulnerabilities renders, scoped to this LOB: raw findings and
          the unified/prioritized views in one section rather than three sibling tabs. */}
      {tab === 2 && lobName && (
        <Box sx={{ display: "flex", flexDirection: "column", gap: 1.75 }}>
          <VulnerabilityExplorer lobName={lobName} />
        </Box>
      )}
      {tab === 3 && lobId && <LobContactsTab lobId={lobId} lobName={lobName} />}
    </Stack>
  );
}
