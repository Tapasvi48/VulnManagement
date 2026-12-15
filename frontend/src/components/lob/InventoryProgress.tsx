import { LinearProgress, Stack, Typography } from "@mui/material";
import type { InventoryImport } from "../../api/client";

export function InventoryProgress({ imports, transfer }: { imports: InventoryImport[]; transfer: number | null }) {
  const active = imports.filter((item) => ["matching", "queued"].includes(item.status));
  if (transfer === null && !active.length) return null;
  return <Stack spacing={1} sx={{ my: 2 }} role="status">
    {transfer !== null && <>
      <Typography variant="body2">{transfer >= 100 ? "Reading inventory and saving a recovery copy…" : `Uploading inventory · ${Math.floor(transfer)}%`}</Typography>
      <LinearProgress aria-label="Inventory upload" variant={transfer > 0 && transfer < 100 ? "determinate" : "indeterminate"} value={transfer} />
    </>}
    {active.map(({ id, filename, status, progress: p, row_count }) => {
      const stage = p?.stage || status;
      const pct = Math.min(99, Math.floor(p?.percent ?? 0));
      return <Stack key={id} spacing={0.5}>
        <Typography variant="body2">{filename} · {stage}{pct > 0 && ` · ${pct}%`}
          {p?.rows != null && ` · ${p.rows.toLocaleString()} of ${(p.rows_total ?? row_count).toLocaleString()} rows`}</Typography>
        <LinearProgress aria-label={filename} variant={pct > 0 ? "determinate" : "indeterminate"} value={pct} />
      </Stack>;
    })}
  </Stack>;
}
