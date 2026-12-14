/**
 * The demo's side of the upload screen (no backend): reads the file in the browser - CSV / TSV
 * text, or the first sheet of an .xlsx through data/xlsxLite - finds the header row the way the
 * backend does (the first row with two or more mostly-text cells), and returns the same preview
 * the live panel gets from POST /api/imports/preview: columns, first rows, row count, guesses.
 */
import { readXlsxRows } from "../data/xlsxLite";
import { createSlice } from "../data/store";
import type { ImportProfile } from "./api";
import { guessInventory, guessKind, guessScan, type FieldMapping } from "../components/FieldMapper";

/** The demo's saved mappings, per kind (live mode keeps them in the backend: /api/imports/profiles). */
export const demoProfilesSlice = createSlice<Record<"scan" | "inventory", Record<string, ImportProfile>>>("importProfiles", () => ({ scan: {}, inventory: {} }), { live: () => ({ scan: {}, inventory: {} }) });

export interface LocalTable {
  format: "csv" | "xlsx"; columns: string[]; rows: string[][]; headerRow: number; totalRows: number;
  delimiter?: string; notes: string[]; kindGuess: "scan" | "inventory"; inventory: FieldMapping; scan: FieldMapping;
}

function delimiterOf(text: string): string {
  const lines = text.split(/\r?\n/).filter((l) => l.trim()).slice(0, 8).map((l) => l.replace(/"[^"]*"/g, ""));
  let best = ",", n = 0;
  for (const d of [",", ";", "\t", "|"]) { const c = Math.max(0, ...lines.map((l) => l.split(d).length - 1)); if (c > n) { n = c; best = d; } }
  return best;
}
export function parseDelimited(text: string, delim = delimiterOf(text)): string[][] {
  const rows: string[][] = [];
  let row: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (c === '"') q = false; else cell += c; continue; }
    if (c === '"') q = true;
    else if (c === delim) { row.push(cell.trim()); cell = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cell.trim()); rows.push(row); row = []; cell = ""; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell.trim()); rows.push(row); }
  return rows;
}
const numberish = (s: string) => s !== "" && !Number.isNaN(Number(s.replace(/,/g, "")));

/** Headers and rows of a table read as text cells; throws an Error that says what is wrong. */
export function tableFrom(all: string[][], format: "csv" | "xlsx", delimiter?: string, notes: string[] = []): LocalTable {
  const head = all.slice(0, 30);
  if (!all.some((r) => r.some((c) => c))) throw new Error("The file is empty.");
  let index = head.findIndex((r) => { const f = r.filter((c) => c && c.trim()); return f.length >= 2 && f.filter((c) => !numberish(c)).length >= Math.max(2, f.length * 0.6); });
  if (index < 0) index = head.findIndex((r) => r.some((c) => c));
  const raw = all[index] ?? [];
  const seen = new Map<string, number>();
  let columns = raw.map((h, i) => { const name = (h || "").trim() || `Column ${i + 1}`; const n = (seen.get(name.toLowerCase()) ?? 0) + 1; seen.set(name.toLowerCase(), n); return n === 1 ? name : `${name} (${n})`; });
  while (columns.length && /^Column \d+$/.test(columns[columns.length - 1]!) && !(raw[columns.length - 1] ?? "").trim()) columns = columns.slice(0, -1);
  const body = all.slice(index + 1).filter((r) => r.some((c) => c && c.trim())).map((r) => columns.map((_, i) => r[i] ?? ""));
  if (!body.length) throw new Error(`Row ${index + 1} looks like the header (${columns.slice(0, 6).join(", ")}${columns.length > 6 ? "…" : ""}) but there are no data rows below it.`);
  return { format, columns, rows: body, headerRow: index + 1, totalRows: body.length, delimiter, notes: index ? [...notes, `Headers found on row ${index + 1}; the rows above were skipped.`] : notes,
    kindGuess: guessKind(columns), inventory: guessInventory(columns), scan: guessScan(columns) };
}

export async function readLocalTable(file: File): Promise<LocalTable> {
  const ext = file.name.toLowerCase().split(".").pop() ?? "";
  if (ext === "xls") throw new Error("Old Excel 97-2003 workbooks (.xls) are not supported. Save it as .xlsx or CSV and upload that.");
  if (ext === "xlsx" || ext === "xlsm") {
    const rows = await readXlsxRows(file, 5001);
    if (rows === null) throw new Error("This browser cannot read the workbook here. Save the sheet as CSV (UTF-8) and upload that.");
    return tableFrom(rows, "xlsx", undefined, ["The first sheet of the workbook was read."]);
  }
  if (!["csv", "tsv", "txt"].includes(ext)) throw new Error(`Unsupported file type for '${file.name}'. Use .csv, .xlsx or .nessus.`);
  const text = await file.text();
  if (text.slice(0, 4) === "PK\u0003\u0004") throw new Error("This file is an Excel workbook (.xlsx) with a .csv name. Rename it to .xlsx or save it as CSV.");
  const d = delimiterOf(text);
  return tableFrom(parseDelimited(text, d), "csv", d);
}
