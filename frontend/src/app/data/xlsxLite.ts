/**
 * Reads the first sheet of an .xlsx workbook in the browser, as rows of text, with no library:
 * the zip's entries are inflated with the browser's DecompressionStream and the sheet XML is read
 * with DOMParser. Used by the demo (no backend) so an Excel upload shows its real columns and
 * first rows for mapping. Returns null when the browser lacks either API or the file is not a
 * workbook; the caller then says so.
 */
const u16 = (b: DataView, o: number) => b.getUint16(o, true);
const u32 = (b: DataView, o: number) => b.getUint32(o, true);

async function inflate(data: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate-raw");
  const out = new Response(new Blob([data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer]).stream().pipeThrough(ds));
  return new Uint8Array(await out.arrayBuffer());
}

/** name -> bytes of every entry the reader needs. */
async function unzip(buf: ArrayBuffer, want: (name: string) => boolean): Promise<Map<string, Uint8Array>> {
  const v = new DataView(buf);
  let eocd = -1;
  for (let i = buf.byteLength - 22; i >= Math.max(0, buf.byteLength - 66000); i--) if (u32(v, i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error("not a zip");
  const count = u16(v, eocd + 10);
  let p = u32(v, eocd + 16);
  const out = new Map<string, Uint8Array>();
  const dec = new TextDecoder();
  for (let n = 0; n < count; n++) {
    if (u32(v, p) !== 0x02014b50) throw new Error("bad zip directory");
    const method = u16(v, p + 10), size = u32(v, p + 20), nameLen = u16(v, p + 28), extra = u16(v, p + 30), comment = u16(v, p + 32), local = u32(v, p + 42);
    const name = dec.decode(new Uint8Array(buf, p + 46, nameLen));
    p += 46 + nameLen + extra + comment;
    if (!want(name)) continue;
    const start = local + 30 + u16(v, local + 26) + u16(v, local + 28);
    const raw = new Uint8Array(buf, start, size);
    out.set(name, method === 0 ? raw : await inflate(raw));
  }
  return out;
}

const colIndex = (ref: string) => { let n = 0; for (const ch of ref.replace(/\d+$/, "")) n = n * 26 + (ch.charCodeAt(0) - 64); return n - 1; };

export async function readXlsxRows(file: Blob, maxRows = 501): Promise<string[][] | null> {
  if (typeof DecompressionStream === "undefined" || typeof DOMParser === "undefined") return null;
  try {
    const files = await unzip(await file.arrayBuffer(), (n) => n === "xl/workbook.xml" || n === "xl/_rels/workbook.xml.rels" || n === "xl/sharedStrings.xml" || n.startsWith("xl/worksheets/sheet"));
    const dec = new TextDecoder();
    const xml = (n: string) => (files.has(n) ? new DOMParser().parseFromString(dec.decode(files.get(n)), "application/xml") : null);
    const shared = [...(xml("xl/sharedStrings.xml")?.getElementsByTagName("si") ?? [])].map((si) => [...si.getElementsByTagName("t")].map((t) => t.textContent ?? "").join(""));
    // The first sheet of the workbook, through its relationship id.
    let path = "xl/worksheets/sheet1.xml";
    const first = xml("xl/workbook.xml")?.getElementsByTagName("sheet")[0];
    const rid = first?.getAttribute("r:id") ?? first?.getAttributeNS("http://schemas.openxmlformats.org/officeDocument/2006/relationships", "id");
    const rel = rid ? [...(xml("xl/_rels/workbook.xml.rels")?.getElementsByTagName("Relationship") ?? [])].find((r) => r.getAttribute("Id") === rid) : undefined;
    const target = rel?.getAttribute("Target");
    if (target) path = target.startsWith("/") ? target.slice(1) : `xl/${target.replace(/^\.\//, "")}`;
    const sheet = xml(path) ?? xml("xl/worksheets/sheet1.xml");
    if (!sheet) return null;
    const rows: string[][] = [];
    for (const r of sheet.getElementsByTagName("row")) {
      const row: string[] = [];
      for (const c of r.getElementsByTagName("c")) {
        const t = c.getAttribute("t");
        const ref = c.getAttribute("r");
        const i = ref ? colIndex(ref) : row.length;
        const vEl = c.getElementsByTagName("v")[0];
        let val = t === "inlineStr" ? [...c.getElementsByTagName("t")].map((x) => x.textContent ?? "").join("") : vEl?.textContent ?? "";
        if (t === "s") val = shared[Number(val)] ?? "";
        if (t === "b") val = val === "1" ? "TRUE" : "FALSE";
        while (row.length < i) row.push("");
        row[i] = val.trim();
      }
      if (row.some((x) => x)) rows.push(row);
      if (rows.length >= maxRows) break;
    }
    return rows;
  } catch { return null; }
}
