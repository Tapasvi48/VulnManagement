"""Reading CSV / Excel tables the way a person laid them out: which sheet, which row holds the
headers, what the columns are, the first rows - with an error that says what is wrong when the
file cannot be read (wrong sheet, no header row, an old .xls, not text, bad encoding).

Shared by the import preview (POST /api/imports/preview), the scan upload's mapping check
(POST /api/scans/upload) and the inventory upload. The ingestion itself streams the file
(app/ingestion/nessus_csv_parser.py, app/ingestion/inventory_parser.py) with the same sheet,
header row and column choices.
"""

from __future__ import annotations

import csv
import io
import itertools
import zipfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

HEADER_SCAN_ROWS = 30  # the header must be within the first 30 rows


class TabularError(ValueError):
    """The file cannot be read as a table; the message says why, in words for the user."""


def file_kind(filename: str | None) -> str | None:
    """csv | xlsx | nessus | json | None, from the file name."""
    name = (filename or "").lower()
    for suffix, kind in ((".csv", "csv"), (".tsv", "csv"), (".txt", "csv"), (".xlsx", "xlsx"), (".xlsm", "xlsx"),
                         (".nessus", "nessus"), (".json", "json"), (".xls", "xls")):
        if name.endswith(suffix):
            return kind
    return None


def _cell(value) -> str:
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value).strip()


def clean_headers(cells: list[str]) -> list[str]:
    """Blank headers become "Column N", repeated ones get " (2)", " (3)"..."""
    out: list[str] = []
    seen: dict[str, int] = {}
    for i, raw in enumerate(cells):
        name = (raw or "").strip() or f"Column {i + 1}"
        n = seen.get(name.lower(), 0) + 1
        seen[name.lower()] = n
        out.append(name if n == 1 else f"{name} ({n})")
    # Trailing blank columns (an Excel sheet's used range often runs wider than the table).
    while out and out[-1].startswith("Column ") and not (cells[len(out) - 1] or "").strip():
        out.pop()
    return out


def pick_header_row(rows: list[list[str]], known: Callable[[str], bool] | None = None) -> int | None:
    """Index (0-based) of the header row among `rows`: the row naming the most known columns
    (two at least), else the first row with two or more non-empty cells that are mostly text.
    None when no row looks like a header."""
    best = None
    if known is not None:
        for i, row in enumerate(rows):
            score = sum(1 for c in row if c and known(c))
            if score >= 2 and (best is None or score > best[0]):
                best = (score, i)
        if best is not None:
            return best[1]
    for i, row in enumerate(rows):
        filled = [c for c in row if c and c.strip()]
        if len(filled) < 2:
            continue
        texty = sum(1 for c in filled if not _numberish(c))
        if texty >= max(2, len(filled) * 0.6):
            return i
    return None


def _numberish(text: str) -> bool:
    try:
        float(text.replace(",", ""))
        return True
    except ValueError:
        return False


@dataclass
class Table:
    """A table read from a CSV or one sheet of a workbook."""

    format: str                     # csv | xlsx
    columns: list[str]
    header_row: int                 # 1-based row number of the header in the file / sheet
    rows: Iterator[tuple[int, list[str]]]   # (1-based row number, cells) of the data rows
    sheets: list[str] = field(default_factory=list)
    sheet: str | None = None
    encoding: str | None = None
    delimiter: str | None = None
    total_rows: int | None = None   # data rows when known up front (Excel), else None
    notes: list[str] = field(default_factory=list)
    _close: Callable[[], None] | None = None

    def close(self) -> None:
        if self._close is not None:
            self._close()
            self._close = None

    def records(self) -> Iterator[tuple[int, dict[str, str]]]:
        """(row number, {column: value}) for every non-empty data row."""
        cols = self.columns
        for number, cells in self.rows:
            if not any(c.strip() for c in cells):
                continue
            yield number, {c: (cells[i] if i < len(cells) else "") for i, c in enumerate(cols)}


# ------------------------------------------------------------------------------------- CSV


def _decode_head(raw: bytes) -> tuple[str, str]:
    """(encoding, sample text) for a CSV's first bytes. UTF-16 (Excel's "Unicode text") and
    UTF-8 (BOM or not) are read as such; anything else that is not valid UTF-8 is read as
    Windows-1252 (Excel's "CSV" on Windows) and the caller says so."""
    if raw.startswith(b"PK\x03\x04"):
        raise TabularError("This file is an Excel workbook (.xlsx) with a .csv name. Rename it to .xlsx or save it as CSV.")
    if raw.startswith(b"\xd0\xcf\x11\xe0"):
        raise TabularError("This file is an old Excel 97-2003 workbook (.xls). Save it as .xlsx or CSV and upload that.")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16", raw.decode("utf-16", errors="replace")
    sample = raw[:65536]
    if sample.count(b"\x00") > len(sample) // 10 + 1:
        raise TabularError("This file is not a text CSV (it contains binary data). Upload a .csv, .xlsx or .nessus export.")
    try:
        # A multibyte character may be cut at the sample's end; that alone is not an error.
        sample.decode("utf-8-sig")
        return "utf-8-sig", sample.decode("utf-8-sig", errors="replace")
    except UnicodeDecodeError as exc:
        if len(sample) - exc.start > 4:
            return "cp1252", sample.decode("cp1252", errors="replace")
        return "utf-8-sig", sample.decode("utf-8-sig", errors="replace")


def _delimiter(sample: str) -> str:
    """The separator: the one of , ; tab | that the first lines use most (comma on a tie).
    Counted outside quotes, so a description full of commas does not decide it."""
    lines = [ln for ln in sample.splitlines()[:HEADER_SCAN_ROWS] if ln.strip()][:8]

    def unquoted(line: str) -> str:
        out, q = [], False
        for ch in line:
            if ch == '"':
                q = not q
            elif not q:
                out.append(ch)
        return "".join(out)

    plain = [unquoted(ln) for ln in lines]
    counts = {d: max((ln.count(d) for ln in plain), default=0) for d in ",;\t|"}
    best = max(counts, key=lambda d: (counts[d], d == ","))
    return best if counts[best] else ","


def open_csv(stream_factory: Callable[[], io.BufferedIOBase], *, header_row: int | None = None,
             known: Callable[[str], bool] | None = None) -> Table:
    """A CSV table from a binary stream factory (called once). Streams the rows."""
    raw_stream = stream_factory()
    head = raw_stream.read(65536)
    encoding, sample = _decode_head(head)
    delimiter = _delimiter(sample)
    raw_stream.seek(0)
    text = io.TextIOWrapper(raw_stream, encoding=encoding, errors="replace", newline="")
    reader = csv.reader(text, delimiter=delimiter)
    first = [[c.strip() for c in row] for row in itertools.islice(reader, HEADER_SCAN_ROWS)]
    if not any(any(c for c in r) for r in first):
        text.close()
        raise TabularError("The file is empty.")
    if header_row:
        index = header_row - 1
        if index >= len(first):
            text.close()
            raise TabularError(f"Row {header_row} is past the end of the first {len(first)} rows; pick the row that holds the column names.")
    else:
        index = pick_header_row(first, known)
        if index is None:
            # A one-column list (host names only): its first non-empty row is the header.
            index = next(i for i, r in enumerate(first) if any(c for c in r))
    columns = clean_headers(first[index])
    if not columns:
        text.close()
        raise TabularError(f"Row {index + 1} is empty; pick the row that holds the column names.")

    def rows() -> Iterator[tuple[int, list[str]]]:
        number = index + 1
        for cells in first[index + 1:]:
            number += 1
            yield number, cells
        for cells in reader:
            number += 1
            yield number, [c.strip() for c in cells]

    notes = []
    if encoding == "cp1252":
        notes.append("The file is not UTF-8; it was read as Windows-1252 (Excel's CSV). Check accented names.")
    return Table(format="csv", columns=columns, header_row=index + 1, rows=rows(), encoding=encoding,
                 delimiter=delimiter, notes=notes, _close=text.close)


# ------------------------------------------------------------------------------------- Excel


def open_xlsx(source, *, sheet: str | None = None, header_row: int | None = None,
              known: Callable[[str], bool] | None = None) -> Table:
    """A table from one sheet of a workbook (a path or a binary stream). Without `sheet`, the
    sheet whose header names the most known columns, else the first sheet with a header."""
    from openpyxl import load_workbook

    try:
        wb = load_workbook(source, read_only=True, data_only=True)
    except zipfile.BadZipFile as exc:
        raise TabularError("This is not a valid .xlsx workbook. If it is an old .xls or a CSV with an .xlsx name, "
                           "save it as .xlsx or CSV and upload that.") from exc
    except Exception as exc:  # noqa: BLE001 - openpyxl raises many types for a broken file
        raise TabularError(f"The workbook could not be opened: {exc}") from exc
    names = list(wb.sheetnames)
    if sheet:
        if sheet not in names:
            wb.close()
            raise TabularError(f"Sheet '{sheet}' is not in the workbook. Sheets: {', '.join(names)}.")
        candidates = [wb[sheet]]
    else:
        candidates = list(wb.worksheets)

    chosen = None  # (score, sheet, index, first rows)
    for ws in candidates:
        first = [[_cell(c) for c in row] for row in ws.iter_rows(values_only=True, max_row=HEADER_SCAN_ROWS)]
        if not first:
            continue
        if header_row:
            index = header_row - 1 if header_row - 1 < len(first) else None
        else:
            index = pick_header_row(first, known)
            if index is None:
                index = next((i for i, r in enumerate(first) if any(c for c in r)), None)
        if index is None:
            continue
        # The sheet whose header names the most known columns, then the widest table (a
        # workbook may open on a summary or cover sheet).
        score = (sum(1 for c in first[index] if c and known(c)) if known else 0) * 1000 + sum(1 for c in first[index] if c)
        if chosen is None or score > chosen[0]:
            chosen = (score, ws, index, first)
        if sheet:
            break
    if chosen is None:
        wb.close()
        where = f"sheet '{sheet}'" if sheet else "any sheet"
        if header_row:
            raise TabularError(f"Row {header_row} of {where} is empty or past the end; pick the row that holds the column names.")
        raise TabularError(f"No header row found in {where} of the workbook (sheets: {', '.join(names)}): "
                           "the first 30 rows are empty.")
    _, ws, index, first = chosen
    columns = clean_headers(first[index])
    if not columns:
        wb.close()
        raise TabularError(f"Row {index + 1} of sheet '{ws.title}' is empty; pick the row that holds the column names.")
    total = None
    try:
        if ws.max_row:
            total = max(0, int(ws.max_row) - (index + 1))
    except Exception:  # noqa: BLE001 - the dimension tag is optional
        total = None

    def rows() -> Iterator[tuple[int, list[str]]]:
        for number, row in enumerate(ws.iter_rows(values_only=True, min_row=index + 2), start=index + 2):
            yield number, [_cell(c) for c in row]

    return Table(format="xlsx", columns=columns, header_row=index + 1, rows=rows(), sheets=names, sheet=ws.title,
                 total_rows=total, _close=wb.close)


def open_table(path: str | None = None, *, content: bytes | None = None, fmt: str, sheet: str | None = None,
               header_row: int | None = None, known: Callable[[str], bool] | None = None) -> Table:
    if fmt == "csv":
        factory = (lambda: open(path, "rb")) if path else (lambda: io.BytesIO(content or b""))
        return open_csv(factory, header_row=header_row, known=known)
    if fmt == "xlsx":
        return open_xlsx(path if path else io.BytesIO(content or b""), sheet=sheet, header_row=header_row, known=known)
    if fmt == "xls":
        raise TabularError("Old Excel 97-2003 workbooks (.xls) are not supported. Save it as .xlsx or CSV and upload that.")
    raise TabularError(f"A {fmt} file has no columns to map.")


def preview(table: Table, limit: int = 5, count_all: bool = True, max_count: int = 2_000_000) -> dict:
    """Columns, the first `limit` data rows (as lists in column order) and the row count."""
    sample: list[list[str]] = []
    count = 0
    width = len(table.columns)
    for _number, cells in table.rows:
        if not any(c.strip() for c in cells):
            continue
        count += 1
        if len(sample) < limit:
            sample.append([(cells[i] if i < len(cells) else "") for i in range(width)])
        elif not count_all or count >= max_count:
            break
    total = count if count_all and count < max_count else table.total_rows
    return {"format": table.format, "sheets": table.sheets, "sheet": table.sheet, "header_row": table.header_row,
            "columns": table.columns, "rows": sample, "total_rows": total, "encoding": table.encoding,
            "delimiter": table.delimiter, "notes": table.notes}


def count_csv_rows(path: str) -> int | None:
    """Line breaks outside quoted cells in a CSV, read in 4 MB blocks - its rows plus the header
    (a scanner's plugin output is a quoted cell of many lines; counting every newline made a
    30,000-row export read "rows 16,000 of 60,000"). None when the file cannot be read."""
    try:
        with open(path, "rb") as fh:
            lines = 0
            quoted = False  # inside a quoted cell at the start of the block
            while block := fh.read(4 * 1024 * 1024):
                parts = block.split(b'"')
                # Segments alternate outside / inside quotes ("" inside a cell flips twice).
                for i, part in enumerate(parts):
                    if (i % 2 == 0) != quoted:
                        lines += part.count(b"\n")
                if len(parts) % 2 == 0:
                    quoted = not quoted
        return lines
    except OSError:
        return None
