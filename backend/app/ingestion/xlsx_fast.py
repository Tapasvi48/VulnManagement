"""A streaming .xlsx reader for large imports: rows of one sheet as text cells, read straight
from the workbook's zip with the C XML parser.

Why not openpyxl for this
-------------------------
openpyxl's read-only mode loads every shared string at open, and - for a workbook without a
<dimension> tag (what most exporters, openpyxl's own write-only mode included, write) - asking
for the sheet's size reads the whole sheet. Previewing a 20 MB, 80,000-row inventory took
5-20 s before the first row came back, and reading it all ~3x longer than this reader.

Here shared strings are read lazily, only as far as the rows read so far need (a preview of the
first rows reads a few KB of them), the row count comes from the <dimension> tag or a byte
count of <row> elements in the decompressed sheet (~1 s for 150 MB of sheet XML), and cells
are returned as openpyxl's values formatted by app/ingestion/tabular._cell would be: numbers
without a trailing .0, dates as ISO text, booleans as True/False.

Anything this reader does not understand raises XlsxFormatError and the caller falls back to
openpyxl (app/ingestion/tabular.open_xlsx).
"""

from __future__ import annotations

import posixpath
import re
import zipfile
from collections.abc import Iterator
from datetime import datetime, timedelta
from xml.etree.ElementTree import iterparse

NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
REL_NS = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"
PKG_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"

# Built-in number formats that are dates or times (ECMA-376 18.8.30, plus the common locale ids).
_BUILTIN_DATE_FMTS = set(range(14, 23)) | set(range(27, 37)) | {45, 46, 47} | set(range(50, 59)) | set(range(71, 82))
_DATE_CODE = re.compile(r"[dmyhs]", re.IGNORECASE)
_QUOTED = re.compile(r'"[^"]*"|\[[^\]]*\]|\\.')


class XlsxFormatError(Exception):
    """The workbook has a layout this reader does not handle; use openpyxl instead."""


def _col_index(ref: str) -> int:
    """0-based column of a cell reference such as "AB12"."""
    n = 0
    for ch in ref:
        if "A" <= ch <= "Z":
            n = n * 26 + (ord(ch) - 64)
        elif "a" <= ch <= "z":
            n = n * 26 + (ord(ch) - 96)
        else:
            break
    return n - 1


def _is_date_format(code: str) -> bool:
    code = _QUOTED.sub("", code or "")
    if not code or code.lower() == "general":
        return False
    return bool(_DATE_CODE.search(code))


def _number_text(text: str) -> str:
    try:
        return str(int(text))
    except ValueError:
        pass
    try:
        value = float(text)
    except ValueError:
        return text.strip()
    return str(int(value)) if value.is_integer() else str(value)


class _SharedStrings:
    """xl/sharedStrings.xml, parsed only as far as the highest index asked for."""

    def __init__(self, zf: zipfile.ZipFile, path: str | None):
        self.items: list[str] = []
        self._iter = None
        self._root = None
        if path and path in zf.namelist():
            self._fh = zf.open(path)
            self._iter = iterparse(self._fh, events=("start", "end"))

    def get(self, index: int) -> str:
        while index >= len(self.items) and self._iter is not None:
            try:
                event, el = next(self._iter)
            except StopIteration:
                self._iter = None
                break
            if event == "start":
                if self._root is None:
                    self._root = el
                continue
            if el.tag == NS + "si":
                # Rich text runs (<r><t>) are joined; phonetic hints (<rPh>) are not text.
                parts = []
                for child in el:
                    if child.tag == NS + "t":
                        parts.append(child.text or "")
                    elif child.tag == NS + "r":
                        parts.extend(t.text or "" for t in child.iter(NS + "t"))
                self.items.append("".join(parts))
                self._root.clear()
        if index >= len(self.items):
            raise XlsxFormatError(f"shared string {index} missing")
        return self.items[index]


class FastWorkbook:
    """One opened workbook. `sheetnames`, `rows(name)`, `row_count(name)`, `close()`."""

    def __init__(self, source):
        try:
            self.zf = zipfile.ZipFile(source)
        except zipfile.BadZipFile:
            raise
        except Exception as exc:  # noqa: BLE001
            raise XlsxFormatError(str(exc)) from exc
        names = set(self.zf.namelist())
        if "xl/workbook.xml" not in names:
            raise XlsxFormatError("no xl/workbook.xml")
        rels = self._rels("xl/_rels/workbook.xml.rels")
        self.sheet_paths: dict[str, str] = {}
        self.sheetnames: list[str] = []
        self.date1904 = False
        for _event, el in iterparse(self.zf.open("xl/workbook.xml")):
            if el.tag == NS + "workbookPr":
                self.date1904 = el.get("date1904") in ("1", "true")
            elif el.tag == NS + "sheet":
                rid = el.get(REL_NS + "id")
                target = rels.get(rid)
                if not target:
                    raise XlsxFormatError("sheet without a target")
                path = target.lstrip("/") if target.startswith("/") else posixpath.normpath(posixpath.join("xl", target))
                name = el.get("name") or f"Sheet{len(self.sheetnames) + 1}"
                self.sheetnames.append(name)
                self.sheet_paths[name] = path
        shared = next((posixpath.normpath(posixpath.join("xl", t)) for t in rels.values() if t.endswith("sharedStrings.xml")), None)
        if shared is None and "xl/sharedStrings.xml" in names:
            shared = "xl/sharedStrings.xml"
        self._shared_path = shared
        self._shared: _SharedStrings | None = None
        self.date_styles = self._date_styles()

    def _rels(self, path: str) -> dict[str, str]:
        if path not in self.zf.namelist():
            return {}
        out = {}
        for _event, el in iterparse(self.zf.open(path)):
            if el.tag == PKG_REL_NS + "Relationship":
                out[el.get("Id")] = el.get("Target") or ""
        return out

    def _date_styles(self) -> set[int]:
        """Indexes of cellXfs whose number format is a date or time."""
        if "xl/styles.xml" not in self.zf.namelist():
            return set()
        custom: dict[int, str] = {}
        xfs: list[int] = []
        in_cell_xfs = False
        for event, el in iterparse(self.zf.open("xl/styles.xml"), events=("start", "end")):
            if el.tag == NS + "cellXfs":
                in_cell_xfs = event == "start"
            elif event == "end" and el.tag == NS + "numFmt":
                try:
                    custom[int(el.get("numFmtId"))] = el.get("formatCode") or ""
                except (TypeError, ValueError):
                    pass
            elif event == "end" and el.tag == NS + "xf" and in_cell_xfs:
                try:
                    xfs.append(int(el.get("numFmtId") or 0))
                except ValueError:
                    xfs.append(0)
        return {i for i, f in enumerate(xfs) if (f in custom and _is_date_format(custom[f])) or (f not in custom and f in _BUILTIN_DATE_FMTS)}

    @property
    def shared(self) -> _SharedStrings:
        if self._shared is None:
            self._shared = _SharedStrings(self.zf, self._shared_path)
        return self._shared

    def _date(self, text: str) -> str:
        try:
            serial = float(text)
        except ValueError:
            return text
        base = datetime(1904, 1, 1) if self.date1904 else datetime(1899, 12, 30)
        if not self.date1904 and serial < 60:
            serial += 1  # Excel's phantom 1900-02-29
        moment = base + timedelta(milliseconds=round(serial * 86_400_000))
        if 0 <= serial < 1:
            return moment.time().isoformat()
        return moment.isoformat()

    def dimension_rows(self, name: str) -> int | None:
        """The last row of the sheet's <dimension ref="A1:V80002"/> tag, when it has one."""
        with self.zf.open(self.sheet_paths[name]) as fh:
            head = fh.read(4096).decode("utf-8", "replace")
        m = re.search(r'<(?:\w+:)?dimension[^>]*ref="[A-Z]+\d+:[A-Z]+(\d+)"', head)
        return int(m.group(1)) if m else None

    def row_count(self, name: str) -> int:
        """Rows in the sheet (<row> elements), counted in the decompressed XML."""
        count = 0
        tail = b""
        with self.zf.open(self.sheet_paths[name]) as fh:
            while block := fh.read(8 * 1024 * 1024):
                data = tail + block
                count += data.count(b"<row ") + data.count(b"<row>")
                tail = data[-5:]
                count -= tail.count(b"<row ") + tail.count(b"<row>")
        count += tail.count(b"<row ") + tail.count(b"<row>")
        return count

    def rows(self, name: str, min_row: int = 1, max_row: int | None = None) -> Iterator[tuple[int, list[str]]]:
        """(1-based row number, cells as text) from min_row on; rows the sheet skips come back
        empty, so row numbers line up with what a person sees in Excel."""
        path = self.sheet_paths.get(name)
        if path is None:
            raise XlsxFormatError(f"no sheet {name}")
        shared = self.shared
        dates = self.date_styles
        expected = 1
        sheet_data = None
        row_tag, c_tag, v_tag, is_tag, t_tag = NS + "row", NS + "c", NS + "v", NS + "is", NS + "t"
        with self.zf.open(path) as fh:
            for event, el in iterparse(fh, events=("start", "end")):
                if event == "start":
                    if el.tag == NS + "sheetData":
                        sheet_data = el
                    continue
                if el.tag != row_tag:
                    continue
                r = el.get("r")
                number = int(r) if r else expected
                while expected < number:
                    if expected >= min_row:
                        if max_row is not None and expected > max_row:
                            return
                        yield expected, []
                    expected += 1
                expected = number + 1
                if number < min_row:
                    if sheet_data is not None:
                        sheet_data.clear()
                    continue
                if max_row is not None and number > max_row:
                    return
                cells: list[str] = []
                for c in el:
                    if c.tag != c_tag:
                        continue
                    ref = c.get("r")
                    if ref:
                        col = _col_index(ref)
                        if col > len(cells):
                            cells.extend([""] * (col - len(cells)))
                    t = c.get("t")
                    if t == "inlineStr":
                        node = c.find(is_tag)
                        value = "".join(x.text or "" for x in node.iter(t_tag)) if node is not None else ""
                    else:
                        v = c.find(v_tag)
                        text = v.text if v is not None and v.text is not None else ""
                        if text == "":
                            value = ""
                        elif t == "s":
                            value = shared.get(int(text))
                        elif t in ("str", "e", "d"):
                            value = text
                        elif t == "b":
                            value = "True" if text in ("1", "true") else "False"
                        else:
                            s = c.get("s")
                            value = self._date(text) if s and int(s) in dates else _number_text(text)
                    cells.append(value.strip())
                if sheet_data is not None:
                    sheet_data.clear()
                yield number, cells

    def close(self) -> None:
        try:
            self.zf.close()
        except Exception:  # noqa: BLE001
            pass
