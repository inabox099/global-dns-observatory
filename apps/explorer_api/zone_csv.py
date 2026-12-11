"""CSV import parsing and spreadsheet-safe CSV export for managed zones."""
import csv
import io
from typing import Any, Iterable

from fastapi import HTTPException

from .names import canonical_name

COLUMNS = ("zone", "tags", "notes", "nameserver_group")
MAX_TAGS, MAX_TAG, MAX_NOTES = 20, 50, 2000


def split_tags(cell: str) -> list[str]:
    tags = list(dict.fromkeys(t.strip() for t in cell.split(";") if t.strip()))
    if len(tags) > MAX_TAGS or any(len(t) > MAX_TAG for t in tags):
        raise ValueError(f"at most {MAX_TAGS} tags of up to {MAX_TAG} characters")
    return tags


def managed_zone_name(value: str) -> str:
    try:
        zone = canonical_name(value.strip(), public=True)
    except HTTPException as exc:
        raise ValueError(str(exc.detail)) from exc
    if zone == ".":
        raise ValueError("the root zone cannot be managed")
    return zone


def parse_import(data: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse rows and list ignored columns; blank optional cells are None so applying keeps existing values.

    Unknown columns are ignored, so a managed-zone CSV export can be edited and imported again.
    """
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("CSV must be UTF-8 encoded") from exc
    if "\x00" in text:
        raise ValueError("CSV must not contain NUL characters")
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        header = [c.strip().lower().replace(" ", "_") for c in next(reader, [])]
        if "zone" not in header or len(set(header)) != len(header):
            raise ValueError("CSV needs exactly one zone column and unique column names. "
                             "Optional columns: tags, notes, nameserver_group.")
        ignored = [c for c in header if c not in COLUMNS]
        rows, seen = [], {}
        for cells in reader:
            if not any(c.strip() for c in cells):
                continue
            line = reader.line_num
            row: dict[str, Any] = {"line": line, "zone": None, "tags": None, "notes": None,
                                   "nameserver_group": None, "error": None}
            rows.append(row)
            if len(cells) != len(header):
                row.update(zone=cells[0].strip()[:255] if cells else "",
                           error=f"expected {len(header)} columns, found {len(cells)}")
                continue
            fields = dict(zip(header, cells))
            row["zone"] = fields["zone"].strip()[:255]
            try:
                row["zone"] = managed_zone_name(fields["zone"])
                if fields.get("tags", "").strip():
                    row["tags"] = split_tags(fields["tags"])
                notes = fields.get("notes", "").strip()
                if len(notes) > MAX_NOTES:
                    raise ValueError(f"notes exceed {MAX_NOTES} characters")
                row["notes"] = notes or None
                row["nameserver_group"] = fields.get("nameserver_group", "").strip() or None
                if row["zone"] in seen:
                    raise ValueError(f"duplicate of line {seen[row['zone']]}")
                seen[row["zone"]] = line
            except ValueError as exc:
                row["error"] = str(exc)
    except csv.Error as exc:
        raise ValueError(f"CSV line {reader.line_num}: {exc}") from exc
    if not rows:
        raise ValueError("CSV contains no zone rows")
    return rows, ignored


def safe_cell(value: Any) -> Any:
    """Keep spreadsheet applications from evaluating exported text as a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return "" if value is None else value


def write_csv(header: Iterable[str], rows: Iterable[Iterable[Any]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(header)
    writer.writerows([safe_cell(v) for v in row] for row in rows)
    return out.getvalue()
