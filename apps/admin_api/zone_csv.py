import csv
import io

from pydantic import ValidationError

from global_dns_observatory.contracts.models import InventoryEntry
from global_dns_observatory.sweep.targets import is_allowed_target


def parse_zone_csv(data: bytes) -> list[InventoryEntry]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("CSV must be a UTF-8 file") from exc
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    entries = []
    seen: set[str] = set()
    try:
        header = [column.strip().lower() for column in next(reader, [])]
        if ("zone" not in header or len(set(header)) != len(header)
                or set(header) - {"zone", "tags", "expected_ns"}):
            raise ValueError("CSV needs a zone header. Optional columns: tags, expected_ns (each at most once).")
        for row in reader:
            if not row:
                continue
            line = reader.line_num
            if len(row) != len(header) or any("\x00" in cell for cell in row):
                raise ValueError(f"CSV line {line}: invalid columns or NUL character")
            fields = dict(zip(header, row, strict=True))
            try:
                entry = InventoryEntry(zone=fields["zone"].strip(), tags=_items(fields.get("tags", "")),
                                       expected_ns=_items(fields.get("expected_ns", "")) or None)
            except ValidationError as exc:
                error = exc.errors(include_input=False, include_context=False)[0]
                raise ValueError(f"CSV line {line}, {error['loc'][0]}: {error['msg']}") from exc
            if not is_allowed_target(entry.zone):
                raise ValueError(f"CSV line {line}: unsupported zone {entry.zone}")
            if entry.zone in seen:
                raise ValueError(f"CSV line {line}: duplicate zone {entry.zone}")
            seen.add(entry.zone)
            entries.append(entry)
    except csv.Error as exc:
        raise ValueError(f"CSV line {reader.line_num}: {exc}") from exc
    if not entries:
        raise ValueError("CSV contains no zone rows")
    return entries


def _items(cell: str) -> list[str]:
    return [item.strip() for item in cell.split(";") if item.strip()]
