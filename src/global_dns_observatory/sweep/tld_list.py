import hashlib
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx2

TLD_LIST_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
MAX_LIST_BYTES = 256 * 1024
MIN_ENTRIES = 400
MAX_ENTRIES = 5000
# The scheduler runs this fetch, so a slow or trickling server must not hold it for long: each network
# operation is capped by FETCH_TIMEOUT and the whole download by FETCH_DEADLINE.
FETCH_TIMEOUT = 10.0
FETCH_DEADLINE = 20.0

_HEADER = re.compile(
    r"^# Version (\d{1,12}), Last Updated [A-Z][a-z]{2} ([A-Z][a-z]{2}) (\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4}) UTC$"
)
_ENTRY = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


@dataclass(frozen=True)
class TldList:
    source_url: str
    version: int
    last_updated: datetime
    tlds: tuple[str, ...]
    sha256: str


def parse_tld_list(raw: bytes, source_url: str = TLD_LIST_URL) -> TldList:
    if len(raw) > MAX_LIST_BYTES:
        raise ValueError("TLD list exceeds the size limit")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("TLD list is not ASCII text") from exc
    lines = text.splitlines()
    match = _HEADER.fullmatch(lines[0]) if lines else None
    if match is None or match.group(2) not in _MONTHS:
        raise ValueError("TLD list is missing its '# Version N, Last Updated ...' header")
    try:
        updated = datetime(int(match.group(7)), _MONTHS[match.group(2)], int(match.group(3)),
                           int(match.group(4)), int(match.group(5)), int(match.group(6)), tzinfo=timezone.utc)
    except ValueError as exc:
        raise ValueError("TLD list header has an invalid timestamp") from exc
    tlds: list[str] = []
    seen: set[str] = set()
    for number, line in enumerate(lines[1:], 2):
        if not line:
            continue
        if not _ENTRY.fullmatch(line):
            raise ValueError(f"TLD list line {number} is not a valid TLD label")
        tld = line.lower()
        if tld in seen:
            raise ValueError(f"TLD list repeats {tld!r}")
        seen.add(tld)
        tlds.append(tld)
    if not MIN_ENTRIES <= len(tlds) <= MAX_ENTRIES:
        raise ValueError(f"TLD list has {len(tlds)} entries; expected {MIN_ENTRIES}-{MAX_ENTRIES}")
    if "com" not in seen:
        raise ValueError("TLD list does not contain 'com'; refusing a truncated or foreign file")
    return TldList(source_url, int(match.group(1)), updated, tuple(tlds), hashlib.sha256(raw).hexdigest())


def fetch_tld_list(client: httpx2.Client | None = None) -> TldList:
    owned = client is None
    http = client or httpx2.Client(
        timeout=FETCH_TIMEOUT, follow_redirects=False, max_redirects=0, trust_env=False,
        limits=httpx2.Limits(max_connections=1, max_keepalive_connections=0),
        headers={"Accept": "text/plain", "Accept-Encoding": "identity", "User-Agent": "Global-DNS-Observatory/0.1"},
    )
    try:
        body = bytearray()
        deadline = time.monotonic() + FETCH_DEADLINE
        with http.stream("GET", TLD_LIST_URL, follow_redirects=False, timeout=FETCH_TIMEOUT) as response:
            if response.status_code != 200:
                raise ValueError(f"IANA TLD list request returned HTTP {response.status_code}")
            content_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if content_type != "text/plain":
                raise ValueError("IANA TLD list has an unexpected content type")
            for chunk in response.iter_bytes():
                if len(body) + len(chunk) > MAX_LIST_BYTES:
                    raise ValueError("TLD list exceeds the size limit")
                if time.monotonic() > deadline:
                    raise ValueError("IANA TLD list download exceeded its time limit")
                body.extend(chunk)
    except (httpx2.HTTPError, OSError) as exc:
        raise ValueError(f"IANA TLD list request failed: {type(exc).__name__}") from exc
    finally:
        if owned:
            http.close()
    return parse_tld_list(bytes(body))
