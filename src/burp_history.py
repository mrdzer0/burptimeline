"""Read validated Proxy HTTP history rows from the observed Burp project layout."""

import struct
from dataclasses import dataclass
from datetime import datetime, timezone

from http_records import REQUEST_LINE, STATUS_LINE, _burp_frame, _headers, _http_date, _target
from result_model import HttpEntry


PROJECT_HEADER = b"\x66\x85\x82\x80\x00\x00\x00\x01"

# Typed row: type 1, 31 tagged fields. These offsets match the project files
# in the local regression corpus; a different schema falls back to text scan.
ROW_FIELDS = (
    (127, 97), (0, 101), (1, 105), (2, 113), (3, 121), (4, 129),
    (5, 137), (6, 138), (7, 140), (8, 142), (9, 146), (10, 154),
    (11, 162), (13, 170), (14, 171), (15, 175), (16, 183),
    (17, 191), (18, 199), (19, 207), (20, 215), (21, 223),
    (22, 231), (23, 239), (24, 247), (25, 248), (26, 249),
    (27, 250), (28, 258), (29, 266), (30, 274),
)
ROW_HEADER = struct.pack(">HH", 1, len(ROW_FIELDS)) + b"".join(
    struct.pack(">BH", tag, offset) for tag, offset in ROW_FIELDS
)
ROW_BYTES = 282


@dataclass
class HistoryScan:
    entries: list[HttpEntry]
    row_count: int
    rejected_count: int
    warnings: list[tuple[str, str, int]]


def _capture_time(milliseconds: int):
    if not 946684800000 <= milliseconds < 4102444800000:
        return None
    seconds, remainder = divmod(milliseconds, 1000)
    return datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=remainder * 1000)


def _entry_at(data, row: int, time_mode: str):
    if row + ROW_BYTES > len(data):
        return None, "Proxy history row extends beyond the project file."
    entry_id = struct.unpack_from(">I", data, row + 101)[0]
    request_frame = struct.unpack_from(">Q", data, row + 175)[0]
    response_frame = struct.unpack_from(">Q", data, row + 199)[0]
    capture_ms = struct.unpack_from(">Q", data, row + 162)[0]
    stored_status = struct.unpack_from(">H", data, row + 138)[0]
    request_start = request_frame + 8
    request_limit = _burp_frame(data, request_start)
    if not entry_id or request_limit is None:
        return None, "Proxy history row has no valid request frame."
    request_line = REQUEST_LINE.match(data, request_start)
    if request_line is None or request_line.end() > request_limit:
        return None, "Proxy history request line is invalid."
    request_headers, request_end, _ = _headers(data, request_line.end())
    if request_headers is None or request_end > request_limit:
        return None, "Proxy history request headers exceed their frame."
    raw_host = request_headers.get(b"host")
    host_header = raw_host.decode("ascii", errors="replace") if isinstance(raw_host, bytes) else ""
    path, host, original_url = _target(request_line.group(2), host_header)
    if not host or not path.startswith("/"):
        return None, "Proxy history request has no usable host or target."

    entry = HttpEntry(
        timestamp=None,
        method=request_line.group(1).decode("ascii"),
        path=path,
        host=host,
        byte_offset=request_start,
        host_header=host_header or None,
        original_url=original_url,
        capture_timestamp=_capture_time(capture_ms),
        tool="Proxy",
        tool_source="recorded",
    )
    if response_frame:
        response_start = response_frame + 8
        response_limit = _burp_frame(data, response_start)
        status_line = STATUS_LINE.match(data, response_start)
        if response_limit is None or status_line is None or status_line.end() > response_limit:
            return None, "Proxy history row points to an invalid response frame."
        status_code = int(status_line.group(1))
        response_headers, response_end, _ = _headers(data, status_line.end())
        if (response_headers is None or response_end > response_limit
                or not 100 <= status_code <= 599 or status_code != stored_status):
            return None, "Proxy history response does not match its row status or frame."
        entry.status_code = status_code
        entry.response_link = "native_proxy_row"
        raw_content_type = response_headers.get(b"content-type")
        if isinstance(raw_content_type, bytes):
            entry.content_type = raw_content_type.decode("ascii", errors="replace")
        entry.response_date = _http_date(response_headers.get(b"date"))
    elif stored_status:
        return None, "Proxy history row has a status but no response frame."
    entry.select_analysis_time(time_mode)
    return (entry_id, entry), None


def scan_proxy_history(data, time_mode: str = "response_date_estimate", check_cancelled=None):
    """Return native Proxy rows, or None when this project layout is absent."""
    if data[:8] != PROJECT_HEADER:
        return None
    if time_mode not in {"response_date_estimate", "capture_only"}:
        raise ValueError("time_mode must be response_date_estimate or capture_only")
    rows = []
    warnings = []
    count = 0
    cursor = 8
    while (row := data.find(ROW_HEADER, cursor)) >= 0:
        if check_cancelled is not None and count % 256 == 0:
            check_cancelled()
        cursor = row + len(ROW_HEADER)
        count += 1
        decoded, error = _entry_at(data, row, time_mode)
        if decoded is None:
            warnings.append(("invalid_proxy_history_row", error, row))
        else:
            rows.append(decoded)
    if count == 0:
        return None
    if check_cancelled is not None:
        check_cancelled()
    rows.sort(key=lambda item: item[0])
    seen_ids = set()
    entries = []
    for entry_id, entry in rows:
        if entry_id in seen_ids:
            warnings.append(("duplicate_proxy_history_id", "Proxy history entry ID repeats.", entry.byte_offset))
            continue
        seen_ids.add(entry_id)
        entries.append(entry)
    return HistoryScan(entries, count, count - len(entries), warnings)
