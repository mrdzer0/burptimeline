"""HTTP text extraction, including length-framed messages in Burp projects."""

import re
import struct
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

from host_scope import canonicalize_host
from result_model import HttpEntry


MAX_HEADER_BYTES = 64 * 1024
_AMBIGUOUS = object()
_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
REQUEST_LINE = re.compile(
    rb"(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|TRACE|CONNECT)"
    rb"[ \t]+([^\r\n \t]+)[ \t]+HTTP/(1\.0|1\.1|2)\r?\n"
)
STATUS_LINE = re.compile(rb"HTTP/(?:1\.0|1\.1|2)[ \t]+(\d{3})(?:[ \t][^\r\n]*)?\r\n")


def _headers(data, start: int):
    if data[start:start + 2] == b"\r\n":
        return {}, start + 2, ()
    end = data.find(b"\r\n\r\n", start, min(len(data), start + MAX_HEADER_BYTES))
    if end < 0:
        return None, None, ()
    fields = {}
    issues = []
    for line in data[start:end].split(b"\r\n"):
        if not line:
            continue
        if b":" not in line:
            issues.append("malformed_header")
            continue
        name, value = line.split(b":", 1)
        if not _HEADER_NAME.fullmatch(name):
            issues.append("malformed_header")
            continue
        name = name.lower()
        value = value.strip()
        if name in fields and fields[name] != value:
            fields[name] = _AMBIGUOUS
            issues.append("conflicting_header")
        elif name not in fields:
            fields[name] = value
    return fields, end + 4, tuple(dict.fromkeys(issues))


def _content_length(fields):
    raw = fields.get(b"content-length")
    if raw is None:
        return None
    if (
        raw is _AMBIGUOUS
        or not isinstance(raw, bytes)
        or not raw.isdigit()
        or len(raw) > 20
    ):
        return -1
    try:
        return int(raw)
    except ValueError:
        return -1


def _chunked_end(data, start: int):
    cursor = start
    while cursor < len(data):
        line_end = data.find(b"\r\n", cursor, min(len(data), cursor + 80))
        if line_end < 0:
            return None
        size_text = data[cursor:line_end].split(b";", 1)[0]
        if len(size_text) > 16 or not re.fullmatch(rb"[0-9A-Fa-f]+", size_text):
            return None
        size = int(size_text, 16)
        cursor = line_end + 2
        if size == 0:
            if data[cursor:cursor + 2] == b"\r\n":
                return cursor + 2
            trailer_end = data.find(
                b"\r\n\r\n", cursor, min(len(data), cursor + MAX_HEADER_BYTES)
            )
            return trailer_end + 4 if trailer_end >= 0 else None
        if cursor + size + 2 > len(data):
            return None
        cursor += size
        if data[cursor:cursor + 2] != b"\r\n":
            return None
        cursor += 2
    return None


def _body_end(data, start: int, fields):
    transfer = fields.get(b"transfer-encoding")
    raw_length = fields.get(b"content-length")
    length = _content_length(fields)
    if transfer is _AMBIGUOUS or raw_length is _AMBIGUOUS:
        return None, "ambiguous_framing"
    if transfer is not None and length is not None:
        return None, "ambiguous_framing"
    if transfer is not None:
        if not isinstance(transfer, bytes):
            return None, "invalid_transfer_encoding"
        codings = [item.strip().lower() for item in transfer.split(b",")]
        if not codings or codings[-1] != b"chunked":
            return None, "unsupported_transfer_encoding"
        return _chunked_end(data, start), "chunked"
    if length == -1:
        return None, "invalid_content_length"
    if length is None:
        return start, "unframed"
    end = start + length
    return (end if end <= len(data) else None), "length"


def _http_date(raw):
    if raw is None or raw is _AMBIGUOUS or not isinstance(raw, bytes):
        return None
    try:
        parsed = parsedate_to_datetime(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError, TypeError, OverflowError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _skip_to_next_nul(data, start: int) -> int:
    """Use NUL as a recovery fence; it is not a verified native record delimiter."""
    boundary = data.find(b"\x00", start)
    return boundary + 1 if boundary >= 0 else len(data)


def _burp_frame(data, payload_start: int):
    """Return the payload end for the observed two-length Burp message frame.

    The first big-endian length includes the eight-byte prefix; the second is
    the exact payload length. Both values must agree and fit in the source.
    """
    if payload_start < 8 or payload_start > len(data):
        return None
    frame_length, payload_length = struct.unpack(">II", data[payload_start - 8:payload_start])
    if not payload_length or frame_length != payload_length + 8:
        return None
    end = payload_start + payload_length
    return end if end <= len(data) else None


def _framing_warning(direction: str, framing: str) -> str:
    names = {
        "invalid_content_length": "invalid_content_length",
        "invalid_transfer_encoding": "invalid_transfer_encoding",
        "unsupported_transfer_encoding": "unsupported_transfer_encoding",
        "ambiguous_framing": "ambiguous_framing",
    }
    if framing == "unframed":
        return f"unframed_{direction}_body"
    if framing == "chunked":
        return f"truncated_{direction}_body"
    return names.get(framing, f"truncated_{direction}_body")


def _target(raw: bytes, host_header: str):
    target = raw.decode("ascii", errors="replace")
    if target.startswith("/"):
        return target, canonicalize_host(host_header), None
    if target.startswith(("http://", "https://")):
        parsed = urlsplit(target)
        if parsed.netloc:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            return path, canonicalize_host(host_header or parsed.netloc), target
    return target, host_header.lower(), None


def scan_http_records(data, base_offset: int = 0, time_mode: str = "response_date_estimate"):
    """Return (entries, warnings) from framed HTTP/1 text candidates.

    Warnings are (code, message, byte_offset). Message length frames are
    recognized, but the enclosing Burp history record remains unverified.
    """
    if time_mode not in {"response_date_estimate", "capture_only"}:
        raise ValueError("time_mode must be response_date_estimate or capture_only")
    entries = []
    warnings = []
    cursor = 0
    native_frames_seen = False
    while match := REQUEST_LINE.search(data, cursor):
        if match.start() and data[match.start() - 1] in (32, 9):
            cursor = match.end()
            continue
        offset = base_offset + match.start()
        request_headers, request_end, header_issues = _headers(data, match.end())
        if request_headers is None:
            warnings.append(("truncated_request_headers", "Request headers are incomplete.", offset))
            cursor = _skip_to_next_nul(data, match.end())
            continue
        native_request_end = _burp_frame(data, match.start())
        if native_frames_seen and native_request_end is None:
            cursor = match.end()
            continue
        if native_request_end is not None:
            if request_end > native_request_end:
                cursor = match.end()
                continue
            native_frames_seen = True
        for issue in header_issues:
            warnings.append((f"{issue}_request", "Request headers contain invalid or conflicting fields.", offset))

        raw_host = request_headers.get(b"host", b"")
        host_header = raw_host.decode("ascii", errors="replace") if isinstance(raw_host, bytes) else ""
        path, host, original_url = _target(match.group(2), host_header)
        if not host or not path.startswith("/"):
            warnings.append(("invalid_request_candidate", "Host or target is missing.", offset))
            cursor = _skip_to_next_nul(data, request_end)
            continue
        entry = HttpEntry(
            timestamp=None,
            method=match.group(1).decode("ascii"),
            path=path,
            host=host,
            byte_offset=offset,
            host_header=host_header or None,
            original_url=original_url,
        )
        entries.append(entry)
        request_body_end, request_framing = _body_end(data, request_end, request_headers)
        if native_request_end is not None:
            # The binary frame bounds the entire request, including bodies
            # without a usable HTTP Content-Length header.
            request_body_end = native_request_end
        elif request_body_end is None:
            code = _framing_warning("request", request_framing)
            warnings.append((code, "Request body framing is invalid, conflicting, or incomplete; recovery uses the next NUL byte as a heuristic fence.", offset))
            warnings.append(("unpaired_request", "No response was linked because request framing is uncertain.", offset))
            cursor = _skip_to_next_nul(data, request_end)
            continue
        if native_request_end is None and request_framing == "unframed" and entry.method in {"POST", "PUT", "PATCH"}:
            warnings.append(("unframed_request_body", "Request body length is unknown; pairing was skipped and scanning resumes after a heuristic NUL fence.", offset))
            warnings.append(("unpaired_request", "No response was linked because request framing is uncertain.", offset))
            cursor = _skip_to_next_nul(data, request_end)
            continue

        response_start = request_body_end
        native_response_end = None
        if native_request_end is not None:
            response_start += 8
            native_response_end = _burp_frame(data, response_start)
        status = STATUS_LINE.match(data, response_start)
        if status is None or (native_request_end is not None and (
            native_response_end is None or status.end() > native_response_end
        )):
            warnings.append(("unpaired_request", "No adjacent framed response was found.", offset))
            cursor = request_body_end
            continue
        interim_count = 0
        while True:
            status_code = int(status.group(1))
            response_headers, response_end, response_header_issues = _headers(data, status.end())
            if response_headers is None or (native_response_end is not None and response_end > native_response_end):
                warnings.append(("truncated_response_headers", "Response headers are incomplete.", offset))
                warnings.append(("unpaired_request", "No response was linked because response headers are incomplete.", offset))
                cursor = native_response_end if native_response_end is not None else len(data)
                break
            for issue in response_header_issues:
                warnings.append((f"{issue}_response", "Response headers contain invalid or conflicting fields.", offset))
            if not 100 <= status_code <= 599:
                warnings.append(("invalid_response_status", "Response status code is outside the HTTP range.", offset))
                warnings.append(("unpaired_request", "No valid response was linked.", offset))
                cursor = native_response_end if native_response_end is not None else _skip_to_next_nul(data, response_end)
                break
            if 100 <= status_code < 200 and status_code != 101:
                interim_count += 1
                if interim_count > 16:
                    warnings.append(("too_many_interim_responses", "Response chain exceeded the safety limit.", offset))
                    warnings.append(("unpaired_request", "No final response was linked.", offset))
                    cursor = native_response_end if native_response_end is not None else _skip_to_next_nul(data, response_end)
                    break
                next_status = STATUS_LINE.match(data, response_end)
                if next_status is None or (native_response_end is not None and next_status.end() > native_response_end):
                    warnings.append(("incomplete_interim_response_chain", "An interim response had no adjacent final response.", offset))
                    warnings.append(("unpaired_request", "No final response was linked.", offset))
                    cursor = native_response_end if native_response_end is not None else response_end
                    break
                status = next_status
                continue
            entry.status_code = status_code
            entry.response_link = "burp_length_frame" if native_response_end is not None else "adjacent_http1"
            raw_content_type = response_headers.get(b"content-type")
            entry.content_type = (
                raw_content_type.decode("ascii", errors="replace")
                if isinstance(raw_content_type, bytes) else None
            )
            raw_date = response_headers.get(b"date")
            entry.response_date = _http_date(raw_date)
            if raw_date is not None and entry.response_date is None:
                warnings.append(("invalid_http_date", "Response Date is invalid or ambiguous.", offset))
            entry.select_analysis_time(time_mode)
            break

        if entry.response_link == "unknown":
            continue

        if native_response_end is not None:
            cursor = native_response_end
            continue

        if entry.method == "HEAD" or entry.status_code < 200 or entry.status_code in {204, 304}:
            cursor = response_end
            continue
        response_body_end, response_framing = _body_end(data, response_end, response_headers)
        if response_body_end is None:
            code = _framing_warning("response", response_framing)
            warnings.append((code, "Response body framing is invalid, conflicting, or incomplete; recovery uses the next NUL byte as a heuristic fence.", offset))
            cursor = _skip_to_next_nul(data, response_end)
        elif response_framing == "unframed":
            warnings.append(("unframed_response_body", "Response body length is unknown.", offset))
            next_separator = data.find(b"\x00", response_end)
            cursor = next_separator + 1 if next_separator >= 0 else len(data)
        else:
            cursor = response_body_end
    return entries, warnings
