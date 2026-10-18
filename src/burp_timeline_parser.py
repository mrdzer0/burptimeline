"""Experimental HTTP candidate extraction from Burp project bytes."""

import hashlib
import mmap
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Optional
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

from http_records import scan_http_records
from burp_history import scan_proxy_history
from host_scope import canonicalize_host, split_host_port

from result_model import (
    AnalysisPeriod,
    AnalysisOptions,
    BurpAnnotation,
    Diagnostic,
    HttpEntry,
    OrganizerItem,
    ParseResult,
    PentestSession,
    ResultManifest,
    SourceReference,
)


# ----- Scope / Host Classification -----


def is_in_scope(host: str, scope_patterns: list = None) -> bool:
    """Match allow-list regexes against a canonical whole host authority."""
    if not scope_patterns:
        return True  # If no scope defined yet, mark everything (will be filtered later)
    canonical_host = canonicalize_host(host)
    return any(re.fullmatch(p, canonical_host, re.IGNORECASE) for p in scope_patterns)


def auto_detect_scope(entries: list) -> list:
    """
    Auto-detect in-scope hosts by analyzing the most frequently accessed domains.

    Strategy:
      1. Count requests per host
      2. Find the primary target domain (most requests, excluding common third parties)
      3. Include all subdomains of the primary target domain
    """
    from collections import Counter

    host_counts = Counter()
    for entry in entries:
        host = canonicalize_host(entry.host)
        if host and host != 'unknown':
            host_counts[host] += 1

    # Common third-party TLD patterns to exclude from auto-detection
    NOISE_PATTERNS = [
        r'google', r'facebook', r'fbcdn', r'gstatic', r'googleapis',
        r'doubleclick', r'googlesyndication', r'googleadservices',
        r'cloudflare', r'cloudinary', r'cloudfront', r'youtube', r'ytimg',
        r'twitter', r'twimg', r'linkedin', r'licdn',
        r'amazon', r'amazonaws', r'bing', r'microsoft',
        r'apple', r'icloud', r'jsdelivr', r'cdnjs',
        r'fontawesome', r'hubspot', r'hs-scripts', r'hsforms',
        r'zendesk', r'zdassets', r'zopim', r'zndsk', r'smooch',
        r'6sc\.co', r'segment\.io', r'segment\.com',
        r'hotjar', r'pendo\.io', r'optimizely',
        r'sentry\.io', r'newrelic', r'datadog',
        r'burpextenderutilities', r'burpcollaborator',
        r'bukalapak', r'jd\.id', r'buyimg',
        r'slack', r'atlassian', r'bitly', r'bit\.ly', r't\.co$',
        r'clearbit', r'bizible', r'bizibly', r'onetrust', r'cookielaw',
        r'casalemedia', r'pubmatic', r'adnxs', r'openx\.net',
        r'outbrain', r'simpli\.fi', r'rlcdn', r'bidr\.io',
        r'mookie1', r'adsymptotic', r'gemius', r'eloqua',
        r'wixmp', r'digitaloceanspaces', r'en25\.com',
        r'googleusercontent', r'googletag', r'vercel\.live',
        r'netlify\.app',  # unless it contains the target name
    ]

    # Filter out noise hosts
    target_candidates = {}
    for host, count in host_counts.most_common():
        host_name, _, _ = split_host_port(host)
        is_noise = any(re.search(p, host_name, re.IGNORECASE) for p in NOISE_PATTERNS)
        if not is_noise and count >= 3:
            target_candidates[host] = count

    if not target_candidates:
        # Fallback: use top 5 hosts
        return [re.escape(h) + r'\Z' for h, _ in host_counts.most_common(5)]

    # Country-code second-level TLDs (e.g., .co.id, .go.id, .ac.uk)
    CC_SLDS = {'co', 'go', 'or', 'ac', 'net', 'web', 'sch', 'mil', 'gov', 'org', 'com'}

    # Extract base domains from top candidates
    # e.g., "api-staging.vospay.id" -> "vospay.id"
    # e.g., "vospay.co.id" -> "vospay.co.id" (handles country-code SLD)
    base_domains = Counter()
    for host in target_candidates:
        host_name, _, is_ip = split_host_port(host)
        if is_ip:
            base_domains[(host_name, True)] += target_candidates[host]
            continue

        parts = host_name.split('.')
        if len(parts) >= 3 and parts[-2] in CC_SLDS and len(parts[-1]) == 2:
            # Country-code SLD: e.g., vospay.co.id -> take last 3 parts
            base = '.'.join(parts[-3:])
        elif len(parts) >= 2:
            base = '.'.join(parts[-2:])
        else:
            base = host_name
        base_domains[(base, False)] += target_candidates[host]

    # Top base domains are our scope
    scope_patterns = []
    for (base_domain, is_ip), count in base_domains.most_common(5):
        if count >= 5:  # At least 5 requests to be considered a real target
            subdomain_prefix = '' if is_ip else r'(?:[^.]+\.)*'
            pattern = subdomain_prefix + re.escape(base_domain) + r'(?::[0-9]+)?\Z'
            scope_patterns.append(pattern)

    return scope_patterns if scope_patterns else [
        re.escape(h) + r'\Z' for h, _ in host_counts.most_common(3)
    ]


# ----- URL Normalization -----

UUID_SEGMENT = re.compile(
    r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\Z', re.IGNORECASE
)
NUMERIC_SEGMENT = re.compile(r'[0-9]{5,}\Z')
HEX_SEGMENT = re.compile(r'[0-9a-f]{24,}\Z', re.IGNORECASE)


def normalize_path(path: str) -> str:
    """Normalize complete URL path segments, preserving separators and case."""
    pathname = path.split('?', 1)[0].split('#', 1)[0]
    segments = []
    for segment in pathname.split('/'):
        if UUID_SEGMENT.fullmatch(segment):
            segments.append('{uuid}')
        elif NUMERIC_SEGMENT.fullmatch(segment):
            segments.append('{id}')
        elif HEX_SEGMENT.fullmatch(segment):
            segments.append('{hash}')
        else:
            segments.append(segment)
    return '/'.join(segments)


# ----- Binary File Parsing -----

HASH_BLOCK_SIZE = 4 * 1024 * 1024  # HTTP extraction scans the complete read-only mapping.
METADATA_SCAN_CHUNK_SIZE = 1024 * 1024
MAX_ORGANIZER_INDEX_TERMS = 100_000
MAX_ORGANIZER_INDEX_BYTES = 16 * 1024 * 1024
MAX_ORGANIZER_INDEX_VALUE_CHARS = 64 * 1024
MAX_ORGANIZER_COLLECTION_CANDIDATES = 100_000
DEFAULT_MAX_METADATA_ITEMS = 50_000
DEFAULT_METADATA_MEMORY_BYTES = 64 * 1024 * 1024


class ParseCancelled(RuntimeError):
    """Raised when a caller requests cancellation during a parser stage."""


@dataclass
class MetadataBudget:
    """Approximate retained metadata budget, separate from HTTP entry storage."""

    max_items: int = DEFAULT_MAX_METADATA_ITEMS
    max_bytes: int = DEFAULT_METADATA_MEMORY_BYTES
    items: int = 0
    estimated_bytes: int = 0
    exhausted: bool = False

    def __post_init__(self):
        if self.max_items < 1 or self.max_bytes < 1:
            raise ValueError("metadata limits must be positive")

    def reserve(self, item) -> bool:
        if self.exhausted:
            return False
        strings = [value for value in vars(item).values() if isinstance(value, str)]
        # Deliberately conservative to cover Python objects and list references.
        cost = 1024 + sum(2 * len(value.encode("utf-8", errors="replace")) for value in strings)
        if self.items >= self.max_items or self.estimated_bytes + cost > self.max_bytes:
            self.exhausted = True
            return False
        self.items += 1
        self.estimated_bytes += cost
        return True


def _check_cancelled(cancel_check) -> None:
    if cancel_check is not None and cancel_check():
        raise ParseCancelled("Parsing was cancelled.")


def _iter_find(data, needle: bytes, *, start: int = 0, stop: int = None,
               chunk_size: int = METADATA_SCAN_CHUNK_SIZE, cancel_check=None):
    """Find offsets with bounded copies, including matches crossing chunk edges."""
    if not needle:
        raise ValueError("needle must not be empty")
    if chunk_size < 1:
        raise ValueError("chunk_size must be positive")
    end = len(data) if stop is None else min(len(data), stop)
    cursor = max(0, start)
    overlap = len(needle) - 1
    while cursor < end:
        _check_cancelled(cancel_check)
        chunk_end = min(end, cursor + chunk_size)
        window_end = min(end, chunk_end + overlap)
        window = data[cursor:window_end]
        search_at = 0
        while True:
            offset = window.find(needle, search_at)
            if offset < 0 or cursor + offset >= chunk_end:
                break
            yield cursor + offset
            search_at = offset + 1
        cursor = chunk_end


def _add_limit_diagnostic(diagnostics, code: str, message: str) -> None:
    if diagnostics is not None and not any(item.code == code for item in diagnostics):
        diagnostics.append(Diagnostic(code=code, message=message))


def source_sha256(filepath: Path) -> str:
    digest = hashlib.sha256()
    with filepath.open('rb') as source:
        for chunk in iter(lambda: source.read(HASH_BLOCK_SIZE), b''):
            digest.update(chunk)
    return digest.hexdigest()

def extract_http_entries_from_chunk(chunk: bytes, base_offset: int) -> list:
    """Extract conservative HTTP candidates from a byte window."""
    return scan_http_records(chunk, base_offset)[0]


def parse_burp_file(
    filepath: str, scope_patterns: list = None, progress_callback=None,
    time_mode: str = "response_date_estimate",
    max_metadata_items: int = DEFAULT_MAX_METADATA_ITEMS,
    metadata_memory_bytes: int = DEFAULT_METADATA_MEMORY_BYTES,
    cancel_check=None,
) -> ParseResult:
    """
    Parse a Burp Suite project file and extract HTTP traffic data.

    Args:
        filepath: Path to the .burp file
        scope_patterns: Optional list of regex patterns for in-scope hosts.
                       If None, uses default third-party exclusion list.
        progress_callback: Optional function to call with (processed_bytes, total_bytes).
    """
    filepath = Path(filepath)
    source_hash = source_sha256(filepath)
    result = ParseResult(filename=filepath.name)
    warnings = []

    file_size = filepath.stat().st_size
    print(f"[*] Parsing {filepath.name} ({file_size / (1024*1024):.1f} MB)...")

    native_history = None
    if file_size:
        with filepath.open('rb') as source, mmap.mmap(
            source.fileno(), 0, access=mmap.ACCESS_READ
        ) as data:
            native_history = scan_proxy_history(
                data, time_mode=time_mode,
                check_cancelled=lambda: _check_cancelled(cancel_check),
            )
            if native_history and native_history.entries:
                result.entries = native_history.entries
                warnings = native_history.warnings
            else:
                result.entries, warnings = scan_http_records(data, time_mode=time_mode)
                if native_history is not None:
                    warnings = native_history.warnings + warnings
    for entry in result.entries:
        entry.source_ref = SourceReference(source_hash, entry.byte_offset)
        result.all_hosts.add(entry.host)
    if progress_callback:
        progress_callback(file_size, file_size, "Reading HTTP candidates...")

    # Keep source order. Session analysis sorts a separate timestamped view.

    # Auto-detect or apply scope
    if not scope_patterns:
        if progress_callback:
            progress_callback(file_size, file_size, "Auto-detecting scope...")
        print(f"\n[*] Auto-detecting target scope...")
        scope_patterns = auto_detect_scope(result.entries)
        print("[*] Using auto-detected scope: " + (", ".join(scope_patterns) or "no hosts selected"))

    # Re-label entries based on final scope
    result.in_scope_hosts = set()
    for entry in result.entries:
        entry.is_in_scope = is_in_scope(entry.host, scope_patterns)
        if entry.is_in_scope:
            result.in_scope_hosts.add(entry.host)

    native_selected = native_history is not None and bool(native_history.entries)
    if native_selected:
        diagnostics = [Diagnostic(
            code='proxy_history_coverage',
            message=(
                f'{len(result.entries):,} of {native_history.row_count:,} Proxy HTTP history '
                'rows were decoded. Other Burp tools are outside this report.'
            ),
        )]
    else:
        diagnostics = [Diagnostic(
            code='unverified_project_format',
            message='Burp project structure and record coverage are not verified.',
        )]
        if native_history is not None:
            diagnostics.append(Diagnostic(
                code='proxy_history_decode_failed',
                message=(
                    f'No Proxy history rows could be decoded from {native_history.row_count:,} '
                    'matching row headers; HTTP text fallback was used.'
                ),
            ))
    metadata_budget = MetadataBudget(
        max_items=max_metadata_items, max_bytes=metadata_memory_bytes,
    )
    if not any(entry.capture_timestamp for entry in result.entries):
        diagnostics.append(Diagnostic(
            code='capture_time_unavailable',
            message='Capture time is unavailable; any response Date is only an estimate.',
        ))
    diagnostics.extend(
        Diagnostic(code=code, message=message,
                   record_id=SourceReference(source_hash, offset).record_id)
        for code, message, offset in warnings
    )
    seen_dates = set()
    for entry in result.entries:
        if entry.response_date is None:
            continue
        if entry.response_date in seen_dates:
            diagnostics.append(Diagnostic(
                'repeated_http_date',
                'Equal response Date values do not establish request order.',
                record_id=entry.record_id,
            ))
            break
        seen_dates.add(entry.response_date)
    status = 'partial' if result.entries else 'unsupported'
    if not result.entries and any(code.startswith('truncated_') for code, _, _ in warnings):
        status = 'malformed'
    result.manifest = ResultManifest(
        source_sha256=source_hash,
        source_format=(
            'burp-proxy-history-v1' if native_selected else
            'unverified-burp-binary' if filepath.suffix.lower() == '.burp' else 'unknown-binary'
        ),
        input_status=status,
        analysis_options=AnalysisOptions(
            scope_patterns=tuple(scope_patterns or ()), time_mode=time_mode
        ),
        observed_period=AnalysisPeriod.from_entries(result.entries),
        selected_period=AnalysisPeriod.from_entries(result.in_scope_entries),
        diagnostics=tuple(diagnostics),
    )

    # Compute sessions (in-scope entries only for accurate active hours)
    in_scope_entries = [e for e in result.entries if e.is_in_scope]
    result.sessions = compute_sessions(in_scope_entries)

    print(f"[*] Done! Found {len(result.entries)} HTTP entries across {len(result.all_hosts)} hosts")
    print(f"    In-scope hosts: {', '.join(sorted(result.in_scope_hosts))}")
    print(f"    Sessions detected: {len(result.sessions)}")

    # Extract annotations (notes) from the binary file
    if progress_callback:
        progress_callback(file_size, file_size, "Extracting Burp annotations...")
    try:
        result.annotations = extract_annotations(
            str(filepath), budget=metadata_budget, diagnostics=diagnostics,
            cancel_check=cancel_check,
        )
        if result.annotations:
            print(f"    Annotations found: {len(result.annotations)}")
    except ParseCancelled:
        raise
    except Exception as e:
        print(f"    [!] Could not extract annotations: {e}")
        result.annotations = []
        diagnostics.append(Diagnostic('annotation_extraction_failed', str(e)))

    # Extract organizer items
    if progress_callback:
        progress_callback(file_size, file_size, "Extracting Organizer items...")
    try:
        result.organizer_items = extract_organizer_items(
            str(filepath), result.annotations, result.entries,
            budget=metadata_budget, diagnostics=diagnostics,
            cancel_check=cancel_check,
        )
        if result.organizer_items:
            print(f"    Organizer items: {len(result.organizer_items)}")
    except ParseCancelled:
        raise
    except Exception as e:
        print(f"    [!] Could not extract organizer items: {e}")
        result.organizer_items = []
        diagnostics.append(Diagnostic('organizer_extraction_failed', str(e)))

    diagnostics.extend(link_metadata(result))

    # Classify in-scope traffic by the temporal tool heuristic.
    if progress_callback:
        progress_callback(file_size, file_size, "Classifying in-scope traffic...")
    print("    Using recorded Proxy source labels..." if native_selected else
          "    Classifying traffic by tool (Proxy/Repeater/Intruder)...")
    classify_traffic(result.in_scope_entries)
    result.manifest = replace(result.manifest, diagnostics=tuple(diagnostics))

    return result


def link_metadata(result: ParseResult) -> list[Diagnostic]:
    """Keep text matches tentative until a native record key confirms the link."""
    candidates = defaultdict(list)
    for entry in result.entries:
        candidates[(entry.method.upper(), canonicalize_host(entry.host), entry.path)].append(entry)
    by_id = {entry.record_id: entry for entry in result.entries}

    source_hash = result.manifest.source_sha256 if result.manifest else None
    diagnostics = []
    for kind, items in (("annotation", result.annotations), ("organizer", result.organizer_items)):
        for item in items:
            if source_hash:
                item.source_ref = SourceReference(source_hash, item.byte_offset)
            if item.relation_status == "linked" and item.linked_record_id in by_id:
                if kind == "organizer":
                    item.status_code = by_id[item.linked_record_id].status_code
                continue
            matches = candidates.get((item.method.upper(), canonicalize_host(item.host), item.path), [])
            item.linked_record_id = None
            item.candidate_record_id = None
            item.relation_status = "orphan"
            if len(matches) == 1:
                item.candidate_record_id = matches[0].record_id
                item.relation_status = "candidate"
            if kind == "organizer":
                item.status_code = None
            if len(matches) > 1:
                item.relation_status = "ambiguous"
            diagnostics.append(Diagnostic(
                code=f"{kind}_{item.relation_status}",
                message=f"{kind.capitalize()} has no verified HTTP record link.",
                record_id=item.record_id,
            ))
    return diagnostics


# ----- Session Analysis -----

SESSION_GAP_MINUTES = 30  # Gap > 30 min = new session


def compute_sessions(entries: list, gap_minutes: int = SESSION_GAP_MINUTES) -> list:
    """Detect pentesting sessions from timestamped entries."""
    timestamped = sorted(
        [e for e in entries if e.timestamp],
        key=lambda e: e.timestamp
    )
    if not timestamped:
        return []

    sessions = []
    session_start = timestamped[0].timestamp
    session_end = timestamped[0].timestamp
    session_count = 1

    for entry in timestamped[1:]:
        gap = (entry.timestamp - session_end).total_seconds() / 60
        if gap > gap_minutes:
            sessions.append(PentestSession(
                start=session_start,
                end=session_end,
                request_count=session_count
            ))
            session_start = entry.timestamp
            session_end = entry.timestamp
            session_count = 1
        else:
            session_end = entry.timestamp
            session_count += 1

    # Don't forget the last session
    sessions.append(PentestSession(
        start=session_start,
        end=session_end,
        request_count=session_count
    ))

    return sessions


def classify_traffic(entries: list):
    """
    Classify traffic into Intruder, Repeater, or Proxy based on heuristics.
    Modifies the `tool` attribute of HttpEntry objects in-place.

    Heuristic criteria:
    - Intruder: More than 10 requests to the same host/method/base-path in 10 seconds.
    - Repeater: Isolated API requests, or repetitive slow-paced tested on same endpoint.
    - Proxy: Standard browsing (fast loads of different resources/assets).

    Sorting is O(n log n); the two window pointers and endpoint counter process
    each timestamped request once, giving O(n) window work and O(n) worst-case
    auxiliary space. Times at exactly +/-5 seconds are included.
    """
    timestamped = sorted((e for e in entries if e.timestamp), key=lambda e: e.timestamp)
    if not timestamped:
        return

    # Query strings do not distinguish an endpoint for this heuristic. Host and
    # method do, so activity on another origin or verb cannot inflate a burst.
    endpoint_ids = [
        (canonicalize_host(entry.host), entry.method.upper(), entry.path.split('?', 1)[0])
        for entry in timestamped
    ]
    window_counts = Counter()
    window_size = 0
    left = right = 0

    # Each pointer only advances. The active counter always describes the
    # inclusive interval [entry.timestamp - 5s, entry.timestamp + 5s].
    for i, entry in enumerate(timestamped):
        window_start = entry.timestamp - timedelta(seconds=5)
        window_end = entry.timestamp + timedelta(seconds=5)

        while left < right and timestamped[left].timestamp < window_start:
            endpoint_id = endpoint_ids[left]
            window_counts[endpoint_id] -= 1
            if window_counts[endpoint_id] == 0:
                del window_counts[endpoint_id]
            window_size -= 1
            left += 1

        while right < len(timestamped) and timestamped[right].timestamp <= window_end:
            window_counts[endpoint_ids[right]] += 1
            window_size += 1
            right += 1

        # Preserve tool labels supplied by a source adapter. This parser has no
        # native Burp tool field, so its time-based classifications are inferred.
        if entry.tool_source == 'recorded':
            continue
        entry.tool_source = 'inferred'
        same_endpoint_count = window_counts[endpoint_ids[i]]

        if same_endpoint_count > 10:
            entry.tool = 'Intruder'
        elif same_endpoint_count >= 2 and window_size == same_endpoint_count:
            # Isolated bursts of identical requests
            entry.tool = 'Repeater'
        elif window_size == 1:
            # Completely isolated request
            entry.tool = 'Repeater'
        else:
            entry.tool = 'Proxy'


# ----- Endpoint Aggregation -----

@dataclass
class EndpointSummary:
    """Aggregated summary of a unique endpoint."""
    host: str
    normalized_path: str
    methods: set = field(default_factory=set)
    method_counts: dict = field(default_factory=dict)
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    status_codes: set = field(default_factory=set)
    sample_paths: list = field(default_factory=list)
    observed_paths: set = field(default_factory=set)
    js_requests: set = field(default_factory=set)


def aggregate_endpoints(entries: list) -> dict:
    """
    Aggregate HTTP entries into unique endpoints.
    Returns dict of {host: [EndpointSummary, ...]}.
    """
    endpoint_map = {}  # (host, normalized_path) -> EndpointSummary

    for entry in entries:
        path = entry.path.split('?', 1)[0].split('#', 1)[0]
        norm_path = normalize_path(path)
        host = entry.host.lower()
        key = (host, norm_path)

        if key not in endpoint_map:
            endpoint_map[key] = EndpointSummary(
                host=host,
                normalized_path=norm_path,
            )

        ep = endpoint_map[key]
        ep.methods.add(entry.method)
        ep.method_counts[entry.method] = ep.method_counts.get(entry.method, 0) + 1
        ep.count += 1
        ep.observed_paths.add(path)
        if path.casefold().endswith(('.js', '.mjs', '.cjs')):
            scheme = ''
            if entry.original_url:
                try:
                    parsed_scheme = urlsplit(entry.original_url).scheme.casefold()
                except ValueError:
                    parsed_scheme = ''
                if parsed_scheme in {'http', 'https'}:
                    scheme = parsed_scheme
            ep.js_requests.add((scheme, entry.path))

        if entry.status_code:
            ep.status_codes.add(entry.status_code)

        if entry.timestamp:
            if ep.first_seen is None or entry.timestamp < ep.first_seen:
                ep.first_seen = entry.timestamp
            if ep.last_seen is None or entry.timestamp > ep.last_seen:
                ep.last_seen = entry.timestamp

        # Keep up to 3 sample paths (with query strings)
        if len(ep.sample_paths) < 3 and entry.path not in ep.sample_paths:
            ep.sample_paths.append(entry.path)

    # Group by host
    by_host = defaultdict(list)
    for ep in endpoint_map.values():
        by_host[ep.host].append(ep)

    # Sort endpoints within each host by count descending
    for host in by_host:
        by_host[host].sort(key=lambda e: e.count, reverse=True)

    return dict(by_host)


# ----- Annotation Extraction -----


def extract_annotations(filepath: str, *, budget: MetadataBudget = None,
                        diagnostics: list = None, cancel_check=None,
                        chunk_size: int = METADATA_SCAN_CHUNK_SIZE) -> list:
    """
    Extract Burp Suite annotations (notes) and Organizer collection data
    from a binary .burp file.

    Burp stores notes as UTF-16-LE text preceded by a binary marker:
      \\x03\\x01\\x00\\x0d\\x02\\x00\\x15\\x03\\x00\\x19 ... \\xd0\\x00\\x00\\x00\\x64\\x00 <utf16le-text>

    Collection names are stored nearby as:
      \\x0e\\x00\\x00\\x00<len>\\x00<utf16le-name>

    Returns a list of BurpAnnotation objects.
    """
    budget = budget or MetadataBudget()
    with open(filepath, 'rb') as source:
        if source.seek(0, 2) == 0:
            return []
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return _extract_annotations_data(
                data, budget=budget, diagnostics=diagnostics,
                cancel_check=cancel_check, chunk_size=chunk_size,
            )


def _extract_annotations_data(data, *, budget: MetadataBudget = None,
                              diagnostics: list = None, cancel_check=None,
                              chunk_size: int = METADATA_SCAN_CHUNK_SIZE) -> list:

    text_marker = b'\xd0\x00\x00\x00\x64\x00'
    note_header = b'\x03\x01\x00\x0d\x02\x00\x15\x03\x00\x19'
    budget = budget or MetadataBudget()
    annotations = []
    for pos in _iter_find(
        data, text_marker, chunk_size=chunk_size, cancel_check=cancel_check,
    ):
        _check_cancelled(cancel_check)

        # Verify this is a real annotation (note_header within 40 bytes before)
        lookback = data[max(0, pos - 40):pos]
        if note_header not in lookback:
            continue

        # Read UTF-16-LE text until null terminator
        text_start = pos + len(text_marker)
        chars = []
        i = text_start
        while i + 1 < len(data) and i < text_start + 2000:
            ch = data[i:i + 2]
            if ch == b'\x00\x00':
                break
            chars.append(ch)
            i += 2

        if not chars:
            continue

        note_text = b''.join(chars).decode('utf-16-le', errors='replace')

        if len(note_text) < 2:
            continue

        # Find associated HTTP request URL (ASCII search within 8KB before the note)
        method, host, path = _find_request_near(data, pos, search_distance=8000)

        # Find associated collection name (search near the note in the binary)
        collection = _find_collection_for_note(data, pos)

        annotation = BurpAnnotation(
            note=note_text,
            method=method,
            host=host,
            path=path,
            collection=collection,
            byte_offset=pos,
        )
        if not budget.reserve(annotation):
            _add_limit_diagnostic(
                diagnostics, "annotation_limit_reached",
                "Annotation extraction stopped at the configured metadata item or memory budget.",
            )
            break
        annotations.append(annotation)

    return annotations


def _find_collection_for_note(data: bytes, note_offset: int) -> str:
    """Find the Organizer collection name associated with a note.

    Scans 300 bytes before the note for short UTF-16-LE strings with
    the collection name field pattern. Collection names appear as:
      ... <type_byte> 00 00 00 <len> 00 <utf16le_name> 00 00 ...
    where type_byte is 0x12 or 0x0e.
    """
    search_start = max(0, note_offset - 300)
    region = data[search_start:note_offset]

    best_name = ''
    best_pos = -1

    # Try both type markers that Burp uses for name fields
    for type_byte in [0x12, 0x0e]:
        marker = bytes([0x00, 0x00, type_byte, 0x00, 0x00, 0x00])
        pos = 0
        while True:
            pos = region.find(marker, pos)
            if pos < 0:
                break

            len_offset = pos + len(marker)
            if len_offset + 2 >= len(region):
                pos += 1
                continue

            name_len = region[len_offset]

            # Collection names: 2-30 chars, followed by \x00 padding
            if not (2 <= name_len <= 30) or region[len_offset + 1] != 0x00:
                pos += 1
                continue

            text_start = len_offset + 2
            text_end = text_start + name_len * 2
            if text_end > len(region):
                pos += 1
                continue

            raw = region[text_start:text_end]
            try:
                name = raw.decode('utf-16-le').rstrip('\x00')
            except UnicodeDecodeError:
                pos += 1
                continue

            # Must be printable ASCII, not a URL, not a UUID, not Burp internal
            if (name and len(name) >= 2
                and all(32 <= ord(c) < 127 for c in name)
                and not name.startswith('/')
                and not name.startswith('http')
                and not (len(name) > 8 and name.count('-') >= 3)
                and name not in {'Default resource pool', 'HTTPS', 'HTTP'}
                and not name.startswith('User-Agent')):
                # Keep the one closest to the note (highest pos value)
                if pos > best_pos:
                    best_name = name
                    best_pos = pos

            pos += 1

    return best_name


def _find_collection_forward(data: bytes, item_offset: int, max_distance: int = 800) -> str:
    """Find the Organizer collection name AFTER an item offset.

    Same logic as _find_collection_for_note but searches forward,
    with additional strict filtering to avoid false positives.
    """
    search_end = min(len(data), item_offset + max_distance)
    region = data[item_offset:search_end]

    # Blocklist: common file extensions, HTTP methods, web terms that get falsely matched
    blocklist = {
        # File extensions
        'php', 'css', 'html', 'htm', 'asp', 'aspx', 'jsp', 'xml', 'svg',
        'ico', 'png', 'jpg', 'gif', 'pdf', 'txt', 'json', 'map', 'woff',
        'ttf', 'eot', 'otf', 'woff2',
        # HTTP methods & protocols
        'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS',
        'HTTP', 'HTTPS',
        # Common web terms
        'api', 'dns', 'url', '_ga', 'net', 'com', 'org',
        # Burp internal
        'Default resource pool', 'HTTPS', 'HTTP',
    }

    best_name = ''
    best_pos = len(region) + 1

    for type_byte in [0x12, 0x0e]:
        marker = bytes([0x00, 0x00, type_byte, 0x00, 0x00, 0x00])
        pos = 0
        while True:
            pos = region.find(marker, pos)
            if pos < 0:
                break

            len_offset = pos + len(marker)
            if len_offset + 2 >= len(region):
                pos += 1
                continue

            name_len = region[len_offset]
            if not (2 <= name_len <= 30) or region[len_offset + 1] != 0x00:
                pos += 1
                continue

            text_start = len_offset + 2
            text_end = text_start + name_len * 2
            if text_end > len(region):
                pos += 1
                continue

            raw = region[text_start:text_end]
            try:
                name = raw.decode('utf-16-le').rstrip('\x00')
            except UnicodeDecodeError:
                pos += 1
                continue

            # Strict validation
            if (name and len(name) >= 2
                and all(32 <= ord(c) < 127 for c in name)
                and not name.startswith('/')
                and not name.startswith('http')
                and not name.startswith('^')  # regex patterns
                and not (len(name) > 8 and name.count('-') >= 3)  # UUIDs
                and name not in blocklist
                and name.lower() not in blocklist
                and not name.startswith('User-Agent')):
                if pos < best_pos:
                    best_name = name
                    best_pos = pos

            pos += 1

    return best_name


def _find_request_near(data: bytes, note_offset: int, search_distance: int = 8000):
    """Find the nearest HTTP request (ASCII) before a note offset."""
    search_area = data[max(0, note_offset - search_distance):note_offset]

    method_found = ''
    path_found = ''
    best_pos = -1

    for method_name in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']:
        needle = (method_name + ' /').encode('ascii')
        idx = search_area.rfind(needle)
        if idx >= 0 and idx > best_pos:
            # Extract the URL path
            path_start = idx + len(method_name.encode('ascii')) + 1  # skip method + space
            path_end = path_start
            while path_end < len(search_area) and search_area[path_end:path_end+1] not in (b' ', b'\r', b'\n'):
                path_end += 1

            path_found = search_area[path_start:path_end].decode('ascii', errors='replace')
            method_found = method_name
            best_pos = idx

    # Find Host header
    host_found = ''
    host_needle = b'Host: '
    host_idx = search_area.rfind(host_needle)
    if host_idx >= 0:
        hstart = host_idx + len(host_needle)
        hend = hstart
        while hend < len(search_area) and search_area[hend:hend+1] not in (b'\r', b'\n', b'\x00'):
            hend += 1
        host_found = search_area[hstart:hend].decode('ascii', errors='replace').strip()

    return method_found or 'UNKNOWN', canonicalize_host(host_found or 'unknown'), path_found or '/'


def extract_organizer_items(
    filepath: str, annotations: list = None, entries: list = None, *,
    budget: MetadataBudget = None, diagnostics: list = None,
    cancel_check=None, max_index_terms: int = MAX_ORGANIZER_INDEX_TERMS,
    max_index_bytes: int = MAX_ORGANIZER_INDEX_BYTES,
    chunk_size: int = METADATA_SCAN_CHUNK_SIZE,
) -> list:
    """
    Extract Organizer tab items from a binary .burp file.

    Uses a collection-first approach: finds collection names, then
    looks for associated items (method + path) in their vicinity.
    """
    budget = budget or MetadataBudget()
    with open(filepath, 'rb') as source:
        if source.seek(0, 2) == 0:
            return []
        with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return _extract_organizer_items_data(
                data, annotations, entries, budget=budget,
                diagnostics=diagnostics, cancel_check=cancel_check,
                max_index_terms=max_index_terms,
                max_index_bytes=max_index_bytes, chunk_size=chunk_size,
            )


def _extract_organizer_items_data(
    data, annotations=None, entries=None, *, budget: MetadataBudget = None,
    diagnostics: list = None, cancel_check=None,
    max_index_terms: int = MAX_ORGANIZER_INDEX_TERMS,
    max_index_bytes: int = MAX_ORGANIZER_INDEX_BYTES,
    chunk_size: int = METADATA_SCAN_CHUNK_SIZE,
) -> list:

    # Build a set of path segments from parsed HTTP entries to filter false positives
    path_segments = set()
    all_host_strings = set()
    index_terms = 0
    index_bytes = 0
    index_overflow = False

    def add_index_value(target, value):
        nonlocal index_terms, index_bytes
        if value in target:
            return True
        cost = 128 + len(value.encode('utf-8', errors='replace'))
        if index_terms >= max_index_terms or index_bytes + cost > max_index_bytes:
            return False
        target.add(value)
        index_terms += 1
        index_bytes += cost
        return True

    if entries:
        for e in entries:
            _check_cancelled(cancel_check)
            if (len(e.path) > MAX_ORGANIZER_INDEX_VALUE_CHARS
                    or len(e.host) > MAX_ORGANIZER_INDEX_VALUE_CHARS):
                index_overflow = True
                break
            # Add path segments
            for seg in e.path.split('/'):
                seg_clean = seg.split('?')[0].split('.')[0].lower()
                if len(seg_clean) >= 2 and not add_index_value(path_segments, seg_clean):
                    index_overflow = True
                    break
                # Also add file extensions (without dot)
                if '.' in seg.split('?')[0]:
                    ext = seg.split('?')[0].rsplit('.', 1)[-1].lower()
                    if len(ext) >= 2 and not add_index_value(path_segments, ext):
                        index_overflow = True
                        break
            if index_overflow:
                break
            # Add hostname segments (split on dots)
            for part in e.host.split('.'):
                if len(part) >= 2 and not add_index_value(path_segments, part.lower()):
                    index_overflow = True
                    break
            # Also add the host as-is for substring matching
            host_value = e.host.lower()
            if not index_overflow and (
                not add_index_value(path_segments, host_value)
                or not add_index_value(all_host_strings, host_value)
            ):
                index_overflow = True
            if index_overflow:
                break

    budget = budget or MetadataBudget()
    if index_overflow:
        _add_limit_diagnostic(
            diagnostics, "organizer_index_limit_reached",
            "Organizer extraction stopped because its host/path filter index reached the configured safety limit.",
        )
        return []
    if budget.exhausted:
        return []

    # Step 1: Find all collection names in the file
    # Collection names use both \x12 and \x0e type markers
    blocklist = {
        # File extensions
        'php', 'css', 'html', 'htm', 'asp', 'aspx', 'jsp', 'xml', 'svg',
        'ico', 'png', 'jpg', 'gif', 'pdf', 'txt', 'json', 'map', 'woff',
        'ttf', 'eot', 'otf', 'woff2', 'phtml', 'shtml', 'cgi', 'js', 'ts',
        # HTTP methods & protocols
        'GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'TRACE',
        'HTTP', 'HTTPS',
        # TLS / SSL protocol version strings
        'TLSv1', 'TLSv2', 'TLSv3', 'TLS', 'SSL', 'SSLv2', 'SSLv3',
        'TLSv1.1', 'TLSv1.2', 'TLSv1.3',
        # Common web/infra terms (short strings that appear in binary)
        'api', 'dns', 'url', '_ga', 'net', 'com', 'org',
        'sec', 'web', 'app', 'img', 'cdn', 'src', 'lib',
        'sdk', 'rpc', 'tmp', 'var', 'log', 'db', 'uid',
        'dev', 'qa', 'ref', 'id', 'ok', 'err',
        # Single-word Burp workspace/tab names
        'blank', 'default', 'unnamed', 'untitled',
        # HTTP header / cookie related
        'Cookie', 'cookie', 'Token', 'token',
        # DRM / media platform terms that appear in requests
        'drm', 'fps', 'hls', 'mp4', 'mp3', 'aac', 'dash',
        # Mobile / app platform short terms
        'ios', 'apk', 'ipa', 'sdk',
        # Burp internal
        'Default resource pool',
    }

    def iter_collections():
        for type_byte in [0x12, 0x0e]:
            marker = bytes([0x00, 0x00, type_byte, 0x00, 0x00, 0x00])
            for pos in _iter_find(
                data, marker, chunk_size=chunk_size, cancel_check=cancel_check,
            ):
                _check_cancelled(cancel_check)
                len_offset = pos + len(marker)
                if len_offset + 2 >= len(data):
                    continue
                name_len = data[len_offset]
                if not (2 <= name_len <= 30) or data[len_offset + 1] != 0x00:
                    continue
                text_start = len_offset + 2
                text_end = text_start + name_len * 2
                if text_end > len(data):
                    continue
                raw = data[text_start:text_end]
                try:
                    name = raw.decode('utf-16-le').rstrip('\x00')
                except UnicodeDecodeError:
                    continue
                if (name and 3 <= len(name) <= 40
                        and all(32 <= ord(c) < 127 for c in name)
                        and '/' not in name and '=' not in name and '&' not in name
                        and '.' not in name and not name.startswith('http')
                        and not name.startswith('^') and not name.startswith('User-Agent')
                        and not (len(name) > 8 and name.count('-') >= 3)
                        and name not in blocklist and name.lower() not in blocklist
                        and name.lower() not in path_segments
                        and not any(name.lower() in host for host in all_host_strings)):
                    nearby = data[max(0, pos - 200):pos + 200]
                    container = b'\x02\x00\x00\x0a\x01\x00\x12'
                    if container in nearby:
                        yield pos, name

    # Step 2: Each candidate is processed immediately; no file-sized collection index.
    item_marker = b'\x06\x00\x00\x16\x01\x00\x1e\x02\x00\x26\x03\x00\x2a'
    note_header = b'\x03\x01\x00\x0d\x02\x00\x15\x03\x00\x19'
    text_marker_b = b'\xd0\x00\x00\x00\x64\x00'

    organizer_items = []
    seen_offsets = set()
    candidate_count = 0
    max_collection_candidates = min(
        MAX_ORGANIZER_COLLECTION_CANDIDATES,
        max(1000, budget.max_items * 2),
    )
    stop_extraction = False

    for coll_offset, coll_name in iter_collections():
        _check_cancelled(cancel_check)
        if candidate_count >= max_collection_candidates:
            _add_limit_diagnostic(
                diagnostics, "organizer_candidate_limit_reached",
                "Organizer extraction stopped after reaching its collection candidate safety limit.",
            )
            break
        candidate_count += 1
        # Search in a 3000-byte window around the collection name
        search_start = max(0, coll_offset - 2000)
        search_end = min(len(data), coll_offset + 1000)
        region = data[search_start:search_end]

        # Find all item markers in this region
        im_pos = 0
        while True:
            _check_cancelled(cancel_check)
            im_pos = region.find(item_marker, im_pos)
            if im_pos < 0:
                break

            abs_pos = search_start + im_pos

            # Extract method (try both \x10 and \x0e type markers)
            lookback = region[max(0, im_pos - 50):im_pos]
            method = ''
            for mm in [b'\x00\x10\x00\x00\x00', b'\x00\x0e\x00\x00\x00']:
                mm_idx = lookback.rfind(mm)
                if mm_idx >= 0:
                    ml = mm_idx + len(mm)
                    if ml < len(lookback):
                        mlen = lookback[ml]
                        if 2 <= mlen <= 10:
                            ms = ml + 1
                            if ms < len(lookback) and lookback[ms] == 0x00:
                                ms += 1
                            me = ms + mlen * 2
                            if me <= len(lookback):
                                try:
                                    candidate = lookback[ms:me].decode('utf-16-le').rstrip('\x00')
                                    if candidate in ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD'):
                                        method = candidate
                                        break
                                except (UnicodeDecodeError, ValueError):
                                    pass

            # Extract path (ASCII starting with /)
            lookfwd = region[im_pos:min(len(region), im_pos + 300)]
            path = ''
            for j in range(0, min(len(lookfwd) - 5, 200)):
                if (lookfwd[j] == 0x00 and lookfwd[j+1] == 0x00 and lookfwd[j+2] == 0x00
                        and 1 <= lookfwd[j+3] <= 200 and lookfwd[j+4] == 0x2f):
                    plen = lookfwd[j+3]
                    pstart = j + 4
                    pend = pstart + plen
                    if pend <= len(lookfwd):
                        try:
                            path = lookfwd[pstart:pend].decode('ascii', errors='replace')
                            break
                        except (UnicodeDecodeError, ValueError):
                            pass

            if not method or not path:
                im_pos += 1
                continue

            # Skip Burp internal service calls
            burp_internal = ('burp.', '/v1/', 'portswigger', 'CollectionsService', 'CommandService')
            if any(bp in path for bp in burp_internal):
                im_pos += 1
                continue

            # Skip static assets — real Organizer items are never bundled JS/CSS/images
            static_extensions = (
                '.js', '.css', '.png', '.jpg', '.jpeg', '.gif', '.svg',
                '.ico', '.woff', '.woff2', '.ttf', '.eot', '.otf',
                '.mp4', '.mp3', '.webp', '.pdf', '.zip', '.map',
            )
            path_lower = path.lower().split('?')[0]  # strip query string for ext check
            if any(path_lower.endswith(ext) for ext in static_extensions):
                im_pos += 1
                continue


            # Extract host
            nearby_data = data[max(0, abs_pos - 8000):abs_pos]
            host = ''
            host_idx = nearby_data.rfind(b'Host: ')
            if host_idx >= 0:
                hs = host_idx + 6
                he = hs
                while he < len(nearby_data) and nearby_data[he:he+1] not in (b'\r', b'\n', b'\x00'):
                    he += 1
                host = nearby_data[hs:he].decode('ascii', errors='replace').strip()

            # Find note near this item (within 500 bytes after)
            note = ''
            note_region = region[im_pos:min(len(region), im_pos + 500)]
            nh_idx = note_region.find(note_header)
            if nh_idx >= 0:
                tm_idx = note_region.find(text_marker_b, nh_idx)
                if tm_idx >= 0:
                    ts = tm_idx + len(text_marker_b)
                    chars = []
                    k = ts
                    while k + 1 < len(note_region) and k < ts + 500:
                        ch = note_region[k:k+2]
                        if ch == b'\x00\x00':
                            break
                        chars.append(ch)
                        k += 2
                    if chars:
                        note = b''.join(chars).decode('utf-16-le', errors='replace')

            if abs_pos not in seen_offsets:
                item = OrganizerItem(
                    collection=coll_name,
                    method=method,
                    host=host,
                    path=path,
                    note=note,
                    byte_offset=abs_pos,
                )
                if not budget.reserve(item):
                    _add_limit_diagnostic(
                        diagnostics, "organizer_limit_reached",
                        "Organizer extraction stopped at the configured metadata item or memory budget.",
                    )
                    stop_extraction = True
                    break
                seen_offsets.add(abs_pos)
                organizer_items.append(item)

            im_pos += 1
        if stop_extraction:
            break

    return organizer_items



