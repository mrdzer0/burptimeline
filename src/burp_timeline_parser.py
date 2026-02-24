"""
Burp Suite Project File Parser - Timeline Extraction

Parses binary .burp project files by extracting printable string sequences
and reconstructing HTTP request/response pairs with timestamps.
"""

import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional
from collections import defaultdict
from pathlib import Path


@dataclass
class BurpAnnotation:
    """A Burp Suite annotation (note) attached to a request."""
    note: str
    method: str = ''
    host: str = ''
    path: str = ''
    collection: str = ''
    byte_offset: int = 0


@dataclass
class OrganizerItem:
    """An item from the Burp Organizer tab."""
    collection: str
    method: str = ''
    host: str = ''
    path: str = ''
    status_code: int = 0
    note: str = ''
    byte_offset: int = 0


@dataclass
class HttpEntry:
    """Represents a single HTTP request/response pair."""
    timestamp: Optional[datetime]
    method: str
    path: str
    host: str
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    is_in_scope: bool = True
    byte_offset: int = 0
    tool: str = 'Proxy'



@dataclass
class PentestSession:
    """A continuous pentesting session (gap > threshold = new session)."""
    start: datetime
    end: datetime
    request_count: int = 0

    @property
    def duration_minutes(self) -> float:
        return (self.end - self.start).total_seconds() / 60


@dataclass
class ParseResult:
    """Complete parsed result from a Burp project file."""
    filename: str
    entries: list = field(default_factory=list)
    sessions: list = field(default_factory=list)
    in_scope_hosts: set = field(default_factory=set)
    all_hosts: set = field(default_factory=set)
    annotations: list = field(default_factory=list)
    organizer_items: list = field(default_factory=list)

    @property
    def start_time(self) -> Optional[datetime]:
        timestamped = [e for e in self.entries if e.timestamp]
        return min(e.timestamp for e in timestamped) if timestamped else None

    @property
    def end_time(self) -> Optional[datetime]:
        timestamped = [e for e in self.entries if e.timestamp]
        return max(e.timestamp for e in timestamped) if timestamped else None

    @property
    def total_duration_hours(self) -> float:
        if self.start_time and self.end_time:
            return (self.end_time - self.start_time).total_seconds() / 3600
        return 0

    @property
    def active_hours(self) -> float:
        return sum(s.duration_minutes for s in self.sessions) / 60

    @property
    def in_scope_entries(self) -> list:
        return [e for e in self.entries if e.is_in_scope]

    def filter_by_date(self, start_date=None, end_date=None):
        """Filter entries by date range and recompute sessions/hosts."""
        if start_date or end_date:
            filtered = []
            for e in self.entries:
                if not e.timestamp:
                    continue  # Drop entries without timestamps when filtering
                if start_date and e.timestamp < start_date:
                    continue
                if end_date and e.timestamp > end_date:
                    continue
                filtered.append(e)
            self.entries = filtered

            # Recompute hosts and sessions
            self.in_scope_hosts = set()
            self.all_hosts = set()
            for e in self.entries:
                self.all_hosts.add(e.host)
                if e.is_in_scope:
                    self.in_scope_hosts.add(e.host)

            from burp_timeline_parser import compute_sessions
            in_scope = [e for e in self.entries if e.is_in_scope]
            self.sessions = compute_sessions(in_scope)


# ----- Scope / Host Classification -----


def is_in_scope(host: str, scope_patterns: list = None) -> bool:
    """Determine if a host is in-scope (target) based on allow-list patterns."""
    if not scope_patterns:
        return True  # If no scope defined yet, mark everything (will be filtered later)
    return any(re.search(p, host, re.IGNORECASE) for p in scope_patterns)


def auto_detect_scope(entries: list) -> list:
    """
    Auto-detect in-scope hosts by analyzing the most frequently accessed domains.

    Strategy:
      1. Count requests per host
      2. Find the primary target domain (most requests, excluding common third parties)
      3. Include all subdomains of the primary target domain
    """
    from collections import Counter

    host_counts = Counter(e.host for e in entries if e.host != 'unknown')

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
        is_noise = any(re.search(p, host, re.IGNORECASE) for p in NOISE_PATTERNS)
        if not is_noise and count >= 3:
            target_candidates[host] = count

    if not target_candidates:
        # Fallback: use top 5 hosts
        return [re.escape(h) for h, _ in host_counts.most_common(5)]

    # Country-code second-level TLDs (e.g., .co.id, .go.id, .ac.uk)
    CC_SLDS = {'co', 'go', 'or', 'ac', 'net', 'web', 'sch', 'mil', 'gov', 'org', 'com'}

    # Extract base domains from top candidates
    # e.g., "api-staging.vospay.id" -> "vospay.id"
    # e.g., "vospay.co.id" -> "vospay.co.id" (handles country-code SLD)
    base_domains = Counter()
    for host in target_candidates:
        parts = host.split('.')
        if len(parts) >= 3 and parts[-2] in CC_SLDS and len(parts[-1]) == 2:
            # Country-code SLD: e.g., vospay.co.id -> take last 3 parts
            base = '.'.join(parts[-3:])
        elif len(parts) >= 2:
            base = '.'.join(parts[-2:])
        else:
            base = host
        base_domains[base] += target_candidates[host]

    # Top base domains are our scope
    scope_patterns = []
    for base_domain, count in base_domains.most_common(5):
        if count >= 5:  # At least 5 requests to be considered a real target
            pattern = re.escape(base_domain) + r'$'
            scope_patterns.append(pattern)
            print(f"  [+] Auto-detected scope: *.{base_domain} ({count} requests)")

    return scope_patterns if scope_patterns else [re.escape(h) + '$' for h, _ in host_counts.most_common(3)]


# ----- URL Normalization -----

# Patterns to normalize dynamic path segments
ID_PATTERNS = [
    (r'/\d{5,}', '/{id}'),           # numeric IDs with 5+ digits
    (r'/[0-9a-f]{24,}', '/{hash}'),  # MongoDB-style hex IDs
    (r'/[0-9a-f-]{36}', '/{uuid}'),  # UUIDs
]


def normalize_path(path: str) -> str:
    """Normalize a URL path by replacing dynamic segments and stripping query params."""
    # Strip query string
    path = path.split('?')[0]
    # Strip fragment
    path = path.split('#')[0]
    # Normalize ID-like segments
    for pattern, replacement in ID_PATTERNS:
        path = re.sub(pattern, replacement, path)
    return path


# ----- Binary File Parsing -----

CHUNK_SIZE = 4 * 1024 * 1024  # 4MB chunks for memory efficiency
OVERLAP = 8192  # Overlap between chunks to not miss cross-boundary strings

# Regex patterns for extraction
RE_REQUEST_LINE = re.compile(
    rb'(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(/\S*)\s+HTTP/[\d.]+'
)
RE_HOST_HEADER = re.compile(rb'Host:\s*(\S+)', re.IGNORECASE)
RE_DATE_HEADER = re.compile(
    rb'Date:\s*([A-Z][a-z]+,\s+\d{1,2}\s+[A-Z][a-z]+\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+GMT)',
    re.IGNORECASE
)
RE_STATUS_LINE = re.compile(rb'HTTP/[\d.]+\s+(\d{3})\s+')
RE_CONTENT_TYPE = re.compile(rb'Content-Type:\s*([^\r\n]+)', re.IGNORECASE)


def parse_date(date_bytes: bytes) -> Optional[datetime]:
    """Parse an HTTP Date header value into a datetime."""
    try:
        date_str = date_bytes.decode('ascii', errors='ignore').strip()
        # "Tue, 01 Nov 2022 03:36:15 GMT"
        return datetime.strptime(date_str, '%a, %d %b %Y %H:%M:%S %Z').replace(
            tzinfo=timezone.utc
        )
    except (ValueError, TypeError):
        return None


def extract_http_entries_from_chunk(chunk: bytes, base_offset: int) -> list:
    """Extract HTTP entries from a binary chunk."""
    entries = []

    # Find all request lines in this chunk
    for match in RE_REQUEST_LINE.finditer(chunk):
        method = match.group(1).decode('ascii', errors='ignore')
        path = match.group(2).decode('ascii', errors='ignore')
        pos = match.start()

        # Search for Host header nearby (within 2KB after the request line)
        search_region = chunk[pos:pos + 2048]
        host_match = RE_HOST_HEADER.search(search_region)
        host = host_match.group(1).decode('ascii', errors='ignore') if host_match else 'unknown'

        # Clean up host (remove port for standard ports)
        host = re.sub(r':(80|443)$', '', host)

        # Search for response Date header nearby (within 8KB after request)
        response_region = chunk[pos:pos + 8192]
        date_match = RE_DATE_HEADER.search(response_region)
        timestamp = parse_date(date_match.group(1)) if date_match else None

        # Search for status code
        status_match = RE_STATUS_LINE.search(response_region)
        status_code = int(status_match.group(1)) if status_match else None

        # Search for content type
        ct_match = RE_CONTENT_TYPE.search(response_region)
        content_type = ct_match.group(1).decode('ascii', errors='ignore').strip() if ct_match else None

        entry = HttpEntry(
            timestamp=timestamp,
            method=method,
            path=path,
            host=host,
            status_code=status_code,
            content_type=content_type,
            is_in_scope=is_in_scope(host),
            byte_offset=base_offset + pos,
        )
        entries.append(entry)

    return entries


def parse_burp_file(filepath: str, scope_patterns: list = None, progress_callback=None) -> ParseResult:
    """
    Parse a Burp Suite project file and extract HTTP traffic data.

    Args:
        filepath: Path to the .burp file
        scope_patterns: Optional list of regex patterns for in-scope hosts.
                       If None, uses default third-party exclusion list.
        progress_callback: Optional function to call with (processed_bytes, total_bytes).
    """
    filepath = Path(filepath)
    result = ParseResult(filename=filepath.name)
    seen_offsets = set()

    file_size = filepath.stat().st_size
    print(f"[*] Parsing {filepath.name} ({file_size / (1024*1024):.1f} MB)...")

    with open(filepath, 'rb') as f:
        offset = 0
        chunk_num = 0
        while True:
            f.seek(offset)
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break

            entries = extract_http_entries_from_chunk(chunk, offset)

            # Deduplicate entries from overlapping regions
            for entry in entries:
                if entry.byte_offset not in seen_offsets:
                    if scope_patterns:
                        entry.is_in_scope = is_in_scope(entry.host, scope_patterns)
                    result.entries.append(entry)
                    result.all_hosts.add(entry.host)
                    if entry.is_in_scope:
                        result.in_scope_hosts.add(entry.host)
                    seen_offsets.add(entry.byte_offset)

            chunk_num += 1
            processed_mb = min((offset + CHUNK_SIZE) / (1024*1024), file_size / (1024*1024))
            print(f"  [+] Processed {processed_mb:.0f}/{file_size/(1024*1024):.0f} MB "
                  f"({len(result.entries)} entries found)")
            
            if progress_callback:
                progress_callback(min(offset + CHUNK_SIZE, file_size), file_size, "Reading file chunks...")

            # Move to next chunk with overlap
            offset += CHUNK_SIZE - OVERLAP
            if offset >= file_size:
                break

    # Sort entries by timestamp (entries without timestamp go to the end)
    result.entries.sort(key=lambda e: (e.timestamp or datetime.max.replace(tzinfo=timezone.utc)))

    # Auto-detect or apply scope
    if not scope_patterns:
        if progress_callback:
            progress_callback(file_size, file_size, "Auto-detecting scope...")
        print(f"\n[*] Auto-detecting target scope...")
        scope_patterns = auto_detect_scope(result.entries)

    # Re-label entries based on final scope
    result.in_scope_hosts = set()
    for entry in result.entries:
        entry.is_in_scope = is_in_scope(entry.host, scope_patterns)
        if entry.is_in_scope:
            result.in_scope_hosts.add(entry.host)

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
        result.annotations = extract_annotations(str(filepath))
        if result.annotations:
            print(f"    Annotations found: {len(result.annotations)}")
    except Exception as e:
        print(f"    [!] Could not extract annotations: {e}")
        result.annotations = []

    # Extract organizer items
    if progress_callback:
        progress_callback(file_size, file_size, "Extracting Organizer items...")
    try:
        result.organizer_items = extract_organizer_items(str(filepath), result.annotations, result.entries)
        if result.organizer_items:
            # Cross-reference with parsed entries for status codes
            entry_map = {}
            for entry in result.entries:
                key = (entry.method, entry.host, entry.path.split('?')[0])
                if key not in entry_map and entry.status_code:
                    entry_map[key] = entry.status_code
            for oi in result.organizer_items:
                key = (oi.method, oi.host, oi.path.split('?')[0])
                if key in entry_map:
                    oi.status_code = entry_map[key]
            print(f"    Organizer items: {len(result.organizer_items)}")
    except Exception as e:
        print(f"    [!] Could not extract organizer items: {e}")
        result.organizer_items = []

    # Classify traffic by tool based on temporal heuristic
    if progress_callback:
        progress_callback(file_size, file_size, "Classifying traffic (this may take a while)...")
    print("    Classifying traffic by tool (Proxy/Repeater/Intruder)...")
    classify_traffic(result.in_scope_entries)

    return result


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
    - Intruder: High frequency of requests to the same endpoint in a tight window.
    - Repeater: Isolated API requests, or repetitive slow-paced tested on same endpoint.
    - Proxy: Standard browsing (fast loads of different resources/assets).
    """
    timestamped = sorted([e for e in entries if e.timestamp], key=lambda e: e.timestamp)
    if not timestamped:
        return
        
    for i, e in enumerate(timestamped):
        # 10-second sliding window
        window_start = e.timestamp.timestamp() - 5
        window_end = e.timestamp.timestamp() + 5
        
        # Consider only in-scope entries in the window
        reqs_in_window = [
            x for x in timestamped 
            if window_start <= x.timestamp.timestamp() <= window_end
        ]
        
        base_path = e.path.split('?')[0]
        same_endpoint_count = sum(1 for x in reqs_in_window if x.path.split('?')[0] == base_path)
        
        if same_endpoint_count > 10:
            e.tool = 'Intruder'
        elif same_endpoint_count >= 2 and len(reqs_in_window) == same_endpoint_count:
            # Isolated bursts of identical requests
            e.tool = 'Repeater'
        elif len(reqs_in_window) == 1:
            # Completely isolated request
            e.tool = 'Repeater'
        else:
            e.tool = 'Proxy'


# ----- Endpoint Aggregation -----

@dataclass
class EndpointSummary:
    """Aggregated summary of a unique endpoint."""
    host: str
    normalized_path: str
    methods: set = field(default_factory=set)
    count: int = 0
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    status_codes: set = field(default_factory=set)
    sample_paths: list = field(default_factory=list)


def aggregate_endpoints(entries: list) -> dict:
    """
    Aggregate HTTP entries into unique endpoints.
    Returns dict of {host: [EndpointSummary, ...]}.
    """
    endpoint_map = {}  # (host, normalized_path) -> EndpointSummary

    for entry in entries:
        norm_path = normalize_path(entry.path)
        key = (entry.host, norm_path)

        if key not in endpoint_map:
            endpoint_map[key] = EndpointSummary(
                host=entry.host,
                normalized_path=norm_path,
            )

        ep = endpoint_map[key]
        ep.methods.add(entry.method)
        ep.count += 1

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


def extract_annotations(filepath: str) -> list:
    """
    Extract Burp Suite annotations (notes) and Organizer collection data
    from a binary .burp file.

    Burp stores notes as UTF-16-LE text preceded by a binary marker:
      \\x03\\x01\\x00\\x0d\\x02\\x00\\x15\\x03\\x00\\x19 ... \\xd0\\x00\\x00\\x00\\x64\\x00 <utf16le-text>

    Collection names are stored nearby as:
      \\x0e\\x00\\x00\\x00<len>\\x00<utf16le-name>

    Returns a list of BurpAnnotation objects.
    """
    with open(filepath, 'rb') as f:
        data = f.read()

    text_marker = b'\xd0\x00\x00\x00\x64\x00'
    note_header = b'\x03\x01\x00\x0d\x02\x00\x15\x03\x00\x19'

    annotations = []
    pos = 0

    while True:
        pos = data.find(text_marker, pos)
        if pos < 0:
            break

        # Verify this is a real annotation (note_header within 40 bytes before)
        lookback = data[max(0, pos - 40):pos]
        if note_header not in lookback:
            pos += 1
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
            pos += 1
            continue

        note_text = b''.join(chars).decode('utf-16-le', errors='replace')

        if len(note_text) < 2:
            pos += 1
            continue

        # Find associated HTTP request URL (ASCII search within 8KB before the note)
        method, host, path = _find_request_near(data, pos, search_distance=8000)

        # Skip orphan annotations without a valid request (e.g., from BChecks/internal state)
        if method == 'UNKNOWN' or host == 'unknown':
            pos += 1
            continue

        # Find associated collection name (search near the note in the binary)
        collection = _find_collection_for_note(data, pos)

        annotations.append(BurpAnnotation(
            note=note_text,
            method=method,
            host=host,
            path=path,
            collection=collection,
            byte_offset=pos,
        ))

        pos += 1

    # Deduplicate by note text + path
    seen = set()
    unique = []
    for a in annotations:
        key = (a.note, a.path)
        if key not in seen:
            seen.add(key)
            unique.append(a)

    return unique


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

    return method_found or 'UNKNOWN', host_found or 'unknown', path_found or '/'


def extract_organizer_items(filepath: str, annotations: list = None, entries: list = None) -> list:
    """
    Extract Organizer tab items from a binary .burp file.

    Uses a collection-first approach: finds collection names, then
    looks for associated items (method + path) in their vicinity.
    """
    with open(filepath, 'rb') as f:
        data = f.read()

    # Build a set of path segments from parsed HTTP entries to filter false positives
    path_segments = set()
    if entries:
        for e in entries:
            # Add path segments
            for seg in e.path.split('/'):
                seg_clean = seg.split('?')[0].split('.')[0].lower()
                if len(seg_clean) >= 2:
                    path_segments.add(seg_clean)
                # Also add file extensions (without dot)
                if '.' in seg.split('?')[0]:
                    ext = seg.split('?')[0].rsplit('.', 1)[-1].lower()
                    if len(ext) >= 2:
                        path_segments.add(ext)
            # Add hostname segments (split on dots)
            for part in e.host.split('.'):
                if len(part) >= 2:
                    path_segments.add(part.lower())
            # Also add the host as-is for substring matching
            path_segments.add(e.host.lower())

    # Collect all unique host strings for substring checking
    all_host_strings = set()
    if entries:
        for e in entries:
            all_host_strings.add(e.host.lower())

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

    collections = []  # (offset, name)

    for type_byte in [0x12, 0x0e]:
        marker = bytes([0x00, 0x00, type_byte, 0x00, 0x00, 0x00])
        pos = 0
        while True:
            pos = data.find(marker, pos)
            if pos < 0:
                break
            len_offset = pos + len(marker)
            if len_offset + 2 >= len(data):
                break
            name_len = data[len_offset]
            if not (2 <= name_len <= 30) or data[len_offset + 1] != 0x00:
                pos += 1
                continue
            text_start = len_offset + 2
            text_end = text_start + name_len * 2
            if text_end > len(data):
                pos += 1
                continue
            raw = data[text_start:text_end]
            try:
                name = raw.decode('utf-16-le').rstrip('\x00')
            except UnicodeDecodeError:
                pos += 1
                continue
            if (name and 3 <= len(name) <= 40       # min 3 chars to filter micro-strings
                    and all(32 <= ord(c) < 127 for c in name)
                    and '/' not in name              # reject path fragments (0/app)
                    and '=' not in name              # reject query params (ek=)
                    and '&' not in name              # reject query strings
                    and '.' not in name              # reject domain/file names
                    and not name.startswith('http')
                    and not name.startswith('^')
                    and not name.startswith('User-Agent')
                    and not (len(name) > 8 and name.count('-') >= 3)
                    and name not in blocklist
                    and name.lower() not in blocklist
                    and name.lower() not in path_segments
                    and not any(name.lower() in h for h in all_host_strings)):
                # Additional check: must be in a region that also has
                # an organizer container marker nearby
                nearby = data[max(0, pos - 200):pos + 200]
                container = b'\x02\x00\x00\x0a\x01\x00\x12'
                if container in nearby:
                    collections.append((pos, name))
            pos += 1


    if not collections:
        return []

    # Step 2: For each collection, find items (method + path) in nearby regions
    item_marker = b'\x06\x00\x00\x16\x01\x00\x1e\x02\x00\x26\x03\x00\x2a'
    note_header = b'\x03\x01\x00\x0d\x02\x00\x15\x03\x00\x19'
    text_marker_b = b'\xd0\x00\x00\x00\x64\x00'

    organizer_items = []

    for coll_offset, coll_name in collections:
        # Search in a 3000-byte window around the collection name
        search_start = max(0, coll_offset - 2000)
        search_end = min(len(data), coll_offset + 1000)
        region = data[search_start:search_end]

        # Find all item markers in this region
        im_pos = 0
        while True:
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

            organizer_items.append(OrganizerItem(
                collection=coll_name,
                method=method,
                host=host,
                path=path,
                note=note,
                byte_offset=abs_pos,
            ))

            im_pos += 1

    # Deduplicate by collection + method + path
    seen = set()
    unique = []
    for oi in organizer_items:
        key = (oi.collection, oi.method, oi.path)
        if key not in seen:
            seen.add(key)
            unique.append(oi)

    return unique



