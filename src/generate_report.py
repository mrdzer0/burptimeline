"""
HTML Report Generator for Burp Timeline Parser

Generates a self-contained, management-friendly HTML report with
light modern minimalist design and Chart.js visualizations.
"""

import json
import re
from datetime import datetime, timezone, timedelta
from collections import defaultdict, Counter
from burp_timeline_parser import ParseResult, aggregate_endpoints, normalize_path


def generate_html_report(result: ParseResult, output_path: str = "report.html", report_type: str = "detailed", disable_sitemap: bool = False):
    """Generate a complete HTML report from parsed Burp data."""

    # Prepare data
    timeline_data = prepare_timeline_data(result)
    daily_data = prepare_daily_data(result)
    host_data = prepare_host_distribution(result)
    endpoints = aggregate_endpoints(result.in_scope_entries)
    method_data = prepare_method_distribution(result)
    status_data = prepare_status_distribution(result)
    tool_data = prepare_tool_distribution(result)
    hourly_heatmap = prepare_hourly_heatmap(result)
    notable = prepare_notable_endpoints(result, endpoints)
    new_endpoints = prepare_new_endpoints(result, endpoints)
    old_endpoints = prepare_old_endpoints(result, endpoints)

    # Format dates
    start_str = result.start_time.strftime('%d %b %Y') if result.start_time else 'N/A'
    end_str = result.end_time.strftime('%d %b %Y') if result.end_time else 'N/A'

    total_endpoints = sum(len(eps) for eps in endpoints.values())

    # Active days
    active_dates = set()
    for e in result.in_scope_entries:
        if e.timestamp:
            active_dates.add(e.timestamp.strftime('%Y-%m-%d'))
    active_days = len(active_dates)

    avg_req_hr = len(result.in_scope_entries) / max(result.active_hours, 0.1)

    # Status code breakdown for exec summary
    status_counts = Counter()
    for e in result.in_scope_entries:
        if e.status_code:
            status_counts[f"{e.status_code // 100}xx"] += 1

    # Conditional sections based on report_type
    is_executive = (report_type == 'executive')
    
    organizer_html = "" if is_executive else f"<!-- ORGANIZER COLLECTIONS -->\n{_organizer_section(result.organizer_items, result.annotations)}"
    annotations_html = "" if is_executive else f"<!-- BURP ANNOTATIONS -->\n{_annotations_section(result.annotations, result.organizer_items)}"
    new_endpoints_html = "" if is_executive else f"<!-- NEW ENDPOINTS (LAST {getattr(result, 'custom_new_days', 7)} DAYS) -->\n{_new_endpoints_section(new_endpoints, result)}"
    old_endpoints_html = "" if is_executive else f"<!-- OLD ENDPOINTS (NOT SEEN IN {getattr(result, 'custom_old_days', 30)} DAYS) -->\n{_old_endpoints_section(old_endpoints, result)}"
    endpoint_inventory_html = "" if is_executive else f"""    <!-- ENDPOINT INVENTORY -->
    <section class="card">
        <h2>Endpoint Inventory</h2>
        <p class="card-desc">
            Unique API endpoints grouped by host. Dynamic URL segments (IDs, UUIDs) are normalized.
            Query parameters are stripped for grouping.
        </p>
{_endpoint_section(endpoints)}
    </section>"""
    sitemap_html = "" if is_executive or disable_sitemap else _sitemap_section(endpoints)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pentest Activity Report — {result.filename}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
    <style>
{CSS_STYLES}
    </style>
</head>
<body>

<div class="page">

    <!-- HEADER -->
    <header class="report-header">
        <div class="header-top">
            <span class="header-badge">PENTEST ACTIVITY REPORT</span>
            <span class="header-date">Generated {datetime.now().strftime('%d %b %Y, %H:%M')}</span>
        </div>
        <h1>Penetration Test Activity Report</h1>
        <p class="header-file">{result.filename}</p>
    </header>

    <!-- ABOUT THIS REPORT -->
    <section class="card">
        <h2>About This Report</h2>
        <div class="about-content">
            <p>
                This report provides visibility into penetration testing activities by analyzing
                the Burp Suite project file <code>{result.filename}</code>.
                Burp Suite records every HTTP request and response during testing — this tool
                extracts that data to show <em>when</em>, <em>how long</em>, and <em>what was tested</em>.
            </p>
            <div class="about-method">
                <div class="method-item">
                    <div class="method-icon">1</div>
                    <div>
                        <strong>Data Extraction</strong>
                        <p>HTTP traffic is extracted from the binary project file using pattern matching on request/response data.</p>
                    </div>
                </div>
                <div class="method-item">
                    <div class="method-icon">2</div>
                    <div>
                        <strong>Scope Filtering</strong>
                        <p>Target hosts are auto-detected. Third-party services (analytics, CDNs, ads) are filtered out.</p>
                    </div>
                </div>
                <div class="method-item">
                    <div class="method-icon">3</div>
                    <div>
                        <strong>Timeline Reconstruction</strong>
                        <p>HTTP timestamps reconstruct when testing occurred. Gaps &gt;30 min define separate sessions.</p>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <!-- KEY METRICS -->
    <section class="card">
        <h2>Key Metrics</h2>
        <div class="kpi-grid">
            <div class="kpi-card kpi-highlight">
                <div class="kpi-label">Active Testing Time</div>
                <div class="kpi-value">{result.active_hours:.1f}<span class="kpi-unit">hours</span></div>
                <div class="kpi-sub">{len(result.sessions)} sessions across {active_days} days</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Period</div>
                <div class="kpi-value kpi-value-sm">{start_str}</div>
                <div class="kpi-sub">to {end_str}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">In-Scope Requests</div>
                <div class="kpi-value">{len(result.in_scope_entries):,}</div>
                <div class="kpi-sub">of {len(result.entries):,} total</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Target Hosts</div>
                <div class="kpi-value">{len(result.in_scope_hosts)}</div>
                <div class="kpi-sub">{len(result.all_hosts)} total hosts observed</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Unique Endpoints</div>
                <div class="kpi-value">{total_endpoints}</div>
                <div class="kpi-sub">after URL normalization</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Avg Requests / Hour</div>
                <div class="kpi-value">{avg_req_hr:.0f}</div>
                <div class="kpi-sub">testing intensity</div>
            </div>
        </div>
    </section>

    <!-- EXECUTIVE SUMMARY -->
    <section class="card">
        <h2>Executive Summary</h2>
        <div class="exec-grid">
            <div class="exec-item">
                <div class="exec-icon">📅</div>
                <div>
                    <div class="exec-label">Testing Period</div>
                    <div class="exec-detail">{start_str} — {end_str}</div>
                    <div class="exec-sub">{active_days} active days, {len(result.sessions)} sessions, {result.active_hours:.1f} hours total</div>
                </div>
            </div>
            <div class="exec-item">
                <div class="exec-icon">🎯</div>
                <div>
                    <div class="exec-label">Scope</div>
                    <div class="exec-detail">{len(result.in_scope_hosts)} target hosts, {total_endpoints} unique endpoints</div>
                    <div class="exec-sub">{', '.join(sorted(result.in_scope_hosts)[:4])}{'...' if len(result.in_scope_hosts) > 4 else ''}</div>
                </div>
            </div>
            <div class="exec-item">
                <div class="exec-icon">📊</div>
                <div>
                    <div class="exec-label">Testing Volume</div>
                    <div class="exec-detail">{len(result.in_scope_entries):,} in-scope requests ({avg_req_hr:.0f}/hour avg)</div>
                    <div class="exec-sub">Methods: {', '.join(f'{m} ({c:,})' for m, c in Counter(e.method for e in result.in_scope_entries).most_common(4))}</div>
                </div>
            </div>
            <div class="exec-item">
                <div class="exec-icon">📡</div>
                <div>
                    <div class="exec-label">Response Analysis</div>
                    <div class="exec-detail">{status_counts.get('2xx', 0):,} success, {status_counts.get('3xx', 0):,} redirect, {status_counts.get('4xx', 0):,} client error, {status_counts.get('5xx', 0):,} server error</div>
                </div>
            </div>
        </div>
    </section>

    <!-- TARGET HOSTS -->
    <section class="card">
        <h2>Target Hosts</h2>
        <p class="card-desc">Auto-detected in-scope domains based on request frequency analysis.</p>
        <div class="hosts-list">
{''.join(_host_tag(h, result) for h in sorted(result.in_scope_hosts))}
        </div>
    </section>

    <!-- ACTIVITY TIMELINE -->
    <section class="card">
        <h2>Activity Timeline</h2>
        <p class="card-desc">
            Requests grouped by active time periods. Only periods with actual testing activity are shown —
            idle gaps are excluded for clarity.
        </p>
        <div class="chart-wrap" style="height:300px">
            <canvas id="timelineChart"></canvas>
        </div>
    </section>

    <!-- DAILY + HOURLY CHARTS -->
    <section class="card">
        <h2>Activity Patterns</h2>
        <div class="chart-grid">
            <div>
                <h3 class="chart-title">Daily Volume</h3>
                <p class="chart-sub">Requests per active testing day</p>
                <div class="chart-wrap" style="height:260px">
                    <canvas id="dailyChart"></canvas>
                </div>
            </div>
            <div>
                <h3 class="chart-title">Hour-of-Day Pattern (UTC)</h3>
                <p class="chart-sub">When the pentester was working</p>
                <div class="chart-wrap" style="height:260px">
                    <canvas id="heatmapChart"></canvas>
                </div>
            </div>
        </div>
    </section>

    <!-- TRAFFIC BREAKDOWN -->
    <section class="card">
        <h2>Traffic Breakdown</h2>
        <p class="card-desc">Distribution of in-scope HTTP traffic by host, method, response status, and tool.</p>
        <div class="breakdown-grid" style="grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));">
            <div class="breakdown-col">
                <div class="breakdown-header">
                    <span class="breakdown-label">By Target Host</span>
                    <span class="breakdown-stat" id="hostStat"></span>
                </div>
                <div class="chart-wrap chart-doughnut">
                    <canvas id="hostChart"></canvas>
                </div>
                <div class="breakdown-pills" id="hostLegend"></div>
            </div>
            <div class="breakdown-col">
                <div class="breakdown-header">
                    <span class="breakdown-label">By HTTP Method</span>
                    <span class="breakdown-stat" id="methodStat"></span>
                </div>
                <div class="chart-wrap chart-doughnut">
                    <canvas id="methodChart"></canvas>
                </div>
                <div class="breakdown-pills" id="methodLegend"></div>
            </div>
            <div class="breakdown-col">
                <div class="breakdown-header">
                    <span class="breakdown-label">By Test Tool</span>
                    <span class="breakdown-stat" id="toolStat"></span>
                </div>
                <div class="chart-wrap chart-doughnut">
                    <canvas id="toolChart"></canvas>
                </div>
                <div class="breakdown-pills" id="toolLegend"></div>
            </div>
            <div class="breakdown-col">
                <div class="breakdown-header">
                    <span class="breakdown-label">By Response Status</span>
                </div>
                <div class="chart-wrap chart-doughnut">
                    <canvas id="statusChart"></canvas>
                </div>
                <div class="breakdown-pills" id="statusLegend"></div>
            </div>
        </div>
    </section>

{organizer_html}

{annotations_html}

    <!-- SESSIONS -->
    <section class="card">
        <h2>Testing Sessions</h2>
        <p class="card-desc">
            A session is a period of continuous testing. A new session starts after 30+ minutes of inactivity.
        </p>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Date</th>
                        <th>Start (UTC)</th>
                        <th>End (UTC)</th>
                        <th>Duration</th>
                        <th>Requests</th>
                    </tr>
                </thead>
                <tbody>
{_session_rows(result.sessions)}
                </tbody>
            </table>
        </div>
        <div class="session-total">
            Total active testing time: <strong>{result.active_hours:.1f} hours</strong> across <strong>{len(result.sessions)} sessions</strong>
        </div>
    </section>

{new_endpoints_html}

{old_endpoints_html}

{sitemap_html}

{endpoint_inventory_html}

    <!-- FOOTER -->
    <footer class="report-footer">
        <p>Burp Timeline Parser &middot; Pentest Activity Visibility Report</p>
        <p class="footer-tip">Save as PDF: press <kbd>Ctrl</kbd>+<kbd>P</kbd> then select "Save as PDF"</p>
    </footer>

</div>

<script>
{_chart_scripts(timeline_data, daily_data, host_data, method_data, hourly_heatmap, status_data, tool_data)}
</script>
</body>
</html>"""

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"[*] Report saved to: {output_path}")
    return output_path


# ────────────────────────────────────────────────────────────
# DATA PREPARATION
# ────────────────────────────────────────────────────────────

def prepare_timeline_data(result: ParseResult) -> dict:
    hourly = defaultdict(int)
    for entry in result.in_scope_entries:
        if entry.timestamp:
            hourly[entry.timestamp.strftime('%Y-%m-%d %H:00')] += 1
    if not hourly:
        return {'labels': [], 'counts': []}
    sorted_hours = sorted(hourly.keys())
    labels = [datetime.strptime(h, '%Y-%m-%d %H:%M').strftime('%b %d, %H:%M') for h in sorted_hours]
    counts = [hourly[h] for h in sorted_hours]
    return {'labels': labels, 'counts': counts}


def prepare_daily_data(result: ParseResult) -> dict:
    daily = defaultdict(int)
    for entry in result.in_scope_entries:
        if entry.timestamp:
            daily[entry.timestamp.strftime('%Y-%m-%d')] += 1
    if not daily:
        return {'labels': [], 'counts': []}
    sorted_days = sorted(daily.keys())
    labels = [datetime.strptime(d, '%Y-%m-%d').strftime('%b %d') for d in sorted_days]
    counts = [daily[d] for d in sorted_days]
    return {'labels': labels, 'counts': counts}


def prepare_host_distribution(result: ParseResult) -> dict:
    host_counts = Counter(e.host for e in result.in_scope_entries)
    top = host_counts.most_common(10)
    others = sum(c for _, c in host_counts.most_common()[10:])
    labels = [h for h, _ in top]
    counts = [c for _, c in top]
    if others > 0:
        labels.append('Others')
        counts.append(others)
    return {'labels': labels, 'counts': counts}


def prepare_method_distribution(result: ParseResult) -> dict:
    method_counts = Counter(e.method for e in result.in_scope_entries)
    top = method_counts.most_common()
    return {'labels': [m for m, _ in top], 'counts': [c for _, c in top]}


def prepare_tool_distribution(result: ParseResult) -> dict:
    tool_counts = Counter(e.tool for e in result.in_scope_entries if hasattr(e, 'tool'))
    top = tool_counts.most_common()
    return {'labels': [m for m, _ in top], 'counts': [c for _, c in top]}


def prepare_status_distribution(result: ParseResult) -> dict:
    status_counts = Counter()
    for entry in result.in_scope_entries:
        if entry.status_code:
            status_counts[f"{entry.status_code // 100}xx"] += 1
    ordered = sorted(status_counts.items())
    return {'labels': [s for s, _ in ordered], 'counts': [c for _, c in ordered]}


def prepare_hourly_heatmap(result: ParseResult) -> dict:
    hour_counts = defaultdict(int)
    for entry in result.in_scope_entries:
        if entry.timestamp:
            hour_counts[entry.timestamp.hour] += 1
    labels = [f"{h:02d}:00" for h in range(24)]
    counts = [hour_counts.get(h, 0) for h in range(24)]
    return {'labels': labels, 'counts': counts}


# Notable endpoint patterns
NOTABLE_PATTERNS = {
    'Authentication': [r'/auth', r'/login', r'/logout', r'/token', r'/oauth', r'/password',
                       r'/register', r'/signup', r'/verify', r'/session', r'/2fa', r'/otp', r'/forgot'],
    'Payment & Transaction': [r'/pay', r'/transaction', r'/transfer', r'/billing', r'/invoice',
                              r'/checkout', r'/order', r'/topup', r'/wallet', r'/balance',
                              r'/refund', r'/disbursement'],
    'Admin & Config': [r'/admin', r'/manage', r'/dashboard', r'/cms', r'/config', r'/control',
                       r'/setting'],
    'User Data': [r'/user', r'/profile', r'/account', r'/member', r'/customer'],
}


def prepare_notable_endpoints(result: ParseResult, endpoints_by_host: dict) -> list:
    """Find endpoints that are security-relevant or have error responses."""
    notable = []
    seen = set()

    for host, eps in endpoints_by_host.items():
        for ep in eps:
            # Check if matches a notable pattern
            tags = []
            for category, patterns in NOTABLE_PATTERNS.items():
                if any(re.search(p, ep.normalized_path, re.IGNORECASE) for p in patterns):
                    tags.append(category)

            # Check for error status codes
            error_codes = [s for s in ep.status_codes if s >= 400]
            if error_codes:
                tags.append('Error Response')

            if tags:
                key = f"{host}{ep.normalized_path}"
                if key not in seen:
                    seen.add(key)
                    notable.append({
                        'host': host,
                        'path': ep.normalized_path,
                        'methods': sorted(ep.methods),
                        'count': ep.count,
                        'status_codes': sorted(ep.status_codes),
                        'tags': tags,
                        'first_seen': ep.first_seen,
                        'last_seen': ep.last_seen,
                    })

    # Sort by tag priority (auth/payment first), then by count
    priority = {'Authentication': 0, 'Payment & Transaction': 1, 'Admin & Config': 2,
                'User Data': 3, 'Error Response': 4}
    notable.sort(key=lambda x: (min(priority.get(t, 99) for t in x['tags']), -x['count']))

    return notable


def prepare_new_endpoints(result: ParseResult, endpoints_by_host: dict) -> list:
    """Return endpoints first seen in the last 7 days of testing activity.

    Uses the report's end_time as the reference point so the window is
    relative to the testing period, not today's date.
    """
    if not result.end_time:
        return []

    cutoff = result.end_time - timedelta(days=7)

    new_eps = []
    for host, eps in endpoints_by_host.items():
        for ep in eps:
            if ep.first_seen and ep.first_seen >= cutoff:
                new_eps.append(ep)

    # Sort by first_seen ascending (oldest new discovery first)
    new_eps.sort(key=lambda e: e.first_seen)
    return new_eps


# ────────────────────────────────────────────────────────────
# HTML HELPERS
# ────────────────────────────────────────────────────────────

def _host_tag(host, result):
    count = sum(1 for e in result.in_scope_entries if e.host == host)
    return f'<div class="host-chip"><span class="host-name">{host}</span><span class="host-count">{count:,}</span></div>\n'


def _notable_section(notable):
    if not notable:
        return '<p class="card-desc">No notable endpoints found.</p>'

    tag_cls = {
        'Authentication': 'tag-red',
        'Payment & Transaction': 'tag-orange',
        'Admin & Config': 'tag-purple',
        'User Data': 'tag-blue',
        'Error Response': 'tag-yellow',
    }

    rows = []
    for n in notable:
        methods_html = ' '.join(f'<span class="badge badge-{m.lower()}">{m}</span>' for m in n['methods'])
        tags_html = ' '.join(f'<span class="ntag {tag_cls.get(t, "tag-gray")}">{t}</span>' for t in n['tags'])
        status_str = ', '.join(str(s) for s in n['status_codes']) if n['status_codes'] else '—'
        first = n['first_seen'].strftime('%m/%d %H:%M') if n['first_seen'] else '—'

        rows.append(f"""                    <tr>
                        <td>{tags_html}</td>
                        <td class="mono">{n['host']}</td>
                        <td class="mono path-cell">{n['path']}</td>
                        <td>{methods_html}</td>
                        <td class="count-val">{n['count']}</td>
                        <td class="mono">{status_str}</td>
                    </tr>""")

    return f"""
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th style="width:180px">Category</th>
                        <th>Host</th>
                        <th>Path</th>
                        <th style="width:100px">Method</th>
                        <th style="width:60px">Count</th>
                        <th style="width:80px">Status</th>
                    </tr>
                </thead>
                <tbody>
{''.join(rows)}
                </tbody>
            </table>
        </div>
        <div class="notable-footer">{len(notable)} notable endpoints identified</div>"""


def _organizer_section(organizer_items, annotations=None):
    """Generate HTML for Organizer collections section."""
    if not organizer_items:
        return ''

    # Build annotation lookup keyed by (collection, method, path) for note cross-reference
    annot_notes = {}
    if annotations:
        for a in annotations:
            if a.collection:
                key = (a.collection.lower(), a.method.lower(), a.path)
                if a.note and key not in annot_notes:
                    annot_notes[key] = a.note

    # Group items by collection
    from collections import defaultdict
    by_collection = defaultdict(list)
    for item in organizer_items:
        by_collection[item.collection].append(item)

    collection_blocks = []
    for coll_name, items in sorted(by_collection.items()):
        rows = []
        for i, item in enumerate(items, 1):
            method_cls = item.method.lower() if item.method else 'unknown'
            path_escaped = item.path.replace('<', '&lt;').replace('>', '&gt;')
            host_escaped = item.host.replace('<', '&lt;').replace('>', '&gt;') if item.host else '—'

            # Try item's own note first, then fall back to cross-referenced annotation
            note_text = item.note
            if not note_text:
                key = (coll_name.lower(), (item.method or '').lower(), item.path)
                note_text = annot_notes.get(key, '')

            note_html = f'<span class="annot-note annot-note-sm">{note_text}</span>' if note_text else '—'
            status_html = f'<span class="status-{item.status_code // 100}xx">{item.status_code}</span>' if item.status_code else '—'

            rows.append(f"""                    <tr>
                        <td>{i}</td>
                        <td><span class="badge badge-{method_cls}">{item.method}</span></td>
                        <td class="mono">{host_escaped}</td>
                        <td class="mono path-cell">{path_escaped}</td>
                        <td class="center">{status_html}</td>
                        <td>{note_html}</td>
                    </tr>""")

        collection_blocks.append(f"""
        <div class="org-collection">
            <div class="org-collection-header">
                <span class="annot-coll">📁 {coll_name}</span>
                <span class="org-count">{len(items)} item{'s' if len(items) != 1 else ''}</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th style="width:40px">#</th>
                            <th style="width:90px">Method</th>
                            <th>Host</th>
                            <th>Path</th>
                            <th style="width:70px">Status</th>
                            <th>Note</th>
                        </tr>
                    </thead>
                    <tbody>
{''.join(rows)}
                    </tbody>
                </table>
            </div>
        </div>""")

    return f"""    <section class="card annot-card">
        <h2>📂 Organizer Collections</h2>
        <p class="card-desc">
            Items saved to the Burp Suite Organizer during testing.
            These are requests the pentester explicitly flagged for review.
        </p>
{''.join(collection_blocks)}
        <div class="notable-footer">{len(organizer_items)} item{'s' if len(organizer_items) != 1 else ''} across {len(by_collection)} collection{'s' if len(by_collection) != 1 else ''}</div>
    </section>"""


def _annotations_section(annotations, organizer_items=None):
    """Generate HTML for Burp annotations/notes section.

    Excludes annotations that are already represented in Organizer Collections
    (matched by collection + method + path) to avoid duplicate data.
    """
    if not annotations:
        return ''

    # Build a set of (collection, method, path) keys from organizer items to deduplicate
    organizer_keys = set()
    if organizer_items:
        for oi in organizer_items:
            organizer_keys.add((oi.collection.lower(), (oi.method or '').lower(), oi.path))

    # Filter out annotations already shown in Organizer Collections
    filtered = []
    for a in annotations:
        if a.collection:
            key = (a.collection.lower(), (a.method or '').lower(), a.path)
            if key in organizer_keys:
                continue  # already shown in Organizer section
        filtered.append(a)

    if not filtered:
        return ''

    rows = []
    for i, a in enumerate(filtered, 1):
        method_cls = a.method.lower() if a.method else 'unknown'
        note_escaped = a.note.replace('<', '&lt;').replace('>', '&gt;')
        path_escaped = a.path.replace('<', '&lt;').replace('>', '&gt;') if a.path else '/'
        host_escaped = a.host.replace('<', '&lt;').replace('>', '&gt;') if a.host else '—'

        rows.append(f"""                    <tr>
                        <td>{i}</td>
                        <td class="annot-note">{note_escaped}</td>
                        <td><span class="badge badge-{method_cls}">{a.method or '—'}</span></td>
                        <td class="mono">{host_escaped}</td>
                        <td class="mono path-cell">{path_escaped}</td>
                    </tr>""")

    return f"""    <section class="card annot-card">
        <h2>📝 Burp Annotations</h2>
        <p class="card-desc">
            Notes and annotations added by the pentester during testing.
            These are manually recorded observations from the Burp Suite proxy.
        </p>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th style="width:40px">#</th>
                        <th>Note</th>
                        <th style="width:90px">Method</th>
                        <th>Host</th>
                        <th>Path</th>
                    </tr>
                </thead>
                <tbody>
{''.join(rows)}
                </tbody>
            </table>
        </div>
        <div class="notable-footer">{len(filtered)} annotation{'s' if len(filtered) != 1 else ''} extracted from Burp project file</div>
    </section>"""


def _new_endpoints_section(new_endpoints: list, result) -> str:
    """Generate HTML for the 'Newly Discovered Endpoints' section.

    Shows endpoints first seen in the last 7 days of the testing period.
    Groups by host, shows first_seen time, methods, status codes, and count.
    """
    if not new_endpoints:
        return ""

    days = getattr(result, 'custom_new_days', 7)
    cutoff = result.end_time - timedelta(days=days)
    cutoff_str = cutoff.strftime('%d %b %Y')
    end_str = result.end_time.strftime('%d %b %Y')

    # Group by host
    by_host = defaultdict(list)
    for ep in new_endpoints:
        by_host[ep.host].append(ep)

    host_blocks = []
    for host in sorted(by_host.keys()):
        eps = by_host[host]
        # Sort newest-first within host
        eps_sorted = sorted(eps, key=lambda e: e.first_seen, reverse=True)

        rows = []
        for i, ep in enumerate(eps_sorted, 1):
            # Methods
            method_badges = ''.join(
                f'<span class="badge badge-{m.lower()}">{m}</span> '
                for m in sorted(ep.methods)
            )

            # Status codes: group into ranges
            codes = sorted(ep.status_codes)
            if codes:
                code_strs = []
                for c in codes:
                    cls = f'status-{c // 100}xx'
                    code_strs.append(f'<span class="{cls}">{c}</span>')
                status_html = ' '.join(code_strs)
            else:
                status_html = '—'

            # Sample path (first one)
            path_display = (ep.sample_paths[0] if ep.sample_paths else ep.normalized_path)
            path_escaped = path_display.replace('<', '&lt;').replace('>', '&gt;')
            if len(path_escaped) > 80:
                path_escaped = path_escaped[:77] + '…'

            # First seen time
            first_str = ep.first_seen.strftime('%d %b %H:%M') if ep.first_seen else '—'

            # NEW badge for endpoints discovered in the last 24h of the window
            is_very_new = ep.first_seen and ep.first_seen >= (result.end_time - timedelta(hours=24))
            new_badge = ' <span class="new-badge">NEW</span>' if is_very_new else ''

            rows.append(f"""                    <tr>
                        <td class="mono">{method_badges}</td>
                        <td class="mono path-cell">{path_escaped}{new_badge}</td>
                        <td class="center">{status_html}</td>
                        <td class="center new-ep-time">{first_str} UTC</td>
                        <td class="center text-muted">{ep.count:,}</td>
                    </tr>""")

        host_blocks.append(f"""        <div class="new-ep-host-block">
            <div class="new-ep-host-header">
                <span class="new-ep-host-name">{host}</span>
                <span class="new-ep-host-count">{len(eps)} new endpoint{'s' if len(eps) != 1 else ''}</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th style="width:130px">Method</th>
                            <th>Path</th>
                            <th style="width:80px;text-align:center">Status</th>
                            <th style="width:130px;text-align:center">First Seen</th>
                            <th style="width:70px;text-align:center">Reqs</th>
                        </tr>
                    </thead>
                    <tbody>
{''.join(rows)}
                    </tbody>
                </table>
            </div>
        </div>""")

    total_hosts = len(by_host)
    return f"""    <section class="card">
        <h2>🆕 Newly Discovered Endpoints</h2>
        <p class="card-desc">
            Endpoints first seen in the last {days} days of testing
            (<strong>{cutoff_str}</strong> — <strong>{end_str}</strong>).
            These are areas of the application explored most recently.
        </p>
        <div class="new-ep-summary">
            <span class="new-ep-badge">{len(new_endpoints)} endpoint{'s' if len(new_endpoints) != 1 else ''}</span>
            across <strong>{total_hosts}</strong> host{'s' if total_hosts != 1 else ''}
        </div>
{''.join(host_blocks)}
    </section>"""


def _session_rows(sessions):
    rows = []
    for i, s in enumerate(sessions, 1):
        dur = s.duration_minutes
        dur_str = f"{dur/60:.1f}h" if dur >= 60 else f"{dur:.0f}m"
        cls = ' class="highlight"' if s.request_count > 50 else ''
        rows.append(f"""                    <tr{cls}>
                        <td>{i}</td>
                        <td>{s.start.strftime('%Y-%m-%d')}</td>
                        <td>{s.start.strftime('%H:%M:%S')}</td>
                        <td>{s.end.strftime('%H:%M:%S')}</td>
                        <td><strong>{dur_str}</strong></td>
                        <td>{s.request_count:,}</td>
                    </tr>""")
    return '\n'.join(rows)


def _endpoint_section(endpoints_by_host):
    parts = []
    for host in sorted(endpoints_by_host.keys()):
        eps = endpoints_by_host[host]
        total = sum(ep.count for ep in eps)
        parts.append(f"""
        <div class="ep-group">
            <div class="ep-host-header">
                <span class="ep-host-name">{host}</span>
                <span class="ep-host-stats">{len(eps)} endpoints &middot; {total:,} requests</span>
            </div>
            <div class="table-wrap">
                <table class="ep-table">
                    <thead>
                        <tr>
                            <th style="width:100px">Method</th>
                            <th>Path</th>
                            <th style="width:70px">Count</th>
                            <th style="width:100px">Status</th>
                            <th style="width:100px">First Seen</th>
                            <th style="width:100px">Last Seen</th>
                        </tr>
                    </thead>
                    <tbody>""")

        for ep in eps:
            methods_html = ' '.join(
                f'<span class="badge badge-{m.lower()}">{m}</span>'
                for m in sorted(ep.methods)
            )
            status_str = ', '.join(str(s) for s in sorted(ep.status_codes)) if ep.status_codes else '—'
            first = ep.first_seen.strftime('%m/%d %H:%M') if ep.first_seen else '—'
            last = ep.last_seen.strftime('%m/%d %H:%M') if ep.last_seen else '—'
            tooltip = '&#10;'.join(ep.sample_paths[:3])

            parts.append(f"""
                        <tr>
                            <td>{methods_html}</td>
                            <td class="mono path-cell" title="{tooltip}">{ep.normalized_path}</td>
                            <td class="count-val">{ep.count}</td>
                            <td class="mono">{status_str}</td>
                            <td>{first}</td>
                            <td>{last}</td>
                        </tr>""")

        parts.append("""
                    </tbody>
                </table>
            </div>
        </div>""")

    return '\n'.join(parts)


# ────────────────────────────────────────────────────────────
# SITEMAP TREE HELPERS
# ────────────────────────────────────────────────────────────

def _build_sitemap_tree(endpoints):
    """Build a nested dictionary tree from endpoints for heatmap rendering."""
    tree = {'count': 0, 'children': {}, 'methods': set(), 'is_endpoint': False}
    
    for ep in endpoints:
        # Strip query params and fragments to just get path structure if needed
        path = ep.normalized_path.split('?')[0]
        # Remove empty string from leading slash
        parts = [p for p in path.split('/') if p]
        
        current = tree
        current['count'] += ep.count
        
        for i, part in enumerate(parts):
            if part not in current['children']:
                current['children'][part] = {
                    'count': 0, 
                    'children': {}, 
                    'methods': set(),
                    'is_endpoint': False
                }
            current = current['children'][part]
            current['count'] += ep.count
            
        # At the leaf node
        current['is_endpoint'] = True
        current['methods'].update(ep.methods)
        
    return tree


def _get_heatmap_color(count, max_count):
    if count <= 2:
        return 'var(--bg)', 'var(--text-secondary)' # Grayish
        
    ratio = count / max_count if max_count > 0 else 0
    # Heatmap colors from lighter red to darker red
    if ratio < 0.2:
        return '#fee2e2', '#991b1b'
    elif ratio < 0.4:
        return '#fecaca', '#991b1b'
    elif ratio < 0.6:
        return '#fca5a5', '#7f1d1d'
    elif ratio < 0.8:
        return '#f87171', '#450a0a'
    else:
        return '#ef4444', '#fff'


def _render_sitemap_tree(node, max_count, name="/", path="/", depth=0):
    if not node:
        return ""
        
    html = ""
    bg_color, text_color = _get_heatmap_color(node['count'], max_count)
    
    is_root = depth == 0
    display_name = name if name else "/"
    methods_html = " ".join(f'<span class="badge badge-{m.lower()}" style="font-size:8px;padding:0 3px;">{m}</span>' for m in sorted(node['methods'])) if node['is_endpoint'] else ""
    
    # Indentation logic via CSS padding
    pad_left = f"padding-left: {max(5, depth * 15)}px;"
    
    node_style = f"background-color: {bg_color}; color: {text_color}; {pad_left}"
    
    if node['children']:
        # Directory node
        html += f"""
        <details class="sitemap-details" {'open' if depth < 2 else ''}>
            <summary class="sitemap-summary" style="{node_style}">
                <span class="sm-icon">📁</span>
                <span class="sm-name">{display_name}</span>
                <span class="sm-reqs">{node['count']:,} reqs</span>
            </summary>
            <div class="sitemap-children">
"""
        for child_name, child_node in sorted(node['children'].items()):
            child_path = f"{path.rstrip('/')}/{child_name}"
            html += _render_sitemap_tree(child_node, max_count, child_name, child_path, depth + 1)
        html += """
            </div>
        </details>
"""
    else:
        # File/Endpoint node
        html += f"""
        <div class="sitemap-leaf" style="{node_style}">
            <span class="sm-icon">📄</span>
            <span class="sm-name">{display_name}</span>
            {methods_html}
            <span class="sm-reqs">{node['count']:,} reqs</span>
        </div>
"""
    return html


def _sitemap_section(endpoints_by_host):
    if not endpoints_by_host:
        return ""
        
    parts = []
    
    for host in sorted(endpoints_by_host.keys()):
        eps = endpoints_by_host[host]
        tree = _build_sitemap_tree(eps)
        # Handle case where root count is 0
        max_count = tree.get('count', 0)
        
        parts.append(f"""
        <div class="sitemap-host-group" style="margin-bottom: 24px;">
            <div class="ep-host-header">
                <span class="ep-host-name">{host}</span>
                <span class="ep-host-stats">{max_count:,} total requests</span>
            </div>
            <div class="sitemap-tree-container">
                {_render_sitemap_tree(tree, max_count)}
            </div>
        </div>
        """)
        
    return f"""    <!-- SITEMAP TREE VIEW -->
    <section class="card">
        <h2>🗺️ Sitemap & Coverage Heatmap</h2>
        <p class="card-desc">
            Visual directory tree showing testing density. <span style="background:#fee2e2;color:#991b1b;padding:1px 6px;border-radius:4px;font-size:11px;">Red</span> indicates heavily tested areas. 
            <span style="background:var(--bg);color:var(--text-secondary);border:1px solid #e2e8f0;padding:1px 6px;border-radius:4px;font-size:11px;">Gray</span> indicates areas accessed only 1-2 times.
        </p>
        {''.join(parts)}
    </section>"""


def prepare_old_endpoints(result: ParseResult, endpoints_by_host: dict) -> list:
    """Find endpoints that haven't been seen within the trailing custom_old_days."""
    if not result.end_time:
        return []

    days = getattr(result, 'custom_old_days', 30)
    cutoff = result.end_time - timedelta(days=days)

    old_eps = []
    for host, eps in endpoints_by_host.items():
        for ep in eps:
            if ep.last_seen and ep.last_seen < cutoff:
                old_eps.append(ep)

    old_eps.sort(key=lambda e: e.last_seen if e.last_seen else datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return old_eps


def _old_endpoints_section(old_endpoints: list, result: ParseResult) -> str:
    """Render the Stale/Old Endpoints section."""
    if not old_endpoints:
        return ''

    days = getattr(result, 'custom_old_days', 30)
    cutoff = result.end_time - timedelta(days=days)
    end_str = result.end_time.strftime('%d %b %Y')
    
    # Collect by host to display nicely
    by_host = defaultdict(list)
    for ep in old_endpoints:
        by_host[ep.host].append(ep)
        
    total_hosts = len(by_host)

    html = f"""    <section class="card">
        <h2>🕰️ Stale / Old Endpoints</h2>
        <p class="card-desc">
            Endpoints that have <strong>not been seen</strong> in the last {days} days of testing
            (since <strong>{cutoff.strftime('%d %b %Y')}</strong>).
            These might be retired, hidden behind new logic, or simply untested recently.
        </p>
        <div class="new-ep-summary">
            <span class="new-ep-badge" style="background-color: #E5E7EB; color: #374151;">{len(old_endpoints)} stale endpoint{'s' if len(old_endpoints) != 1 else ''}</span>
            across <strong>{total_hosts}</strong> host{'s' if total_hosts != 1 else ''}
        </div>
        <div class="host-section">
"""
    for host, eps in sorted(by_host.items()):
        html += f"""            <div class="host-header" onclick="this.nextElementSibling.style.display = this.nextElementSibling.style.display === 'none' ? 'block' : 'none';" style="cursor: pointer;">
                <h3>{host}</h3>
                <span class="host-count" style="font-size: 0.8rem; background: #E5E7EB; padding: 2px 8px; border-radius: 12px; color: #374151;">{len(eps)} stale</span>
            </div>
            <div class="endpoint-list" style="display: block;">
                <table>
                    <thead>
                        <tr>
                            <th style="width:130px">Method</th>
                            <th>Path</th>
                            <th style="width:140px;text-align:center">First Seen</th>
                            <th style="width:140px;text-align:center;color:#B91C1C;">Last Seen</th>
                            <th style="width:70px;text-align:center">Reqs</th>
                        </tr>
                    </thead>
                    <tbody>
"""
        for ep in eps:
            methods_html = ''.join(f'<span class="badge badge-{m.lower()}">{m}</span> ' for m in sorted(ep.methods))
            fs_str = ep.first_seen.strftime('%Y-%m-%d %H:%M') if ep.first_seen else 'Unknown'
            ls_str = ep.last_seen.strftime('%Y-%m-%d %H:%M') if ep.last_seen else 'Unknown'
            # Determine if it's very old (e.g., more than double the threshold)
            very_old_cutoff = result.end_time - timedelta(days=days*2)
            is_very_old = ep.last_seen and ep.last_seen < very_old_cutoff
            ls_color = "#991B1B" if is_very_old else "#4B5563"
            
            html += f"""                        <tr>
                            <td class="mono">{methods_html}</td>
                            <td class="mono path-cell" title="{ep.normalized_path}">{ep.normalized_path}</td>
                            <td class="center text-muted" style="font-size: 0.85rem;">{fs_str}</td>
                            <td class="center" style="font-size: 0.85rem; color: {ls_color}; font-weight: {'bold' if is_very_old else 'normal'};">{ls_str}</td>
                            <td class="center text-muted">{ep.count}</td>
                        </tr>
"""
        html += """                    </tbody>
                </table>
            </div>
"""
    html += "        </div>\n    </section>\n"
    return html


# ────────────────────────────────────────────────────────────
# CHART SCRIPTS
# ────────────────────────────────────────────────────────────

def _chart_scripts(timeline, daily, host, method, heatmap, status, tool):
    return f"""
    Chart.defaults.font.family = "'Inter', sans-serif";
    Chart.defaults.font.size = 12;
    Chart.defaults.color = '#475569';

    const PALETTE = ['#4f46e5','#7c3aed','#2563eb','#0891b2','#059669','#d97706','#dc2626','#db2777','#6366f1','#8b5cf6','#64748b'];

    // ── Timeline ──
    new Chart(document.getElementById('timelineChart'), {{
        type: 'bar',
        data: {{
            labels: {json.dumps(timeline['labels'])},
            datasets: [{{
                label: 'Requests',
                data: {json.dumps(timeline['counts'])},
                backgroundColor: '#4f46e5',
                borderRadius: 3,
                barPercentage: 0.85,
            }}]
        }},
        options: {{
            responsive: true,
            maintainAspectRatio: false,
            plugins: {{ legend: {{ display: false }} }},
            scales: {{
                x: {{
                    ticks: {{ maxRotation: 45, autoSkip: true, maxTicksLimit: 24, font: {{ size: 10 }} }},
                    grid: {{ display: false }},
                }},
                y: {{
                    beginAtZero: true,
                    title: {{ display: true, text: 'Requests', font: {{ size: 11, weight: 500 }} }},
                    grid: {{ color: '#f1f5f9' }},
                }},
            }},
        }}
    }});

    // ── Daily ──
    new Chart(document.getElementById('dailyChart'), {{
        type: 'bar',
        data: {{
            labels: {json.dumps(daily['labels'])},
            datasets: [{{
                label: 'Requests',
                data: {json.dumps(daily['counts'])},
                backgroundColor: '#7c3aed',
                borderRadius: 4,
                barPercentage: 0.7,
            }}]
        }},
        options: {{
            responsive: true,
            maintainAspectRatio: false,
            plugins: {{ legend: {{ display: false }} }},
            scales: {{
                x: {{ grid: {{ display: false }}, ticks: {{ font: {{ size: 11 }} }} }},
                y: {{
                    beginAtZero: true,
                    title: {{ display: true, text: 'Requests', font: {{ size: 11, weight: 500 }} }},
                    grid: {{ color: '#f1f5f9' }},
                }},
            }},
        }}
    }});

    // ── Hourly Heatmap ──
    const heatCounts = {json.dumps(heatmap['counts'])};
    const heatMax = Math.max(...heatCounts, 1);
    const heatColors = heatCounts.map(v => {{
        const r = v / heatMax;
        if (r === 0) return '#f1f5f9';
        if (r < 0.2) return '#e0e7ff';
        if (r < 0.4) return '#c7d2fe';
        if (r < 0.6) return '#a5b4fc';
        if (r < 0.8) return '#818cf8';
        return '#4f46e5';
    }});
    new Chart(document.getElementById('heatmapChart'), {{
        type: 'bar',
        data: {{
            labels: {json.dumps(heatmap['labels'])},
            datasets: [{{ label: 'Requests', data: heatCounts, backgroundColor: heatColors, borderRadius: 3, barPercentage: 0.85 }}]
        }},
        options: {{
            responsive: true, maintainAspectRatio: false,
            plugins: {{ legend: {{ display: false }} }},
            scales: {{
                x: {{ grid: {{ display: false }} }},
                y: {{ beginAtZero: true, grid: {{ color: '#f1f5f9' }}, title: {{ display: true, text: 'Requests', font: {{ size: 11, weight: 500 }} }} }},
            }},
        }}
    }});

    // Doughnut chart helper - consistent sizing
    function makeDoughnut(id, labels, data, colors) {{
        return new Chart(document.getElementById(id), {{
            type: 'doughnut',
            data: {{
                labels: labels,
                datasets: [{{ data: data, backgroundColor: colors, borderWidth: 2, borderColor: '#ffffff', hoverOffset: 8 }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: true,
                aspectRatio: 1.15,
                cutout: '65%',
                plugins: {{
                    legend: {{ display: false }},
                    tooltip: {{
                        callbacks: {{
                            label: function(ctx) {{
                                const total = ctx.dataset.data.reduce((a, b) => a + b, 0);
                                const pct = total ? ((ctx.raw / total) * 100).toFixed(1) : 0;
                                return ' ' + ctx.label + ': ' + ctx.raw.toLocaleString() + ' (' + pct + '%)';
                            }}
                        }}
                    }}
                }}
            }}
        }});
    }}

    function setStatChip(elId, labels, data) {{
        const el = document.getElementById(elId);
        if (!el || !data.length) return;
        const total = data.reduce((a, b) => a + b, 0);
        const maxIdx = data.indexOf(Math.max(...data));
        const pct = total ? Math.round((data[maxIdx] / total) * 100) : 0;
        const lbl = labels[maxIdx];
        const short = lbl.length > 14 ? lbl.slice(0, 13) + '\u2026' : lbl;
        el.textContent = short + ' \u00b7 ' + pct + '%';
    }}

    function renderLegend(containerId, labels, data, colors) {{
        const container = document.getElementById(containerId);
        if (!container) return;
        let html = '';
        for (let i = 0; i < labels.length; i++) {{
            const lbl = labels[i].length > 20 ? labels[i].slice(0, 19) + '\u2026' : labels[i];
            // Uses similar pill styles as the old CSS but injects specific colors
            html += `<span class="breakdown-pill" style="color: ${{colors[i]}}; background-color: ${{colors[i]}}20; border: 1px solid ${{colors[i]}}30;">
                 <span style="display:inline-block; width:6px; height:6px; border-radius:50%; background-color:${{colors[i]}}; margin-right:3px;"></span>
                 ${{lbl}} ${{data[i].toLocaleString()}}
            </span>`;
        }}
        container.innerHTML = html;
    }}

    // ── Host Distribution ──
    const hostLabels = {json.dumps(host['labels'])};
    const hostCounts = {json.dumps(host['counts'])};
    const hostColors = PALETTE.slice(0, hostLabels.length);
    makeDoughnut('hostChart', hostLabels, hostCounts, hostColors);
    renderLegend('hostLegend', hostLabels, hostCounts, hostColors);
    setStatChip('hostStat', hostLabels, hostCounts);

    // ── Method Distribution ──
    const MC = {{ GET:'#059669', POST:'#2563eb', PUT:'#d97706', DELETE:'#dc2626', PATCH:'#f59e0b', OPTIONS:'#94a3b8', HEAD:'#64748b' }};
    const mL = {json.dumps(method['labels'])};
    const mC = {json.dumps(method['counts'])};
    const mColors = mL.map(m => MC[m] || '#6366f1');
    makeDoughnut('methodChart', mL, mC, mColors);
    renderLegend('methodLegend', mL, mC, mColors);
    setStatChip('methodStat', mL, mC);

    // ── Status Distribution ──
    const SC = {{ '2xx':'#059669', '3xx':'#0891b2', '4xx':'#d97706', '5xx':'#dc2626' }};
    const sL = {json.dumps(status['labels'])};
    const sC = {json.dumps(status['counts'])};
    const sColors = sL.map(s => SC[s] || '#94a3b8');
    makeDoughnut('statusChart', sL, sC, sColors);
    renderLegend('statusLegend', sL, sC, sColors);

    // ── Tool Distribution ──
    const TC = {{ 'Proxy':'#8b5cf6', 'Repeater':'#ec4899', 'Intruder':'#ef4444' }};
    const tL = {json.dumps(tool['labels'])};
    const tC = {json.dumps(tool['counts'])};
    const tColors = tL.map(t => TC[t] || '#64748b');
    makeDoughnut('toolChart', tL, tC, tColors);
    renderLegend('toolLegend', tL, tC, tColors);
    setStatChip('toolStat', tL, tC);
"""



# ────────────────────────────────────────────────────────────
# CSS STYLES
# ────────────────────────────────────────────────────────────

CSS_STYLES = """
    :root {
        --bg: #f8fafc;
        --surface: #ffffff;
        --border: #e2e8f0;
        --text: #1e293b;
        --text-secondary: #475569;
        --text-muted: #94a3b8;
        --accent: #4f46e5;
        --accent-light: #eef2ff;
        --accent-mid: #c7d2fe;
        --radius: 10px;
        --shadow: 0 1px 3px rgba(0,0,0,0.04);
    }

    * { margin: 0; padding: 0; box-sizing: border-box; }

    body {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        background: var(--bg);
        color: var(--text);
        line-height: 1.6;
        -webkit-font-smoothing: antialiased;
    }

    .page { max-width: 1080px; margin: 0 auto; padding: 32px 24px; }

    /* ── Header ── */
    .report-header { margin-bottom: 24px; padding-bottom: 20px; border-bottom: 1px solid var(--border); }
    .header-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
    .header-badge {
        font-size: 10px; font-weight: 700; letter-spacing: 1.5px;
        color: var(--accent); background: var(--accent-light); padding: 4px 12px; border-radius: 4px;
    }
    .header-date { font-size: 13px; color: var(--text-muted); }
    .report-header h1 { font-size: 1.6rem; font-weight: 700; color: var(--text); line-height: 1.3; }
    .header-file { font-family: 'JetBrains Mono', monospace; font-size: 13px; color: var(--text-secondary); margin-top: 2px; }

    /* ── Cards ── */
    .card {
        background: var(--surface); border: 1px solid var(--border);
        border-radius: var(--radius); padding: 24px 28px;
        margin-bottom: 16px; box-shadow: var(--shadow);
    }
    .card h2 { font-size: 0.95rem; font-weight: 700; margin-bottom: 12px; color: var(--text); letter-spacing: -0.01em; }
    .card h3 { font-size: 0.85rem; font-weight: 600; margin-bottom: 4px; }
    .card-desc { font-size: 13px; color: var(--text-secondary); margin-bottom: 16px; line-height: 1.5; }

    /* ── About ── */
    .about-content p { font-size: 13.5px; color: var(--text-secondary); margin-bottom: 16px; line-height: 1.65; }
    .about-content code {
        background: var(--accent-light); color: var(--accent);
        padding: 2px 6px; border-radius: 4px;
        font-family: 'JetBrains Mono', monospace; font-size: 12px;
    }
    .about-method { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
    .method-item { display: flex; gap: 10px; align-items: flex-start; }
    .method-icon {
        width: 26px; height: 26px; background: var(--accent); color: white; border-radius: 50%;
        display: flex; align-items: center; justify-content: center;
        font-size: 12px; font-weight: 700; flex-shrink: 0;
    }
    .method-item strong { font-size: 12.5px; display: block; margin-bottom: 1px; }
    .method-item p { font-size: 11.5px !important; color: var(--text-muted) !important; margin: 0 !important; line-height: 1.35 !important; }

    /* ── KPI Grid ── */
    .kpi-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
    .kpi-card { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px; }
    .kpi-card.kpi-highlight { background: var(--accent-light); border-color: var(--accent-mid); }
    .kpi-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.4px; color: var(--text-muted); margin-bottom: 6px; }
    .kpi-value { font-size: 1.75rem; font-weight: 700; color: var(--text); line-height: 1.15; }
    .kpi-highlight .kpi-value { color: var(--accent); }
    .kpi-value-sm { font-size: 1.2rem; }
    .kpi-unit { font-size: 0.5em; font-weight: 500; color: var(--text-secondary); margin-left: 2px; }
    .kpi-sub { font-size: 12px; color: var(--text-muted); margin-top: 4px; }

    /* ── Executive Summary ── */
    .exec-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .exec-item {
        display: flex; gap: 14px; align-items: flex-start;
        padding: 16px; background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
    }
    .exec-icon { font-size: 1.4rem; flex-shrink: 0; margin-top: 2px; }
    .exec-label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.4px; color: var(--text-muted); margin-bottom: 4px; }
    .exec-detail { font-size: 14px; font-weight: 600; color: var(--text); line-height: 1.4; }
    .exec-sub { font-size: 12px; color: var(--text-muted); margin-top: 3px; line-height: 1.35; }

    /* ── Host Chips ── */
    .hosts-list { display: flex; flex-wrap: wrap; gap: 8px; }
    .host-chip { display: inline-flex; align-items: center; gap: 8px; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 5px 12px; }
    .host-name { font-family: 'JetBrains Mono', monospace; font-size: 12px; color: var(--text); }
    .host-count { background: var(--accent-light); color: var(--accent); font-size: 10px; font-weight: 600; padding: 1px 7px; border-radius: 10px; }

    /* ── Charts ── */
    .chart-wrap { position: relative; width: 100%; }
    .chart-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
    .chart-cell { display: flex; flex-direction: column; align-items: center; }
    .chart-doughnut { width: 100%; max-width: 260px; }
    .chart-title { font-size: 12.5px; font-weight: 600; color: var(--text); margin-bottom: 2px; text-align: center; }
    .chart-sub { font-size: 11.5px; color: var(--text-muted); margin-bottom: 12px; text-align: center; }

    /* ── Traffic Breakdown 3-col ── */
    .breakdown-grid {
        display: grid;
        grid-template-columns: 1fr 1fr 1fr;
        gap: 0;
        margin-top: 16px;
    }
    .breakdown-col {
        display: flex;
        flex-direction: column;
        align-items: center;
        padding: 0 20px;
    }
    .breakdown-col:not(:last-child) {
        border-right: 1px solid var(--border);
    }
    .breakdown-header {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 12px;
        width: 100%;
        justify-content: center;
    }
    .breakdown-label {
        font-size: 12px;
        font-weight: 600;
        color: var(--text-secondary);
        letter-spacing: 0.3px;
        text-transform: uppercase;
    }
    .breakdown-stat {
        font-size: 10px;
        font-weight: 700;
        color: var(--accent);
        background: var(--accent-light);
        padding: 2px 8px;
        border-radius: 10px;
        white-space: nowrap;
    }
    .breakdown-pills {
        display: flex;
        flex-wrap: wrap;
        gap: 5px;
        justify-content: center;
        margin-top: 10px;
        max-height: 110px;
        overflow-y: auto;
        align-content: flex-start;
        padding: 4px;
    }
    .breakdown-pills::-webkit-scrollbar { width: 4px; }
    .breakdown-pills::-webkit-scrollbar-track { background: transparent; }
    .breakdown-pills::-webkit-scrollbar-thumb { background: var(--border); border-radius: 4px; }
    .breakdown-pill {
        font-size: 10.5px;
        font-weight: 600;
        padding: 3px 9px;
        border-radius: 10px;
        white-space: nowrap;
    }
    .pill-2xx { background: #d1fae5; color: #065f46; }
    .pill-3xx { background: #cffafe; color: #164e63; }
    .pill-4xx { background: #fef3c7; color: #92400e; }
    .pill-5xx { background: #fee2e2; color: #991b1b; }


    /* ── Notable Endpoints ── */
    .ntag {
        display: inline-block; padding: 2px 7px; border-radius: 3px;
        font-size: 10px; font-weight: 600; margin-right: 3px; white-space: nowrap;
    }
    .tag-red { background: #fee2e2; color: #991b1b; }
    .tag-orange { background: #fef3c7; color: #92400e; }
    .tag-purple { background: #ede9fe; color: #5b21b6; }
    .tag-blue { background: #dbeafe; color: #1e40af; }
    .tag-yellow { background: #fef9c3; color: #854d0e; }
    .tag-gray { background: #f1f5f9; color: #475569; }
    .notable-footer {
        margin-top: 12px; padding: 8px 14px; background: var(--bg);
        border-radius: 6px; font-size: 12px; color: var(--text-muted); text-align: center;
    }

    /* ── Annotations ── */
    .annot-card { border-left: 3px solid var(--accent); }
    .annot-note {
        font-weight: 600; color: var(--accent);
        background: var(--accent-light); padding: 2px 8px; border-radius: 4px;
    }
    .annot-coll {
        display: inline-block; padding: 2px 8px; border-radius: 10px;
        font-size: 11px; font-weight: 600; background: #ede9fe; color: #5b21b6;
    }
    .annot-note-sm { font-size: 11px; padding: 1px 6px; }
    .org-collection { margin-top: 16px; }
    .org-collection-header {
        display: flex; align-items: center; gap: 10px;
        margin-bottom: 8px; padding-bottom: 6px;
        border-bottom: 1px solid var(--border);
    }
    .org-collection-header .annot-coll { font-size: 13px; padding: 4px 12px; }
    .org-count { font-size: 11px; color: var(--text-muted); }
    .center { text-align: center; }
    .status-2xx { color: #16a34a; font-weight: 600; }
    .status-3xx { color: #ca8a04; font-weight: 600; }
    .status-4xx { color: #ea580c; font-weight: 600; }
    .status-5xx { color: #dc2626; font-weight: 600; }

    /* ── Tables ── */
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; }
    thead th {
        font-size: 10.5px; font-weight: 600; text-transform: uppercase;
        letter-spacing: 0.5px; color: var(--text-muted);
        padding: 8px 10px; text-align: left;
        border-bottom: 2px solid var(--border); white-space: nowrap;
    }
    tbody td { padding: 6px 10px; font-size: 13px; border-bottom: 1px solid #f1f5f9; color: var(--text-secondary); }
    tbody tr:hover { background: #fafbfe; }
    tbody tr.highlight td { background: var(--accent-light); }
    .session-total { margin-top: 12px; padding: 10px 14px; background: var(--accent-light); border-radius: 6px; font-size: 13px; color: var(--accent); }

    /* ── Newly Discovered Endpoints ── */
    .new-ep-summary {
        display: flex; align-items: center; gap: 10px;
        margin: 0 0 18px; font-size: 13px; color: var(--text-secondary);
    }
    .new-ep-badge {
        font-size: 11px; font-weight: 700; padding: 3px 10px; border-radius: 10px;
        background: #dcfce7; color: #166534; letter-spacing: 0.2px;
    }
    .new-ep-host-block { margin-bottom: 20px; }
    .new-ep-host-block:last-child { margin-bottom: 0; }
    .new-ep-host-header {
        display: flex; align-items: center; gap: 10px;
        padding: 7px 0 7px; border-bottom: 2px solid #dcfce7; margin-bottom: 4px;
    }
    .new-ep-host-name {
        font-family: 'JetBrains Mono', monospace; font-size: 13px;
        font-weight: 600; color: #166534;
    }
    .new-ep-host-count {
        font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 8px;
        background: #dcfce7; color: #166534;
    }
    .new-badge {
        display: inline-block; margin-left: 6px; padding: 1px 6px;
        background: #dcfce7; color: #166534; border-radius: 4px;
        font-size: 9px; font-weight: 700; letter-spacing: 0.5px;
        vertical-align: middle;
    }
    .new-ep-time { font-family: 'JetBrains Mono', monospace; font-size: 11px; color: var(--text-muted); }
    .text-muted { color: var(--text-muted); font-size: 12px; }

    /* ── Endpoint Tables ── */
    .ep-group { margin-bottom: 18px; }
    .ep-host-header { display: flex; align-items: center; gap: 12px; margin-bottom: 6px; padding: 6px 0; border-bottom: 1px solid var(--border); }
    .ep-host-name { font-family: 'JetBrains Mono', monospace; font-size: 13px; font-weight: 600; color: var(--accent); }
    .ep-host-stats { font-size: 11.5px; color: var(--text-muted); }
    .mono { font-family: 'JetBrains Mono', monospace; font-size: 11.5px; }
    .path-cell { max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .count-val { font-weight: 600; color: var(--accent); }

    /* ── Sitemap Tree ── */
    .sitemap-tree-container { font-family: 'JetBrains Mono', monospace; font-size: 13px; border: 1px solid var(--border); border-radius: 6px; overflow: hidden; }
    .sitemap-details summary::-webkit-details-marker { display: none; }
    .sitemap-summary, .sitemap-leaf { display: flex; align-items: center; padding: 6px 12px; border-bottom: 1px solid var(--border); cursor: pointer; transition: background-color 0.15s; user-select: none; }
    .sitemap-leaf { cursor: default; }
    .sitemap-summary:hover { opacity: 0.9; }
    .sitemap-summary::before { content: '▶'; display: inline-block; width: 14px; font-size: 10px; transition: transform 0.2s; color: inherit; opacity: 0.7; }
    details[open].sitemap-details > .sitemap-summary::before { transform: rotate(90deg); }
    .sitemap-children { margin-left: 6px; }
    .sm-icon { margin-right: 6px; font-size: 14px; opacity: 0.8; }
    .sm-name { flex: 1; margin-right: 12px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-weight: 500; }
    .sm-reqs { font-size: 11px; font-weight: 600; opacity: 0.8; margin-left: auto; white-space: nowrap; }

    /* ── Badges ── */
    .badge {
        display: inline-block; padding: 1px 5px; border-radius: 3px;
        font-size: 9.5px; font-weight: 700; font-family: 'JetBrains Mono', monospace; margin-right: 2px;
    }
    .badge-get { background: #dcfce7; color: #166534; }
    .badge-post { background: #dbeafe; color: #1e40af; }
    .badge-put { background: #fef3c7; color: #92400e; }
    .badge-delete { background: #fee2e2; color: #991b1b; }
    .badge-patch { background: #fef9c3; color: #854d0e; }
    .badge-options { background: #f1f5f9; color: #475569; }
    .badge-head { background: #f1f5f9; color: #64748b; }

    /* ── Footer ── */
    .report-footer { text-align: center; padding: 24px 0 8px; color: var(--text-muted); font-size: 13px; border-top: 1px solid var(--border); margin-top: 8px; }
    .footer-tip { font-size: 11.5px; margin-top: 4px; }
    .footer-tip kbd { background: var(--bg); border: 1px solid var(--border); padding: 1px 5px; border-radius: 3px; font-size: 10.5px; font-family: 'JetBrains Mono', monospace; }

    /* ── Print ── */
    @media print {
        body { background: #fff; }
        .page { padding: 0; max-width: 100%; }
        .card { break-inside: avoid; box-shadow: none; border: 1px solid #ddd; }
        .kpi-card { background: #f9fafb !important; }
        .footer-tip { display: none; }
        canvas { max-height: 200px !important; }
    }

    @media (max-width: 768px) {
        .about-method { grid-template-columns: 1fr; }
        .chart-grid { grid-template-columns: 1fr; }
        .kpi-grid { grid-template-columns: repeat(2, 1fr); }
        .exec-grid { grid-template-columns: 1fr; }
    }
"""
