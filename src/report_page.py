"""Render the self-contained SlingTrace report from a selected analysis result."""

from collections import Counter
from datetime import datetime, timezone
from html import escape
import json

from report_style import REPORT_CSS
from report_script import REPORT_JS


def _text(value) -> str:
    return escape(str(value), quote=True)


def _utc(value) -> str:
    if value is None:
        return "—"
    return value.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M")


def _period(value) -> str:
    if value.start is None:
        return "No usable timestamps"
    start = value.start.astimezone(timezone.utc).strftime("%d %b %Y")
    end = value.end.astimezone(timezone.utc).strftime("%d %b %Y")
    return start if start == end else f"{start} – {end}"


def _bars(counts, *, style="", empty="No records in this selection.", ordered=False) -> str:
    if not counts:
        return f'<p class="empty-state">{_text(empty)}</p>'
    maximum = max(counts.values()) or 1
    rows = []
    items = counts.items() if ordered else sorted(counts.items(), key=lambda pair: (-pair[1], str(pair[0])))
    for label, count in items:
        width = 100 * count / maximum
        rows.append(
            '<div class="bar-row">'
            f'<span class="bar-label" title="{_text(label)}">{_text(label)}</span>'
            f'<span class="bar-track"><span class="bar-fill" style="--bar-width:{width:.1f}%"></span></span>'
            f'<span class="bar-value">{count:,}</span>'
            '</div>'
        )
    return f'<div class="bar-list {style}">{"".join(rows)}</div>'


def _activity(result, entries) -> str:
    daily = Counter(
        entry.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%d")
        for entry in entries if entry.timestamp is not None
    )
    if not daily:
        total = len(entries)
        return (
            '<div class="timeline-empty">'
            '<h3>No request times to show</h3>'
            '<p>These requests have no usable times, so they cannot be placed on a timeline or grouped into sessions.</p>'
            '<p class="timeline-coverage">'
            f'<strong>{total:,}</strong> selected requests are still included in the report.'
            '</p></div>'
        )

    sessions = []
    for index, session in enumerate(result.sessions, 1):
        duration = session.duration_minutes
        duration_label = f"{duration / 60:.1f} h" if duration >= 60 else f"{duration:.0f} min"
        sessions.append(
            '<tr>'
            f'<td class="mono">{index:02d}</td>'
            '<td class="session-window">'
            f'<time>{_utc(session.start)}</time>'
            f'<time>{_utc(session.end)}</time>'
            f'<span class="session-span">{duration_label} span</span>'
            '</td>'
            f'<td class="align-right">{session.request_count:,}</td>'
            '</tr>'
        )
    session_table = (
        '<div class="table-wrap session-scroll"><table><thead><tr>'
        '<th>Session</th><th>Time window · UTC</th><th class="align-right">Requests</th>'
        '</tr></thead><tbody>' + ''.join(sessions) + '</tbody></table></div>'
    ) if sessions else '<p class="empty-state">No sessions could be placed on the timeline.</p>'

    return (
        '<div class="activity-grid">'
        '<div><h3 class="subheading">Requests by day · UTC</h3>'
        '<div class="daily-scroll">' + _bars(dict(sorted(daily.items())), ordered=True) + '</div></div>'
        '<div><h3 class="subheading">Session trail</h3>' + session_table +
        '<p class="minor-note">Sessions split after more than 30 minutes without a timed request. '
        'The span is elapsed time between requests, not hours worked.</p></div>'
        '</div>'
    )


def _traffic(entries) -> str:
    hosts = Counter(entry.host for entry in entries)
    methods = Counter(entry.method for entry in entries)
    statuses = Counter(
        f"{entry.status_code // 100}xx" if entry.status_code is not None else "No linked response"
        for entry in entries
    )
    times = Counter(entry.timestamp_source.capitalize() for entry in entries)
    blocks = (
        ("Target hosts", hosts, ""),
        ("HTTP methods", methods, "bar-list--deep"),
        ("Response status", statuses, "bar-list--amber"),
        ("Timeline time", times, ""),
    )
    return '<div class="profile-grid">' + ''.join(
        '<div class="profile-block">'
        f'<h3 class="subheading">{title}</h3>{_bars(counts, style=style)}'
        '</div>'
        for title, counts, style in blocks
    ) + '</div>'


def _method_badges(endpoint) -> str:
    allowed = {"get", "post", "put", "delete", "patch", "options", "head", "trace", "connect"}
    return ''.join(
        f'<span class="badge badge-{str(method).lower() if str(method).lower() in allowed else "other"}">'
        f'{_text(method)}</span>'
        for method in sorted(endpoint.methods)
    ) or '—'


def _signal_badge(label: str, style: str, description: str) -> str:
    accessible_description = f"{label}: {description}"
    return (
        f'<span class="signal {style}" title="{_text(description)}" '
        f'aria-label="{_text(accessible_description)}">{_text(label)}</span>'
    )


def _days_before_end(value, period_end) -> int:
    return max(0, round((period_end - value).total_seconds() / 86400))


def _window_days(result, name, default):
    if hasattr(result, name):
        return getattr(result, name)
    if result.manifest:
        option = "new_endpoint_days" if name == "custom_new_days" else "old_endpoint_days"
        return getattr(result.manifest.analysis_options, option)
    return default


def _inventory_tools(endpoints_by_host, endpoint_count):
    methods = sorted({method for endpoints in endpoints_by_host.values()
                      for endpoint in endpoints for method in endpoint.methods})
    hosts = ''.join(
        f'<option value="{_text(host)}">{_text(host)}</option>'
        for host in sorted(endpoints_by_host)
    )
    method_options = ''.join(
        f'<option value="{_text(method)}">{_text(method)}</option>'
        for method in methods
    )
    return f'''<div class="inventory-tools" id="inventory-tools">
        <form id="inventory-filters" aria-label="Filter endpoint inventory">
            <label class="filter-search">Search host or path
                <input id="filter-query" type="search" placeholder="e.g. /api/users" autocomplete="off">
            </label>
            <label>Host
                <select id="filter-host"><option value="">All hosts</option>{hosts}</select>
            </label>
            <label>Method
                <select id="filter-method"><option value="">All methods</option>{method_options}</select>
            </label>
            <label>Status
                <select id="filter-status"><option value="">All statuses</option>
                    <option value="2">2xx</option><option value="3">3xx</option>
                    <option value="4">4xx</option><option value="5">5xx</option>
                    <option value="missing">No linked response</option>
                </select>
            </label>
            <label>Activity
                <select id="filter-signal"><option value="">All activity</option>
                    <option value="new">New</option><option value="seen">Seen near end</option>
                    <option value="earlier">Earlier</option><option value="no-time">No time</option>
                </select>
            </label>
            <label>Sort within host
                <select id="filter-sort"><option value="count-desc">Most requests</option>
                    <option value="count-asc">Fewest requests</option>
                    <option value="path-asc">Path A–Z</option>
                    <option value="last-desc">Last seen</option>
                </select>
            </label>
        </form>
        <div class="inventory-tool-footer">
            <output id="inventory-count" aria-live="polite">{endpoint_count:,} endpoints</output>
            <button type="button" id="clear-inventory-filters">Clear filters</button>
        </div>
        <details class="inventory-export">
            <summary>Export paths and JS URLs</summary>
            <div class="inventory-export-panel">
                <p>Download paths or captured JavaScript URLs. Path lists omit query strings; JS URLs keep them.</p>
                <label>Endpoints
                    <select id="export-scope"><option value="all">All endpoints</option><option value="filtered">Current filter</option></select>
                </label>
                <label>File contents
                    <select id="export-format">
                        <option value="observed">Observed paths · TXT</option>
                        <option value="patterns">Endpoint patterns · TXT</option>
                        <option value="values">ID / UUID / hash values · TXT</option>
                        <option value="mapping">Host and path mapping · CSV</option>
                        <option value="javascript">JavaScript URLs · TXT</option>
                    </select>
                </label>
                <label id="export-js-scheme-field" hidden>Scheme when not recorded
                    <select id="export-js-scheme"><option value="https">HTTPS</option><option value="http">HTTP</option></select>
                </label>
                <button type="button" id="export-endpoints">Download</button>
                <output id="export-status" role="status" aria-live="polite"></output>
            </div>
        </details>
    </div>'''


def _endpoint_inventory(result, endpoints_by_host, new_endpoints, old_endpoints):
    new_keys = {(endpoint.host, endpoint.normalized_path) for endpoint in new_endpoints}
    old_keys = {(endpoint.host, endpoint.normalized_path) for endpoint in old_endpoints}
    new_days = _window_days(result, "custom_new_days", 7)
    old_days = _window_days(result, "custom_old_days", 30)
    period_end = result.selected_period.end
    if period_end:
        context = (
            '<p class="inventory-context">'
            f'Activity is measured against the final selected request: <strong>{_utc(period_end)} UTC</strong>. '
            f'New: first seen in the last {new_days} days. '
            f'Seen: last seen in the last {old_days} days, unless marked New. '
            f'Earlier: last seen more than {old_days} days before that request. '
            'The number on each label is approximate days before the final request; it does not indicate whether an endpoint still exists. '
            'A dash in Status means no linked response.'
            '</p>'
        )
    else:
        context = (
            '<p class="inventory-context">No request times are available, so endpoint activity cannot be dated. '
            'A dash in Status means no linked response.</p>'
        )
    if not endpoints_by_host:
        return context + '<p class="empty-state">No endpoints in the selected target scope.</p>'

    groups = []
    endpoint_count = sum(len(endpoints) for endpoints in endpoints_by_host.values())
    for host, endpoints in sorted(endpoints_by_host.items()):
        rows = []
        for endpoint in sorted(endpoints, key=lambda item: (-item.count, item.normalized_path)):
            key = (host, endpoint.normalized_path)
            if key in old_keys:
                gap = _days_before_end(endpoint.last_seen, period_end)
                signal = 'earlier'
                signal_html = _signal_badge(
                    f'Earlier · {gap}d', 'signal-earlier',
                    f'Last request: {_utc(endpoint.last_seen)} UTC. Final selected request: {_utc(period_end)} UTC.',
                )
            elif key in new_keys:
                gap = _days_before_end(endpoint.first_seen, period_end)
                signal = 'new'
                signal_html = _signal_badge(
                    f'New · {gap}d', 'signal-new',
                    f'First request: {_utc(endpoint.first_seen)} UTC. Final selected request: {_utc(period_end)} UTC.',
                )
            elif endpoint.last_seen:
                gap = _days_before_end(endpoint.last_seen, period_end)
                signal = 'seen'
                signal_html = _signal_badge(
                    f'Seen · {gap}d', 'signal-seen',
                    f'Last request: {_utc(endpoint.last_seen)} UTC. Final selected request: {_utc(period_end)} UTC.',
                )
            else:
                signal = 'no-time'
                signal_html = _signal_badge(
                    'No time', 'signal-no-time',
                    'No usable request time was found for this endpoint.',
                )
            statuses = ', '.join(str(code) for code in sorted(endpoint.status_codes)) or '—'
            first_seen = _utc(endpoint.first_seen)
            last_seen = _utc(endpoint.last_seen)
            status_values = ' '.join(str(code // 100) for code in sorted(endpoint.status_codes)) or 'missing'
            observed_paths = json.dumps(sorted(endpoint.observed_paths), ensure_ascii=True, separators=(',', ':'))
            js_requests = json.dumps(sorted(endpoint.js_requests), ensure_ascii=True, separators=(',', ':'))
            rows.append(
                f'<tr data-host="{_text(host)}" data-path="{_text(endpoint.normalized_path)}" '
                f'data-observed-paths="{_text(observed_paths)}" '
                f'data-js-requests="{_text(js_requests)}" '
                f'data-statuses="{status_values}" data-signal="{signal}" '
                f'data-count="{endpoint.count}" '
                f'data-last="{endpoint.last_seen.isoformat() if endpoint.last_seen else ""}">'
                f'<td>{_method_badges(endpoint)}</td>'
                f'<td class="mono path-cell">{_text(endpoint.normalized_path)}</td>'
                f'<td class="align-right" data-label="Requests">{endpoint.count:,}</td>'
                f'<td class="mono" data-label="Status">{statuses}</td>'
                f'<td data-label="First seen · UTC">{first_seen}</td>'
                f'<td data-label="Last seen · UTC">{last_seen}</td>'
                f'<td data-label="Activity">{signal_html}</td>'
                '</tr>'
            )
        groups.append(
            '<div class="inventory-group">'
            '<div class="host-heading">'
            f'<h3 class="mono">{_text(host)}</h3>'
            f'<span>{len(endpoints):,} endpoints · {sum(item.count for item in endpoints):,} requests</span>'
            '</div>'
            '<div class="table-wrap inventory-table"><table><thead><tr>'
            '<th>Method</th><th>Path</th><th class="align-right">Requests</th>'
            '<th>Status</th><th>First seen · UTC</th><th>Last seen · UTC</th><th>Activity</th>'
            '</tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div></div>'
        )
    return (context + _inventory_tools(endpoints_by_host, endpoint_count)
            + '<p id="inventory-empty" class="inventory-empty" hidden>No endpoints match these filters.</p>'
            + ''.join(groups))


def _path_map(endpoints_by_host) -> str:
    if not endpoints_by_host:
        return ''

    def render_nodes(node):
        parts = []
        for name, child in sorted(node["children"].items()):
            label = f'<span class="mono">{_text(name)}</span><span class="path-count">{child["count"]:,} req</span>'
            children = render_nodes(child)
            if children:
                parts.append(f'<li><details><summary>{label}</summary><ul>{children}</ul></details></li>')
            else:
                parts.append(f'<li>{label}</li>')
        return ''.join(parts)

    hosts = []
    for host, endpoints in sorted(endpoints_by_host.items()):
        root = {"children": {}, "count": 0}
        for endpoint in endpoints:
            node = root
            node["count"] += endpoint.count
            for segment in (part for part in endpoint.normalized_path.split('/') if part):
                node = node["children"].setdefault(segment, {"children": {}, "count": 0})
                node["count"] += endpoint.count
        hosts.append(
            '<div class="path-map-host">'
            f'<h3 class="mono">{_text(host)}</h3>'
            f'<ul>{render_nodes(root)}</ul>'
            '</div>'
        )
    return (
        '<details class="path-map"><summary>Path map '
        '<span>All selected endpoints; table filters do not change this view</span></summary>'
        + ''.join(hosts) + '</details>'
    )


def _quality(result, selected_period) -> str:
    excluded = result.manifest.excluded_undated_records if result.manifest else 0
    excluded_static = result.manifest.excluded_static_asset_records if result.manifest else 0
    static_filter_enabled = bool(
        result.manifest and result.manifest.analysis_options.exclude_static_assets
    )
    target_entries = result.in_scope_entries
    paired = sum(entry.response_link != "unknown" for entry in target_entries)
    estimated = any(entry.timestamp_source == "inferred" for entry in target_entries)
    recorded = sum(entry.timestamp_source == "recorded" for entry in target_entries)
    inferred = sum(entry.timestamp_source == "inferred" for entry in target_entries)
    unknown = sum(entry.timestamp is None for entry in target_entries)
    if estimated:
        time_note = "Some request times are estimates from the response's HTTP Date header."
    elif selected_period.timestamped_records:
        time_note = "Request times come from the captured traffic."
    else:
        time_note = "No request times were available."
    kept_without_time = selected_period.undated_records
    has_date_filter = bool(
        result.manifest and (
            result.manifest.analysis_options.start_date or result.manifest.analysis_options.end_date
        )
    )
    if has_date_filter:
        if kept_without_time and excluded:
            undated_note = (
                f"Requests without a known time: {kept_without_time:,} kept, "
                f"{excluded:,} left out by the date filter."
            )
        elif kept_without_time:
            undated_note = (
                f"Requests without a known time kept: {kept_without_time:,}. "
                "They do not appear on the timeline."
            )
        elif excluded:
            undated_note = f"Requests without a known time left out by the date filter: {excluded:,}."
        else:
            undated_note = "All requests in this report have a known time."
    elif kept_without_time:
        undated_note = (
            f"Requests without a known time: {kept_without_time:,} kept in the request list. "
            "They do not appear on the timeline."
        )
    else:
        undated_note = "All requests in this report have a known time."
    static_note = (
        f"Static file requests removed: {excluded_static:,}. JavaScript files were kept."
        if static_filter_enabled else ""
    )
    native_history = bool(result.manifest and result.manifest.source_format == "burp-proxy-history-v1")
    if native_history:
        source_note = (
            "This report uses structurally validated Proxy HTTP history rows and their recorded request times. "
            "Requests stored by other Burp tools are not included. "
        )
        request_label = "Proxy history requests"
    else:
        source_note = (
            "This is a partial extraction from an unverified Burp project format. "
            "Capture times are unavailable; response fields are attached when the message length "
            "frame or adjacent HTTP text links them to a request. "
        )
        request_label = "request candidates"
    return f"""
        <div class="quality-grid" aria-label="Extraction quality">
            <div><strong>{len(target_entries):,}</strong><span>{request_label}</span></div>
            <div><strong>{paired:,}</strong><span>linked responses</span></div>
            <div><strong>{len(target_entries) - paired:,}</strong><span>unlinked requests</span></div>
            <div><strong>{recorded:,} / {inferred:,} / {unknown:,}</strong><span>recorded / estimated / unknown time</span></div>
        </div>
        <p class="method-copy">{time_note} {undated_note}</p>
        {f'<p class="method-copy">{static_note}</p>' if static_filter_enabled else ''}
        <p class="method-copy">{source_note}{result.warning_count:,} parser diagnostics are recorded in the manifest.</p>
    """


def render_report(result, endpoints_by_host, new_endpoints, old_endpoints,
                  organizer_html="", annotations_html="", *, report_type="detailed",
                  disable_sitemap=False) -> str:
    entries = result.in_scope_entries
    selected_period = result.selected_period
    observed_period = result.observed_period
    endpoint_count = sum(map(len, endpoints_by_host.values()))
    is_detailed = report_type != "executive"
    generated = datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M UTC")
    session_note = "grouped from request times" if result.sessions else "no usable timestamps"
    selected_range = f"{_period(selected_period)} UTC" if selected_period.start else _period(selected_period)
    source_range = (
        f"source observed {_period(observed_period)} UTC across all hosts"
        if observed_period.start else "No source timestamps are available across the captured hosts"
    )
    source_kind = (
        "Proxy history requests" if result.manifest and
        result.manifest.source_format == "burp-proxy-history-v1"
        else "selected HTTP candidates"
    )

    inventory = ''
    if is_detailed:
        inventory_content = _endpoint_inventory(result, endpoints_by_host, new_endpoints, old_endpoints)
        if not disable_sitemap:
            inventory_content += _path_map(endpoints_by_host)
        inventory = f"""
        <section class="report-section" id="endpoints">
            <div class="section-heading"><span class="section-number">03 / DETAIL</span><h2>Endpoint inventory</h2><p>One row per normalized host and path.</p></div>
            <div class="section-body">{inventory_content}</div>
        </section>"""

    metadata = ''
    if is_detailed and (organizer_html or annotations_html):
        metadata = f"""
        <section class="report-section" id="notes">
            <div class="section-heading"><span class="section-number">04 / CONTEXT</span><h2>Linked notes</h2><p>Only metadata linked to selected requests is shown.</p></div>
            <div class="section-body">{organizer_html}{annotations_html}</div>
        </section>"""

    nav = '<a href="#activity">Activity</a><a href="#traffic">Traffic</a>'
    if is_detailed:
        nav += '<a href="#endpoints">Endpoints</a>'
    if metadata:
        nav += '<a href="#notes">Notes</a>'
    nav += '<a href="#method">Reading notes</a>'
    source_number = "05" if metadata else "04" if is_detailed else "03"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>SlingTrace report — {_text(result.filename)}</title>
    <style>{REPORT_CSS}</style>
</head>
<body>
<div class="page" id="top">
    <header class="report-header">
        <div class="brand-row">
            <div class="brand"><span class="brand-mark" aria-hidden="true"></span>SlingTrace <span class="brand-origin">Elah Project / TRACE</span></div>
            <span class="report-number">{_text(report_type)} report</span>
        </div>
        <div class="header-main">
            <div><p class="eyebrow">Selected traffic</p><h1>HTTP activity report</h1>
            <p class="header-subtitle">Selected HTTP traffic from <span class="source-file mono">{_text(result.filename)}</span>.</p></div>
            <div class="header-aside">Generated<strong>{generated}</strong></div>
        </div>
    </header>
    <div class="period-row"><strong>Selected target period · {selected_range}</strong>
        <span>{source_range}</span></div>
    <dl class="snapshot" aria-label="Selected traffic summary">
        <div class="snapshot-item"><dt>Requests in scope</dt><dd>{len(entries):,}</dd><small>{source_kind}</small></div>
        <div class="snapshot-item"><dt>Endpoints</dt><dd>{endpoint_count:,}</dd><small>normalized paths</small></div>
        <div class="snapshot-item"><dt>Target hosts</dt><dd>{len(result.in_scope_hosts):,}</dd><small>selected origins</small></div>
        <div class="snapshot-item"><dt>Sessions</dt><dd>{len(result.sessions):,}</dd><small>{session_note}</small></div>
    </dl>
    <nav class="report-nav" aria-label="Report sections">{nav}</nav>
    <main class="report-body">
        <section class="report-section" id="activity">
            <div class="section-heading"><span class="section-number">01 / TIME</span><h2>Activity</h2><p>UTC request times and session boundaries.</p></div>
            <div class="section-body">{_activity(result, entries)}</div>
        </section>
        <section class="report-section" id="traffic">
            <div class="section-heading"><span class="section-number">02 / MIX</span><h2>Traffic profile</h2><p>Counts reflect the selected target requests.</p></div>
            <div class="section-body">{_traffic(entries)}</div>
        </section>
        {inventory}
        {metadata}
        <section class="report-section" id="method">
            <div class="section-heading"><span class="section-number">{source_number} / SOURCE</span><h2>Reading notes</h2><p>Extraction limits and time coverage.</p></div>
            <div class="section-body">{_quality(result, selected_period)}</div>
        </section>
    </main>
    <footer class="report-footer"><span>SlingTrace / Elah Project</span><a href="#top">Back to top ↑</a></footer>
</div>
{f'<script>{REPORT_JS}</script>' if is_detailed else ''}
</body>
</html>"""
