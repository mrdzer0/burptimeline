"""A compact, printable view of the traffic selected for one report."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
from heapq import nsmallest
from math import ceil

from host_scope import split_host_port
from report_style import REPORT_CSS


EXECUTIVE_CSS = """
.executive-page .report-header { padding-bottom: 30px; }
.executive-page .brand-row { padding-bottom: 20px; }
.executive-page .header-main { padding-top: 26px; }
.executive-page h1 { font-size: clamp(30px, 3.8vw, 44px); }
.executive-body { padding: 0 44px 26px; }
.executive-section { padding: 27px 0 31px; border-bottom: 1px solid var(--line); }
.executive-section h2 { margin: 0; font-size: 20px; line-height: 1.25; letter-spacing: -.025em; }
.executive-section > p { max-width: 760px; margin: 5px 0 18px; color: var(--muted); font-size: 12px; }
.executive-stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 16px; margin: 0; }
.executive-stats > div { padding: 16px 0 14px; border-top: 3px solid var(--sky-blue-light); }
.executive-stats > div:first-child { border-color: var(--amber-flame); }
.executive-stats dt { color: var(--muted); font-size: 11px; }
.executive-stats dd { margin: 3px 0 0; font-size: 29px; font-weight: 650; line-height: 1.15; font-variant-numeric: tabular-nums; }
.executive-notes { display: flex; flex-wrap: wrap; gap: 6px 20px; margin-top: 18px; color: var(--muted); font-size: 11px; }
.executive-notes strong { color: var(--ink); }
.host-comparison { width: 100%; }
.host-comparison th, .host-comparison td { padding-inline: 8px; }
.host-comparison th:first-child, .host-comparison td:first-child { padding-left: 0; }
.host-comparison th:last-child, .host-comparison td:last-child { padding-right: 0; }
.host-name { display: block; font-weight: 650; overflow-wrap: anywhere; }
.host-parent { display: block; color: var(--muted); font-size: 10px; overflow-wrap: anywhere; }
.host-share { min-width: 100px; }
.host-share span { display: block; margin-top: 4px; height: 4px; background: var(--soft); }
.host-share i { display: block; width: var(--share); height: 100%; background: var(--blue-green); }
.matrix-readout { display: flex; flex-wrap: wrap; gap: 4px 22px; margin: 0 0 18px; font-size: 12px; }
.matrix-readout strong { color: var(--deep-space-blue); font-size: 16px; font-variant-numeric: tabular-nums; }
.matrix-main { min-width: 0; }
.matrix-digest { margin: 0; padding: 0; list-style: none; }
.matrix-item { display: grid; grid-template-columns: 26px minmax(0, 1fr); gap: 10px; padding: 17px 0 19px; border-top: 1px solid var(--line); }
.matrix-item:first-child { border-top-color: #a9bfca; }
.matrix-index { padding-top: 3px; color: var(--blue-green); font: 600 12px/1.4 ui-monospace, "SFMono-Regular", Consolas, monospace; }
.matrix-item-body { min-width: 0; }
.matrix-item-heading { display: flex; justify-content: space-between; align-items: baseline; gap: 10px; }
.matrix-item-heading strong { font-size: 13px; font-weight: 650; overflow-wrap: anywhere; }
.matrix-item-heading small { flex-shrink: 0; color: var(--muted); font-size: 11px; }
.matrix-host-list { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px 16px; margin-top: 12px; }
.matrix-host-list > span { display: flex; justify-content: space-between; gap: 8px; min-width: 0; padding-left: 8px; border-left: 2px solid var(--sky-blue-light); font-size: 11px; }
.matrix-host-list .mono { min-width: 0; overflow-wrap: anywhere; }
.matrix-host-list b { flex-shrink: 0; color: var(--deep-space-blue); font-size: 12px; font-variant-numeric: tabular-nums; }
.matrix-host-list .matrix-host-more { align-self: center; padding-left: 0; border: 0; color: var(--muted); }
.matrix-full { margin-top: 8px; border-top: 1px solid #a9bfca; }
.matrix-full > summary { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; padding: 15px 0; color: var(--deep-space-blue); cursor: pointer; font-size: 12px; font-weight: 650; list-style: none; }
.matrix-full > summary::-webkit-details-marker { display: none; }
.matrix-full > summary span::before { content: "+"; display: inline-block; width: 20px; color: var(--blue-green); font-size: 16px; font-weight: 400; }
.matrix-full[open] > summary span::before { content: "−"; }
.matrix-full > summary:hover span { text-decoration: underline; text-underline-offset: 3px; }
.matrix-full > summary:focus-visible { outline: 2px solid var(--blue-green); outline-offset: 3px; }
.matrix-full > summary small { color: var(--muted); font-size: 11px; font-weight: 400; }
.matrix-full[open] > summary { border-bottom: 1px solid var(--line); }
.matrix-full .matrix-wrap { margin-top: 8px; }
.matrix-wrap { max-height: 440px; overflow: auto; border-block: 1px solid var(--line); }
.matrix-table { width: max-content; min-width: 100%; }
.matrix-table thead th { position: sticky; top: 0; z-index: 2; background: var(--paper); }
.matrix-table thead th:first-child { left: 0; z-index: 3; }
.matrix-table tbody th { position: sticky; left: 0; z-index: 1; min-width: 220px; max-width: 310px; background: var(--paper); text-align: left; text-transform: none; letter-spacing: 0; }
.matrix-table tbody tr:hover th { background: #f6fafb; }
.matrix-table .matrix-host { min-width: 135px; max-width: 170px; overflow-wrap: anywhere; white-space: normal; text-transform: none; letter-spacing: 0; }
.matrix-table .matrix-cell { min-width: 135px; text-align: center; font-variant-numeric: tabular-nums; }
.matrix-hit { display: inline-block; min-width: 40px; padding: 2px 7px; background: #eaf3f7; color: var(--deep-space-blue); font-weight: 650; }
.matrix-miss { color: #839aa6; }
.matrix-path { display: block; font-size: 11px; font-weight: 650; overflow-wrap: anywhere; }
.matrix-paths { margin-top: 7px; font-size: 11px; }
.matrix-paths summary { width: fit-content; color: var(--muted); cursor: pointer; text-decoration: underline; text-underline-offset: 2px; }
.matrix-paths ul { margin: 8px 0 0; padding: 0; list-style: none; }
.matrix-paths li + li { margin-top: 9px; }
.matrix-paths b, .matrix-paths code { display: block; overflow-wrap: anywhere; }
.matrix-paths b { color: var(--muted); font: 600 10px/1.4 "Segoe UI", ui-sans-serif, system-ui, sans-serif; }
.matrix-paths code { margin-top: 2px; font-size: 10px; font-weight: 400; }
.matrix-paths small { color: var(--muted); }
.matrix-hint { margin: 0 0 9px; color: var(--muted); font-size: 11px; }
.activity-summary { display: flex; flex-wrap: wrap; gap: 10px 28px; margin-bottom: 18px; color: var(--muted); font-size: 12px; }
.activity-summary strong { display: block; color: var(--ink); font-size: 14px; }
.activity-map { display: grid; gap: 8px; margin: 0; padding: 0; list-style: none; }
.activity-map li { display: grid; grid-template-columns: minmax(140px, 190px) minmax(24px, 1fr) 70px; gap: 12px; align-items: center; font-size: 11px; }
.activity-map .bar-track { height: 10px; }
.activity-map .bar-fill { background: var(--blue-green); }
.activity-map li strong { text-align: right; font-variant-numeric: tabular-nums; }
.brief-sheet { margin: 16px 44px 38px; padding: 22px 0 0; border-top: 3px solid var(--deep-space-blue); }
.brief-masthead { display: flex; justify-content: space-between; gap: 15px; margin-bottom: 28px; color: var(--muted); font-size: 10px; letter-spacing: .04em; }
.brief-masthead strong { color: var(--deep-space-blue); font-weight: 700; }
.brief-heading { display: flex; justify-content: space-between; align-items: end; gap: 22px; margin-bottom: 26px; }
.brief-sheet h2 { margin: 0; font-size: clamp(27px, 3vw, 36px); line-height: 1.1; letter-spacing: -.045em; }
.brief-period { max-width: 290px; text-align: right; font-size: 11px; }
.brief-period span, .brief-period strong { display: block; }
.brief-period span { color: var(--muted); }
.brief-period strong { margin-top: 3px; font-weight: 650; }
.brief-print-hint { margin: 7px 0 0; color: var(--muted); font-size: 11px; }
.brief-content { display: grid; grid-template-columns: minmax(0, 1.7fr) minmax(225px, .75fr); gap: 36px; padding: 25px 0 28px; border-block: 1px solid var(--line); }
.brief-lead { max-width: 620px; margin: 0; font-size: clamp(19px, 2.2vw, 25px); line-height: 1.35; letter-spacing: -.025em; }
.brief-lead strong { color: var(--deep-space-blue); font-weight: 700; }
.brief-narrative p + p { margin-top: 18px; }
.brief-activity, .brief-filter-note { max-width: 610px; color: var(--muted); font-size: 12px; line-height: 1.6; }
.brief-facts { margin: 0; padding-left: 24px; border-left: 1px solid var(--line); }
.brief-facts div + div { margin-top: 17px; padding-top: 15px; border-top: 1px solid var(--line); }
.brief-facts dt { color: var(--muted); font-size: 11px; }
.brief-facts dd { margin: 3px 0 0; font-size: 14px; font-weight: 650; line-height: 1.35; overflow-wrap: anywhere; }
.brief-provenance { display: grid; grid-template-columns: minmax(0, 1.7fr) minmax(225px, .75fr); gap: 36px; margin: 0; padding: 17px 0; border-bottom: 1px solid var(--line); }
.brief-provenance dt { color: var(--muted); font-size: 10px; }
.brief-provenance dd { margin: 3px 0 0; font-size: 11px; font-weight: 600; overflow-wrap: anywhere; }
.brief-limit { max-width: 850px; margin: 16px 0 0; color: var(--muted); font-size: 11px; line-height: 1.6; }
@media (max-width: 760px) {
  .executive-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .host-comparison th:nth-child(4), .host-comparison td:nth-child(4) { display: none; }
}
@media (max-width: 620px) {
  .executive-body { padding: 0 22px 18px; }
  .executive-section { padding: 23px 0; }
  .executive-stats { gap: 10px; }
  .executive-stats dd { font-size: 24px; }
  .host-comparison th:nth-child(5), .host-comparison td:nth-child(5) { display: none; }
  .matrix-table tbody th { min-width: 165px; max-width: 220px; }
  .matrix-table .matrix-host, .matrix-table .matrix-cell { min-width: 110px; }
  .matrix-item-heading { display: block; }
  .matrix-item-heading small { display: block; margin-top: 3px; }
  .matrix-host-list { grid-template-columns: 1fr; }
  .activity-map li { grid-template-columns: minmax(95px, 135px) minmax(15px, 1fr) 56px; gap: 8px; }
  .brief-sheet { margin: 12px 22px 30px; padding-top: 17px; }
  .brief-masthead { margin-bottom: 20px; }
  .brief-heading { display: block; margin-bottom: 20px; }
  .brief-period { margin-top: 18px; text-align: left; }
  .brief-content { grid-template-columns: 1fr; gap: 20px; padding: 20px 0; }
  .brief-facts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; padding: 18px 0 0; border-left: 0; border-top: 1px solid var(--line); }
  .brief-facts div + div { margin: 0; padding: 0; border: 0; }
  .brief-facts div:first-child { grid-column: 1 / -1; }
  .brief-provenance { grid-template-columns: 1fr; gap: 12px; }
}
@media print {
  @page { size: A4; margin: 14mm; }
  .executive-page { min-height: 0; border: 0; }
  .executive-page > :not(.brief-sheet) { display: none; }
  .brief-sheet { margin: 0; padding: 14px 0 0; border-top: 3px solid var(--deep-space-blue); break-inside: avoid; }
  .brief-sheet h2 { font-size: 30px; }
  .brief-content { grid-template-columns: minmax(0, 1.7fr) minmax(225px, .75fr); }
  .brief-facts { display: block; padding: 0 0 0 24px; border-top: 0; border-left: 1px solid var(--line); }
  .brief-facts div + div { margin-top: 17px; padding-top: 15px; border-top: 1px solid var(--line); }
  .brief-provenance { grid-template-columns: minmax(0, 1.7fr) minmax(225px, .75fr); }
  .brief-print-hint { display: none; }
}
"""


def _text(value) -> str:
    return escape(str(value), quote=True)


def _count(value: int, singular: str, plural: str | None = None) -> str:
    return f"{value:,} {singular if value == 1 else (plural or singular + 's')}"


def _date(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, datetime):
        value = value.astimezone(timezone.utc)
    return value.strftime("%d %b %Y")


def _period(period) -> str:
    if period.start is None:
        return "No usable request times"
    start, end = _date(period.start), _date(period.end)
    return f"{start} UTC" if start == end else f"{start} – {end} UTC"


def _parent_host(host, hosts) -> str:
    name, port, is_ip = split_host_port(host)
    if is_ip:
        return ""
    parents = []
    for other in hosts:
        other_name, other_port, other_is_ip = split_host_port(other)
        if not other_is_ip and port == other_port and name.endswith("." + other_name):
            parents.append(other)
    return max(parents, key=len, default="")


def _host_table(entries, endpoints_by_host) -> str:
    grouped = defaultdict(list)
    for entry in entries:
        grouped[entry.host.lower()].append(entry)
    total = len(entries) or 1
    rows = []
    for host, host_entries in sorted(grouped.items(), key=lambda pair: (-len(pair[1]), pair[0])):
        timed = [entry.timestamp for entry in host_entries if entry.timestamp]
        first_last = f"{_date(min(timed))} / {_date(max(timed))}" if timed else "No request times"
        parent = _parent_host(host, grouped)
        parent_line = f'<small class="host-parent">Subdomain of {_text(parent)}</small>' if parent else ""
        count = len(host_entries)
        share = count * 100 / total
        responses = sum(entry.response_link != "unknown" for entry in host_entries)
        rows.append(
            '<tr>'
            f'<td><span class="host-name mono">{_text(host)}</span>{parent_line}</td>'
            f'<td class="align-right">{count:,}</td>'
            f'<td class="align-right">{len(endpoints_by_host.get(host, [])):,}</td>'
            f'<td class="align-right">{responses:,}</td>'
            f'<td>{first_last}</td>'
            f'<td class="host-share">{share:.1f}%<span><i style="--share:{share:.1f}%"></i></span></td>'
            '</tr>'
        )
    if not rows:
        return '<p class="empty-state">No requests in the selected target scope.</p>'
    return (
        '<div class="table-wrap"><table class="host-comparison"><thead><tr>'
        '<th>Host</th><th class="align-right">Requests</th>'
        '<th class="align-right">Endpoints</th><th class="align-right">Responses</th>'
        '<th>First / last · UTC</th><th>Traffic share</th>'
        '</tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div>'
    )


def _raw_path_examples(path, matches) -> str:
    if not any(endpoint.observed_paths != {path} for endpoint in matches.values()):
        return ''
    examples = []
    for host, endpoint in sorted(matches.items()):
        paths = nsmallest(3, endpoint.observed_paths)
        omitted = len(endpoint.observed_paths) - len(paths)
        raw_paths = ''.join(f'<code>{_text(raw)}</code>' for raw in paths)
        more = f'<small>+{omitted:,} more raw paths</small>' if omitted else ''
        examples.append(f'<li><b>{_text(host)}</b>{raw_paths}{more}</li>')
    return (
        '<details class="matrix-paths"><summary>Raw path examples</summary>'
        '<ul>' + ''.join(examples) + '</ul></details>'
    )


def _matrix_digest(rows) -> str:
    items = []
    for index, (path, matches) in enumerate(rows, 1):
        total = sum(endpoint.count for endpoint in matches.values())
        host_rows = []
        for host, endpoint in sorted(matches.items(), key=lambda item: (-item[1].count, item[0]))[:4]:
            host_rows.append(
                '<span><span class="mono">'
                f'{_text(host)}</span><b>{endpoint.count:,}</b></span>'
            )
        if len(matches) > 4:
            host_rows.append(f'<span class="matrix-host-more">+{len(matches) - 4:,} more hosts in full matrix</span>')
        items.append(
            '<li class="matrix-item">'
            f'<span class="matrix-index">{index:02d}</span>'
            '<div class="matrix-item-body"><div class="matrix-item-heading">'
            f'<strong class="mono">{_text(path)}</strong>'
            f'<small>{_count(len(matches), "host")} · {_count(total, "request")}</small>'
            '</div><div class="matrix-host-list">' + ''.join(host_rows) + '</div>'
            + _raw_path_examples(path, matches) + '</div></li>'
        )
    return '<ol class="matrix-digest" aria-label="Most shared endpoint patterns">' + ''.join(items) + '</ol>'


def _matrix_table(rows, hosts) -> str:
    headings = ''.join(f'<th scope="col" class="matrix-host mono">{_text(host)}</th>' for host in hosts)
    body = []
    for path, matches in rows:
        cells = []
        for host in hosts:
            endpoint = matches.get(host)
            if endpoint is None:
                cells.append('<td class="matrix-cell"><span class="matrix-miss" aria-label="Not observed">—</span></td>')
                continue
            methods = ', '.join(sorted(endpoint.methods))
            label = f"{_count(endpoint.count, 'request')}; methods: {methods}"
            cells.append(
                '<td class="matrix-cell">'
                f'<span class="matrix-hit" title="{_text(label)}" aria-label="{_text(label)}">{endpoint.count:,}</span>'
                '</td>'
            )
        body.append(
            '<tr><th scope="row"><span class="matrix-path mono">'
            f'{_text(path)}</span>{_raw_path_examples(path, matches)}</th>'
            + ''.join(cells) + '</tr>'
        )
    return (
        '<div class="matrix-wrap"><table class="matrix-table" aria-label="Shared endpoint patterns by host"><thead><tr>'
        '<th scope="col">Endpoint pattern</th>' + headings + '</tr></thead><tbody>'
        + ''.join(body) + '</tbody></table></div>'
    )


def _endpoint_matrix(endpoints_by_host) -> tuple[str, int]:
    by_path = defaultdict(dict)
    for host, endpoints in endpoints_by_host.items():
        for endpoint in endpoints:
            by_path[endpoint.normalized_path][host] = endpoint
    shared = [(path, matches) for path, matches in by_path.items() if len(matches) > 1]
    shared.sort(key=lambda item: (-len(item[1]), -sum(ep.count for ep in item[1].values()), item[0]))
    shared_label = "pattern" if len(shared) == 1 else "patterns"
    readout = (
        '<div class="matrix-readout">'
        f'<span><strong>{len(shared):,}</strong> {shared_label} on multiple hosts</span>'
        '</div>'
    )
    if len(endpoints_by_host) < 2:
        return '<p class="empty-state">Select at least two hosts to compare endpoint paths.</p>', 0
    if not shared:
        return '<p class="empty-state">No endpoint pattern was observed on more than one selected host.</p>', 0
    hosts = sorted(endpoints_by_host)
    scroll_hint = '<p class="matrix-hint">Scroll sideways to compare every host.</p>' if len(hosts) > 5 else ''
    full_matrix = (
        '<details class="matrix-full"><summary><span>Full host matrix</span>'
        f'<small>{_count(len(shared), "pattern")} · {_count(len(hosts), "host")}</small></summary>'
        + scroll_hint + _matrix_table(shared, hosts) + '</details>'
    )
    return readout + '<div class="matrix-main">' + _matrix_digest(shared[:8]) + full_matrix + '</div>', len(shared)


def _activity_map(entries) -> tuple[str, Counter, int]:
    days = Counter(entry.timestamp.astimezone(timezone.utc).date() for entry in entries if entry.timestamp)
    if not days:
        return '<p class="empty-state">No usable request times. Activity cannot be placed on a timeline.</p>', days, 1
    first, last = min(days), max(days)
    width_days = max(1, ceil(((last - first).days + 1) / 18))
    buckets = Counter()
    for day, count in days.items():
        buckets[(day - first).days // width_days] += count
    maximum = max(buckets.values())
    rows = []
    for index in range((last - first).days // width_days + 1):
        start = first + timedelta(days=index * width_days)
        end = min(last, start + timedelta(days=width_days - 1))
        label = _date(start) if start == end else f"{_date(start)} – {_date(end)}"
        count = buckets[index]
        rows.append(
            '<li>'
            f'<span>{label}</span>'
            f'<span class="bar-track"><span class="bar-fill" style="--bar-width:{100 * count / maximum:.1f}%"></span></span>'
            f'<strong>{count:,}</strong>'
            '</li>'
        )
    peak_day, peak_count = min(days.items(), key=lambda item: (-item[1], item[0]))
    summary = (
        '<div class="activity-summary">'
        f'<span><strong>{_count(len(days), "active UTC day")}</strong>with recorded or estimated request times</span>'
        f'<span><strong>{_date(peak_day)} · {_count(peak_count, "request")}</strong>busiest observed day</span>'
        '</div>'
    )
    return summary + '<ol class="activity-map" aria-label="Requests by UTC time period">' + ''.join(rows) + '</ol>', days, width_days


def render_executive_report(result, endpoints_by_host) -> str:
    entries = result.in_scope_entries
    period = result.selected_period
    endpoint_count = sum(len(items) for items in endpoints_by_host.values())
    responses = sum(entry.response_link != "unknown" for entry in entries)
    undated = sum(entry.timestamp is None for entry in entries)
    inferred = sum(entry.timestamp_source == "inferred" for entry in entries)
    map_html, days, bucket_days = _activity_map(entries)
    matrix_html, shared_count = _endpoint_matrix(endpoints_by_host)
    hosts = Counter(entry.host.lower() for entry in entries)
    top_host, top_count = hosts.most_common(1)[0] if hosts else (None, 0)
    peak_day, peak_count = min(days.items(), key=lambda item: (-item[1], item[0])) if days else (None, 0)
    native_history = bool(result.manifest and result.manifest.source_format == "burp-proxy-history-v1")
    source_kind = (
        "Proxy HTTP history" if native_history else
        "HTTP candidates from a partial project scan" if result.manifest else
        "Selected HTTP entries"
    )
    static_excluded = result.manifest.excluded_static_asset_records if result.manifest else 0
    date_excluded = result.manifest.excluded_undated_records if result.manifest else 0
    top_host_copy = f"{_text(top_host)} ({_count(top_count, 'request')})" if top_host else "No selected host traffic"
    peak_copy = f"{_date(peak_day)} ({_count(peak_count, 'request')})" if peak_day else "Unavailable"
    time_copy = (
        f"Timed requests appear on {_count(len(days), 'UTC day')}. The busiest observed day is {peak_copy}."
        if days else "No request times were available, so activity dates cannot be compared."
    )
    source_note = (
        "This snapshot describes selected traffic. It does not measure completed test cases or establish security findings. "
        "Other Burp tools are outside the native Proxy history reader."
        if native_history else
        "This snapshot is based on an exploratory scan of the project file. Counts may be incomplete and do not measure completed test cases or security findings."
        if result.manifest else
        "This snapshot describes the provided HTTP entries; their source format is not recorded. It does not measure completed test cases or security findings."
    )
    diagnostic_note = (
        f" {_count(result.warning_count, 'parser diagnostic')} {'is' if result.warning_count == 1 else 'are'} recorded in the companion manifest."
        if result.manifest else ""
    )
    exclusions = []
    if static_excluded:
        exclusions.append(_count(static_excluded, "static asset request"))
    if date_excluded:
        exclusions.append(f"{_count(date_excluded, 'request')} without time")
    filter_note = f'<p class="brief-filter-note">{" and ".join(exclusions)} were excluded by selected filters.</p>' if exclusions else ""
    bucket_label = "day" if bucket_days == 1 else "days"
    overlap_note = (
        f"{_count(shared_count, 'endpoint pattern')} appeared on multiple selected hosts."
        if len(hosts) > 1 else "Cross-host overlap needs at least two selected hosts."
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>SlingTrace executive summary — {_text(result.filename)}</title>
    <style>{REPORT_CSS}{EXECUTIVE_CSS}</style>
</head>
<body>
<div class="page executive-page" id="top">
    <header class="report-header">
        <div class="brand-row"><div class="brand"><span class="brand-mark" aria-hidden="true"></span>SlingTrace <span class="brand-origin">Elah Project / TRACE</span></div><span class="report-number">Executive summary</span></div>
        <div class="header-main"><div><p class="eyebrow">Project snapshot</p><h1>Selected HTTP activity</h1><p class="header-subtitle">From <span class="source-file mono">{_text(result.filename)}</span></p></div><div class="header-aside">Selected period<strong>{_period(period)}</strong></div></div>
    </header>
    <nav class="report-nav" aria-label="Report sections"><a href="#overview">Overview</a><a href="#hosts">Hosts</a><a href="#matrix">Endpoint matrix</a><a href="#activity">Activity</a><a href="#brief">One-page brief</a></nav>
    <main class="executive-body">
        <section class="executive-section" id="overview"><h2>Executive overview</h2><p>Selected traffic from this capture, after target and report filters.</p>
            <dl class="executive-stats"><div><dt>Requests</dt><dd>{len(entries):,}</dd></div><div><dt>Endpoints</dt><dd>{endpoint_count:,}</dd></div><div><dt>Hosts</dt><dd>{len(hosts):,}</dd></div><div><dt>Linked responses</dt><dd>{responses:,}</dd></div></dl>
            <div class="executive-notes"><span><strong>{_period(period)}</strong> selected period</span><span><strong>{undated:,}</strong> requests without usable time</span><span><strong>{inferred:,}</strong> estimated times</span></div>
        </section>
        <section class="executive-section" id="hosts"><h2>Hosts and subdomains</h2><p>Each row describes one observed host. Parent labels appear only when that parent host is also in this selection.</p>{_host_table(entries, endpoints_by_host)}</section>
        <section class="executive-section" id="matrix"><h2>Endpoints across hosts</h2><p>Compare observed endpoint patterns across the selected hosts. Counts show captured requests, not identical application behavior. The full matrix includes every shared pattern; raw path examples omit query strings.</p>{matrix_html}</section>
        <section class="executive-section" id="activity"><h2>Activity map</h2><p>Request counts by UTC period. Each bar covers {bucket_days:,} {bucket_label}; gaps contain no timed requests. This is traffic volume, not working hours.</p>{map_html}</section>
    </main>
    <section class="brief-sheet" id="brief" aria-label="One-page brief">
        <div class="brief-masthead"><strong>SlingTrace / Elah Project</strong><span>Selected HTTP traffic · UTC</span></div>
        <div class="brief-heading"><div><h2>One-page brief</h2><p class="brief-print-hint">Print or save this page as PDF to keep just the brief.</p></div><div class="brief-period"><span>Selected period</span><strong>{_period(period)}</strong></div></div>
        <div class="brief-content">
            <div class="brief-narrative"><p class="brief-lead">The selected capture contains <strong>{_count(len(entries), 'request')}</strong> across {_count(len(hosts), 'host')} and {_count(endpoint_count, 'endpoint')}.</p><p class="brief-activity">{time_copy}</p><p class="brief-activity">{overlap_note}</p>{filter_note}</div>
            <dl class="brief-facts"><div><dt>Most active host</dt><dd>{top_host_copy}</dd></div><div><dt>Linked responses</dt><dd>{responses:,} of {len(entries):,}</dd></div><div><dt>Time coverage</dt><dd>{len(entries) - undated:,} timed · {undated:,} without time</dd></div></dl>
        </div>
        <dl class="brief-provenance"><div><dt>Source file</dt><dd class="mono">{_text(result.filename)}</dd></div><div><dt>Reader</dt><dd>{_text(source_kind)}</dd></div></dl>
        <p class="brief-limit">{source_note}{diagnostic_note}</p>
    </section>
    <footer class="report-footer"><span>SlingTrace / Elah Project</span><a href="#top">Back to top ↑</a></footer>
</div>
</body>
</html>"""
