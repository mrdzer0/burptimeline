"""Report generation and endpoint signals for selected Burp traffic."""

import json
from html import escape as _escape_html
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from pathlib import Path
from burp_timeline_parser import ParseResult, aggregate_endpoints
from report_dataset import linked_metadata_for_entries
from report_executive import render_executive_report
from report_page import render_report


_HTTP_METHOD_CLASSES = {"get", "post", "put", "delete", "patch", "options", "head", "trace", "connect"}


def _method_class(method) -> str:
    """Return a fixed CSS token for an untrusted method label."""
    token = str(method or "").lower()
    return token if token in _HTTP_METHOD_CLASSES else "other"


def generate_html_report(result: ParseResult, output_path: str = "report.html", report_type: str = "detailed", disable_sitemap: bool = False):
    """Write a self-contained report and its provenance manifest."""
    endpoints = aggregate_endpoints(result.in_scope_entries)
    if report_type == "executive":
        html = render_executive_report(result, endpoints)
    else:
        annotations, organizer_items = linked_metadata_for_entries(
            result.annotations, result.organizer_items, result.entries
        )
        html = render_report(
            result,
            endpoints,
            prepare_new_endpoints(result, endpoints),
            prepare_old_endpoints(result, endpoints),
            _organizer_section(organizer_items, annotations),
            _annotations_section(annotations, organizer_items),
            report_type=report_type,
            disable_sitemap=disable_sitemap,
        )
    output = Path(output_path)
    output.write_text(html, encoding="utf-8")
    if result.manifest:
        manifest = output.with_suffix('.manifest.json')
        with manifest.open('w', encoding='utf-8') as file:
            json.dump(result.manifest.to_dict(), file, indent=2)
            file.write('\n')
    print(f"[*] Report saved to: {output}")
    return str(output)


def prepare_new_endpoints(result: ParseResult, endpoints_by_host: dict) -> list:
    """Return endpoints first seen within the selected period's trailing window.

    Uses the selected target period's end as the reference point so the window is
    relative to the testing period, not today's date.
    """
    selected_end = result.selected_period.end
    if not selected_end:
        return []

    days = getattr(result, 'custom_new_days', 7)
    cutoff = selected_end - timedelta(days=days)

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

def _organizer_section(organizer_items, annotations=None):
    """Generate HTML for Organizer collections section."""
    if not organizer_items:
        return ''

    # Cross-reference only when both extractions identify the same metadata item.
    annot_notes = {}
    if annotations:
        for a in annotations:
            if a.collection and a.linked_record_id and a.record_id:
                key = (a.collection.lower(), a.linked_record_id, a.record_id)
                if a.note and key not in annot_notes:
                    annot_notes[key] = a.note

    # Group items by collection
    by_collection = defaultdict(list)
    for item in organizer_items:
        by_collection[item.collection].append(item)

    collection_blocks = []
    for coll_name, items in sorted(by_collection.items()):
        rows = []
        for i, item in enumerate(items, 1):
            method_cls = _method_class(item.method)
            path_escaped = _escape_html(item.path or '/', quote=True)
            host_escaped = _escape_html(item.host, quote=True) if item.host else '—'

            # Try item's own note first, then fall back to cross-referenced annotation
            note_text = item.note
            if not note_text and item.linked_record_id and item.record_id:
                key = (coll_name.lower(), item.linked_record_id, item.record_id)
                note_text = annot_notes.get(key, '')

            note_html = (
                f'<span class="annot-note annot-note-sm">{_escape_html(note_text, quote=True)}</span>'
                if note_text else '—'
            )
            status_html = f'<span class="status-{item.status_code // 100}xx">{item.status_code}</span>' if item.status_code else '—'

            rows.append(f"""                    <tr>
                        <td>{i}</td>
                        <td><span class="badge badge-{method_cls}">{_escape_html(item.method or '—', quote=True)}</span></td>
                        <td class="mono">{host_escaped}</td>
                        <td class="mono path-cell">{path_escaped}</td>
                        <td class="center">{status_html}</td>
                        <td>{note_html}</td>
                    </tr>""")

        collection_blocks.append(f"""
        <div class="org-collection">
            <h4><span class="annot-coll">{_escape_html(coll_name, quote=True)}</span> <span class="org-count">· {len(items)} items</span></h4>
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

    return f"""    <div class="metadata-block">
        <h3>Organizer collections <span class="org-count">· {len(organizer_items)} items</span></h3>
{''.join(collection_blocks)}
    </div>"""


def _annotations_section(annotations, organizer_items=None):
    """Generate HTML for Burp annotations/notes section.

    Excludes a note only when the Organizer represents the same source record.
    """
    if not annotations:
        return ''

    # A shared request or note text alone is not enough to establish identity.
    organizer_keys = set()
    if organizer_items:
        for oi in organizer_items:
            if not oi.linked_record_id or not oi.record_id:
                continue
            note = oi.note
            if not note:
                note = next((a.note for a in annotations
                             if a.linked_record_id == oi.linked_record_id
                             and a.collection.lower() == oi.collection.lower()
                             and a.record_id == oi.record_id), '')
            organizer_keys.add((oi.collection.lower(), oi.linked_record_id, oi.record_id, note))

    # Filter out annotations already shown in Organizer Collections
    filtered = []
    for a in annotations:
        if a.collection and a.linked_record_id and a.record_id:
            key = (a.collection.lower(), a.linked_record_id, a.record_id, a.note)
            if key in organizer_keys:
                continue  # already shown in Organizer section
        filtered.append(a)

    if not filtered:
        return ''

    rows = []
    for i, a in enumerate(filtered, 1):
        method_cls = _method_class(a.method)
        note_escaped = _escape_html(a.note, quote=True)
        path_escaped = _escape_html(a.path or '/', quote=True)
        host_escaped = _escape_html(a.host, quote=True) if a.host else '—'

        rows.append(f"""                    <tr>
                        <td>{i}</td>
                        <td class="annot-note">{note_escaped}</td>
                        <td><span class="badge badge-{method_cls}">{_escape_html(a.method or '—', quote=True)}</span></td>
                        <td class="mono">{host_escaped}</td>
                        <td class="mono path-cell">{path_escaped}</td>
                    </tr>""")

    return f"""    <div class="metadata-block">
        <h3>Annotations <span class="org-count">· {len(filtered)} notes</span></h3>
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
    </div>"""


def prepare_old_endpoints(result: ParseResult, endpoints_by_host: dict) -> list:
    """Find endpoints that haven't been seen within the trailing custom_old_days."""
    selected_end = result.selected_period.end
    if not selected_end:
        return []

    days = getattr(result, 'custom_old_days', 30)
    cutoff = selected_end - timedelta(days=days)

    old_eps = []
    for host, eps in endpoints_by_host.items():
        for ep in eps:
            if ep.last_seen and ep.last_seen < cutoff:
                old_eps.append(ep)

    old_eps.sort(key=lambda e: e.last_seen if e.last_seen else datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    return old_eps
