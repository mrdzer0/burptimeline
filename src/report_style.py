"""Styles embedded in exported reports so they remain readable offline."""

REPORT_CSS = """
:root {
  --sky-blue-light: #8ecae6ff;
  --blue-green: #219ebcff;
  --deep-space-blue: #023047ff;
  --amber-flame: #ffb703ff;
  --princeton-orange: #fb8500ff;
  --page: #f3f7f9;
  --paper: #fff;
  --ink: #023047;
  --muted: #536e7b;
  --line: #d6e2e8;
  --soft: #eaf3f7;
  color-scheme: light;
}

* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body { margin: 0; min-width: 320px; background: var(--page); color: var(--ink); font: 14px/1.55 "Segoe UI", ui-sans-serif, system-ui, sans-serif; }
a { color: var(--deep-space-blue); text-underline-offset: 3px; }
a:focus-visible, summary:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible { outline: 2px solid var(--princeton-orange); outline-offset: 2px; }
[hidden] { display: none !important; }
.mono, code { font-family: ui-monospace, "SFMono-Regular", Consolas, monospace; }
.page { max-width: 1180px; min-height: 100vh; margin: 0 auto; background: var(--paper); border-inline: 1px solid var(--line); }

.report-header { padding: 24px 44px 38px; background: var(--deep-space-blue); color: var(--paper); }
.brand-row { display: flex; justify-content: space-between; gap: 20px; align-items: center; padding-bottom: 30px; border-bottom: 1px solid #426578; }
.brand { display: flex; align-items: center; gap: 11px; font-size: 18px; font-weight: 680; letter-spacing: -.5px; }
.brand-mark { width: 9px; height: 25px; background: var(--amber-flame); transform: skew(-16deg); }
.brand-origin { padding-left: 18px; border-left: 1px solid #426578; color: #bcdfef; font-size: 11px; font-weight: 400; letter-spacing: .03em; }
.report-number { color: #bcdfef; font-size: 11px; letter-spacing: .08em; text-transform: uppercase; }
.header-main { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 22px; align-items: end; padding-top: 34px; }
.eyebrow { margin: 0 0 8px; color: var(--amber-flame); font-size: 11px; font-weight: 700; letter-spacing: .13em; text-transform: uppercase; }
h1 { max-width: 740px; margin: 0; font-size: clamp(32px, 4.2vw, 51px); font-weight: 650; line-height: 1.08; letter-spacing: -.055em; }
.header-subtitle { max-width: 640px; margin: 14px 0 0; color: #d5e9f2; font-size: 14px; }
.source-file { overflow-wrap: anywhere; }
.header-aside { text-align: right; color: #bcdfef; font-size: 11px; }
.header-aside strong { display: block; color: var(--paper); font-size: 12px; font-weight: 600; }
.period-row { display: flex; gap: 20px; align-items: baseline; flex-wrap: wrap; padding: 18px 44px; border-bottom: 1px solid var(--line); background: #eaf3f7; }
.period-row strong { font-size: 13px; font-weight: 650; }
.period-row span { color: var(--muted); font-size: 12px; }

.snapshot { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); padding: 0 44px; border-bottom: 1px solid var(--line); }
.snapshot-item { min-width: 0; padding: 25px 18px 24px 0; }
.snapshot-item + .snapshot-item { padding-left: 22px; border-left: 1px solid var(--line); }
.snapshot dt { margin: 0 0 4px; color: var(--muted); font-size: 11px; letter-spacing: .02em; }
.snapshot dd { margin: 0; font-size: clamp(27px, 3vw, 35px); font-weight: 650; letter-spacing: -.055em; line-height: 1.1; }
.snapshot small { display: block; margin-top: 8px; color: var(--muted); font-size: 11px; }

.report-nav { position: sticky; top: 0; z-index: 10; display: flex; gap: 22px; padding: 13px 44px; border-bottom: 1px solid var(--line); background: var(--paper); color: var(--muted); font-size: 11px; }
.report-nav a { text-decoration: none; }
.report-nav a:hover { text-decoration: underline; }
.report-body { padding: 0 44px 28px; }
.report-section { display: grid; grid-template-columns: 162px minmax(0, 1fr); gap: 28px; padding: 35px 0 40px; border-bottom: 1px solid var(--line); }
.section-heading { min-width: 0; }
.section-number { display: block; margin-bottom: 12px; color: var(--blue-green); font: 600 11px/1.3 ui-monospace, "SFMono-Regular", Consolas, monospace; }
.section-heading h2 { margin: 0; font-size: 18px; font-weight: 650; line-height: 1.2; letter-spacing: -.025em; }
.section-heading p { margin: 10px 0 0; color: var(--muted); font-size: 11px; line-height: 1.5; }
.section-body { min-width: 0; }
.section-body > :first-child { margin-top: 0; }
.subheading { margin: 0 0 13px; font-size: 12px; font-weight: 650; }
.minor-note { margin: 9px 0 0; color: var(--muted); font-size: 11px; line-height: 1.55; }
.empty-state { padding: 28px; border: 1px dashed var(--line); color: var(--muted); font-size: 12px; }
.timeline-empty { padding: 18px 20px; border-left: 3px solid var(--sky-blue-light); background: #f3f7f9; }
.timeline-empty h3 { margin: 0 0 6px; font-size: 14px; font-weight: 650; }
.timeline-empty p { max-width: 640px; margin: 0; color: var(--muted); font-size: 12px; }
.timeline-empty .timeline-coverage { margin-top: 10px; color: var(--ink); }
.timeline-coverage strong { margin-right: 4px; font-size: 16px; }

.activity-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(260px, .85fr); gap: 28px; }
.activity-grid > div { min-width: 0; }
.activity-grid > div + div { padding-left: 26px; border-left: 1px solid var(--line); }
.daily-scroll { max-height: 380px; overflow-y: auto; padding-right: 7px; }
.session-scroll { max-height: 320px; overflow: auto; }
.session-scroll th { position: sticky; top: 0; z-index: 1; background: var(--paper); }
.session-window time { display: block; white-space: nowrap; }
.session-window time + time::before { content: "→ "; color: var(--blue-green); }
.session-span { display: block; margin-top: 2px; color: var(--muted); font-size: 10px; }
.bar-list { display: grid; gap: 9px; }
.bar-row { display: grid; grid-template-columns: minmax(84px, 148px) minmax(30px, 1fr) 54px; gap: 10px; align-items: center; min-width: 0; font-size: 11px; }
.bar-label { min-width: 0; overflow-wrap: anywhere; }
.bar-track { height: 8px; background: var(--soft); }
.bar-fill { display: block; height: 100%; width: var(--bar-width); background: var(--blue-green); }
.bar-list--amber .bar-fill { background: var(--amber-flame); }
.bar-list--deep .bar-fill { background: var(--deep-space-blue); }
.bar-value { text-align: right; font-variant-numeric: tabular-nums; font-weight: 650; }
.profile-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 28px; }
.profile-block { min-width: 0; }
.profile-block:nth-child(2n) { padding-left: 26px; border-left: 1px solid var(--line); }
.profile-block:nth-child(n+3) { padding-top: 24px; border-top: 1px solid var(--line); }

.table-wrap { width: 100%; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th { padding: 9px 10px; border-bottom: 1px solid #a9bfca; color: var(--muted); font-size: 10px; font-weight: 700; letter-spacing: .05em; text-align: left; text-transform: uppercase; white-space: nowrap; }
td { padding: 10px; border-bottom: 1px solid var(--line); font-size: 12px; vertical-align: top; }
tbody tr:hover { background: #f6fafb; }
.align-right { text-align: right; font-variant-numeric: tabular-nums; }
.path-cell { min-width: 180px; max-width: 420px; overflow-wrap: anywhere; }
.host-heading { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; margin: 23px 0 7px; padding-top: 15px; border-top: 1px solid var(--line); }
.host-heading:first-of-type { margin-top: 0; padding-top: 0; border-top: 0; }
.host-heading h3 { margin: 0; font-size: 13px; font-weight: 650; overflow-wrap: anywhere; }
.host-heading span { flex-shrink: 0; color: var(--muted); font-size: 11px; }
.badge { display: inline-block; margin: 0 3px 3px 0; padding: 1px 4px; border-left: 2px solid var(--blue-green); background: #eaf3f7; font: 600 10px/1.5 ui-monospace, "SFMono-Regular", Consolas, monospace; }
.badge-delete, .badge-patch, .badge-other { border-color: var(--princeton-orange); background: #fff2e8; }
.badge-post, .badge-put { border-color: var(--amber-flame); background: #fff8df; }
.signal { display: inline-block; margin: 0 4px 3px 0; padding: 1px 5px; border: 1px solid var(--line); font-size: 10px; white-space: nowrap; }
.signal-new { border-color: #eac661; background: #fff8df; }
.signal-earlier { border-color: #f6be93; background: #fff2e8; }
.signal-seen { border-color: var(--sky-blue-light); background: #edf7fb; }
.signal-no-time { color: var(--muted); border-style: dashed; }
.inventory-context { margin: 0 0 18px; padding: 11px 14px; border-left: 3px solid var(--amber-flame); background: #fffaf0; font-size: 11px; line-height: 1.55; }
.inventory-context strong { color: var(--ink); }
.inventory-tools { display: none; }
.report-interactive .inventory-tools { position: sticky; top: 41px; z-index: 5; display: block; margin: 0 0 16px; padding: 12px 0 9px; border-bottom: 1px solid var(--line); background: var(--paper); }
#inventory-filters { display: grid; grid-template-columns: minmax(170px, 1.7fr) repeat(4, minmax(95px, 1fr)) minmax(135px, 1.2fr); gap: 8px; align-items: end; }
#inventory-filters label { display: grid; gap: 4px; min-width: 0; color: var(--muted); font-size: 10px; font-weight: 650; }
#inventory-filters input, #inventory-filters select { width: 100%; min-width: 0; height: 34px; padding: 6px 8px; border: 1px solid #afc5d0; border-radius: 2px; background: var(--paper); color: var(--ink); font: 12px/1.3 "Segoe UI", ui-sans-serif, system-ui, sans-serif; }
#inventory-filters input::placeholder { color: #758b95; }
#inventory-filters select { cursor: pointer; }
.inventory-tool-footer { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-top: 9px; color: var(--muted); font-size: 11px; }
.inventory-tool-footer output { font-variant-numeric: tabular-nums; }
.inventory-tool-footer button { padding: 2px 0; border: 0; background: none; color: var(--deep-space-blue); font: 600 11px/1.4 "Segoe UI", ui-sans-serif, system-ui, sans-serif; text-decoration: underline; text-underline-offset: 3px; cursor: pointer; }
.inventory-export { margin-top: 7px; }
.inventory-export summary { width: fit-content; color: var(--deep-space-blue); cursor: pointer; font-size: 11px; font-weight: 650; text-decoration: underline; text-underline-offset: 3px; }
.inventory-export-panel { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)) auto; gap: 9px; align-items: end; margin-top: 10px; padding: 12px; border: 1px solid var(--line); background: #f6fafb; }
.inventory-export-panel p { grid-column: 1 / -1; margin: 0 0 3px; color: var(--muted); font-size: 11px; }
.inventory-export-panel label { display: grid; gap: 4px; min-width: 0; color: var(--muted); font-size: 10px; font-weight: 650; }
#export-js-scheme-field { grid-column: 1 / 3; max-width: 240px; }
.inventory-export-panel select { width: 100%; min-width: 0; height: 34px; padding: 6px 8px; border: 1px solid #afc5d0; border-radius: 2px; background: var(--paper); color: var(--ink); font: 12px/1.3 "Segoe UI", ui-sans-serif, system-ui, sans-serif; cursor: pointer; }
.inventory-export-panel button { height: 34px; padding: 0 15px; border: 0; border-radius: 2px; background: var(--deep-space-blue); color: white; font: 600 12px/1.3 "Segoe UI", ui-sans-serif, system-ui, sans-serif; cursor: pointer; }
.inventory-export-panel button:hover { background: #17516b; }
.inventory-export-panel output:not(:empty) { grid-column: 1 / -1; color: var(--muted); font-size: 11px; }
.inventory-empty { margin: 12px 0; padding: 24px; border: 1px dashed var(--line); color: var(--muted); font-size: 12px; }
.inventory-group + .inventory-group .host-heading { margin-top: 25px; padding-top: 18px; border-top: 1px solid var(--line); }

.metadata-block + .metadata-block { margin-top: 28px; padding-top: 22px; border-top: 1px solid var(--line); }
.metadata-block h3 { margin: 0 0 10px; font-size: 13px; font-weight: 650; }
.metadata-block .minor-note { margin-bottom: 13px; }
.org-collection { margin-top: 18px; }
.org-collection h4 { margin: 0 0 5px; font-size: 12px; font-weight: 650; }
.org-count { color: var(--muted); font-size: 11px; font-weight: 400; }
.center { text-align: center; }
.annot-note, .note-text { overflow-wrap: anywhere; }
.annot-coll { color: var(--deep-space-blue); }
.status-2xx { color: #1d6d51; }
.status-3xx { color: #286f83; }
.status-4xx, .status-5xx { color: #9c4d0b; }

.path-map { margin-top: 22px; border-top: 1px solid var(--line); }
.path-map > summary { padding: 15px 0; cursor: pointer; font-size: 12px; font-weight: 650; }
.path-map > summary span { margin-left: 7px; color: var(--muted); font-weight: 400; }
.path-map-host { padding: 10px 0; border-top: 1px solid var(--line); }
.path-map-host h3 { margin: 0 0 9px; font-size: 12px; }
.path-map ul { margin: 0 0 0 16px; padding: 0 0 0 12px; border-left: 1px solid var(--line); list-style: none; }
.path-map li { padding: 3px 0; }
.path-map li > details > summary { cursor: pointer; }
.path-count { margin-left: 8px; color: var(--muted); font-size: 10px; }

.quality-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 0; margin: 0 0 18px; border-block: 1px solid var(--line); }
.quality-grid > div { padding: 14px 10px 14px 0; }
.quality-grid > div + div { padding-left: 12px; border-left: 1px solid var(--line); }
.quality-grid strong, .quality-grid span { display: block; }
.quality-grid strong { font-size: 16px; font-weight: 650; overflow-wrap: anywhere; }
.quality-grid span { color: var(--muted); font-size: 10px; }
.method-copy { max-width: 790px; margin: 0 0 8px; color: var(--muted); font-size: 12px; line-height: 1.65; }
.report-footer { display: flex; justify-content: space-between; gap: 16px; padding: 20px 44px 28px; color: var(--muted); font-size: 11px; }
.report-footer a { color: var(--muted); }

@media (max-width: 1050px) {
  #inventory-filters { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}

@media (max-width: 850px) {
  .header-main { grid-template-columns: 1fr; }
  .header-aside { text-align: left; }
  .report-section { grid-template-columns: 1fr; gap: 17px; }
  .section-number { margin-bottom: 5px; }
  .activity-grid { grid-template-columns: minmax(0, 1fr); }
  .activity-grid > div + div { padding: 22px 0 0; border-left: 0; border-top: 1px solid var(--line); }
}
@media (max-width: 620px) {
  .report-header { padding: 20px 22px 30px; }
  .brand-row { align-items: flex-start; }
  .brand-origin, .report-number { display: none; }
  .period-row { padding: 16px 22px; }
  .snapshot { grid-template-columns: repeat(2, minmax(0, 1fr)); padding: 0 22px; }
  .snapshot-item { padding: 18px 8px 18px 0; }
  .snapshot-item + .snapshot-item { padding-left: 12px; }
  .snapshot-item:nth-child(3) { padding-left: 0; border-left: 0; border-top: 1px solid var(--line); }
  .snapshot-item:nth-child(4) { border-top: 1px solid var(--line); }
  .report-nav { gap: 14px; overflow-x: auto; padding: 12px 22px; white-space: nowrap; }
  .report-interactive .inventory-tools { position: static; }
  #inventory-filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  #inventory-filters .filter-search { grid-column: span 2; }
  #inventory-filters label:last-child { grid-column: span 2; }
  .inventory-tool-footer button { white-space: nowrap; }
  .inventory-export-panel { grid-template-columns: minmax(0, 1fr); }
  #export-js-scheme-field { grid-column: auto; max-width: none; }
  .report-body { padding: 0 22px 18px; }
  .profile-grid { grid-template-columns: minmax(0, 1fr); gap: 21px; }
  .profile-block:nth-child(n) { padding: 0; border: 0; }
  .profile-block + .profile-block { padding-top: 20px; border-top: 1px solid var(--line); }
  .bar-row { grid-template-columns: minmax(82px, 112px) minmax(20px, 1fr) 44px; gap: 7px; }
  .inventory-table table, .inventory-table tbody { display: block; }
  .inventory-table thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  .inventory-table tr { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 5px 12px; padding: 13px 0; border-bottom: 1px solid var(--line); }
  .inventory-table td { padding: 0; border: 0; font-size: 11px; }
  .inventory-table td:first-child { grid-column: 1 / -1; }
  .inventory-table .path-cell { grid-column: 1 / -1; min-width: 0; max-width: none; font-size: 12px; font-weight: 650; }
  .inventory-table .align-right { text-align: left; }
  .inventory-table td[data-label]::before { content: attr(data-label); display: block; color: var(--muted); font: 10px/1.4 "Segoe UI", ui-sans-serif, system-ui, sans-serif; }
  .quality-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .quality-grid > div:nth-child(3) { padding-left: 0; border-left: 0; border-top: 1px solid var(--line); }
  .quality-grid > div:nth-child(4) { border-top: 1px solid var(--line); }
  .report-footer { padding: 20px 22px; }
}
@media print {
  @page { size: A4; margin: 12mm; }
  body, .page { background: white; }
  .page { border: 0; min-height: 0; }
  .report-header { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
  .report-nav { display: none; }
  .report-interactive .inventory-tools { display: none; }
  .inventory-empty { display: none; }
  .report-section { break-inside: avoid-page; }
  table { break-inside: auto; }
  tr { break-inside: avoid-page; }
  .path-map { display: none; }
  .session-scroll, .daily-scroll { max-height: none; overflow: visible; }
}
@media (prefers-reduced-motion: reduce) { html { scroll-behavior: auto; } }
"""
