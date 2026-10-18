# Using SlingTrace

When a Burp project holds thousands of requests, it is hard to see which hosts were touched and which paths appeared. SlingTrace puts that traffic in an HTML report you can read offline. You can make one through the local web page or from a terminal; both routes also write a JSON manifest of how the report was produced.

This is a view of captured requests. An endpoint missing from the report may simply not have been visited, may have been excluded by your scope or filters, or may live in a Burp tool the reader does not cover. SlingTrace does not decide whether a test is complete or whether a route is vulnerable.

## Install and launch

Use Python 3.10, 3.11, or 3.12. Run these commands from the project directory:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock
python -m pip install --no-deps -e .
```

To use the browser interface, run `slingtrace-web` and open **http://127.0.0.1:5000**. Leave that terminal open while you work; press Ctrl-C when you are done. If port 5000 is occupied, start it with `SLINGTRACE_PORT=5050 slingtrace-web` and open the matching localhost address. The app only accepts loopback addresses.

Bring your own Burp project; the repository does not include one. The web app keeps temporary analysis in `data/` and writes reports to `reports/` by default. Both folders and all `*.burp` files are ignored by Git. A report saved elsewhere in the repository may still be picked up by Git, so check it before committing.

## Make a report in the browser

1. **Import a project.** Choose a `.burp` file and click **Read project**. The page shows progress and lets you cancel while parsing is under way. Once it finishes, check the request, host, response, and time counts before narrowing the report.
2. **Pick target hosts.** Choose a domain group to select the hosts listed beneath it, or select individual hosts. Search helps with a long host list. **Include subdomains of selected hosts** expands a chosen host to observed descendants; hosts with explicit ports only match descendants on the same port, and IP addresses stay exact.
3. **Set the period if you need one.** Dates are UTC. The calendar is bounded by the earliest and latest usable times for your selected hosts. Leave both fields blank to keep requests without a known time. If you set a date, those requests are left out unless you tick **Include requests without a known time when filtering by date**. A request kept without a time can appear in the inventory, but it cannot appear on a timeline.
4. **Choose the output.** Detailed is the default. Executive summary is the shorter project view. **Exclude static asset endpoints** removes common text, CSS, font, icon, image, and source-map requests from the selected traffic; JavaScript stays in the report. **Skip sitemap** applies to Detailed reports only.
5. **Generate and save it.** Click **Generate report**, then open or download the HTML. Download the manifest too if you need a record of the source file, options, and extraction diagnostics.

You can change the hosts or options and generate another report from the same imported project. **Clear run and reports** removes the cached analysis and its generated files from this local workspace. The uploaded `.burp` file is removed after parsing. Parsed results and web-generated reports expire after 24 hours by default; expired files are cleared at startup or on a later web request. Download anything you want to keep before clearing or expiry.

The browser accepts files up to 256 MiB by default. Set `SLINGTRACE_MAX_UPLOAD_MB` before launching the server for a larger project. For example, `SLINGTRACE_MAX_UPLOAD_MB=2048 slingtrace-web` allows up to 2 GiB. The allowed setting range is 1–4096 MiB. Large projects still need enough memory and time to parse.

## Make a report from the terminal

The CLI is useful for a file that exceeds the browser limit or for a repeatable command in your own workflow. It currently produces a Detailed report.

```sh
slingtrace project.burp --scope '(^|\.)example\.com$' --output reports/engagement.html
```

`--scope` takes one or more regular expressions matched against canonical hostnames. Supplying one sets the report's target boundary explicitly. Without it, SlingTrace uses an automatic suggestion and prints a reminder to review the selected hosts. Traffic alone cannot tell whether a busy domain belongs in your engagement, so check the summary before relying on the report totals. The CLI leaves the source project where it is and writes the HTML plus a sibling `.manifest.json` at the output location. If you omit `--output`, the default is `reports/report.html` under `SLINGTRACE_WORK_DIR` (the current directory unless you set it).

For a UTC date window:

```sh
slingtrace project.burp --scope '(^|\.)example\.com$' \
  --start-date 2025-04-01 --end-date 2025-04-30 \
  --include-undated --output reports/april.html
```

Both dates use `YYYY-MM-DD` and include their whole UTC days. Leave out `--include-undated` if you want a dated-only selection. Other useful switches are `--disable-sitemap` and `--time-mode capture_only`. The default time mode, `response_date_estimate`, can use a linked response's HTTP `Date` as an estimate for fallback text candidates that have no capture time. `capture_only` leaves those candidates undated. Native Proxy history uses recorded capture time in either mode. Run `slingtrace --help` for the complete command reference.

## Find your way around the reports

Start a **Detailed report** with Activity and Traffic profile to see when requests were captured, which hosts they reached, and how response status and HTTP methods are distributed. Sessions are groups of timed requests separated by more than 30 minutes. They describe gaps in captured traffic, not staff working hours. Reading notes explain the file type, time coverage, filters, and any extraction limits.

The endpoint inventory groups requests by host and normalized path. It shows the methods seen, request count, response statuses, first and last seen times, and an activity label. Search a host or path; narrow by host, method, status, or activity; then sort by request count, path, or last seen. The controls operate inside the saved HTML, even offline. If Burp annotations or Organizer items can be linked to selected requests, they appear under **Linked notes**.

Activity labels are relative to the **last selected request**, not today's date. **New** means first seen in its final 7 days. **Seen** means last seen in its final 30 days, unless the path is already New. **Earlier** means last seen before that 30-day window. **No time** means the request could not be dated. Hover over a label for its source dates. These labels say when traffic was observed; they do not say whether a route still exists.

The **Executive summary** trades the row-by-row inventory for an overview, host comparison, shared endpoint matrix, UTC activity map, and one-page brief. The matrix compares normalized paths observed on more than one selected host and shows request counts per host. It does not infer that two applications behave alike. Print or save the report as PDF if you need a copy of the brief; the print layout keeps just that page.

## Export paths and JavaScript URLs

In a Detailed report, open **Export paths and JS URLs** below the inventory filters. Choose **All endpoints** or **Current filter**, then choose the file contents:

| File contents | What you get |
| --- | --- |
| Observed paths · TXT | Distinct paths captured in requests, without query strings. |
| Endpoint patterns · TXT | Normalized paths such as `/users/{id}`. |
| ID / UUID / hash values · TXT | Distinct raw values behind normalized path segments. |
| Host and path mapping · CSV | Each observed path alongside its host and normalized pattern. |
| JavaScript URLs · TXT | Full URLs for captured `.js`, `.mjs`, and `.cjs` requests, including query strings. |

The JavaScript export preserves a recorded HTTP or HTTPS scheme. If a request only recorded a relative path, choose a fallback scheme in the export panel; HTTPS is the default. The exported URLs and paths come from captured traffic, so review them before using a wordlist against another host. The export runs in your browser from the saved report; it does not send the inventory back to the SlingTrace server.

## What the manifest tells you

Every report has a sibling `.manifest.json`. It records the source SHA-256 hash, parser and source-format labels, effective options, observed and selected time periods, exclusion counts, and diagnostics. It does not contain request bodies. If a count looks surprising, check the manifest's selected scope and filters first, then its input status and diagnostics.

SlingTrace reads recorded capture times and linked responses from a recognized Burp Proxy history layout. If the layout is not recognized, it scans for HTTP text; records, responses, and times may then be incomplete. The manifest says which route was used and records extraction warnings. Compare its counts with Burp's GUI or export before treating them as a complete HTTP history.

## If something looks missing

- **No hosts or endpoints:** Check the selected host group, subdomain option, UTC dates, and static-asset filter. A selected date range can leave undated requests out.
- **No timeline:** The selected requests may have no usable capture or estimated time. They can still appear in an unfiltered endpoint inventory.
- **A dash in Status:** No response was reliably linked to that request; it is not an HTTP error code.
- **Upload rejected:** Check the web upload limit. The CLI reads the source file directly, so it is often simpler for a very large project.
- **Report link no longer opens:** Web-generated files expire or disappear when you clear the run. Use the downloaded HTML and manifest for a durable copy.

SlingTrace is meant for one person on a local machine. The HTML can embed hostnames, paths, observed values, and JavaScript URLs from the engagement. Handle the report and its exports with the same care as the source project.
