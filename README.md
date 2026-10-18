# SlingTrace

SlingTrace reads HTTP traffic from a Burp project and turns it into an offline HTML report. It is the **Trace** tool in Elah Project: a way to review what was captured, which hosts were involved, and which endpoints appeared during a test.

For the Burp project layout tested here, SlingTrace reads Proxy HTTP history records, including their capture times and linked responses. If it does not recognize that layout, it falls back to a more cautious scan for HTTP text. The report describes **observed traffic**, not completed test cases or confirmed vulnerabilities. See [what we have validated](docs/BURP_COMPATIBILITY.md) before using counts as a Burp history reference.

## Start with the local web app

SlingTrace supports Python 3.10–3.12. From the project directory:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock
python -m pip install --no-build-isolation --no-deps -e .
slingtrace-web
```

Open **http://127.0.0.1:5000**. Choose a `.burp` file, select the hosts you care about, and generate a Detailed report or Executive summary. You can open the result in the browser or download the HTML and its manifest. The app listens on localhost and does not use accounts.

The default upload limit is 256 MiB. For a larger file, set a suitable limit before starting the server, for example:

```sh
SLINGTRACE_MAX_UPLOAD_MB=2048 slingtrace-web
```

The limit can be set as high as 4096 MiB. The CLI below reads the file directly and has no web upload limit.

## Or use the CLI

```sh
slingtrace project.burp --scope '(^|\.)example\.com$' --output reports/engagement.html
```

The CLI makes a Detailed report. If you omit `--output`, it writes `reports/report.html` by default; `SLINGTRACE_REPORT_DIR` can change that directory. A sibling `.manifest.json` records the source hash, selected options, coverage status, and parser diagnostics. Run `slingtrace --help` for the full flag list.

## What is in a report?

The **Detailed report** has a UTC activity view, traffic breakdown, searchable endpoint inventory, and linked Burp notes when available. Filter by host, method, response status, or activity; sort within each host; then export all endpoints or just the filtered rows. Exports include observed paths, normalized patterns, captured ID values, a host-to-path CSV, and full JavaScript URLs.

The **Executive summary** is shorter: an overview, host and subdomain comparison, a matrix of endpoint patterns seen on multiple hosts, an activity map, and a printable one-page brief. Choose it in the web app. It does not include the detailed inventory or its export controls.

Both reports are self-contained HTML files that work offline. They may contain sensitive hostnames, paths, and URLs, so keep them with the rest of your engagement material.

For a walkthrough of host selection, dates, filters, exports, and common questions, read the [user guide](docs/USER_GUIDE.md). Technical details live in the [HTTP extraction notes](docs/HTTP_EXTRACTION.md), [manifest contract](docs/RESULT_MODEL.md), and [Burp compatibility evidence](docs/BURP_COMPATIBILITY.md).

## For contributors

Install `requirements-dev.lock` in a fresh environment instead of `requirements.lock`, then run:

```sh
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -q
```

Dependencies are pinned in the lock files and `pyproject.toml`. The [backlog](docs/SLINGTRACE_BACKLOG.md) tracks open work; the [source inventory](docs/SOURCE_INVENTORY.md) explains what belongs in the repository.
