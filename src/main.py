#!/usr/bin/env python3
"""
SLINGTRACE CLI

Scan a Burp project for HTTP candidates and generate an exploratory HTML report.

Usage:
    slingtrace <burp_file> [--output report.html] [--scope pattern ...]
"""

import argparse
import sys
import time
from dataclasses import replace
from pathlib import Path

from burp_timeline_parser import parse_burp_file
from generate_report import generate_html_report
from runtime_config import ConfigurationError, load_runtime_config
from time_filters import utc_day_boundary


def main():
    parser = argparse.ArgumentParser(
        description='Explore HTTP candidates in a Burp project file and generate an HTML report.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  slingtrace project.burp
  slingtrace project.burp --output reports/timeline.html
  slingtrace project.burp --scope "example\\.com$"
  slingtrace project.burp --start-date 2025-04-01 --end-date 2025-04-30
        """
    )
    parser.add_argument('burp_file', help='Path to the .burp project file')
    parser.add_argument(
        '-o', '--output',
        default=None,
        help='Output HTML file path (default: report.html in SLINGTRACE_REPORT_DIR)'
    )
    parser.add_argument(
        '--scope',
        nargs='+',
        default=None,
        help='Regex patterns matched against the whole canonical host (default: use the reported auto-scope heuristic)'
    )
    parser.add_argument(
        '--start-date',
        default=None,
        help='Filter: only include entries from this date (format: YYYY-MM-DD)'
    )
    parser.add_argument(
        '--end-date',
        default=None,
        help='Filter: only include entries up to this date (format: YYYY-MM-DD)'
    )
    parser.add_argument(
        '--disable-sitemap',
        action='store_true',
        help='Disable generating the Sitemap & Coverage Heatmap section'
    )
    parser.add_argument(
        '--time-mode',
        choices=('response_date_estimate', 'capture_only'),
        default='response_date_estimate',
        help='Use HTTP Date as an estimate (default) or require capture time',
    )
    parser.add_argument(
        '--include-undated',
        action='store_true',
        help='Keep target requests with unknown time when a date filter is active',
    )

    args = parser.parse_args()

    try:
        runtime_config = load_runtime_config()
    except ConfigurationError as exc:
        parser.error(str(exc))

    # Validate input
    burp_path = Path(args.burp_file)
    if not burp_path.exists():
        print(f"[!] Error: File not found: {burp_path}")
        sys.exit(1)

    if not burp_path.suffix == '.burp':
        print(f"[!] Warning: File doesn't have .burp extension: {burp_path}")

    # Parse date filters
    start_date = None
    end_date = None
    if args.start_date:
        try:
            start_date = utc_day_boundary(args.start_date)
            print(f"[*] Date filter: from {args.start_date}")
        except ValueError:
            print(f"[!] Error: Invalid start-date format. Use YYYY-MM-DD")
            sys.exit(1)
    if args.end_date:
        try:
            end_date = utc_day_boundary(args.end_date, end_of_day=True)
            print(f"[*] Date filter: until {args.end_date}")
        except ValueError:
            print(f"[!] Error: Invalid end-date format. Use YYYY-MM-DD")
            sys.exit(1)

    output_path = Path(args.output) if args.output else runtime_config.report_dir / 'report.html'
    try:
        runtime_config.prepare_storage(include_data=False)
        output_path.parent.mkdir(parents=True, exist_ok=True)
    except (ConfigurationError, OSError) as exc:
        parser.error(f"--output / SLINGTRACE_REPORT_DIR: {exc}")

    print("=" * 60)
    print("  SLINGTRACE")
    print("=" * 60)
    print()

    # Parse
    start_time = time.time()
    result = parse_burp_file(
        str(burp_path), scope_patterns=args.scope, time_mode=args.time_mode,
        max_metadata_items=runtime_config.max_metadata_items,
        metadata_memory_bytes=runtime_config.metadata_memory_bytes,
    )
    parse_time = time.time() - start_time

    if args.scope is None:
        print(
            "[!] Auto-detected scope is a starting point. Review the target hosts "
            "or pass --scope to set an explicit boundary."
        )

    print(f"\n[*] Parsing completed in {parse_time:.1f}s")
    print(f"[!] Input status: {result.manifest.input_status}; see provenance diagnostics")

    if not result.entries:
        print("[!] No supported HTTP records found; input is not validated as a Burp project.")
        sys.exit(1)

    # Apply date filter
    if start_date or end_date:
        before = len(result.entries)
        result.filter_by_date(start_date, end_date, include_undated=args.include_undated)
        after = len(result.entries)
        print(f"[*] Date filter applied: {before} → {after} entries")
    else:
        result.filter_by_date(include_undated=args.include_undated)

    result.manifest = replace(
        result.manifest,
        analysis_options=replace(
            result.manifest.analysis_options,
            disable_sitemap=args.disable_sitemap,
        ),
    )

    # Generate report
    print(f"\n[*] Generating HTML report...")
    output_path = generate_html_report(result, str(output_path), disable_sitemap=args.disable_sitemap)

    # Summary
    print()
    print("=" * 60)
    print("  Summary")
    print("=" * 60)
    print(f"  File:           {result.filename}")
    print(f"  Total entries:  {len(result.entries):,}")
    print(f"  In-scope:       {len(result.in_scope_entries):,}")
    print(f"  Responses:      {result.paired_response_count:,} paired / {result.unpaired_request_count:,} unpaired")
    print(f"  Timestamps:     {result.recorded_timestamp_count:,} recorded / {result.estimated_timestamp_count:,} estimated / {result.undated_entry_count:,} unknown")
    print(f"  Undated excluded by date filter: {result.manifest.excluded_undated_records:,}")
    print(f"  Diagnostics:    {result.warning_count:,} warnings")
    if result.start_time and result.end_time:
        print(f"  Date range:     {result.start_time.strftime('%Y-%m-%d %H:%M')} → {result.end_time.strftime('%Y-%m-%d %H:%M')} UTC")
    if result.observed_period.start and result.observed_period.end:
        print(
            "  Source period:  "
            f"{result.observed_period.start.strftime('%Y-%m-%d %H:%M')} → "
            f"{result.observed_period.end.strftime('%Y-%m-%d %H:%M')} UTC (all hosts)"
        )
    print(f"  Active hours:   {result.active_hours:.1f}h ({len(result.sessions)} sessions)")
    print(f"  Time basis:     {args.time_mode}")
    print(f"  Target hosts:   {', '.join(sorted(result.in_scope_hosts))}")
    print(f"  Report:         {output_path}")
    print(f"  Provenance:     {Path(output_path).with_suffix('.manifest.json')}")
    print("=" * 60)
    print()
    print(f"  Open the report: xdg-open {output_path}")
    print()


if __name__ == '__main__':
    main()
