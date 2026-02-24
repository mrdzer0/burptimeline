#!/usr/bin/env python3
"""
Burp Timeline Parser - CLI Entry Point

Parse a Burp Suite project file and generate a pentest timeline HTML report.

Usage:
    python3 main.py <burp_file> [--output report.html] [--scope pattern ...] [--start-date YYYY-MM-DD] [--end-date YYYY-MM-DD]
"""

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from burp_timeline_parser import parse_burp_file
from generate_report import generate_html_report


def main():
    parser = argparse.ArgumentParser(
        description='Parse Burp Suite project files and generate pentest timeline reports.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 main.py project.burp
  python3 main.py project.burp --output pentest_report.html
  python3 main.py project.burp --scope "vospay\\.id$" "julo\\.co\\.id$"
  python3 main.py project.burp --start-date 2022-10-31 --end-date 2022-11-15
        """
    )
    parser.add_argument('burp_file', help='Path to the .burp project file')
    parser.add_argument(
        '-o', '--output',
        default='report.html',
        help='Output HTML file path (default: report.html)'
    )
    parser.add_argument(
        '--scope',
        nargs='+',
        default=None,
        help='Regex patterns for in-scope hosts (default: auto-detect by excluding known third parties)'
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

    args = parser.parse_args()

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
            start_date = datetime.strptime(args.start_date, '%Y-%m-%d').replace(tzinfo=timezone.utc)
            print(f"[*] Date filter: from {args.start_date}")
        except ValueError:
            print(f"[!] Error: Invalid start-date format. Use YYYY-MM-DD")
            sys.exit(1)
    if args.end_date:
        try:
            end_date = datetime.strptime(args.end_date, '%Y-%m-%d').replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            print(f"[*] Date filter: until {args.end_date}")
        except ValueError:
            print(f"[!] Error: Invalid end-date format. Use YYYY-MM-DD")
            sys.exit(1)

    print("=" * 60)
    print("  Burp Timeline Parser")
    print("=" * 60)
    print()

    # Parse
    start_time = time.time()
    result = parse_burp_file(str(burp_path), scope_patterns=args.scope)
    parse_time = time.time() - start_time

    print(f"\n[*] Parsing completed in {parse_time:.1f}s")

    if not result.entries:
        print("[!] No HTTP entries found in the file. Is this a valid Burp project file?")
        sys.exit(1)

    # Apply date filter
    if start_date or end_date:
        before = len(result.entries)
        result.filter_by_date(start_date, end_date)
        after = len(result.entries)
        print(f"[*] Date filter applied: {before} → {after} entries")

    # Generate report
    print(f"\n[*] Generating HTML report...")
    output_path = generate_html_report(result, args.output, disable_sitemap=args.disable_sitemap)

    # Summary
    print()
    print("=" * 60)
    print("  Summary")
    print("=" * 60)
    print(f"  File:           {result.filename}")
    print(f"  Total entries:  {len(result.entries):,}")
    print(f"  In-scope:       {len(result.in_scope_entries):,}")
    if result.start_time and result.end_time:
        print(f"  Date range:     {result.start_time.strftime('%Y-%m-%d %H:%M')} → {result.end_time.strftime('%Y-%m-%d %H:%M')} UTC")
    print(f"  Active hours:   {result.active_hours:.1f}h ({len(result.sessions)} sessions)")
    print(f"  Target hosts:   {', '.join(sorted(result.in_scope_hosts))}")
    print(f"  Report:         {output_path}")
    print("=" * 60)
    print()
    print(f"  Open the report: xdg-open {output_path}")
    print()


if __name__ == '__main__':
    main()
