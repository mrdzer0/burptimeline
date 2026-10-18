"""Shared UTC calendar-date boundaries for CLI and web filters."""

from datetime import datetime, timezone


def filter_entries_by_time(entries, start_date=None, end_date=None, *, include_undated=False):
    """Apply shared CLI/web date behavior; return retained entries and excluded unknown-time count."""
    if type(include_undated) is not bool:
        raise ValueError("include_undated must be boolean")

    has_filter = start_date is not None or end_date is not None
    filtered = []
    excluded_undated = 0
    for entry in entries:
        timestamp = entry.timestamp
        if timestamp is None:
            if has_filter and not include_undated:
                excluded_undated += 1
                continue
            filtered.append(entry)
            continue
        if start_date is not None and timestamp < start_date:
            continue
        if end_date is not None and timestamp > end_date:
            continue
        filtered.append(entry)
    return filtered, excluded_undated


def utc_day_boundary(value, *, end_of_day=False):
    """Parse a YYYY-MM-DD value as UTC, including the full final day if requested."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError("date must use YYYY-MM-DD")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise ValueError("date must use YYYY-MM-DD") from exc
    if end_of_day:
        return parsed.replace(
            hour=23, minute=59, second=59, microsecond=999999,
            tzinfo=timezone.utc,
        )
    return parsed.replace(tzinfo=timezone.utc)
