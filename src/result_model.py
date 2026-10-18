"""Versioned data exchanged by the parser, CLI, web app, and reports."""

import hashlib
import re
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from typing import Optional


SCHEMA_VERSION = 6
PARSER_VERSION = "0.6.0"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class SchemaError(ValueError):
    """Serialized data cannot be read with this schema version."""


def _fields(value, required: set[str], optional: set[str], name: str) -> dict:
    if not isinstance(value, dict):
        raise SchemaError(f"{name} must be an object")
    missing = required - value.keys()
    unknown = value.keys() - required - optional
    if missing:
        raise SchemaError(f"{name} is missing: {', '.join(sorted(missing))}")
    if unknown:
        raise SchemaError(f"{name} has unknown fields: {', '.join(sorted(unknown))}")
    return value


def _time(value, name: str) -> Optional[datetime]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SchemaError(f"{name} must be an ISO 8601 string or null")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise SchemaError(f"{name} is not a valid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise SchemaError(f"{name} needs a timezone offset")
    return parsed


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise SchemaError("timestamps must include a timezone offset")
    return value.isoformat()


@dataclass(frozen=True)
class SourceReference:
    source_sha256: str
    byte_offset: int

    def __post_init__(self) -> None:
        if not isinstance(self.source_sha256, str) or not _SHA256.fullmatch(self.source_sha256):
            raise SchemaError("source_sha256 must be a lowercase SHA-256 digest")
        if type(self.byte_offset) is not int or self.byte_offset < 0:
            raise SchemaError("byte_offset must be a non-negative integer")

    @property
    def record_id(self) -> str:
        key = f"{self.source_sha256}:{self.byte_offset}".encode("ascii")
        return hashlib.sha256(key).hexdigest()[:24]


def _source_ref(value) -> Optional[SourceReference]:
    if value is None:
        return None
    data = _fields(value, {"source_sha256", "byte_offset"}, set(), "source_ref")
    return SourceReference(**data)


@dataclass(frozen=True)
class AnalysisOptions:
    scope_patterns: tuple[str, ...] = ()
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    session_gap_minutes: int = 30
    report_type: str = "detailed"
    disable_sitemap: bool = False
    new_endpoint_days: int = 7
    old_endpoint_days: int = 30
    time_mode: str = "response_date_estimate"
    include_undated: bool = False
    exclude_static_assets: bool = False

    def to_dict(self) -> dict:
        return {
            "scope_patterns": list(self.scope_patterns),
            "start_date": _iso(self.start_date),
            "end_date": _iso(self.end_date),
            "session_gap_minutes": self.session_gap_minutes,
            "report_type": self.report_type,
            "disable_sitemap": self.disable_sitemap,
            "new_endpoint_days": self.new_endpoint_days,
            "old_endpoint_days": self.old_endpoint_days,
            "time_mode": self.time_mode,
            "include_undated": self.include_undated,
            "exclude_static_assets": self.exclude_static_assets,
        }

    @classmethod
    def from_dict(cls, value: dict) -> "AnalysisOptions":
        data = _fields(value, {
            "scope_patterns", "start_date", "end_date", "session_gap_minutes", "report_type",
            "disable_sitemap", "new_endpoint_days", "old_endpoint_days", "time_mode",
            "include_undated", "exclude_static_assets",
        }, set(), "analysis_options")
        if not isinstance(data["scope_patterns"], list) or not all(
            isinstance(item, str) for item in data["scope_patterns"]
        ):
            raise SchemaError("scope_patterns must be a list of strings")
        if type(data["session_gap_minutes"]) is not int or data["session_gap_minutes"] < 1:
            raise SchemaError("session_gap_minutes must be positive")
        if not isinstance(data["report_type"], str):
            raise SchemaError("report_type must be a string")
        if type(data["disable_sitemap"]) is not bool:
            raise SchemaError("disable_sitemap must be boolean")
        if type(data["include_undated"]) is not bool:
            raise SchemaError("include_undated must be boolean")
        if type(data["exclude_static_assets"]) is not bool:
            raise SchemaError("exclude_static_assets must be boolean")
        for name in ("new_endpoint_days", "old_endpoint_days"):
            if type(data[name]) is not int or data[name] < 0:
                raise SchemaError(f"{name} must be a non-negative integer")
        if data["time_mode"] not in {"response_date_estimate", "capture_only"}:
            raise SchemaError("time_mode is invalid")
        return cls(
            scope_patterns=tuple(data["scope_patterns"]),
            start_date=_time(data["start_date"], "start_date"),
            end_date=_time(data["end_date"], "end_date"),
            session_gap_minutes=data["session_gap_minutes"],
            report_type=data["report_type"],
            disable_sitemap=data["disable_sitemap"],
            new_endpoint_days=data["new_endpoint_days"],
            old_endpoint_days=data["old_endpoint_days"],
            time_mode=data["time_mode"],
            include_undated=data["include_undated"],
            exclude_static_assets=data["exclude_static_assets"],
        )


@dataclass(frozen=True)
class Diagnostic:
    code: str
    message: str
    level: str = "warning"
    record_id: Optional[str] = None

    def __post_init__(self) -> None:
        if self.level not in {"info", "warning", "error"}:
            raise SchemaError("diagnostic level must be info, warning, or error")

    @classmethod
    def from_dict(cls, value: dict) -> "Diagnostic":
        data = _fields(value, {"code", "message", "level", "record_id"}, set(), "diagnostic")
        if not isinstance(data["code"], str) or not isinstance(data["message"], str):
            raise SchemaError("diagnostic code and message must be strings")
        if data["record_id"] is not None and not isinstance(data["record_id"], str):
            raise SchemaError("diagnostic record_id must be a string or null")
        return cls(**data)


@dataclass(frozen=True)
class AnalysisPeriod:
    """Timestamp coverage for a record set, including records with unknown time."""

    start: Optional[datetime] = None
    end: Optional[datetime] = None
    timestamped_records: int = 0
    undated_records: int = 0

    def __post_init__(self) -> None:
        if (self.start is None) != (self.end is None):
            raise SchemaError("period start and end must both be set or both be null")
        if self.start is not None:
            _iso(self.start)
            _iso(self.end)
            if self.start > self.end:
                raise SchemaError("period start must be on or before end")
        for name in ("timestamped_records", "undated_records"):
            if type(getattr(self, name)) is not int or getattr(self, name) < 0:
                raise SchemaError(f"period {name} must be a non-negative integer")
        if self.start is None and self.timestamped_records:
            raise SchemaError("period with timestamped records needs start and end")
        if self.start is not None and self.timestamped_records == 0:
            raise SchemaError("period without timestamped records cannot have start and end")

    @classmethod
    def from_entries(cls, entries) -> "AnalysisPeriod":
        entries = list(entries)
        timestamps = [entry.timestamp for entry in entries if entry.timestamp is not None]
        return cls(
            start=min(timestamps) if timestamps else None,
            end=max(timestamps) if timestamps else None,
            timestamped_records=len(timestamps),
            undated_records=sum(entry.timestamp is None for entry in entries),
        )

    def to_dict(self) -> dict:
        return {
            "start": _iso(self.start),
            "end": _iso(self.end),
            "timestamped_records": self.timestamped_records,
            "undated_records": self.undated_records,
        }

    @classmethod
    def from_dict(cls, value: dict) -> "AnalysisPeriod":
        data = _fields(value, {"start", "end", "timestamped_records", "undated_records"}, set(), "period")
        return cls(
            start=_time(data["start"], "period.start"),
            end=_time(data["end"], "period.end"),
            timestamped_records=data["timestamped_records"],
            undated_records=data["undated_records"],
        )


@dataclass(frozen=True)
class ResultManifest:
    source_sha256: str
    source_format: str
    input_status: str = "partial"
    analysis_options: AnalysisOptions = field(default_factory=AnalysisOptions)
    observed_period: AnalysisPeriod = field(default_factory=AnalysisPeriod)
    selected_period: AnalysisPeriod = field(default_factory=AnalysisPeriod)
    excluded_undated_records: int = 0
    excluded_static_asset_records: int = 0
    diagnostics: tuple[Diagnostic, ...] = ()
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    schema_version: int = SCHEMA_VERSION
    parser_version: str = PARSER_VERSION

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            raise SchemaError(f"unsupported schema version: {self.schema_version}")
        if not isinstance(self.source_sha256, str) or not _SHA256.fullmatch(self.source_sha256):
            raise SchemaError("source_sha256 must be a lowercase SHA-256 digest")
        if not isinstance(self.created_at, datetime):
            raise SchemaError("created_at must be a timestamp")
        if self.input_status not in {"valid", "partial", "malformed", "unsupported"}:
            raise SchemaError("input_status is invalid")
        if not isinstance(self.observed_period, AnalysisPeriod) or not isinstance(
            self.selected_period, AnalysisPeriod
        ):
            raise SchemaError("manifest periods must be AnalysisPeriod values")
        if type(self.excluded_undated_records) is not int or self.excluded_undated_records < 0:
            raise SchemaError("excluded_undated_records must be a non-negative integer")
        if type(self.excluded_static_asset_records) is not int or self.excluded_static_asset_records < 0:
            raise SchemaError("excluded_static_asset_records must be a non-negative integer")
        _iso(self.created_at)

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "parser_version": self.parser_version,
            "source_sha256": self.source_sha256,
            "source_format": self.source_format,
            "input_status": self.input_status,
            "run_id": self.run_id,
            "created_at": _iso(self.created_at),
            "analysis_options": self.analysis_options.to_dict(),
            "observed_period": self.observed_period.to_dict(),
            "selected_period": self.selected_period.to_dict(),
            "excluded_undated_records": self.excluded_undated_records,
            "excluded_static_asset_records": self.excluded_static_asset_records,
            "diagnostics": [asdict(item) for item in self.diagnostics],
        }

    @classmethod
    def from_dict(cls, value: dict) -> "ResultManifest":
        data = _fields(value, {
            "schema_version", "parser_version", "source_sha256", "source_format", "input_status",
            "run_id", "created_at", "analysis_options", "observed_period", "selected_period",
            "excluded_undated_records", "excluded_static_asset_records", "diagnostics"
        }, set(), "manifest")
        if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
            raise SchemaError(f"unsupported schema version: {data['schema_version']}")
        if not isinstance(data["diagnostics"], list):
            raise SchemaError("diagnostics must be a list")
        for name in ("parser_version", "source_format", "run_id"):
            if not isinstance(data[name], str):
                raise SchemaError(f"{name} must be a string")
        return cls(
            source_sha256=data["source_sha256"],
            source_format=data["source_format"],
            input_status=data["input_status"],
            analysis_options=AnalysisOptions.from_dict(data["analysis_options"]),
            observed_period=AnalysisPeriod.from_dict(data["observed_period"]),
            selected_period=AnalysisPeriod.from_dict(data["selected_period"]),
            excluded_undated_records=data["excluded_undated_records"],
            excluded_static_asset_records=data["excluded_static_asset_records"],
            diagnostics=tuple(Diagnostic.from_dict(item) for item in data["diagnostics"]),
            run_id=data["run_id"],
            created_at=_time(data["created_at"], "created_at"),
            schema_version=data["schema_version"],
            parser_version=data["parser_version"],
        )


@dataclass
class BurpAnnotation:
    note: str
    method: str = ""
    host: str = ""
    path: str = ""
    collection: str = ""
    byte_offset: int = 0
    source_ref: Optional[SourceReference] = None
    linked_record_id: Optional[str] = None
    candidate_record_id: Optional[str] = None
    relation_status: str = "orphan"

    def __post_init__(self) -> None:
        if self.relation_status not in {"linked", "candidate", "ambiguous", "orphan"}:
            raise SchemaError("annotation relation_status is invalid")

    @property
    def record_id(self) -> Optional[str]:
        return self.source_ref.record_id if self.source_ref else None


@dataclass
class OrganizerItem:
    collection: str
    method: str = ""
    host: str = ""
    path: str = ""
    status_code: Optional[int] = None
    note: str = ""
    byte_offset: int = 0
    source_ref: Optional[SourceReference] = None
    linked_record_id: Optional[str] = None
    candidate_record_id: Optional[str] = None
    relation_status: str = "orphan"

    def __post_init__(self) -> None:
        if self.relation_status not in {"linked", "candidate", "ambiguous", "orphan"}:
            raise SchemaError("organizer relation_status is invalid")

    @property
    def record_id(self) -> Optional[str]:
        return self.source_ref.record_id if self.source_ref else None


@dataclass
class HttpEntry:
    timestamp: Optional[datetime]
    method: str
    path: str
    host: str
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    is_in_scope: bool = True
    byte_offset: int = 0
    tool: str = "Proxy"
    source_ref: Optional[SourceReference] = None
    capture_timestamp: Optional[datetime] = None
    response_date: Optional[datetime] = None
    timestamp_source: str = "unknown"
    timestamp_origin: Optional[str] = None
    tool_source: str = "unknown"
    response_link: str = "unknown"
    host_header: Optional[str] = None
    original_url: Optional[str] = None

    def __post_init__(self) -> None:
        for name in ("timestamp", "capture_timestamp", "response_date"):
            value = getattr(self, name)
            if value is not None:
                if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                    raise SchemaError(f"{name} needs a timezone offset")
                setattr(self, name, value.astimezone(timezone.utc))
        if not isinstance(self.response_link, str) or self.response_link not in {
            "unknown", "adjacent_http1", "burp_length_frame", "native_proxy_row"
        }:
            raise SchemaError("response_link is invalid")
        if self.response_link == "unknown" and any(
            value is not None for value in (self.status_code, self.content_type, self.response_date)
        ):
            raise SchemaError("response fields need a response link")
        if self.response_link != "unknown" and self.status_code is None:
            raise SchemaError("a linked response needs a status code")
        if self.status_code is not None and not 100 <= self.status_code <= 599:
            raise SchemaError("status_code must be between 100 and 599")
        if self.timestamp_source not in {"recorded", "inferred", "unknown"}:
            raise SchemaError("timestamp_source is invalid")
        if self.timestamp_origin is not None and not isinstance(self.timestamp_origin, str):
            raise SchemaError("timestamp_origin must be a string or null")
        if self.timestamp_source == "recorded" and (
            self.capture_timestamp is None
            or self.timestamp != self.capture_timestamp
            or self.timestamp_origin != "capture_timestamp"
        ):
            raise SchemaError("recorded time must match capture_timestamp")
        if self.timestamp_source == "inferred" and (
            self.response_link == "unknown"
            or self.response_date is None
            or self.timestamp != self.response_date
            or self.timestamp_origin != "response_date_estimate"
        ):
            raise SchemaError("estimated time must match a linked response Date")
        if self.timestamp_source == "unknown" and (
            self.timestamp is not None or self.timestamp_origin is not None
        ):
            raise SchemaError("unknown time cannot have a timestamp or origin")

    def select_analysis_time(self, mode: str) -> None:
        if mode not in {"response_date_estimate", "capture_only"}:
            raise SchemaError("time_mode is invalid")
        if self.capture_timestamp is not None:
            self.timestamp = self.capture_timestamp
            self.timestamp_source = "recorded"
            self.timestamp_origin = "capture_timestamp"
        elif mode == "response_date_estimate" and self.response_date is not None:
            self.timestamp = self.response_date
            self.timestamp_source = "inferred"
            self.timestamp_origin = "response_date_estimate"
        else:
            self.timestamp = None
            self.timestamp_source = "unknown"
            self.timestamp_origin = None

    @property
    def record_id(self) -> Optional[str]:
        return self.source_ref.record_id if self.source_ref else None

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "source_ref": asdict(self.source_ref) if self.source_ref else None,
            "timestamp": _iso(self.timestamp),
            "capture_timestamp": _iso(self.capture_timestamp),
            "response_date": _iso(self.response_date),
            "timestamp_source": self.timestamp_source,
            "timestamp_origin": self.timestamp_origin,
            "tool_source": self.tool_source,
            "response_link": self.response_link,
            "method": self.method,
            "path": self.path,
            "host": self.host,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "is_in_scope": self.is_in_scope,
            "byte_offset": self.byte_offset,
            "tool": self.tool,
            "host_header": self.host_header,
            "original_url": self.original_url,
        }

    @classmethod
    def from_dict(cls, value: dict) -> "HttpEntry":
        data = _fields(value, {
            "record_id", "source_ref", "timestamp", "capture_timestamp", "response_date",
            "timestamp_source", "timestamp_origin", "tool_source", "method", "path",
            "response_link", "host", "status_code", "content_type", "is_in_scope", "byte_offset", "tool",
            "host_header", "original_url"
        }, set(), "entry")
        source = _source_ref(data["source_ref"])
        if data["record_id"] != (source.record_id if source else None):
            raise SchemaError("record_id does not match source_ref")
        if source and source.byte_offset != data["byte_offset"]:
            raise SchemaError("entry byte_offset does not match source_ref")
        if data["timestamp_source"] not in {"recorded", "inferred", "unknown"}:
            raise SchemaError("timestamp_source is invalid")
        if data["tool_source"] not in {"recorded", "inferred", "unknown"}:
            raise SchemaError("tool_source is invalid")
        for name in ("method", "path", "host", "tool"):
            if not isinstance(data[name], str):
                raise SchemaError(f"entry {name} must be a string")
        if data["timestamp_origin"] is not None and not isinstance(data["timestamp_origin"], str):
            raise SchemaError("timestamp_origin must be a string or null")
        if type(data["byte_offset"]) is not int or data["byte_offset"] < 0:
            raise SchemaError("entry byte_offset must be a non-negative integer")
        if type(data["is_in_scope"]) is not bool:
            raise SchemaError("entry is_in_scope must be boolean")
        if data["status_code"] is not None and type(data["status_code"]) is not int:
            raise SchemaError("entry status_code must be an integer or null")
        if data["content_type"] is not None and not isinstance(data["content_type"], str):
            raise SchemaError("entry content_type must be a string or null")
        for name in ("host_header", "original_url"):
            if data[name] is not None and not isinstance(data[name], str):
                raise SchemaError(f"entry {name} must be a string or null")
        return cls(
            timestamp=_time(data["timestamp"], "timestamp"),
            capture_timestamp=_time(data["capture_timestamp"], "capture_timestamp"),
            response_date=_time(data["response_date"], "response_date"),
            method=data["method"], path=data["path"], host=data["host"],
            status_code=data["status_code"], content_type=data["content_type"],
            is_in_scope=data["is_in_scope"], byte_offset=data["byte_offset"],
            tool=data["tool"], source_ref=source,
            timestamp_source=data["timestamp_source"],
            timestamp_origin=data["timestamp_origin"], tool_source=data["tool_source"],
            response_link=data["response_link"],
            host_header=data["host_header"], original_url=data["original_url"],
        )


@dataclass
class PentestSession:
    start: datetime
    end: datetime
    request_count: int = 0

    @property
    def duration_minutes(self) -> float:
        return (self.end - self.start).total_seconds() / 60

    def to_dict(self) -> dict:
        return {
            "start": _iso(self.start),
            "end": _iso(self.end),
            "request_count": self.request_count,
        }

    @classmethod
    def from_dict(cls, value: dict) -> "PentestSession":
        data = _fields(value, {"start", "end", "request_count"}, set(), "session")
        start = _time(data["start"], "session.start")
        end = _time(data["end"], "session.end")
        if start is None or end is None:
            raise SchemaError("session times are required")
        if type(data["request_count"]) is not int or data["request_count"] < 0:
            raise SchemaError("session request_count must be a non-negative integer")
        return cls(
            start=start,
            end=end,
            request_count=data["request_count"],
        )


@dataclass
class ParseResult:
    filename: str
    entries: list[HttpEntry] = field(default_factory=list)
    sessions: list[PentestSession] = field(default_factory=list)
    in_scope_hosts: set[str] = field(default_factory=set)
    all_hosts: set[str] = field(default_factory=set)
    annotations: list[BurpAnnotation] = field(default_factory=list)
    organizer_items: list[OrganizerItem] = field(default_factory=list)
    manifest: Optional[ResultManifest] = None

    @property
    def observed_period(self) -> AnalysisPeriod:
        if self.manifest is not None:
            return self.manifest.observed_period
        return AnalysisPeriod.from_entries(self.entries)

    @property
    def selected_period(self) -> AnalysisPeriod:
        return AnalysisPeriod.from_entries(self.in_scope_entries)

    @property
    def start_time(self) -> Optional[datetime]:
        """Compatibility alias for the selected target period start."""
        return self.selected_period.start

    @property
    def end_time(self) -> Optional[datetime]:
        """Compatibility alias for the selected target period end."""
        return self.selected_period.end

    @property
    def total_duration_hours(self) -> float:
        if self.start_time and self.end_time:
            return (self.end_time - self.start_time).total_seconds() / 3600
        return 0

    @property
    def active_hours(self) -> float:
        return sum(session.duration_minutes for session in self.sessions) / 60

    @property
    def in_scope_entries(self) -> list[HttpEntry]:
        return [entry for entry in self.entries if entry.is_in_scope]

    @property
    def paired_response_count(self) -> int:
        return sum(entry.response_link != "unknown" for entry in self.entries)

    @property
    def unpaired_request_count(self) -> int:
        return len(self.entries) - self.paired_response_count

    @property
    def recorded_timestamp_count(self) -> int:
        return sum(entry.timestamp_source == "recorded" for entry in self.entries)

    @property
    def estimated_timestamp_count(self) -> int:
        return sum(entry.timestamp_source == "inferred" for entry in self.entries)

    @property
    def undated_entry_count(self) -> int:
        return sum(entry.timestamp is None for entry in self.entries)

    @property
    def warning_count(self) -> int:
        if not self.manifest:
            return 0
        return sum(item.level in {"warning", "error"} for item in self.manifest.diagnostics)

    def filter_by_date(self, start_date=None, end_date=None, *, include_undated=False) -> None:
        from time_filters import filter_entries_by_time

        if type(include_undated) is not bool:
            raise ValueError("include_undated must be boolean")
        excluded_undated = 0
        if start_date is not None or end_date is not None:
            original_entries = self.entries
            self.entries, _ = filter_entries_by_time(
                original_entries,
                start_date,
                end_date,
                include_undated=include_undated,
            )
            if not include_undated:
                excluded_undated = sum(
                    entry.is_in_scope and entry.timestamp is None
                    for entry in original_entries
                )
            self.all_hosts = {entry.host for entry in self.entries}
            self.in_scope_hosts = {entry.host for entry in self.entries if entry.is_in_scope}
            from report_dataset import linked_metadata_for_entries
            self.annotations, self.organizer_items = linked_metadata_for_entries(
                self.annotations, self.organizer_items, self.entries
            )
            from burp_timeline_parser import compute_sessions
            self.sessions = compute_sessions(self.in_scope_entries)
        if self.manifest:
            self.manifest = replace(
                self.manifest,
                selected_period=self.selected_period,
                excluded_undated_records=excluded_undated,
                analysis_options=replace(
                    self.manifest.analysis_options,
                    start_date=start_date,
                    end_date=end_date,
                    include_undated=include_undated,
                ),
            )

    def to_dict(self) -> dict:
        if self.manifest is None:
            raise SchemaError("result has no manifest")
        return {
            "manifest": replace(
                self.manifest, selected_period=self.selected_period
            ).to_dict(),
            "filename": self.filename,
            "entries": [entry.to_dict() for entry in self.entries],
            "sessions": [session.to_dict() for session in self.sessions],
            "in_scope_hosts": sorted(self.in_scope_hosts),
            "all_hosts": sorted(self.all_hosts),
            "annotations": [asdict(item) for item in self.annotations],
            "organizer_items": [asdict(item) for item in self.organizer_items],
        }

    @classmethod
    def from_dict(cls, value: dict) -> "ParseResult":
        data = _fields(value, {
            "manifest", "filename", "entries", "sessions", "in_scope_hosts",
            "all_hosts", "annotations", "organizer_items"
        }, set(), "result")
        manifest = ResultManifest.from_dict(data["manifest"])
        list_fields = (
            "entries", "sessions", "in_scope_hosts", "all_hosts",
            "annotations", "organizer_items",
        )
        for name in list_fields:
            if not isinstance(data[name], list):
                raise SchemaError(f"{name} must be a list")
        entries = [HttpEntry.from_dict(item) for item in data["entries"]]
        if any(
            entry.source_ref and entry.source_ref.source_sha256 != manifest.source_sha256
            for entry in entries
        ):
            raise SchemaError("entry source hash does not match manifest")
        annotation_fields = {
            "note", "method", "host", "path", "collection", "byte_offset",
            "source_ref", "linked_record_id", "candidate_record_id", "relation_status",
        }
        annotations = [
            BurpAnnotation(**{
                **_fields(item, annotation_fields, set(), "annotation"),
                "source_ref": _source_ref(item["source_ref"]),
            })
            for item in data["annotations"]
        ]
        organizer_fields = {
            "collection", "method", "host", "path", "status_code", "note", "byte_offset",
            "source_ref", "linked_record_id", "candidate_record_id", "relation_status",
        }
        organizer_items = [
            OrganizerItem(**{
                **_fields(item, organizer_fields, set(), "organizer_item"),
                "source_ref": _source_ref(item["source_ref"]),
            })
            for item in data["organizer_items"]
        ]
        entry_ids = {entry.record_id for entry in entries}
        for item in (*annotations, *organizer_items):
            if item.source_ref and item.source_ref.source_sha256 != manifest.source_sha256:
                raise SchemaError("metadata source hash does not match manifest")
            if item.source_ref and item.source_ref.byte_offset != item.byte_offset:
                raise SchemaError("metadata byte_offset does not match source_ref")
            if item.relation_status == "linked":
                if item.linked_record_id not in entry_ids or item.candidate_record_id is not None:
                    raise SchemaError("metadata link does not match an entry")
            elif item.relation_status == "candidate":
                if item.candidate_record_id not in entry_ids or item.linked_record_id is not None:
                    raise SchemaError("metadata candidate does not match an entry")
            elif item.linked_record_id is not None:
                raise SchemaError("unlinked metadata must not contain a record link")
            elif item.candidate_record_id is not None:
                raise SchemaError("metadata without a candidate must not contain a candidate link")
        if not isinstance(data["filename"], str):
            raise SchemaError("filename must be a string")
        for name in ("in_scope_hosts", "all_hosts"):
            if not all(isinstance(host, str) for host in data[name]):
                raise SchemaError(f"{name} must contain strings")
        return cls(
            filename=data["filename"],
            entries=entries,
            sessions=[PentestSession.from_dict(item) for item in data["sessions"]],
            in_scope_hosts=set(data["in_scope_hosts"]),
            all_hosts=set(data["all_hosts"]),
            annotations=annotations,
            organizer_items=organizer_items,
            manifest=manifest,
        )
