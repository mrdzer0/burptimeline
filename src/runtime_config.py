"""Runtime settings shared by the CLI and local web app."""

from dataclasses import dataclass
from os import environ
from pathlib import Path
from typing import Mapping


class ConfigurationError(ValueError):
    """A named environment setting has an invalid value."""


@dataclass(frozen=True)
class RuntimeConfig:
    work_dir: Path
    data_dir: Path
    report_dir: Path
    max_upload_bytes: int
    max_metadata_items: int
    metadata_memory_bytes: int
    parse_workers: int
    parse_queue_size: int
    retention_hours: int
    host: str
    port: int
    debug: bool

    def prepare_storage(self, *, include_data: bool = True) -> None:
        directories = [("SLINGTRACE_REPORT_DIR", self.report_dir)]
        if include_data:
            directories.append(("SLINGTRACE_DATA_DIR", self.data_dir))
        for name, path in directories:
            try:
                path.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ConfigurationError(f"{name} cannot be created: {exc}") from exc


def _directory(value: str, base: Path, name: str) -> Path:
    if not value.strip():
        raise ConfigurationError(f"{name} must be a non-empty directory path")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base / path
    path = path.resolve()
    if path.exists() and not path.is_dir():
        raise ConfigurationError(f"{name} must point to a directory: {path}")
    return path


def _integer(value: str, name: str, minimum: int, maximum: int) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc
    if not minimum <= number <= maximum:
        raise ConfigurationError(f"{name} must be between {minimum} and {maximum}")
    return number


def _boolean(value: str, name: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{name} must be true or false")


def load_runtime_config(
    values: Mapping[str, str] | None = None, *, cwd: Path | None = None
) -> RuntimeConfig:
    settings = environ if values is None else values
    current_dir = Path.cwd() if cwd is None else cwd
    work_dir = _directory(
        settings.get("SLINGTRACE_WORK_DIR", str(current_dir)),
        current_dir, "SLINGTRACE_WORK_DIR",
    )
    data_dir = _directory(
        settings.get("SLINGTRACE_DATA_DIR", "data"), work_dir, "SLINGTRACE_DATA_DIR"
    )
    report_dir = _directory(
        settings.get("SLINGTRACE_REPORT_DIR", "reports"), work_dir,
        "SLINGTRACE_REPORT_DIR",
    )
    upload_mb = _integer(
        settings.get("SLINGTRACE_MAX_UPLOAD_MB", "256"),
        "SLINGTRACE_MAX_UPLOAD_MB", 1, 4096,
    )
    max_metadata_items = _integer(
        settings.get("SLINGTRACE_MAX_METADATA_ITEMS", "50000"),
        "SLINGTRACE_MAX_METADATA_ITEMS", 1, 1_000_000,
    )
    metadata_memory_mb = _integer(
        settings.get("SLINGTRACE_METADATA_MEMORY_MB", "64"),
        "SLINGTRACE_METADATA_MEMORY_MB", 1, 1024,
    )
    parse_workers = _integer(
        settings.get("SLINGTRACE_PARSE_WORKERS", "1"),
        "SLINGTRACE_PARSE_WORKERS", 1, 8,
    )
    parse_queue_size = _integer(
        settings.get("SLINGTRACE_PARSE_QUEUE", "1"),
        "SLINGTRACE_PARSE_QUEUE", 0, 32,
    )
    retention_hours = _integer(
        settings.get("SLINGTRACE_RETENTION_HOURS", "24"),
        "SLINGTRACE_RETENTION_HOURS", 1, 720,
    )
    port = _integer(settings.get("SLINGTRACE_PORT", "5000"), "SLINGTRACE_PORT", 1, 65535)
    host = settings.get("SLINGTRACE_HOST", "127.0.0.1").strip()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ConfigurationError("SLINGTRACE_HOST must be a loopback address")
    debug = _boolean(settings.get("SLINGTRACE_DEBUG", "false"), "SLINGTRACE_DEBUG")

    if data_dir == report_dir:
        raise ConfigurationError("SLINGTRACE_DATA_DIR and SLINGTRACE_REPORT_DIR must differ")

    return RuntimeConfig(
        work_dir=work_dir,
        data_dir=data_dir,
        report_dir=report_dir,
        max_upload_bytes=upload_mb * 1024 * 1024,
        max_metadata_items=max_metadata_items,
        metadata_memory_bytes=metadata_memory_mb * 1024 * 1024,
        parse_workers=parse_workers,
        parse_queue_size=parse_queue_size,
        retention_hours=retention_hours,
        host=host,
        port=port,
        debug=debug,
    )
