"""Core domain types shared across the integrity-monitor package."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime


def utc_now_iso() -> str:
    """Timezone-aware UTC timestamp, ISO-8601, used for every stored timestamp."""
    return datetime.now(UTC).isoformat()


class ChangeType(enum.StrEnum):
    ADDED = "added"
    MODIFIED = "modified"
    DELETED = "deleted"
    INACCESSIBLE = "inaccessible"


class AlertLevel(enum.StrEnum):
    INFORMATION = "information"
    WARNING = "warning"
    ATTENTION_REQUIRED = "attention_required"


@dataclass(frozen=True, slots=True)
class HashResult:
    """Result of attempting to hash a single file."""

    sha256: str | None
    size: int | None
    changed_during_hashing: bool
    error: str | None = None


@dataclass(frozen=True, slots=True)
class FileRecord:
    """One file as captured in a baseline."""

    relative_path: str
    size: int
    mtime_utc: str
    sha256: str


@dataclass(frozen=True, slots=True)
class FileChange:
    """A single detected difference between a baseline and a scan."""

    relative_path: str
    change_type: ChangeType
    old_sha256: str | None
    new_sha256: str | None
    detected_at_utc: str
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class WindowsEvent:
    """A single Windows event-log entry relevant to defensive review."""

    log_name: str
    event_id: int
    time_created_utc: str
    provider: str
    level: str
    summary: str


@dataclass(frozen=True, slots=True)
class Alert:
    """A transparent, rule-based observation surfaced to the operator."""

    rule_name: str
    level: AlertLevel
    reason: str
    time_window_start_utc: str
    time_window_end_utc: str
    related_change_paths: tuple[str, ...] = field(default_factory=tuple)
    related_event_ids: tuple[int, ...] = field(default_factory=tuple)
    limitations: str | None = None


@dataclass(frozen=True, slots=True)
class ScanSummary:
    """Aggregate counts and metadata for a completed scan, used by reports."""

    scan_id: int
    baseline_id: int
    monitored_root_display_name: str
    started_at_utc: str
    finished_at_utc: str | None
    added: int
    modified: int
    deleted: int
    inaccessible: int
    accepted_at_utc: str | None
