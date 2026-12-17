"""Append-only audit log: one record per command or API call sent through the gateway.

A record holds the device, the command, when it started, how long it took and the
outcome (sent, refused or failed). It never holds a credential or any command output,
and a failure is recorded as an error class name, not the error text, because error
text can echo connection details.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path

_TRUNCATED = "...[truncated]"


class Outcome(StrEnum):
    """What happened to a command."""

    SENT = "sent"
    REFUSED = "refused"
    FAILED = "failed"


@dataclass(frozen=True)
class AuditRecord:
    """One audited device action."""

    device: str
    vendor: str
    command: str
    started_at: datetime
    duration_ms: int
    outcome: Outcome
    detail: str = ""  # refusal reason or error class name only

    def to_json(self) -> str:
        """Serialise as a single JSON line with stable key order."""
        return json.dumps(
            {
                "device": self.device,
                "vendor": self.vendor,
                "command": self.command,
                "started_at": self.started_at.astimezone(UTC).isoformat(timespec="milliseconds"),
                "duration_ms": self.duration_ms,
                "outcome": self.outcome.value,
                "detail": self.detail,
            },
            ensure_ascii=True,
        )


def clean_command(command: str, max_length: int) -> str:
    """Make a command safe to log: control characters become spaces, long text is cut."""
    text = "".join(ch if ch.isprintable() else " " for ch in command).strip()
    if len(text) > max_length:
        text = text[:max_length] + _TRUNCATED
    return text


class AuditLog:
    """Writes audit records to a JSON Lines file, append-only, one write per record."""

    def __init__(self, path: Path, *, max_command_length: int = 256) -> None:
        self._path = path
        self._max = max_command_length
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def ensure_writable(self) -> None:
        """Create the log file (owner-only) if needed and prove it can be appended to.

        Writes nothing. Raises ``OSError`` if it cannot, so start-up can refuse to send any
        command that could not then be recorded.
        """
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))

    def record(
        self,
        *,
        device: str,
        vendor: str,
        command: str,
        outcome: Outcome,
        started_at: datetime | None = None,
        duration_ms: int = 0,
        detail: str = "",
    ) -> AuditRecord:
        """Append one record and return it."""
        entry = AuditRecord(
            device=device,
            vendor=vendor,
            command=clean_command(command, self._max),
            started_at=started_at or datetime.now(UTC),
            duration_ms=max(0, duration_ms),
            outcome=outcome,
            detail=detail,
        )
        line = (entry.to_json() + "\n").encode("ascii")
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
        return entry
