"""Gateway sessions: the only way a command reaches a transport.

A session binds one device to one transport. Every command is judged by the command
policy before anything is sent, every action (sent, refused or failed) gets one audit
record, commands to a device are spaced by a per-device rate limit, and only one session
per device may be open at a time. The transport itself is a small protocol so that SSH
and API transports (added separately, inside this package) and test fakes are
interchangeable. Errors carry the command and an error class, never output or credentials.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from types import TracebackType
from typing import Protocol, Self

from terminus.gateway.audit import AuditLog, Outcome
from terminus.gateway.policy import CommandPolicy, Decision, Reason, Vendor
from terminus.settings import CollectionSettings


class Transport(Protocol):
    """A read-only channel to one device."""

    def connect(self, timeout: float) -> None:
        """Open the channel. Raises on failure."""

    def run(self, command: str, timeout: float) -> str:
        """Send one already-approved command and return its output."""

    def close(self) -> None:
        """Close the channel. Must be safe to call more than once."""


class GatewayError(Exception):
    """Base class for gateway errors."""


class CommandRefused(GatewayError):
    """The policy refused a command; nothing was sent."""

    def __init__(self, command: str, reason: Reason) -> None:
        super().__init__(f"refused ({reason.value}): {command}")
        self.command = command
        self.reason = reason


class ConnectionFailed(GatewayError):
    """The transport could not be opened after all retries."""


class CommandFailed(GatewayError):
    """The transport failed while running an approved command."""


class SessionBusy(GatewayError):
    """A session for this device is already open."""


class SessionClosed(GatewayError):
    """The session is not open."""


@dataclass(frozen=True)
class Device:
    """What the gateway needs to know about a device. Addresses and credentials are the
    transport's business, not the session's."""

    name: str
    vendor: Vendor


@dataclass(frozen=True)
class Clock:
    """Time sources, replaceable in tests."""

    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep


class Session:
    """An open, audited, rate-limited, read-only session to one device."""

    def __init__(
        self,
        device: Device,
        transport: Transport,
        policy: CommandPolicy,
        audit: AuditLog,
        settings: CollectionSettings,
        setup_commands: tuple[str, ...] = (),
        clock: Clock | None = None,
    ) -> None:
        self._device = device
        self._transport = transport
        self._policy = policy
        self._audit = audit
        self._settings = settings
        self._setup = setup_commands
        self._clock = clock or Clock()
        self._open = False
        self._last_sent: float | None = None

    @property
    def device(self) -> Device:
        return self._device

    def open(self) -> None:
        """Connect (with retries) and run the pager-disabling setup commands."""
        attempts = self._settings.max_retries + 1
        for attempt in range(attempts):
            started = self._clock.monotonic()
            try:
                self._transport.connect(float(self._settings.connect_timeout_seconds))
                break
            except Exception as exc:
                self._audit_action("connect", Outcome.FAILED, started, type(exc).__name__)
                self._transport.close()
                if attempt == attempts - 1:
                    raise ConnectionFailed(
                        f"could not connect to {self._device.name}: {type(exc).__name__}"
                    ) from None
        self._open = True
        try:
            for command in self._setup:
                self._send(command, self._policy.check_session_setup(self._device.vendor, command))
        except BaseException:
            self.close()
            raise

    def execute(self, command: str) -> str:
        """Run one allowlisted read command and return its output."""
        if not self._open:
            raise SessionClosed(self._device.name)
        return self._send(command, self._policy.check(self._device.vendor, command))

    def close(self) -> None:
        self._open = False
        self._transport.close()

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _send(self, command: str, decision: Decision) -> str:
        if not decision.allowed:
            reason = decision.reason or Reason.HARD_RULE
            self._audit_action(command, Outcome.REFUSED, self._clock.monotonic(), reason.value)
            raise CommandRefused(command, reason)
        self._wait_for_rate_limit()
        started = self._clock.monotonic()
        try:
            output = self._transport.run(command, float(self._settings.command_timeout_seconds))
        except Exception as exc:
            self._last_sent = self._clock.monotonic()
            self._audit_action(command, Outcome.FAILED, started, type(exc).__name__)
            raise CommandFailed(f"{self._device.name}: {type(exc).__name__}") from None
        self._last_sent = self._clock.monotonic()
        self._audit_action(command, Outcome.SENT, started, "")
        return output

    def _wait_for_rate_limit(self) -> None:
        if self._last_sent is None:
            return
        remaining = self._settings.min_seconds_between_commands - (
            self._clock.monotonic() - self._last_sent
        )
        if remaining > 0:
            self._clock.sleep(remaining)

    def _audit_action(self, command: str, outcome: Outcome, started: float, detail: str) -> None:
        elapsed = self._clock.monotonic() - started
        self._audit.record(
            device=self._device.name,
            vendor=self._device.vendor.value,
            command=command,
            outcome=outcome,
            started_at=datetime.now(UTC),
            duration_ms=int(elapsed * 1000),
            detail=detail,
        )


class Gateway:
    """Opens sessions, enforcing one open session per device."""

    def __init__(
        self,
        policy: CommandPolicy,
        audit: AuditLog,
        settings: CollectionSettings,
        setup: dict[str, tuple[str, ...]],
        clock: Clock | None = None,
    ) -> None:
        self._policy = policy
        self._audit = audit
        self._settings = settings
        self._setup = setup
        self._clock = clock
        self._busy: set[str] = set()
        self._lock = threading.Lock()

    def session(self, device: Device, transport: Transport) -> GatewaySession:
        """Return a context manager that opens a session and releases the device after."""
        return GatewaySession(self, device, transport)

    def _claim(self, name: str) -> None:
        with self._lock:
            if name in self._busy:
                raise SessionBusy(name)
            self._busy.add(name)

    def _release(self, name: str) -> None:
        with self._lock:
            self._busy.discard(name)

    def _build(self, device: Device, transport: Transport) -> Session:
        return Session(
            device,
            transport,
            self._policy,
            self._audit,
            self._settings,
            self._setup.get(device.vendor.value, ()),
            self._clock,
        )


class GatewaySession:
    """Context manager returned by :meth:`Gateway.session`."""

    def __init__(self, gateway: Gateway, device: Device, transport: Transport) -> None:
        self._gateway = gateway
        self._device = device
        self._transport = transport
        self._session: Session | None = None

    def __enter__(self) -> Session:
        self._gateway._claim(self._device.name)
        try:
            session = self._gateway._build(self._device, self._transport)
            session.open()
        except BaseException:
            self._gateway._release(self._device.name)
            raise
        self._session = session
        return session

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        try:
            if self._session is not None:
                self._session.close()
        finally:
            self._gateway._release(self._device.name)
