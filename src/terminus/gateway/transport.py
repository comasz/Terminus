"""Errors and input checks shared by every gateway transport.

The SSH and the PAN-OS API transports are different ways of reaching a device, but they
fail in the same few ways and must take the same care with what they are given. Keeping the
error types and the target checks here means a collector can handle any transport the same
way, and a check is never fixed in one transport and forgotten in the other.

Errors carry fixed text and an error class, never device output, commands or credentials.
"""

from __future__ import annotations

import re

from terminus.gateway.session import GatewayError

# Hostnames and IP literals only: letters, digits, dots, hyphens, underscores and colons
# (IPv6). Nothing that could change meaning in a URL, a Host header or a command line.
_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]*")
_MAX_HOST_LENGTH = 253


class TransportError(GatewayError):
    """Base class for transport failures."""


class TransportConfigError(TransportError, ValueError):
    """The transport was built with an unusable target, credential or setting."""


class UnsafeCommand(TransportError):
    """The command is not a single printable ASCII line; nothing was sent."""


class CommandNotApproved(TransportError):
    """The command policy would not send this command; nothing was sent."""


class NotConnected(TransportError):
    """The transport is not connected."""


class CommandTimeout(TransportError):
    """The device did not answer in time."""


class OutputTooLarge(TransportError):
    """The output grew past the configured limit and was discarded."""


class DeviceRejectedCommand(TransportError):
    """The device answered with an error instead of output."""


def validate_host(host: str) -> None:
    """Raise :class:`TransportConfigError` unless ``host`` is a plain hostname or IP literal."""
    if len(host) > _MAX_HOST_LENGTH or not _HOST.fullmatch(host):
        raise TransportConfigError("invalid host")


def validate_port(port: int) -> None:
    """Raise :class:`TransportConfigError` unless ``port`` is a valid TCP port."""
    if not 1 <= port <= 65535:
        raise TransportConfigError("invalid port")
