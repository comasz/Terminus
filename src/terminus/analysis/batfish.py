"""The Batfish service as Terminus sees it: a small Protocol, its answers, and its settings.

Batfish runs as its own service. Terminus talks to it only through :class:`BatfishService`, so
everything above this module can be tested with a fake, and the one place that imports the
Batfish client (``terminus.analysis.batfish_client``) can be replaced or removed without
touching the analysis. The Protocol grows with the questions the analysis asks; today it can
load a snapshot of redacted configurations and say how well Batfish understood each file.

Nothing here sends anything to a device, and the service only ever receives the text of
redacted snapshots (see ``terminus.analysis.batfish_load``). Error messages never contain
configuration text.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from terminus.settings import Settings

MAX_UPLOAD_BYTES_LIMIT = 4 * 1024**3
MAX_ISSUE_TEXT = 200  # characters of a configuration line kept with an issue

_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
_NETWORK = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_CONTROL = re.compile(r"[^\x20-\x7e]")


class BatfishError(Exception):
    """Base class for Batfish errors. Messages never contain configuration text."""


class BatfishUnavailable(BatfishError):
    """The Batfish service could not be reached, or the client library is not installed."""


class BatfishFailed(BatfishError):
    """The client or the service failed while doing what was asked (class name only)."""


class BatfishRefused(BatfishError):
    """A snapshot was not uploaded because it is not acceptable. Nothing was sent."""


class BatfishAnswerError(BatfishError):
    """Batfish answered in a form Terminus does not understand. The answer is not used."""


class BatfishSettingsError(BatfishError, ValueError):
    """The ``[batfish]`` settings are wrong. ``problems`` lists every one found."""

    def __init__(self, problems: Sequence[str]) -> None:
        super().__init__("invalid [batfish] settings: " + "; ".join(problems))
        self.problems = tuple(problems)


class FileStatus(StrEnum):
    """How far Batfish got with one configuration file.

    ``UNKNOWN`` is Batfish's own word for a file whose format it could not tell. ``OTHER`` is
    any status Terminus does not know, which is never treated as a success.
    """

    PASSED = "PASSED"
    PARTIALLY_UNRECOGNIZED = "PARTIALLY_UNRECOGNIZED"
    FAILED = "FAILED"
    EMPTY = "EMPTY"
    UNKNOWN = "UNKNOWN"
    OTHER = "OTHER"

    @classmethod
    def of(cls, text: str) -> FileStatus:
        try:
            return cls(text)
        except ValueError:
            return cls.OTHER


@dataclass(frozen=True)
class ParsedFile:
    """Batfish's parse result for one uploaded file.

    ``name`` is the file name as Batfish reports it (``configs/<device>.cfg``), ``file_format``
    the platform it recognised, and ``hostnames`` the devices it built from the file.
    """

    name: str
    status: FileStatus
    file_format: str
    hostnames: tuple[str, ...]


@dataclass(frozen=True)
class InitIssue:
    """One thing Batfish noticed while reading a snapshot (a line it did not understand, a file
    it could not classify). ``text`` is the redacted configuration line, cut short, or empty."""

    file: str  # the file name as Batfish reports it; empty when the issue names no file
    kind: str  # Batfish's issue type, for example "Parse warning"
    detail: str
    lines: tuple[int, ...]
    text: str = ""


@dataclass(frozen=True)
class InterfaceFilter:
    """One filter Batfish applies on an interface: ``direction`` is ``"in"`` or ``"out"``."""

    interface: str
    direction: str
    access_list: str


@dataclass(frozen=True)
class DeviceModel:
    """The parts of Batfish's vendor-independent model of one device that rule extraction reads.

    ``access_lists`` (filters, ACLs and zone-pair policies, including ones Batfish generated),
    ``zones`` and ``ip_spaces`` (named address sets) map a name to Batfish's JSON for it, cut
    down to plain dicts, lists, strings, numbers and booleans. ``filters`` says where the
    access lists are applied. Nothing else of the model is kept.
    """

    node: str
    access_lists: Mapping[str, Mapping[str, Any]]
    zones: Mapping[str, Mapping[str, Any]]
    ip_spaces: Mapping[str, Mapping[str, Any]]
    filters: tuple[InterfaceFilter, ...]


class BatfishService(Protocol):
    """What Terminus needs from a Batfish service.

    ``files`` maps a file name (``<device>.cfg``) to the redacted configuration text. An
    implementation puts each under ``configs/`` in a new snapshot and never replaces an
    existing snapshot of the same name.
    """

    def snapshot_names(self, network: str) -> Sequence[str]:
        """The names of the snapshots in ``network`` (none if the network does not exist)."""
        ...

    def load_snapshot(self, network: str, snapshot: str, files: Mapping[str, str]) -> None:
        """Create ``snapshot`` in ``network`` from ``files`` and let Batfish parse it."""
        ...

    def file_parse_status(self, network: str, snapshot: str) -> Sequence[ParsedFile]:
        """Batfish's parse result for every file of the snapshot."""
        ...

    def init_issues(self, network: str, snapshot: str) -> Sequence[InitIssue]:
        """Everything Batfish noticed while reading the snapshot."""
        ...

    def device_model(self, network: str, snapshot: str, node: str) -> DeviceModel:
        """Batfish's model of one device (``node`` is a name from a parse result)."""
        ...

    def delete_snapshot(self, network: str, snapshot: str) -> None:
        """Remove ``snapshot`` from the service."""
        ...


@dataclass(frozen=True)
class BatfishOptions:
    """The ``[batfish]`` settings, checked."""

    host: str
    port: int
    ssl: bool
    verify_ssl_certs: bool
    timeout_seconds: float
    network: str
    max_upload_bytes: int


def is_loopback(host: str) -> bool:
    """True for ``localhost`` and loopback IP addresses."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return _HOST.fullmatch(host) is not None and ":" not in host
    return "%" not in host  # a scoped address names an interface of this machine


def clean_text(text: object, limit: int = MAX_ISSUE_TEXT) -> str:
    """``text`` as printable ASCII of at most ``limit`` characters (others become ``?``)."""
    if not isinstance(text, str):
        return ""
    return _CONTROL.sub("?", text)[:limit]


def load_batfish_options(settings: Settings) -> BatfishOptions:
    """The ``[batfish]`` settings, or a :class:`BatfishSettingsError` listing every bad value.

    Redacted configurations still describe a network, so a service on another machine is
    reached over TLS only, with the certificate checked.
    """
    s = settings.batfish
    problems: list[str] = []
    host_ok = isinstance(s.host, str) and _is_host(s.host)
    if not host_ok:
        problems.append("host must be a host name or IP address")
    if not isinstance(s.port, int) or isinstance(s.port, bool) or not 1 <= s.port <= 65535:
        problems.append("port must be a whole number from 1 to 65535")
    timeout = s.timeout_seconds
    if (
        not isinstance(timeout, int | float)
        or isinstance(timeout, bool)
        or not 1 <= timeout <= 3600
    ):
        problems.append("timeout_seconds must be a number from 1 to 3600")
    if not isinstance(s.network, str) or _NETWORK.fullmatch(s.network) is None:
        problems.append("network must be 1-64 letters, digits, '_' or '-', starting with a letter")
    limit = s.max_upload_bytes
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not 1 <= limit <= MAX_UPLOAD_BYTES_LIMIT
    ):
        problems.append(
            f"max_upload_bytes must be a whole number from 1 to {MAX_UPLOAD_BYTES_LIMIT}"
        )
    if s.ssl is True and s.verify_ssl_certs is not True:
        problems.append("verify_ssl_certs cannot be turned off when ssl is on")
    if s.ssl is not True and host_ok and not is_loopback(s.host):
        problems.append("a Batfish service on another machine needs ssl = true")
    if problems:
        raise BatfishSettingsError(tuple(dict.fromkeys(problems)))
    return BatfishOptions(
        host=s.host,
        port=s.port,
        ssl=s.ssl,
        verify_ssl_certs=s.verify_ssl_certs,
        timeout_seconds=float(timeout),
        network=s.network,
        max_upload_bytes=limit,
    )
