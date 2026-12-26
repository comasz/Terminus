"""Read and validate a register file.

The register is a TOML file that people edit and review (see ``docs/02-analysis-spec.md``).
Nothing in it is trusted: every field is checked, a mistake never half-loads an entry, and all
the problems of a file are reported together as one :class:`RegisterError` so the owner can fix
them in one pass. A register that cannot be read is an error, never an empty register, because
"everything is unapproved" would hide the mistake behind a flood of findings.

The parser never opens a network connection or a device; it reads one file, bounded in size.
"""

from __future__ import annotations

import os
import re
import stat
import tomllib
from collections.abc import Callable, Collection
from datetime import date
from ipaddress import IPv6Network, ip_network
from pathlib import Path
from typing import Any

from terminus.register.model import (
    Endpoint,
    Entry,
    EnvironmentEndpoint,
    NetworkEndpoint,
    PortRange,
    Protocol,
    Register,
    Service,
    ZoneEndpoint,
)
from terminus.settings import Settings

#: A register file larger than this is refused (a real one is a few kilobytes).
MAX_REGISTER_BYTES = 1024 * 1024
MAX_ENTRIES = 5000
MAX_SERVICES = 50
MAX_PORT_ITEMS = 100
MAX_OWNER = 100
MAX_REASON = 500
MAX_REFERENCE = 200
#: Problems listed in one error; the rest are only counted.
MAX_PROBLEMS = 100
#: The only ``version`` this reader understands.
VERSION = 1

_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_ZONE = re.compile(r"[\x21-\x7e]([\x20-\x7e]{0,62}[\x21-\x7e])?")
_PORT_RANGE = re.compile(r"([0-9]{1,5})-([0-9]{1,5})")
_UNKNOWN = "unknown"
_V4_MAPPED = ip_network("::ffff:0:0/96")

type Problem = Callable[[str], None]

_TOP_KEYS = frozenset({"version", "entries"})
_ENTRY_KEYS = frozenset(
    {
        "id",
        "source",
        "destination",
        "services",
        "owner",
        "reason",
        "reference",
        "approved",
        "expires",
    }
)
_REQUIRED = ("id", "source", "destination", "services", "owner", "reason", "approved", "expires")
_ENDPOINT_KEYS = frozenset({"network", "environment", "zone", "device"})
_SERVICE_KEYS = frozenset({"protocol", "ports"})


class RegisterError(ValueError):
    """The register cannot be used. ``problems`` lists every one found."""

    def __init__(self, problems: tuple[str, ...]) -> None:
        super().__init__("invalid register: " + "; ".join(problems))
        self.problems = problems


def _show(value: object) -> str:
    """A file value as it may appear in a message: bounded, quoted and escaped."""
    if isinstance(value, str):
        return repr(value[:64])
    return repr(type(value).__name__)


def load_register(path: Path, settings: Settings) -> Register:
    """Read the register at ``path``; its names are checked against ``settings``."""
    try:
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise RegisterError(("the register is not a regular file",))
            raw = handle.read(MAX_REGISTER_BYTES + 1)
    except OSError as exc:
        raise RegisterError((f"the register cannot be read ({type(exc).__name__})",)) from None
    if len(raw) > MAX_REGISTER_BYTES:
        raise RegisterError((f"the register is larger than {MAX_REGISTER_BYTES} bytes",))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise RegisterError(("the register is not valid UTF-8",)) from None
    return parse_register(
        text,
        environments=settings.environments.names,
        devices=tuple(device.name for device in settings.devices),
    )


def parse_register(
    text: str, *, environments: Collection[str], devices: Collection[str]
) -> Register:
    """Validate register ``text``. Environment endpoints must be in ``environments`` and a
    zone's device in ``devices``; ``unknown`` can never be approved."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RegisterError((f"not valid TOML: {str(exc)[:120]}",)) from None
    problems: list[str] = []
    entries = _top_level(data, frozenset(environments), frozenset(devices), problems)
    if problems:
        shown = problems[:MAX_PROBLEMS]
        if len(problems) > MAX_PROBLEMS:
            shown.append(f"... and {len(problems) - MAX_PROBLEMS} more")
        raise RegisterError(tuple(shown))
    return Register(tuple(entries))


def _top_level(
    data: dict[str, Any],
    environments: frozenset[str],
    devices: frozenset[str],
    problems: list[str],
) -> list[Entry]:
    for key in sorted(set(data) - _TOP_KEYS):
        problems.append(f"unknown top-level key {_show(key)}")
    version = data.get("version")
    if type(version) is not int or version != VERSION:
        problems.append(f"version must be {VERSION}")
    raw_entries = data.get("entries", [])
    if not isinstance(raw_entries, list):
        problems.append("entries must be a list of [[entries]] tables")
        return []
    if len(raw_entries) > MAX_ENTRIES:
        problems.append(f"more than {MAX_ENTRIES} entries")
        return []
    entries: list[Entry] = []
    seen: set[str] = set()
    for number, raw in enumerate(raw_entries, start=1):
        entry = _entry(number, raw, environments, devices, seen, problems)
        if entry is not None:
            entries.append(entry)
    return entries


def _entry(
    number: int,
    raw: object,
    environments: frozenset[str],
    devices: frozenset[str],
    seen: set[str],
    problems: list[str],
) -> Entry | None:
    if not isinstance(raw, dict):
        problems.append(f"entry {number} is not a table")
        return None
    label = f"entry {number}"
    entry_id = raw.get("id")
    if isinstance(entry_id, str) and _ID.fullmatch(entry_id):
        label = f"entry {number} ({entry_id})"
    found: list[str] = []

    def problem(message: str) -> None:
        found.append(f"{label}: {message}")

    for key in sorted(set(raw) - _ENTRY_KEYS):
        problem(f"unknown key {_show(key)}")
    for key in _REQUIRED:
        if key not in raw:
            problem(f"{key} is required")

    ident = _identifier(raw.get("id"), seen, problem) if "id" in raw else None
    source = _endpoint("source", raw.get("source"), environments, devices, problem)
    destination = _endpoint("destination", raw.get("destination"), environments, devices, problem)
    services = _services(raw.get("services"), problem) if "services" in raw else None
    owner = _text("owner", raw.get("owner"), MAX_OWNER, True, problem) if "owner" in raw else None
    reason = (
        _text("reason", raw.get("reason"), MAX_REASON, True, problem) if "reason" in raw else None
    )
    reference = _text("reference", raw.get("reference", ""), MAX_REFERENCE, False, problem)
    approved = _day("approved", raw.get("approved"), problem) if "approved" in raw else None
    expires = _day("expires", raw.get("expires"), problem) if "expires" in raw else None
    if approved is not None and expires is not None and expires <= approved:
        problem("expires must be after approved")

    problems.extend(found)
    if found or None in (ident, source, destination, services, owner, reason, reference):
        return None
    assert ident is not None and source is not None and destination is not None  # noqa: S101
    assert services is not None and owner is not None and reason is not None  # noqa: S101
    assert reference is not None and approved is not None and expires is not None  # noqa: S101
    return Entry(ident, source, destination, services, owner, reason, reference, approved, expires)


def _identifier(value: object, seen: set[str], problem: Problem) -> str | None:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        problem(
            "id must be 1-64 characters: a lower-case letter or digit, then lower-case "
            "letters, digits, '.', '_' or '-'"
        )
        return None
    if value in seen:
        problem(f"id {_show(value)} is used by an earlier entry")
        return None
    seen.add(value)
    return value


def _text(name: str, value: object, limit: int, required: bool, problem: Problem) -> str | None:
    if not isinstance(value, str):
        problem(f"{name} must be text")
        return None
    text = value.strip()
    if required and not text:
        problem(f"{name} must not be empty")
        return None
    if len(text) > limit:
        problem(f"{name} is longer than {limit} characters")
        return None
    if not text.isprintable():
        problem(f"{name} must not contain control characters or line breaks")
        return None
    return text


def _day(name: str, value: object, problem: Problem) -> date | None:
    # datetime is a subclass of date, so test the exact type: a time of day is a mistake here.
    if type(value) is not date:
        problem(f"{name} must be a date written like 2027-01-31, without quotes")
        return None
    return value


def _endpoint(
    name: str,
    raw: object,
    environments: frozenset[str],
    devices: frozenset[str],
    problem: Problem,
) -> Endpoint | None:
    def bad(message: str) -> None:
        problem(f"{name} {message}")

    if raw is None:
        return None  # the "is required" problem was already reported
    if not isinstance(raw, dict):
        bad('must be a table such as { network = "192.0.2.0/24" }')
        return None
    for key in sorted(set(raw) - _ENDPOINT_KEYS):
        bad(f"has an unknown key {_show(key)}")
    kinds = [key for key in ("network", "environment", "zone") if key in raw]
    if len(kinds) != 1:
        bad("must have exactly one of network, environment or zone")
        return None
    kind = kinds[0]
    value = raw[kind]
    if "device" in raw and kind != "zone":
        bad("can only name a device together with a zone")
        return None
    if not isinstance(value, str):
        bad(f"{kind} must be text")
        return None
    if kind == "network":
        return _network_endpoint(value, bad)
    if kind == "environment":
        if value == _UNKNOWN:
            bad(f"cannot approve the reserved environment {_UNKNOWN!r}")
            return None
        if value not in environments:
            bad(f"environment {_show(value)} is not declared in [environments] names")
            return None
        return EnvironmentEndpoint(value)
    return _zone_endpoint(value, raw.get("device"), devices, bad)


def _network_endpoint(value: str, bad: Problem) -> NetworkEndpoint | None:
    if "%" in value or value.count("/") > 1:
        bad(f"network {_show(value)} is not an address or a network")
        return None
    try:
        network = ip_network(value, strict=True)
    except ValueError:
        bad(f"network {_show(value)} is not an address or a network without host bits")
        return None
    if network.prefixlen == 0:
        bad("network must not be /0: approving every address is not a flow approval")
        return None
    if isinstance(network, IPv6Network) and network.overlaps(_V4_MAPPED):
        bad(f"network {_show(value)} is in the IPv4-mapped range: write it as IPv4")
        return None
    return NetworkEndpoint(network)


def _zone_endpoint(
    zone: str, device: object, devices: frozenset[str], bad: Problem
) -> ZoneEndpoint | None:
    if _ZONE.fullmatch(zone) is None:
        bad(f"zone {_show(zone)} must be 1-64 printable characters without edge spaces")
        return None
    if device is None:
        return ZoneEndpoint(zone)
    if not isinstance(device, str) or device not in devices:
        bad(f"device {_show(device)} is not in the [[devices]] inventory")
        return None
    return ZoneEndpoint(zone, device)


def _services(raw: object, problem: Problem) -> tuple[Service, ...] | None:
    if not isinstance(raw, list) or not raw:
        problem("services must be a non-empty list of tables")
        return None
    if len(raw) > MAX_SERVICES:
        problem(f"more than {MAX_SERVICES} services")
        return None
    services: list[Service] = []
    ok = True
    for index, item in enumerate(raw, start=1):
        service = _service(index, item, problem)
        if service is None:
            ok = False
        elif service in services:
            problem(f"service {index} repeats an earlier one")
            ok = False
        else:
            services.append(service)
    return tuple(services) if ok else None


def _service(index: int, raw: object, problem: Problem) -> Service | None:
    def bad(message: str) -> None:
        problem(f"service {index} {message}")

    if not isinstance(raw, dict):
        bad("is not a table")
        return None
    for key in sorted(set(raw) - _SERVICE_KEYS):
        bad(f"has an unknown key {_show(key)}")
    value = raw.get("protocol")
    try:
        protocol = Protocol(value) if isinstance(value, str) else None
    except ValueError:
        protocol = None
    if protocol is None:
        bad("protocol must be one of " + ", ".join(p.value for p in Protocol))
        return None
    if not protocol.has_ports:
        if "ports" in raw:
            bad(f"cannot have ports: {protocol.value} has none")
            return None
        return Service(protocol)
    ports = _ports(raw.get("ports"), bad)
    return None if ports is None else Service(protocol, ports)


def _ports(raw: object, bad: Problem) -> tuple[PortRange, ...] | None:
    if not isinstance(raw, list) or not raw:
        bad('needs ports: a non-empty list such as [443, "8000-8010"]')
        return None
    if len(raw) > MAX_PORT_ITEMS:
        bad(f"has more than {MAX_PORT_ITEMS} port entries")
        return None
    ranges: list[PortRange] = []
    for item in raw:
        parsed = _port_item(item)
        if parsed is None:
            bad(f'has a port that is not 1-65535 or a range like "8000-8010": {_show(item)}')
            return None
        ranges.append(parsed)
    return _merged(ranges)


def _port_item(item: object) -> PortRange | None:
    if type(item) is int:
        return PortRange(item, item) if 1 <= item <= 65535 else None
    if isinstance(item, str):
        match = _PORT_RANGE.fullmatch(item)
        if match is not None:
            first, last = int(match[1]), int(match[2])
            if 1 <= first <= last <= 65535:
                return PortRange(first, last)
    return None


def _merged(ranges: list[PortRange]) -> tuple[PortRange, ...]:
    """Sort, and join ranges that overlap or touch, so equal port sets compare equal."""
    merged: list[PortRange] = []
    for current in sorted(ranges):
        if merged and current.first <= merged[-1].last + 1:
            previous = merged.pop()
            current = PortRange(previous.first, max(previous.last, current.last))
        merged.append(current)
    return tuple(merged)
