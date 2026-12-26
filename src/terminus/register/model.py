"""The approved-flow register as validated, immutable values.

An entry approves one direction of traffic: from a source to a destination, for a list of
services, with the person who answers for it, why, and the dates between which it holds. The
types here carry no behaviour beyond describing themselves; reading and checking a register
file is :mod:`terminus.register.parse`.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network


class Protocol(StrEnum):
    """The protocols an entry can approve. There is no "any": a register approves named services."""

    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ICMPV6 = "icmpv6"

    @property
    def has_ports(self) -> bool:
        return self in (Protocol.TCP, Protocol.UDP)


@dataclass(frozen=True, order=True)
class PortRange:
    """Ports ``first`` to ``last`` inclusive, both in 1 to 65535."""

    first: int
    last: int

    def __contains__(self, port: object) -> bool:
        return isinstance(port, int) and self.first <= port <= self.last

    def describe(self) -> str:
        return str(self.first) if self.first == self.last else f"{self.first}-{self.last}"


@dataclass(frozen=True)
class Service:
    """A protocol and, for TCP and UDP, the ports. Ranges are sorted, and none touch or overlap."""

    protocol: Protocol
    ports: tuple[PortRange, ...] = ()

    def describe(self) -> str:
        if not self.ports:
            return self.protocol.value
        return f"{self.protocol.value}/{','.join(r.describe() for r in self.ports)}"


@dataclass(frozen=True)
class NetworkEndpoint:
    """An address (a ``/32`` or ``/128``) or a network, never ``/0``."""

    network: IPv4Network | IPv6Network

    def describe(self) -> str:
        return f"network {self.network}"


@dataclass(frozen=True)
class EnvironmentEndpoint:
    """Everything the environment model places in one declared environment."""

    name: str

    def describe(self) -> str:
        return f"environment {self.name}"


@dataclass(frozen=True)
class ZoneEndpoint:
    """A firewall zone, on one inventory device or (with no device) on any."""

    zone: str
    device: str | None = None

    def describe(self) -> str:
        where = f" on {self.device}" if self.device else ""
        return f"zone {self.zone}{where}"


type Endpoint = NetworkEndpoint | EnvironmentEndpoint | ZoneEndpoint


@dataclass(frozen=True)
class Entry:
    """One approved flow, from ``source`` to ``destination`` only (not the reply direction).

    The entry holds from ``approved`` up to and including ``expires``; the first day after
    that it no longer approves anything. Whether it holds *today* is for the caller, who owns
    the clock.
    """

    id: str
    source: Endpoint
    destination: Endpoint
    services: tuple[Service, ...]
    owner: str
    reason: str
    reference: str
    approved: date
    expires: date


@dataclass(frozen=True)
class Register:
    """Every entry of a register file, in file order, with unique ids."""

    entries: tuple[Entry, ...] = ()

    def __iter__(self) -> Iterator[Entry]:
        return iter(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def get(self, entry_id: str) -> Entry | None:
        return next((entry for entry in self.entries if entry.id == entry_id), None)
