"""Which register entries cover a flow or a permitted path.

The question is always the same: *this* source, *this* destination and *this* service, as one
:class:`FlowQuery`. An observed flow is a query with host addresses and one port; a path a rule
permits is a query with networks and port ranges (or with only a zone, when the rule says
"any" for the address). An entry covers a query only when it covers all of it: a wider query than
the entry is not covered, and the pieces of one query are never added up across several entries.
Not being covered is the safe answer, so every doubt resolves to "not covered".

Nothing here reads a clock or a file, and nothing touches a device or the network.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from terminus.register.model import PortRange, Service

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network

_MAX_PORT = 65535
#: ``::ffff:0:0/96``, the block IPv4-mapped IPv6 addresses live in.
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")


def normalise_network(network: _Network) -> _Network:
    """An IPv4-mapped IPv6 network as the IPv4 network it carries; any other network unchanged.

    The environment model and the register treat ``::ffff:192.0.2.0/120`` and ``192.0.2.0/24``
    as one thing, so a flow log that writes IPv4 in mapped form must not slip past an entry.
    A network wider than the mapped block (for example ``::/0``) is not inside it and is left alone.
    """
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_MAPPED):
        base = int(network.network_address) & 0xFFFFFFFF
        return ipaddress.IPv4Network((base, network.prefixlen - 96))
    return network


@dataclass(frozen=True)
class Party:
    """One end of a flow: where it is, as far as the caller knows.

    ``network`` is a host (``/32`` or ``/128``) for an observed flow, a network for a path, or
    ``None`` when the rule says "any" (only a zone can then match). ``zone`` is the firewall zone
    and ``device`` the inventory device it is on; both come from the caller's data. Names are
    compared without regard to case. A party with neither a network nor a zone matches no entry.
    """

    network: _Network | None = None
    zone: str | None = None
    device: str | None = None

    def __post_init__(self) -> None:
        if self.network is not None:
            object.__setattr__(self, "network", normalise_network(self.network))
        for name, value in (("zone", self.zone), ("device", self.device)):
            if value is not None and (not isinstance(value, str) or not value):
                raise ValueError(f"{name} must be a non-empty string or None")

    @classmethod
    def of(
        cls, network: str | None = None, *, zone: str | None = None, device: str | None = None
    ) -> Party:
        """A party from text: ``"192.0.2.10"`` is a host, ``"192.0.2.0/24"`` a network.

        Text that is not an address or a network (including a network with host bits set)
        raises ``ValueError``.
        """
        parsed = None if network is None else ipaddress.ip_network(network, strict=True)
        return cls(parsed, zone, device)


@dataclass(frozen=True)
class FlowQuery:
    """A source, a destination and one service: the thing an entry has to cover."""

    source: Party
    destination: Party
    service: Service

    def __post_init__(self) -> None:
        service = self.service
        if service.protocol.has_ports:
            if not service.ports:
                raise ValueError(f"{service.protocol.value} needs at least one port range")
        elif service.ports:
            raise ValueError(f"{service.protocol.value} has no ports")
        for ports in service.ports:
            if not 1 <= ports.first <= ports.last <= _MAX_PORT:
                raise ValueError(f"port range {ports.first}-{ports.last} is not within 1-65535")


def service_covers(approved: tuple[Service, ...], wanted: Service) -> bool:
    """Whether the ``approved`` services together include every port of ``wanted``.

    The protocol must be the same one (``icmp`` is not ``icmpv6``). Services of one protocol are
    added up, so two ``tcp`` services of one entry cover a range that spans both, whatever
    order and however ragged their ranges are.
    """
    same = [service for service in approved if service.protocol is wanted.protocol]
    if not same:
        return False
    if not wanted.protocol.has_ports:
        return True
    ranges = sorted((r for service in same for r in service.ports), key=_by_start)
    return all(_covered(ranges, need) for need in wanted.ports)


def _by_start(ports: PortRange) -> tuple[int, int]:
    return (ports.first, ports.last)


def _covered(sorted_ranges: list[PortRange], need: PortRange) -> bool:
    """Whether the ranges (sorted by start) together include every port from need.first to last."""
    next_port = need.first  # the lowest port not yet shown to be covered
    for ports in sorted_ranges:
        if ports.first > next_port:
            return False  # a gap: ``next_port`` is in no range
        next_port = max(next_port, ports.last + 1)
        if next_port > need.last:
            return True
    return False


__all__ = [
    "FlowQuery",
    "Party",
    "normalise_network",
    "service_covers",
]
