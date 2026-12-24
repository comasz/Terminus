"""A longest-prefix index over networks, shared by the environment sources.

Both the settings map and the NetBox map answer "which entry is the most specific network that
contains this address or network?". The answer must not depend on the order entries were added,
and must be cheap for thousands of prefixes, so entries are grouped by prefix length and found
by masking the query (one lookup per distinct length, longest first).

Nothing here touches the network or a device.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_address(address: Address | str) -> Address:
    """An address from text. An IPv4-mapped IPv6 address becomes the IPv4 address it carries.

    Text that is not an address raises ``ValueError``; it is never guessed at.
    """
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_network(network: Network | str) -> Network:
    """A network from text; host bits set raise ``ValueError``."""
    if isinstance(network, str):
        return ipaddress.ip_network(network, strict=True)
    return network


def network_key(network: Network) -> tuple[int, int, int]:
    """A fixed sort key: IP version, then network address, then prefix length."""
    return (network.version, int(network.network_address), network.prefixlen)


class PrefixIndex[V]:
    """Networks with one value each; each network may appear once (the last one added wins)."""

    def __init__(self, entries: Iterable[tuple[Network, V]] = ()) -> None:
        unique: dict[Network, V] = {}
        for network, value in entries:
            unique[network] = value
        self._items: tuple[tuple[Network, V], ...] = tuple(
            sorted(unique.items(), key=lambda item: network_key(item[0]))
        )
        # Per IP version: prefix length -> network address as a number -> (network, value).
        self._by_length: dict[int, dict[int, dict[int, tuple[Network, V]]]] = {4: {}, 6: {}}
        for network, value in self._items:
            level = self._by_length[network.version].setdefault(network.prefixlen, {})
            level[int(network.network_address)] = (network, value)

    def __len__(self) -> int:
        return len(self._items)

    @property
    def items(self) -> tuple[tuple[Network, V], ...]:
        """Every network with its value, in a fixed order."""
        return self._items

    def containing_address(self, address: Address) -> tuple[Network, V] | None:
        """The most specific indexed network that contains ``address``."""
        return self._longest(address.version, int(address), address.max_prefixlen, None)

    def containing_network(self, network: Network) -> tuple[Network, V] | None:
        """The most specific indexed network that contains, or equals, ``network``.

        A network that is wider than every indexed network is not inside any of them.
        """
        return self._longest(
            network.version, int(network.network_address), network.max_prefixlen, network.prefixlen
        )

    def overlapping(self, network: Network) -> tuple[tuple[Network, V], ...]:
        """Every indexed network that contains, equals or lies inside ``network``."""
        return tuple(
            (indexed, value)
            for indexed, value in self._items
            if indexed.version == network.version and indexed.overlaps(network)
        )

    def _longest(
        self, version: int, number: int, bits: int, at_most: int | None
    ) -> tuple[Network, V] | None:
        levels = self._by_length[version]
        for length in sorted(levels, reverse=True):
            if at_most is not None and length > at_most:
                continue
            shift = bits - length
            hit = levels[length].get((number >> shift) << shift)
            if hit is not None:
                return hit
        return None
