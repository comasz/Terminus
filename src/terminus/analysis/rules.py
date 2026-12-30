"""A firewall rule as typed, vendor-neutral values.

Whatever a device's configuration looks like, analysis works on one shape: a :class:`Rule` says
who (sources, source zones) may reach whom (destinations, destination zones) with which
services, and whether it permits or denies. The values are checked when they are built, so a
rule that exists is a rule that makes sense, and they are immutable and in one canonical form
(sorted, merged, deduplicated), so two equal rules compare equal.

The model leans towards saying a rule is *wider* than it may be, never narrower:

- Nothing is ever "empty means any". Every dimension says ``matches_any`` out loud, and a set
  that matches nothing cannot be built.
- Something a configuration names but the extractor could not turn into addresses or ports (an
  address object it could not resolve, a name-based host, an application) is kept as an
  *unresolved* name. A set with an unresolved name is never described as bounded.
- A negated address set ("everything except these") is never bounded either.
- A condition the model cannot express (a schedule, a user, a source port) is listed in
  ``Rule.unmodelled``. The model then keeps the wider reading, and says so.
- A disabled rule permits nothing.

Nothing here reads a file, a clock or the network, and nothing touches a device.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum

from terminus.register.match import normalise_network
from terminus.register.model import PortRange, Protocol, Service

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

#: The longest name (device, policy, rule, zone, unresolved reference) the model accepts.
MAX_NAME_LENGTH = 255
#: The most elements any one set may hold. A real rule is far below this; the bound keeps one
#: broken extraction from building an unbounded value.
MAX_SET_SIZE = 10_000
MAX_PORT = 65535
#: IP protocol numbers that have their own :class:`RuleProtocol`; ``OTHER`` never uses them.
_NAMED_NUMBERS = {1, 6, 17, 58}


class RuleError(ValueError):
    """A rule or a rule set that cannot be built. ``problems`` lists every one found."""

    def __init__(self, problems: str | Iterable[str]) -> None:
        found = (problems,) if isinstance(problems, str) else tuple(problems)
        super().__init__("invalid rule: " + "; ".join(found))
        self.problems = found


class Action(StrEnum):
    """What a rule does with a flow it matches. Anything that is not a permit is a deny."""

    PERMIT = "permit"
    DENY = "deny"


class RuleProtocol(StrEnum):
    """The protocol of one service of a rule."""

    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ICMPV6 = "icmpv6"
    OTHER = "other"  # an IP protocol with no port, by number (for example 50 for ESP)


def _show(value: object) -> str:
    """A value as it may appear in a message: bounded, quoted and escaped."""
    if isinstance(value, str):
        return repr(value[:64])
    return repr(type(value).__name__)


def _name(value: object, what: str) -> str:
    """``value`` if it is a usable name: text of printable characters, 1 to 255 long."""
    if not isinstance(value, str) or not value:
        raise RuleError(f"{what} must be non-empty text, not {_show(value)}")
    if len(value) > MAX_NAME_LENGTH:
        raise RuleError(f"{what} is longer than {MAX_NAME_LENGTH} characters")
    if not value.isprintable() or value != value.strip():
        raise RuleError(f"{what} {_show(value)} has unprintable characters or edge spaces")
    return value


def _names(values: object, what: str) -> tuple[str, ...]:
    if isinstance(values, str) or not isinstance(values, Iterable):
        raise RuleError(f"{what} must be a list of names")
    found = [_name(v, what) for v in values]
    if len(found) > MAX_SET_SIZE:
        raise RuleError(f"{what} has more than {MAX_SET_SIZE} names")
    return tuple(sorted(set(found)))


def _set(obj: object, name: str, value: object) -> None:
    """Assign to a frozen dataclass while it is being built."""
    object.__setattr__(obj, name, value)


@dataclass(frozen=True)
class AddressSet:
    """The addresses a rule matches on one side.

    ``matches_any`` is a rule that says "any". Otherwise the set is the ``networks`` (hosts are
    ``/32`` or ``/128``; IPv4-mapped IPv6 is read as IPv4; nested and adjacent networks are
    merged) together with the ``unresolved`` names. ``negated`` turns the whole set round:
    everything *except* these.
    """

    networks: tuple[Network, ...] = ()
    matches_any: bool = False
    negated: bool = False
    unresolved: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        names = _names(self.unresolved, "an unresolved address")
        if isinstance(self.networks, str) or not isinstance(self.networks, Iterable):
            raise RuleError("networks must be a list of networks")
        listed = list(self.networks)
        if len(listed) > MAX_SET_SIZE:
            raise RuleError(f"an address set has more than {MAX_SET_SIZE} networks")
        for item in listed:
            if not isinstance(item, ipaddress.IPv4Network | ipaddress.IPv6Network):
                raise RuleError(f"{_show(item)} is not a network")
        if self.matches_any:
            if listed or names or self.negated:
                raise RuleError("an address set that matches any has nothing else in it")
        elif not listed and not names:
            raise RuleError("an address set that matches nothing cannot be built")
        v4 = [n for n in map(normalise_network, listed) if isinstance(n, ipaddress.IPv4Network)]
        v6 = [n for n in map(normalise_network, listed) if isinstance(n, ipaddress.IPv6Network)]
        merged: tuple[Network, ...] = (
            *ipaddress.collapse_addresses(v4),
            *ipaddress.collapse_addresses(v6),
        )
        _set(self, "networks", merged)
        _set(self, "unresolved", names)

    @classmethod
    def any(cls) -> AddressSet:
        return cls(matches_any=True)

    @classmethod
    def of(
        cls, *networks: str, unresolved: Iterable[str] = (), negated: bool = False
    ) -> AddressSet:
        """A set from text such as ``"192.0.2.10"`` or ``"198.51.100.0/24"``.

        Text that is not a network, or has host bits set, raises :class:`RuleError`.
        """
        parsed: list[Network] = []
        for text in networks:
            try:
                parsed.append(ipaddress.ip_network(text, strict=True))
            except (ValueError, TypeError) as exc:
                raise RuleError(f"{_show(text)} is not an address or network") from exc
        return cls(tuple(parsed), negated=negated, unresolved=tuple(unresolved))

    @property
    def bounded(self) -> bool:
        """Whether the set is exactly the listed networks: not any, not negated, all resolved."""
        return not (self.matches_any or self.negated or self.unresolved)

    def members(self) -> str:
        """The listed networks and unresolved names as text, without the negation."""
        parts = [str(n) for n in self.networks] + [f"{u} (not resolved)" for u in self.unresolved]
        return ", ".join(parts)

    def describe(self) -> str:
        if self.matches_any:
            return "any"
        return f"anything except {self.members()}" if self.negated else self.members()


@dataclass(frozen=True)
class ZoneSet:
    """The firewall zones a rule matches on one side, or any.

    Zone names compare without regard to case; the first spelling given is kept. A device with
    no zones (an access list on an interface) uses :meth:`any`.
    """

    names: tuple[str, ...] = ()
    matches_any: bool = False

    def __post_init__(self) -> None:
        listed = _names(self.names, "a zone name")
        first: dict[str, str] = {}
        for name in listed:  # sorted, so the spelling kept is the same on every run
            first.setdefault(name.casefold(), name)
        kept = tuple(sorted(first.values(), key=lambda n: (n.casefold(), n)))
        if self.matches_any and kept:
            raise RuleError("a zone set that matches any has nothing else in it")
        if not self.matches_any and not kept:
            raise RuleError("a zone set that matches nothing cannot be built")
        _set(self, "names", kept)

    @classmethod
    def any(cls) -> ZoneSet:
        return cls(matches_any=True)

    @classmethod
    def of(cls, *names: str) -> ZoneSet:
        return cls(tuple(names))

    def __contains__(self, zone: object) -> bool:
        if not isinstance(zone, str):
            return False
        return self.matches_any or zone.casefold() in {n.casefold() for n in self.names}

    def describe(self) -> str:
        return "any" if self.matches_any else ", ".join(self.names)


@dataclass(frozen=True)
class RuleService:
    """One protocol of a rule and, for TCP and UDP, the destination ports.

    For TCP and UDP an empty ``ports`` means *every* port (and a list that spans 1 to 65535 is
    written that way, so there is one spelling). ICMP, ICMPv6 and ``OTHER`` have no ports;
    ``OTHER`` carries the IP protocol ``number`` (0 to 255, but not 1, 6, 17 or 58, which have
    their own protocols). Port ranges are sorted and merged.
    """

    protocol: RuleProtocol
    ports: tuple[PortRange, ...] = ()
    number: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.protocol, RuleProtocol):
            raise RuleError(f"{_show(self.protocol)} is not a protocol")
        if self.protocol is RuleProtocol.OTHER:
            number = self.number
            if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number <= 255:
                raise RuleError("an other protocol needs an IP protocol number from 0 to 255")
            if number in _NAMED_NUMBERS:
                raise RuleError(f"IP protocol {number} is written as tcp, udp, icmp or icmpv6")
        elif self.number is not None:
            raise RuleError(f"{self.protocol.value} has no protocol number")
        if self.protocol in (RuleProtocol.TCP, RuleProtocol.UDP):
            _set(self, "ports", _merge_ports(self.ports))
        elif self.ports:
            raise RuleError(f"{self.protocol.value} has no ports")

    @property
    def all_ports(self) -> bool:
        """TCP or UDP with every port."""
        return self.protocol in (RuleProtocol.TCP, RuleProtocol.UDP) and not self.ports

    @property
    def port_count(self) -> int:
        """How many ports a TCP or UDP service covers; 0 for the others."""
        if self.protocol not in (RuleProtocol.TCP, RuleProtocol.UDP):
            return 0
        if not self.ports:
            return MAX_PORT
        return sum(r.last - r.first + 1 for r in self.ports)

    def describe(self) -> str:
        if self.protocol is RuleProtocol.OTHER:
            return f"ip-protocol {self.number}"
        if self.protocol in (RuleProtocol.TCP, RuleProtocol.UDP):
            if not self.ports:
                return f"{self.protocol.value}/all ports"
            return f"{self.protocol.value}/{','.join(r.describe() for r in self.ports)}"
        return self.protocol.value

    def _sort_key(self) -> tuple[int, int]:
        order = list(RuleProtocol).index(self.protocol)
        return (order, -1 if self.number is None else self.number)


def _merge_ports(ports: object) -> tuple[PortRange, ...]:
    if isinstance(ports, str) or not isinstance(ports, Iterable):
        raise RuleError("ports must be a list of port ranges")
    found: list[PortRange] = []
    for item in ports:
        if not isinstance(item, PortRange):
            raise RuleError(f"{_show(item)} is not a port range")
        first, last = item.first, item.last
        if (
            not isinstance(first, int)
            or not isinstance(last, int)
            or isinstance(first, bool)
            or isinstance(last, bool)
            or not 1 <= first <= last <= MAX_PORT
        ):
            raise RuleError(f"port range {item.first!r}-{item.last!r} is not within 1-65535")
        found.append(item)
        if len(found) > MAX_SET_SIZE:
            raise RuleError(f"a service has more than {MAX_SET_SIZE} port ranges")
    merged: list[PortRange] = []
    for item in sorted(found):
        if merged and item.first <= merged[-1].last + 1:
            top = merged[-1]
            merged[-1] = PortRange(top.first, max(top.last, item.last))
        else:
            merged.append(item)
    if merged == [PortRange(1, MAX_PORT)]:
        return ()
    return tuple(merged)


@dataclass(frozen=True)
class ServiceSet:
    """The services a rule matches, or any (every protocol and port).

    Services of one protocol are merged into one. ``unresolved`` holds service or application
    names the extractor could not turn into protocols and ports.
    """

    services: tuple[RuleService, ...] = ()
    matches_any: bool = False
    unresolved: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        names = _names(self.unresolved, "an unresolved service")
        if isinstance(self.services, str) or not isinstance(self.services, Iterable):
            raise RuleError("services must be a list of services")
        listed = list(self.services)
        if len(listed) > MAX_SET_SIZE:
            raise RuleError(f"a service set has more than {MAX_SET_SIZE} services")
        for item in listed:
            if not isinstance(item, RuleService):
                raise RuleError(f"{_show(item)} is not a service")
        if self.matches_any:
            if listed or names:
                raise RuleError("a service set that matches any has nothing else in it")
        elif not listed and not names:
            raise RuleError("a service set that matches nothing cannot be built")
        _set(self, "services", _merge_services(listed))
        _set(self, "unresolved", names)

    @classmethod
    def any(cls) -> ServiceSet:
        return cls(matches_any=True)

    @property
    def bounded(self) -> bool:
        """Whether the set is exactly the listed services: not any, all resolved."""
        return not (self.matches_any or self.unresolved)

    @property
    def other_protocols(self) -> bool:
        """Whether the set can match a protocol the register has no word for."""
        return self.matches_any or any(s.protocol is RuleProtocol.OTHER for s in self.services)

    def register_services(self) -> tuple[Service, ...]:
        """The part of the set the register can describe, as register services.

        ``any`` gives TCP and UDP on every port, ICMP and ICMPv6. An IP protocol by number
        (``OTHER``) has no register service and is left out: check :attr:`other_protocols`. So
        is anything unresolved: check :attr:`bounded`.
        """
        if self.matches_any:
            full = (PortRange(1, MAX_PORT),)
            return (
                Service(Protocol.TCP, full),
                Service(Protocol.UDP, full),
                Service(Protocol.ICMP),
                Service(Protocol.ICMPV6),
            )
        found: list[Service] = []
        for item in self.services:
            if item.protocol is RuleProtocol.OTHER:
                continue
            protocol = Protocol(item.protocol.value)
            ports = (
                item.ports if item.ports or not protocol.has_ports else (PortRange(1, MAX_PORT),)
            )
            found.append(Service(protocol, ports))
        return tuple(found)

    def describe(self) -> str:
        if self.matches_any:
            return "any"
        parts = [s.describe() for s in self.services] + [
            f"{u} (not resolved)" for u in self.unresolved
        ]
        return ", ".join(parts)


def _merge_services(listed: list[RuleService]) -> tuple[RuleService, ...]:
    ports: dict[tuple[RuleProtocol, int | None], list[PortRange]] = {}
    everything: set[tuple[RuleProtocol, int | None]] = set()
    for item in listed:
        key = (item.protocol, item.number)
        ports.setdefault(key, [])
        if item.all_ports:
            everything.add(key)
        else:
            ports[key].extend(item.ports)
    merged = [
        RuleService(protocol, () if (protocol, number) in everything else tuple(found), number)
        for (protocol, number), found in ports.items()
    ]
    return tuple(sorted(merged, key=RuleService._sort_key))


@dataclass(frozen=True)
class RuleKey:
    """Which rule: a device, the policy (access list, zone pair, rule base) and the rule's name."""

    device: str
    policy: str
    name: str


@dataclass(frozen=True)
class Rule:
    """One rule of one device.

    ``policy`` names the list the rule sits in (an access list, a zone-pair policy, a rule
    base), ``name`` identifies it there, and ``position`` says when it is looked at: 1 is first,
    and the lowest matching position wins. ``unmodelled`` lists conditions the model cannot
    express (for example a schedule or a source port); the model then describes the rule as
    wide as it is without them.
    """

    device: str
    policy: str
    name: str
    position: int
    action: Action
    sources: AddressSet
    destinations: AddressSet
    services: ServiceSet
    source_zones: ZoneSet = ZoneSet(matches_any=True)
    destination_zones: ZoneSet = ZoneSet(matches_any=True)
    enabled: bool = True
    unmodelled: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _name(self.device, "a device name")
        _name(self.policy, "a policy name")
        _name(self.name, "a rule name")
        if (
            not isinstance(self.position, int)
            or isinstance(self.position, bool)
            or not 1 <= self.position <= 1_000_000
        ):
            raise RuleError("a rule position must be a whole number from 1 to 1000000")
        if not isinstance(self.action, Action):
            raise RuleError(f"{_show(self.action)} is not an action")
        if not isinstance(self.enabled, bool):
            raise RuleError("enabled must be true or false")
        for what, value, kind in (
            ("sources", self.sources, AddressSet),
            ("destinations", self.destinations, AddressSet),
            ("services", self.services, ServiceSet),
            ("source zones", self.source_zones, ZoneSet),
            ("destination zones", self.destination_zones, ZoneSet),
        ):
            if not isinstance(value, kind):
                raise RuleError(f"the rule's {what} must be a {kind.__name__}")
        _set(self, "unmodelled", _names(self.unmodelled, "an unmodelled condition"))

    @property
    def key(self) -> RuleKey:
        return RuleKey(self.device, self.policy, self.name)

    @property
    def permits(self) -> bool:
        """Whether the rule can let traffic through: a permit that is switched on.

        An earlier rule may still stop some of it; the model does not work that out.
        """
        return self.enabled and self.action is Action.PERMIT


@dataclass(frozen=True)
class RuleSet:
    """Rules of any number of devices, in one order: device, policy, then position.

    A rule's key (device, policy, name) is unique, and so is its position within a policy.
    Devices compare without regard to case.
    """

    rules: tuple[Rule, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.rules, str) or not isinstance(self.rules, Iterable):
            raise RuleError("rules must be a list of rules")
        listed = list(self.rules)
        problems: list[str] = []
        names: set[tuple[str, str, str]] = set()
        places: set[tuple[str, str, int]] = set()
        for rule in listed:
            if not isinstance(rule, Rule):
                raise RuleError(f"{_show(rule)} is not a rule")
            device = rule.device.casefold()
            if (device, rule.policy, rule.name) in names:
                problems.append(
                    f"rule {rule.name!r} of {rule.policy!r} on {rule.device!r} appears twice"
                )
            names.add((device, rule.policy, rule.name))
            if (device, rule.policy, rule.position) in places:
                problems.append(
                    f"position {rule.position} of {rule.policy!r} on {rule.device!r} is used twice"
                )
            places.add((device, rule.policy, rule.position))
        if problems:
            raise RuleError(problems)
        listed.sort(key=lambda r: (r.device.casefold(), r.device, r.policy, r.position))
        _set(self, "rules", tuple(listed))

    def __iter__(self) -> Iterator[Rule]:
        return iter(self.rules)

    def __len__(self) -> int:
        return len(self.rules)

    @property
    def devices(self) -> tuple[str, ...]:
        """Each device once, in rule order, with the spelling of its first rule."""
        seen: dict[str, str] = {}
        for rule in self.rules:
            seen.setdefault(rule.device.casefold(), rule.device)
        return tuple(seen.values())

    def for_device(self, device: str) -> tuple[Rule, ...]:
        return tuple(r for r in self.rules if r.device.casefold() == device.casefold())

    def get(self, device: str, policy: str, name: str) -> Rule | None:
        return next(
            (
                r
                for r in self.rules
                if r.device.casefold() == device.casefold()
                and r.policy == policy
                and r.name == name
            ),
            None,
        )

    @property
    def permitting(self) -> tuple[Rule, ...]:
        """The rules that can let traffic through, in rule order."""
        return tuple(r for r in self.rules if r.permits)


__all__ = [
    "MAX_NAME_LENGTH",
    "MAX_PORT",
    "MAX_SET_SIZE",
    "Action",
    "AddressSet",
    "Network",
    "Rule",
    "RuleError",
    "RuleKey",
    "RuleProtocol",
    "RuleService",
    "RuleSet",
    "ServiceSet",
    "ZoneSet",
]
