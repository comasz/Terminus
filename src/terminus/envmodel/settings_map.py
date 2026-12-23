"""The settings-file map of subnets, VLANs, zones and devices to environments.

This is the first and strongest source of the environment model (docs/02-analysis-spec.md):
what the operator wrote down always wins over NetBox and over zone-name inference. Anything the
map does not cover is the reserved environment ``unknown``; nothing is ever guessed here.

The map is validated as a whole by :func:`load_settings_map` before anything uses it, in the
same way as the device inventory: every problem is reported together, and a mistake such as a
mistyped environment name or a subnet mapped twice stops start-up instead of silently changing
what a finding says. Nothing in this module touches the network or a device.

Lookups say where an answer came from (:class:`Resolution`), so a finding can show its evidence.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum

from terminus.settings import EnvironmentSettings, PairRule, Settings

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network

#: The environment of anything no source places. Reserved: it cannot be a mapping target.
UNKNOWN = "unknown"
#: In a pair rule: any environment.
ANY = "*"

_ENV_NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
_PREFIX = re.compile(r"[0-9A-Fa-f:.]{2,45}/[0-9]{1,3}")
_ZONE_NAME = re.compile(r"[\x21-\x7e]([\x20-\x7e]{0,62}[\x21-\x7e])?")
_VLAN_MIN, _VLAN_MAX = 1, 4094
# An IPv6 prefix in here is an IPv4 address in disguise: lookups turn those into IPv4, so a
# mapping written this way could never match.
_V4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")


class Source(StrEnum):
    """Which of the environment model's sources gave an answer."""

    SETTINGS = "settings"
    NETBOX = "netbox"
    ZONE_NAME = "zone-name"
    NONE = "none"  # no source placed it: the environment is ``unknown``


@dataclass(frozen=True)
class Resolution:
    """An environment, the source that placed it, and which entry did (for evidence)."""

    environment: str
    source: Source
    matched: str = ""  # for example "subnet 192.0.2.0/24"; empty when nothing matched


#: What every lookup returns when nothing matches.
UNRESOLVED = Resolution(UNKNOWN, Source.NONE)


@dataclass(frozen=True)
class PairDecision:
    """Whether traffic between two environments is allowed, and which rule said so."""

    allowed: bool
    rule: PairRule | None  # None: no rule named the pair, so only the same environment is allowed


class EnvironmentModelError(ValueError):
    """The environment settings are not usable. ``problems`` lists every one."""

    def __init__(self, problems: tuple[str, ...]) -> None:
        super().__init__("invalid environment settings: " + "; ".join(problems))
        self.problems = problems


def _show(text: str) -> str:
    """A setting value as it may appear in a message: bounded, quoted, escaped."""
    return repr(text[:64])


class SettingsMap:
    """The validated map. Build it with :func:`load_settings_map`."""

    def __init__(
        self,
        names: tuple[str, ...],
        subnets: tuple[tuple[Network, str], ...],
        vlans: dict[tuple[str, int], tuple[str, str]],
        zones: dict[tuple[str, str], tuple[str, str]],
        devices: dict[str, tuple[str, str]],
        pairs: tuple[PairRule, ...],
    ) -> None:
        self._names = names
        self._subnets = tuple(sorted(subnets, key=lambda item: _network_key(item[0])))
        # Per IP version: prefix length -> network address as a number -> (network, environment).
        self._by_length: dict[int, dict[int, dict[int, tuple[Network, str]]]] = {4: {}, 6: {}}
        for network, environment in self._subnets:
            level = self._by_length[network.version].setdefault(network.prefixlen, {})
            level[int(network.network_address)] = (network, environment)
        # (lower-cased device or "", VLAN) -> (environment, device as written)
        self._vlans = vlans
        # (lower-cased device or "", lower-cased zone) -> (environment, zone as written)
        self._zones = zones
        # lower-cased device -> (environment, device as written)
        self._devices = devices
        self._pairs = pairs

    @property
    def environments(self) -> tuple[str, ...]:
        """The declared environment names (``unknown`` is not among them)."""
        return self._names

    @property
    def subnets(self) -> tuple[tuple[Network, str], ...]:
        """Every mapped subnet with its environment, in a fixed order."""
        return self._subnets

    def address(self, address: Address | str) -> Resolution:
        """The environment of one address: the most specific mapped subnet containing it.

        A text address that cannot be parsed raises ``ValueError``; it is never guessed at.
        An IPv4-mapped IPv6 address is looked up as the IPv4 address it carries.
        """
        ip = _parse_address(address)
        bits = ip.max_prefixlen
        number = int(ip)
        levels = self._by_length[ip.version]
        for length in sorted(levels, reverse=True):
            shift = bits - length
            hit = levels[length].get((number >> shift) << shift)
            if hit is not None:
                return Resolution(hit[1], Source.SETTINGS, f"subnet {hit[0]}")
        return UNRESOLVED

    def network(self, network: Network | str) -> Resolution:
        """The environment of a network: the most specific mapped subnet that contains it.

        A network that is wider than a mapped subnet is not inside it, so it is ``unknown``
        here; ask :meth:`overlapping` to see which environments such a network reaches.
        """
        net = _parse_network(network)
        bits = net.max_prefixlen
        number = int(net.network_address)
        levels = self._by_length[net.version]
        for length in sorted(levels, reverse=True):
            if length > net.prefixlen:
                continue
            shift = bits - length
            hit = levels[length].get((number >> shift) << shift)
            if hit is not None:
                return Resolution(hit[1], Source.SETTINGS, f"subnet {hit[0]}")
        return UNRESOLVED

    def overlapping(self, network: Network | str) -> tuple[tuple[Network, str], ...]:
        """Every mapped subnet that contains, equals or lies inside ``network``.

        This is how a wide rule such as ``10.0.0.0/8`` is seen to span several environments.
        """
        net = _parse_network(network)
        return tuple(
            (mapped, environment)
            for mapped, environment in self._subnets
            if mapped.version == net.version and mapped.overlaps(net)
        )

    def vlan(self, device: str, vlan: int) -> Resolution:
        """The environment of a VLAN on a device; a mapping for that device beats a global one."""
        for scope in (device.casefold(), ""):
            hit = self._vlans.get((scope, vlan))
            if hit is not None:
                where = f" on {hit[1]}" if hit[1] else ""
                return Resolution(hit[0], Source.SETTINGS, f"vlan {vlan}{where}")
        return UNRESOLVED

    def zone(self, device: str, zone: str) -> Resolution:
        """The environment of a firewall zone on a device, by exact name (case is ignored)."""
        for scope in (device.casefold(), ""):
            hit = self._zones.get((scope, zone.casefold()))
            if hit is not None:
                where = f" on {device}" if scope else ""
                return Resolution(hit[0], Source.SETTINGS, f"zone {hit[1]}{where}")
        return UNRESOLVED

    def device(self, device: str) -> Resolution:
        """The environment a whole device is assigned to."""
        hit = self._devices.get(device.casefold())
        if hit is None:
            return UNRESOLVED
        return Resolution(hit[0], Source.SETTINGS, f"device {hit[1]}")

    def pair(self, source: str, destination: str) -> PairDecision:
        """Whether traffic from ``source`` to ``destination`` is allowed by the settings.

        The most specific matching rule wins (both names beat one, one beats ``*``); at equal
        specificity a rule that says "not allowed" wins. With no matching rule the pair is
        allowed only inside one declared environment; ``unknown`` is never allowed with itself.
        Exceptions to this are the approved-flow register's business, not the map's.
        """
        known = {*self._names, UNKNOWN}
        for name in (source, destination):
            if name not in known:
                raise ValueError(f"not an environment: {_show(name)}")
        best: PairRule | None = None
        best_rank = (-1, False)
        for rule in self._pairs:
            if rule.source not in (ANY, source) or rule.destination not in (ANY, destination):
                continue
            rank = ((rule.source != ANY) + (rule.destination != ANY), not rule.allowed)
            if rank > best_rank:
                best, best_rank = rule, rank
        if best is not None:
            return PairDecision(best.allowed, best)
        return PairDecision(source == destination and source != UNKNOWN, None)


def _network_key(network: Network) -> tuple[int, int, int]:
    return (network.version, int(network.network_address), network.prefixlen)


def _parse_address(address: Address | str) -> Address:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _parse_network(network: Network | str) -> Network:
    if isinstance(network, str):
        return ipaddress.ip_network(network, strict=True)
    return network


def load_settings_map(settings: Settings) -> SettingsMap:
    """Validate the settings' environment tables and build the map.

    Raises :class:`EnvironmentModelError` listing every problem. Device names in the map must
    be devices of the inventory (``[[devices]]``), so a typo cannot leave a mapping unused.
    """
    env = settings.environments
    problems: list[str] = []
    names = _check_names(env, problems)
    declared = set(names)
    inventory = {device.name.casefold() for device in settings.devices}

    subnets = _check_subnets(env, declared, problems)
    vlans = _check_vlans(env, declared, inventory, problems)
    zones = _check_zones(env, declared, inventory, problems)
    devices = _check_devices(env, declared, inventory, problems)
    _check_pairs(env, declared, problems)
    if problems:
        raise EnvironmentModelError(tuple(problems))
    return SettingsMap(names, subnets, vlans, zones, devices, env.pairs)


def _check_names(env: EnvironmentSettings, problems: list[str]) -> tuple[str, ...]:
    valid: list[str] = []
    for name in env.names:
        if name == UNKNOWN:
            problems.append(f"[environments] names must not list {UNKNOWN!r}: it is reserved")
        elif _ENV_NAME.fullmatch(name) is None:
            problems.append(
                f"[environments] name {_show(name)} must be 1-32 characters: a lower-case "
                "letter, then lower-case letters, digits, '_' or '-'"
            )
        elif name in valid:
            problems.append(f"[environments] name {_show(name)} is listed twice")
        else:
            valid.append(name)
    return tuple(valid)


def _check_environment(
    environment: str, declared: set[str], label: str, problems: list[str]
) -> bool:
    if environment in declared:
        return True
    if environment == UNKNOWN:
        problems.append(f"{label}: {UNKNOWN!r} is reserved and cannot be a mapping target")
    else:
        problems.append(f"{label}: {_show(environment)} is not in [environments] names")
    return False


def _check_scope(device: str, inventory: set[str], label: str, problems: list[str]) -> bool:
    if device == "" or device.casefold() in inventory:
        return True
    problems.append(f"{label}: device {_show(device)} is not in the device inventory")
    return False


def _check_subnets(
    env: EnvironmentSettings, declared: set[str], problems: list[str]
) -> tuple[tuple[Network, str], ...]:
    result: dict[Network, str] = {}
    for index, entry in enumerate(env.subnets):
        label = f"[[environments.subnets]] #{index}"
        ok = _check_environment(entry.environment, declared, label, problems)
        network = _check_prefix(entry.prefix, label, problems)
        if network is None or not ok:
            continue
        if network in result:
            problems.append(f"{label}: {network} is mapped twice")
            continue
        result[network] = entry.environment
    return tuple(result.items())


def _check_prefix(prefix: str, label: str, problems: list[str]) -> Network | None:
    if _PREFIX.fullmatch(prefix) is None:
        problems.append(f"{label}: {_show(prefix)} is not a network in CIDR form (address/length)")
        return None
    try:
        network = ipaddress.ip_network(prefix, strict=True)
    except ValueError:
        problems.append(f"{label}: {_show(prefix)} is not a network with no host bits set")
        return None
    if network.prefixlen == 0:
        problems.append(f"{label}: {network} would cover every address; map real subnets")
        return None
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_V4_MAPPED):
        problems.append(f"{label}: {network} is an IPv4-mapped prefix; write it as IPv4")
        return None
    return network


def _check_vlans(
    env: EnvironmentSettings, declared: set[str], inventory: set[str], problems: list[str]
) -> dict[tuple[str, int], tuple[str, str]]:
    result: dict[tuple[str, int], tuple[str, str]] = {}
    for index, entry in enumerate(env.vlans):
        label = f"[[environments.vlans]] #{index}"
        ok = _check_environment(entry.environment, declared, label, problems)
        ok = _check_scope(entry.device, inventory, label, problems) and ok
        if not _VLAN_MIN <= entry.vlan <= _VLAN_MAX:
            problems.append(f"{label}: VLAN {entry.vlan} is outside {_VLAN_MIN}-{_VLAN_MAX}")
            ok = False
        key = (entry.device.casefold(), entry.vlan)
        if ok and key in result:
            problems.append(f"{label}: VLAN {entry.vlan} is mapped twice for the same device")
        elif ok:
            result[key] = (entry.environment, entry.device)
    return result


def _check_zones(
    env: EnvironmentSettings, declared: set[str], inventory: set[str], problems: list[str]
) -> dict[tuple[str, str], tuple[str, str]]:
    result: dict[tuple[str, str], tuple[str, str]] = {}
    for index, entry in enumerate(env.zones):
        label = f"[[environments.zones]] #{index}"
        ok = _check_environment(entry.environment, declared, label, problems)
        ok = _check_scope(entry.device, inventory, label, problems) and ok
        if _ZONE_NAME.fullmatch(entry.zone) is None:
            problems.append(
                f"{label}: zone {_show(entry.zone)} must be 1-64 printable ASCII characters "
                "with no space at either end"
            )
            ok = False
        key = (entry.device.casefold(), entry.zone.casefold())
        if ok and key in result:
            problems.append(f"{label}: zone {_show(entry.zone)} is mapped twice")
        elif ok:
            result[key] = (entry.environment, entry.zone)
    return result


def _check_devices(
    env: EnvironmentSettings, declared: set[str], inventory: set[str], problems: list[str]
) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    for index, entry in enumerate(env.devices):
        label = f"[[environments.devices]] #{index}"
        ok = _check_environment(entry.environment, declared, label, problems)
        if entry.device == "":
            problems.append(f"{label}: a device name is required")
            ok = False
        else:
            ok = _check_scope(entry.device, inventory, label, problems) and ok
        key = entry.device.casefold()
        if ok and key in result:
            problems.append(f"{label}: device {_show(entry.device)} is mapped twice")
        elif ok:
            result[key] = (entry.environment, entry.device)
    return result


def _check_pairs(env: EnvironmentSettings, declared: set[str], problems: list[str]) -> None:
    usable = declared | {ANY, UNKNOWN}
    seen: set[tuple[str, str]] = set()
    for index, rule in enumerate(env.pairs):
        label = f"[[environments.pairs]] #{index}"
        ok = True
        for role, name in (("source", rule.source), ("destination", rule.destination)):
            if name not in usable:
                problems.append(f"{label}: {role} {_show(name)} is not an environment name or '*'")
                ok = False
        key = (rule.source, rule.destination)
        if ok and key in seen:
            problems.append(f"{label}: {rule.source} -> {rule.destination} is listed twice")
        seen.add(key)
