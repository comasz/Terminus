"""Rules from a PAN-OS configuration, read from the stored XML.

Batfish reads only the ``set`` form of a PAN-OS configuration, and Terminus collects the XML
(the gateway has no safe way to ask a PAN-OS device for anything else), so the security rules
of a PAN-OS device are read here, from the redacted XML in the snapshot store. Nothing is sent
to Batfish or to a device.

What is read, for every virtual system: the zones' names as they are used by rules, address
objects (``ip-netmask``, ``ip-range``, ``fqdn``, ``ip-wildcard``) and address groups, service
objects and groups, and the security rulebase in order. Objects in ``shared`` are visible to
every virtual system, and an object of the virtual system with the same name wins.

Like the rest of the rule model this leans **wider, never narrower**:

- an address name that cannot be turned into networks (an FQDN, a dynamic group, a region, an
  external list, an undefined name) is an unresolved name, so the rule counts as wide;
- the service ``application-default`` depends on the application and is an unresolved service;
- a condition this module does not apply (applications, users, URL categories, HIP profiles,
  a schedule, a source port, the rule type) is listed in the rule's ``unmodelled``;
- a rule with a missing source, destination, service or zone is read as ``any`` for that part;
- a rule that is turned off is kept with ``enabled`` false.

Unlike Batfish's model, this reads IPv6 as well. It does not read NAT, the default rules that
PAN-OS applies at the end of the rulebase, or rules pushed from Panorama; where it can see
that such rules exist it says so in a note.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

from terminus.analysis.batfish import clean_text
from terminus.analysis.extract import Extraction, ExtractionNote, NoteKind, combine
from terminus.analysis.panos_xml import Node, XmlRefused, read_document
from terminus.analysis.rules import (
    MAX_SET_SIZE,
    Action,
    AddressSet,
    Network,
    Rule,
    RuleError,
    RuleProtocol,
    RuleService,
    RuleSet,
    ServiceSet,
    ZoneSet,
)
from terminus.collect.collector import ARTEFACT
from terminus.collect.snapshot import SnapshotError, SnapshotStore
from terminus.register.model import PortRange

#: The most groups and objects followed to resolve one name. A group that reaches more than
#: this is not resolved (an unresolved name), which is wider.
MAX_EXPANSION = 100_000
_LABEL_LIMIT = 200
_LISTED_NAMES = 5

#: Services PAN-OS provides without listing them in the configuration.
PREDEFINED_SERVICES: dict[str, tuple[tuple[int, int], ...]] = {
    "service-http": ((80, 80), (8080, 8080)),
    "service-https": ((443, 443),),
}
_APPLICATION_DEFAULT = "application-default"

_ALLOW = frozenset({"allow"})
_DENY = frozenset({"deny", "drop", "reset-client", "reset-server", "reset-both"})
_PORT_TEXT = re.compile(r"\d{1,5}(?:-\d{1,5})?(?:\s*,\s*\d{1,5}(?:-\d{1,5})?)*")

#: Conditions of a security rule that are not applied, as (element, plain description).
_CONDITIONS = (
    ("source-user", "a condition on the user"),
    ("category", "a condition on the URL category"),
    ("source-hip", "a condition on the source's HIP profile"),
    ("destination-hip", "a condition on the destination's HIP profile"),
    ("hip-profiles", "a condition on HIP profiles"),
)
NOTE_SCHEDULE = "a schedule was not applied"
NOTE_NEGATED_ANY = "a negated 'any' was read as any"
NOTE_SOURCE_PORT = "a condition on the source port was not applied"


def _label(text: object, fallback: str = "(unnamed)") -> str:
    """``text`` as a short printable name for the rule model; never empty."""
    cleaned = clean_text(text, _LABEL_LIMIT).strip() if isinstance(text, str) else ""
    return cleaned or fallback


# -- addresses -------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Addresses:
    networks: tuple[Network, ...] = ()
    unresolved: tuple[str, ...] = ()


def _parse_network(text: str) -> Network | None:
    """A network or host from ``text``. PAN-OS takes ``192.0.2.10/24`` as that network."""
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


def _parse_range(text: str) -> list[Network] | None:
    """The networks that make up ``first-last``, or ``None`` if it is not a valid range."""
    first, sep, last = text.partition("-")
    if not sep:
        return None
    try:
        low = ipaddress.ip_address(first.strip())
        high = ipaddress.ip_address(last.strip())
        if isinstance(low, ipaddress.IPv4Address) and isinstance(high, ipaddress.IPv4Address):
            if low > high:
                return None
            return list(ipaddress.summarize_address_range(low, high))
        if isinstance(low, ipaddress.IPv6Address) and isinstance(high, ipaddress.IPv6Address):
            if low > high:
                return None
            return list(ipaddress.summarize_address_range(low, high))
    except ValueError:
        return None
    return None


def _parse_wildcard(text: str) -> Network | None:
    """``192.0.2.0/0.0.0.255`` as a network, when the wildcard mask has no gaps."""
    address, sep, mask = text.strip().partition("/")
    if not sep:
        return None
    try:
        base = int(ipaddress.IPv4Address(address.strip()))
        inverse = int(ipaddress.IPv4Address(mask.strip())) ^ 0xFFFFFFFF
    except ValueError:
        return None
    rest = inverse ^ 0xFFFFFFFF  # the bits the wildcard ignores
    if (rest + 1) & rest:  # not 0...01...1, so the mask has gaps
        return None
    return ipaddress.IPv4Network((base & inverse, inverse.bit_count()))


def _literal(text: str) -> list[Network] | None:
    """A rule member that is written as an address, a network or a range instead of a name."""
    network = _parse_network(text)
    if network is not None:
        return [network]
    return _parse_range(text)


class _Objects:
    """The objects a virtual system can name: its own and the shared ones."""

    def __init__(self, shared: Node | None, vsys: Node) -> None:
        self.addresses: dict[str, Node] = {}
        self.groups: dict[str, Node] = {}
        self.services: dict[str, Node] = {}
        self.service_groups: dict[str, Node] = {}
        for scope in (shared, vsys):
            if scope is None:
                continue
            for table, tag in (
                (self.addresses, "address"),
                (self.groups, "address-group"),
                (self.services, "service"),
                (self.service_groups, "service-group"),
            ):
                container = scope.child(tag)
                if container is not None:
                    table.update({e.label: e for e in container.entries()})
        self._address_cache: dict[str, _Addresses] = {}
        self._service_cache: dict[str, _Services] = {}

    # -- addresses

    def address(self, name: str) -> _Addresses:
        """Every network behind ``name`` (an object, a group at any depth, or a literal)."""
        cached = self._address_cache.get(name)
        if cached is None:
            cached = self._address_cache[name] = self._resolve_address(name)
        return cached

    def _resolve_address(self, start: str) -> _Addresses:
        networks: list[Network] = []
        unresolved: set[str] = set()
        seen: set[str] = set()
        stack = [start]
        while stack:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            if len(seen) > MAX_EXPANSION:
                unresolved.add(_label(start))
                break
            found = False
            group = self.groups.get(name)
            if group is not None:
                found = True
                static = group.child("static")
                if static is not None:
                    stack.extend(static.members())
                if static is None or group.child("dynamic") is not None:
                    unresolved.add(_label(name))  # members chosen by tags at run time
            entry = self.addresses.get(name)
            if entry is not None:
                found = True
                self._object(name, entry, networks, unresolved)
            if not found:
                literal = _literal(name)
                if literal is None:
                    unresolved.add(_label(name))
                else:
                    networks.extend(literal)
        return _Addresses(tuple(networks), tuple(sorted(unresolved)))

    @staticmethod
    def _object(name: str, entry: Node, networks: list[Network], unresolved: set[str]) -> None:
        understood = False
        # An ``fqdn`` is not listed: a name needs a lookup, so it stays unresolved.
        for tag in ("ip-netmask", "ip-range", "ip-wildcard"):
            node = entry.child(tag)
            if node is None:
                continue
            understood = True
            parsed: list[Network] | None = None
            if tag == "ip-netmask":
                one = _parse_network(node.text)
                parsed = None if one is None else [one]
            elif tag == "ip-range":
                parsed = _parse_range(node.text)
            elif tag == "ip-wildcard":
                wild = _parse_wildcard(node.text)
                parsed = None if wild is None else [wild]
            if parsed is None:  # a value that is not what its element says
                unresolved.add(_label(name))
            else:
                networks.extend(parsed)
        if not understood:
            unresolved.add(_label(name))

    # -- services

    def service(self, name: str) -> _Services:
        cached = self._service_cache.get(name)
        if cached is None:
            cached = self._service_cache[name] = self._resolve_service(name)
        return cached

    def _resolve_service(self, start: str) -> _Services:
        services: list[RuleService] = []
        unresolved: set[str] = set()
        source_port = False
        seen: set[str] = set()
        stack = [start]
        while stack:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            if len(seen) > MAX_EXPANSION:
                unresolved.add(_label(start))
                break
            found = False
            group = self.service_groups.get(name)
            if group is not None:
                found = True
                members = group.child("members")
                stack.extend(members.members() if members is not None else [])
            entry = self.services.get(name)
            if entry is not None:
                found = True
                if self._service_object(entry, services):
                    source_port = True
                elif not _has_protocol(entry):
                    unresolved.add(_label(name))
            if not found:
                ports = PREDEFINED_SERVICES.get(name)
                if ports is not None:
                    services.append(_tcp(ports))
                else:
                    unresolved.add(_label(name))
        return _Services(tuple(services), tuple(sorted(unresolved)), source_port)

    @staticmethod
    def _service_object(entry: Node, services: list[RuleService]) -> bool:
        """Add the services of an object; true if one has a source-port condition."""
        source_port = False
        protocol = entry.child("protocol")
        if protocol is None:
            return False
        for tag, kind in (("tcp", RuleProtocol.TCP), ("udp", RuleProtocol.UDP)):
            node = protocol.child(tag)
            if node is None:
                continue
            port = node.child("port")
            ports = _parse_ports(port.text) if port is not None else None
            if ports is None:
                # A port list that cannot be read is every port: wider, never narrower.
                services.append(RuleService(kind))
            else:
                services.append(RuleService(kind, tuple(PortRange(a, b) for a, b in ports)))
            source = node.child("source-port")
            if source is not None and source.text:
                source_port = True
        return source_port


def _has_protocol(entry: Node) -> bool:
    protocol = entry.child("protocol")
    return protocol is not None and (
        protocol.child("tcp") is not None or protocol.child("udp") is not None
    )


def _tcp(ports: tuple[tuple[int, int], ...]) -> RuleService:
    return RuleService(RuleProtocol.TCP, tuple(PortRange(a, b) for a, b in ports))


def _parse_ports(text: str) -> list[tuple[int, int]] | None:
    """``80,443,8000-8010`` as ranges, or ``None`` if the text is not a valid port list."""
    if not _PORT_TEXT.fullmatch(text.strip()):
        return None
    found: list[tuple[int, int]] = []
    for part in text.split(","):
        first, _, last = part.strip().partition("-")
        low, high = int(first), int(last or first)
        if not 1 <= low <= high <= 65535:
            return None
        found.append((low, high))
    return found


@dataclass(frozen=True)
class _Services:
    services: tuple[RuleService, ...] = ()
    unresolved: tuple[str, ...] = ()
    source_port: bool = False


# -- rules -----------------------------------------------------------------------------------


def _address_set(
    members: list[str], objects: _Objects, negate: bool, notes: set[str], what: str
) -> AddressSet:
    if not members:
        notes.add(f"the rule has no {what}, read as any")
        return AddressSet.any()
    if "any" in members:
        if negate:
            notes.add(NOTE_NEGATED_ANY)
        return AddressSet.any()
    networks: list[Network] = []
    unresolved: set[str] = set()
    for member in members:
        found = objects.address(member)
        networks.extend(found.networks)
        unresolved.update(found.unresolved)
    v4 = [n for n in networks if isinstance(n, ipaddress.IPv4Network)]
    v6 = [n for n in networks if isinstance(n, ipaddress.IPv6Network)]
    merged: list[Network] = [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]
    if len(merged) > MAX_SET_SIZE:
        merged = []
        unresolved.add(f"more than {MAX_SET_SIZE} networks in the {what}")
    if not merged and not unresolved:  # groups that reach no address: the model has no "nothing"
        unresolved.add(_label(members[0]))
    return AddressSet(tuple(merged), negated=negate, unresolved=tuple(sorted(unresolved)))


def _service_set(members: list[str], objects: _Objects, notes: set[str]) -> ServiceSet:
    if not members:
        notes.add("the rule has no service, read as any")
        return ServiceSet.any()
    if "any" in members:
        return ServiceSet.any()
    services: list[RuleService] = []
    unresolved: set[str] = set()
    for member in members:
        if member == _APPLICATION_DEFAULT:
            unresolved.add(_APPLICATION_DEFAULT)
            continue
        found = objects.service(member)
        services.extend(found.services)
        unresolved.update(found.unresolved)
        if found.source_port:
            notes.add(NOTE_SOURCE_PORT)
    return ServiceSet(tuple(services), unresolved=tuple(sorted(unresolved)))


def _zone_set(members: list[str], notes: set[str], what: str) -> ZoneSet:
    if not members:
        notes.add(f"the rule has no {what} zone, read as any")
        return ZoneSet.any()
    if "any" in members:
        return ZoneSet.any()
    return ZoneSet.of(*(_label(m) for m in members))


def _conditions(entry: Node, notes: set[str]) -> None:
    for tag, text in _CONDITIONS:
        node = entry.child(tag)
        if node is not None and any(m != "any" for m in node.members()):
            notes.add(f"{text} was not applied")
    applications = entry.child("application")
    if applications is not None:
        named = [m for m in applications.members() if m != "any"]
        if named and "any" not in applications.members():
            shown = ", ".join(_label(m) for m in named[:_LISTED_NAMES])
            more = f" and {len(named) - _LISTED_NAMES} more" if len(named) > _LISTED_NAMES else ""
            notes.add(f"a condition on the application ({shown}{more}) was not applied")
    schedule = entry.child("schedule")
    if schedule is not None and schedule.text:
        notes.add(NOTE_SCHEDULE)
    kind = entry.child("rule-type")
    if kind is not None and kind.text in ("interzone", "intrazone"):
        notes.add(f"the rule type {kind.text} was not applied")


def _members(entry: Node, tag: str) -> list[str]:
    node = entry.child(tag)
    return node.members() if node is not None else []


def _yes(entry: Node, tag: str) -> bool:
    node = entry.child(tag)
    return node is not None and node.text == "yes"


def _unique(base: str, used: set[str]) -> str:
    name, number = base, 1
    while name in used:
        number += 1
        name = f"{base} ({number})"[:255]
    used.add(name)
    return name


def _rulebase(
    device: str,
    policy: str,
    rules: Node,
    objects: _Objects,
    notes: list[ExtractionNote],
) -> list[Rule]:
    found: list[Rule] = []
    used: set[str] = set()
    for index, entry in enumerate(rules.entries(), start=1):
        shown = f"rule {index}"
        action_node = entry.child("action")
        action_text = action_node.text if action_node is not None else ""
        action = (
            Action.PERMIT
            if action_text in _ALLOW
            else Action.DENY
            if action_text in _DENY
            else None
        )
        if action is None:
            notes.append(
                ExtractionNote(
                    NoteKind.UNREADABLE_LINE,
                    device,
                    policy,
                    f"{shown} has no action Terminus knows and is not in the rules",
                )
            )
            continue
        unmodelled: set[str] = set()
        try:
            rule = Rule(
                device=device,
                policy=policy,
                name=_unique(_label(entry.label, shown), used),
                position=index,
                action=action,
                sources=_address_set(
                    _members(entry, "source"),
                    objects,
                    _yes(entry, "negate-source"),
                    unmodelled,
                    "source",
                ),
                destinations=_address_set(
                    _members(entry, "destination"),
                    objects,
                    _yes(entry, "negate-destination"),
                    unmodelled,
                    "destination",
                ),
                services=_service_set(_members(entry, "service"), objects, unmodelled),
                source_zones=_zone_set(_members(entry, "from"), unmodelled, "source"),
                destination_zones=_zone_set(_members(entry, "to"), unmodelled, "destination"),
                enabled=not _yes(entry, "disabled"),
                unmodelled=_finish(entry, unmodelled),
            )
        except RuleError:
            notes.append(
                ExtractionNote(
                    NoteKind.UNREADABLE_LINE,
                    device,
                    policy,
                    f"{shown} could not be put into the rule model and is not in the rules",
                )
            )
            continue
        found.append(rule)
    return found


def _finish(entry: Node, notes: set[str]) -> tuple[str, ...]:
    _conditions(entry, notes)
    return tuple(sorted(notes))


def extract_panos(device: str, text: str) -> Extraction:
    """The rules of one PAN-OS device from its redacted configuration XML.

    A document that cannot be read is a gap (``device_failed``, with no text from the
    document), never an empty rule list.
    """
    name = _label(device, "(unnamed)")
    try:
        config = _config(read_document(text))
    except XmlRefused as exc:
        return _failed(name, str(exc))
    if config is None:
        return _failed(name, "the document is not a PAN-OS configuration")
    notes: list[ExtractionNote] = []
    rules: list[Rule] = []
    used_policies: set[str] = set()
    shared = config.child("shared")
    if shared is not None and (
        shared.child("pre-rulebase") is not None or shared.child("post-rulebase") is not None
    ):
        notes.append(_panorama(name, "shared"))
    systems = 0
    devices = config.child("devices")
    for unit in devices.entries() if devices is not None else []:
        if unit.child("device-group") is not None:
            notes.append(_panorama(name, "device group"))
        vsys = unit.child("vsys")
        for system in vsys.entries() if vsys is not None else []:
            systems += 1
            policy = _unique(_label(f"{system.label} security rules"), used_policies)
            objects = _Objects(shared, system)
            rulebase = system.path("rulebase", "security", "rules")
            if rulebase is not None:
                rules.extend(_rulebase(name, policy, rulebase, objects, notes))
    if systems == 0:
        return _failed(name, "the configuration has no virtual system")
    return Extraction(rules=RuleSet(tuple(rules)), notes=tuple(notes), filters=(), unbound=())


def _config(root: Node) -> Node | None:
    """The ``config`` element of an API answer or of an exported configuration."""
    if root.tag == "config":
        return root
    if root.tag == "response":
        return root.path("result", "config")
    return None


def _panorama(device: str, where: str) -> ExtractionNote:
    return ExtractionNote(
        NoteKind.UNREADABLE_LINE,
        device,
        "",
        f"rules pushed from Panorama ({where}) are present and are not in the rules",
    )


def _failed(device: str, why: str) -> Extraction:
    note = ExtractionNote(
        NoteKind.DEVICE_FAILED, device, "", f"the configuration could not be read ({why})"
    )
    return Extraction(RuleSet(()), (note,), (), ())


def extract_panos_snapshot(
    store: SnapshotStore, snapshot_id: str, devices: Iterable[str], artefact: str = ARTEFACT
) -> Extraction:
    """The rules of each of ``devices`` (PAN-OS devices) in stored snapshot ``snapshot_id``.

    A device that cannot be read from the store, or whose document cannot be read, is a gap in
    the result (by the error class name only) and the others go on.
    """
    parts: list[Extraction] = []
    for device in dict.fromkeys(devices):
        try:
            text = store.read(snapshot_id, device, artefact)
        except SnapshotError as exc:
            parts.append(
                _failed(_label(device), f"the stored copy could not be read: {type(exc).__name__}")
            )
            continue
        parts.append(extract_panos(device, text))
    return combine(parts)


__all__ = [
    "MAX_EXPANSION",
    "PREDEFINED_SERVICES",
    "extract_panos",
    "extract_panos_snapshot",
]
