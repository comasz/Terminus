"""Turn Batfish's model of a device into the rule model.

Batfish describes every filter, ACL and zone-pair policy as an ordered list of lines, each with
an action and a *match expression*: a small tree of "and", "or", "not", header-space matches
(addresses, ports, protocols), references to named address sets and to other filters. This
module reads those trees and produces :class:`~terminus.analysis.rules.Rule` values. It reads
nothing but the :class:`~terminus.analysis.batfish.DeviceModel` it is given and touches no
device, file or network.

Like the rule model, it leans **wider, never narrower**. Whatever it cannot express exactly is
widened and written down in the rule's ``unmodelled`` list:

- a condition on a source port, ICMP type, TCP flags or the like is left out;
- an address set it cannot resolve (a name Batfish does not define, a wildcard mask with gaps,
  an address space of a kind it does not know) is kept as an unresolved name;
- a line Batfish cannot model (an FQDN, an unknown application) is a ``FalseExpr`` in its
  answer: *Batfish treats the line as never matching*. The real device does not, so the
  condition is dropped and noted, never the line;
- "permitted by another filter" is read as everything that filter's permit lines match,
  ignoring the deny lines before them; "denied by" and "not" of anything not plain are read
  as true;
- a line with more alternatives than :data:`MAX_ALTERNATIVES` is merged into one wider rule.

One reading is not wider: a condition that matches only non-initial fragments (a fragment
offset above 0) adds no flow, because such a packet has no port and continues a flow whose first
packet was already judged. NX-OS adds that alternative to every ACL line with a port, so a line
that is only that matches nothing, and an alternative that is only that is dropped.

A line that is a deny is described the same way; only permits matter to findings. What could
not be read at all (a line with no usable action) is a *gap*: named in the result, never
silently dropped.

Batfish models IPv4 only. IPv6 rules are not extracted, which the documentation says too.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any

from terminus.analysis.batfish import (
    BatfishError,
    BatfishService,
    BatfishUnavailable,
    DeviceModel,
    InterfaceFilter,
    clean_text,
)
from terminus.analysis.rules import (
    MAX_PORT,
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
from terminus.register.model import PortRange

#: The most rules one line of a policy becomes. A line whose alternatives multiply past this is
#: merged into one wider rule.
MAX_ALTERNATIVES = 64
#: How many steps of a match expression are read for one line before it is given up as too
#: complex (the line then becomes one as wide as it can be).
MAX_STEPS = 50_000
#: How many filters may refer to one another in a chain.
MAX_REFERENCE_DEPTH = 12
_NAME_LIMIT = 200  # characters of a line's text kept in a rule name

NOTE_NEVER = "Batfish could not model a condition of this line and treats it as never matching"
NOTE_UNREADABLE = "a condition of this line could not be read"
NOTE_TOO_COMPLEX = "the line is too complex to read in full"
NOTE_MERGED = "alternatives of this line were merged into one wider rule"
NOTE_NEGATION = "a negated condition was not applied"
NOTE_EXCLUSION = "an exclusion inside an address list was not applied"
NOTE_UNRESOLVED_AND = "an address name that could not be resolved was combined with a list"
NOTE_DENIED_BY = "a condition on traffic another filter denies was not applied"
NOTE_SOURCE_INTERFACE = "a condition on the incoming interface was not applied"
NOTE_ORIGIN = "a condition on traffic the device itself sends was not applied"
NOTE_EXCLUDED_PROTOCOLS = "an exclusion of protocols was not applied"
NOTE_MISSING_FILTER = "the line refers to a filter Batfish did not report"
NOTE_FILTER_LOOP = "the line refers to filters that refer back to each other"

# Header fields whose conditions the rule model cannot express; the rule is described without
# them, and says so.
_UNMODELLED_FIELDS = {
    "srcPorts": "source port",
    "notSrcPorts": "source port",
    "srcOrDstPorts": "source or destination port",
    "icmpTypes": "ICMP type",
    "notIcmpTypes": "ICMP type",
    "icmpCodes": "ICMP code",
    "notIcmpCodes": "ICMP code",
    "tcpFlagsMatchConditions": "TCP flags",
    "dscps": "DSCP",
    "notDscps": "DSCP",
    "ecns": "ECN",
    "notEcns": "ECN",
    "packetLengths": "packet length",
    "notPacketLengths": "packet length",
}
_KNOWN_FIELDS = frozenset(
    {
        "dstIps",
        "dstPorts",
        "ipProtocols",
        "negate",
        "notDstIps",
        "notDstPorts",
        "notIpProtocols",
        "notSrcIps",
        "srcIps",
        "srcOrDstIps",
        "fragmentOffsets",
        "notFragmentOffsets",
        *_UNMODELLED_FIELDS,
    }
)

# IP protocols by Batfish's names. TCP, UDP, ICMP and ICMPv6 have their own protocols.
_PROTOCOL_NUMBERS = {
    "IGMP": 2,
    "IPIP": 4,
    "RSVP": 46,
    "GRE": 47,
    "ESP": 50,
    "AHP": 51,
    "EIGRP": 88,
    "OSPF": 89,
    "PIM": 103,
    "VRRP": 112,
    "L2TP": 115,
    "ISIS": 124,
    "SCTP": 132,
}
_UNNAMED = re.compile(r"UNNAMED_(\d{1,3})")
_CLASS_SUFFIX = re.compile(r"[.$]")
_SAFE_CLASS = re.compile(r"[A-Za-z0-9_]{1,60}")
_WILDCARD = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2})|:(\d{1,3}(?:\.\d{1,3}){3}))?")


class NoteKind(StrEnum):
    """What an extraction note is about."""

    UNREADABLE_LINE = "unreadable_line"
    DEVICE_FAILED = "device_failed"
    NEVER_MATCHES = "never_matches"
    UNBOUND_POLICY = "unbound_policy"
    AMBIGUOUS_ZONES = "ambiguous_zones"


#: The kinds that mean something is missing from the rules (as opposed to information).
GAP_KINDS = frozenset({NoteKind.UNREADABLE_LINE, NoteKind.DEVICE_FAILED})


@dataclass(frozen=True)
class ExtractionNote:
    """Something found while extracting. ``text`` is a plain sentence, never a quoted line."""

    kind: NoteKind
    device: str
    policy: str
    text: str

    @property
    def is_gap(self) -> bool:
        return self.kind in GAP_KINDS


@dataclass(frozen=True)
class Extraction:
    """The rules of some devices, and what else the extraction found.

    ``filters`` says which access lists Batfish applies on which interface of which device.
    ``unbound`` names the policies that are not applied anywhere: not on an interface, not as a
    zone-pair policy, and not reached from one that is. Their rules are in ``rules`` (an ACL
    may be applied in a way Batfish does not model), so a finding should say so rather than
    treat them as live.
    """

    rules: RuleSet
    notes: tuple[ExtractionNote, ...]
    filters: tuple[tuple[str, InterfaceFilter], ...]
    unbound: tuple[tuple[str, str], ...]

    @property
    def gaps(self) -> tuple[ExtractionNote, ...]:
        return tuple(n for n in self.notes if n.is_gap)


# -- match expressions ----------------------------------------------------------------------


class _Unreadable(Exception):
    """A match expression or address space of a shape this module does not know."""


class _TooComplex(Exception):
    """A match expression took more than :data:`MAX_STEPS` steps to read."""


@dataclass(frozen=True)
class _Cube:
    """One alternative of a line: a source, a destination and a service, all of which must
    match, and what was left out to say it."""

    src: AddressSet
    dst: AddressSet
    svc: ServiceSet
    notes: frozenset[str] = frozenset()


def _anything(*notes: str) -> _Cube:
    return _Cube(AddressSet.any(), AddressSet.any(), ServiceSet.any(), frozenset(notes))


def _empty(value: object) -> bool:
    return value is None or (isinstance(value, list | dict | str) and not value)


def _kind(body: Mapping[str, Any]) -> str:
    """The short class name of a Batfish JSON object (``org.batfish.x.AndMatchExpr`` is
    ``AndMatchExpr``)."""
    name = body.get("class")
    if not isinstance(name, str):
        raise _Unreadable
    return _CLASS_SUFFIX.split(name)[-1]


def _mapping(value: object) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise _Unreadable
    return value


def _list(value: object) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise _Unreadable
    return value


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise _Unreadable
    return value


def _wildcard(text: str) -> AddressSet | None:
    """One Batfish wildcard (``a.b.c.d``, ``a.b.c.d/len`` or ``a.b.c.d:mask``). None is "any".
    An address with gaps in its mask is returned as an unresolved name."""
    found = _WILDCARD.fullmatch(text)
    if found is None:
        return AddressSet(unresolved=(clean_text(f"address {text}", 100),))
    address, length, mask = found.groups()
    try:
        if mask is not None:
            wild = int(ipaddress.IPv4Address(mask))
            if wild & (wild + 1):  # not a run of low bits: the wildcard has gaps
                return AddressSet(unresolved=(clean_text(f"address {text}", 100),))
            network = ipaddress.IPv4Network(
                (int(ipaddress.IPv4Address(address)) & ~wild & 0xFFFFFFFF, 32 - wild.bit_length()),
                strict=True,
            )
        else:
            network = ipaddress.IPv4Network(f"{address}/{length if length else 32}", strict=True)
    except ValueError:
        return AddressSet(unresolved=(clean_text(f"address {text}", 100),))
    return None if network.prefixlen == 0 else AddressSet((network,))


def _union_sets(parts: Iterable[AddressSet]) -> AddressSet:
    """Everything any of ``parts`` matches, or wider: a negated part widens the union to any."""
    networks: list[Network] = []
    names: list[str] = []
    for part in parts:
        if part.matches_any or part.negated:
            return AddressSet.any()
        networks.extend(part.networks)
        names.extend(part.unresolved)
    return AddressSet(tuple(networks), unresolved=tuple(names))


def _intersect_plain(a: AddressSet, b: AddressSet) -> AddressSet | None:
    found: list[Network] = []
    for x in a.networks:
        for y in b.networks:
            if x.version != y.version:
                continue
            if x.subnet_of(y):  # type: ignore[arg-type]
                found.append(x)
            elif y.subnet_of(x):  # type: ignore[arg-type]
                found.append(y)
    return AddressSet(tuple(found)) if found else None


def _and_addresses(a: AddressSet, b: AddressSet) -> tuple[AddressSet | None, str | None]:
    """Addresses matching both (or wider). None means nothing matches both."""
    if a.matches_any:
        return b, None
    if b.matches_any:
        return a, None
    if a.negated and b.negated:
        both = _union_sets(
            [AddressSet(a.networks, unresolved=a.unresolved)]
            + [AddressSet(b.networks, unresolved=b.unresolved)]
        )
        return AddressSet(both.networks, negated=True, unresolved=both.unresolved), None
    if not (a.negated or b.negated or a.unresolved or b.unresolved):
        return _intersect_plain(a, b), None
    # One side is negated or holds a name that could not be resolved. Whatever matches both
    # also matches each, so keeping one side is wider, never narrower. Keep the tighter one.
    if a.bounded and not b.bounded:
        return a, NOTE_EXCLUSION if b.negated else NOTE_UNRESOLVED_AND
    if b.bounded and not a.bounded:
        return b, NOTE_EXCLUSION if a.negated else NOTE_UNRESOLVED_AND
    keep = a if not a.negated else b
    return keep, NOTE_EXCLUSION if (a.negated or b.negated) else NOTE_UNRESOLVED_AND


def _negate_addresses(value: AddressSet) -> AddressSet:
    if value.matches_any:
        raise _Unreadable  # "not any" matches nothing; the caller drops the alternative
    return AddressSet(value.networks, negated=not value.negated, unresolved=value.unresolved)


def _ports_all(ports: tuple[PortRange, ...]) -> tuple[PortRange, ...]:
    return ports if ports else (PortRange(1, MAX_PORT),)


def _intersect_ports(
    a: tuple[PortRange, ...], b: tuple[PortRange, ...]
) -> tuple[PortRange, ...] | None:
    """The ports in both (empty means all of them). None if no port is in both."""
    if not a:
        return b
    if not b:
        return a
    found = [
        PortRange(max(x.first, y.first), min(x.last, y.last))
        for x in a
        for y in b
        if max(x.first, y.first) <= min(x.last, y.last)
    ]
    return tuple(found) if found else None


def _and_services(a: ServiceSet, b: ServiceSet) -> tuple[ServiceSet | None, str | None]:
    if a.matches_any:
        return b, None
    if b.matches_any:
        return a, None
    if a.unresolved or b.unresolved:
        keep = b if a.unresolved and not b.unresolved else a
        return keep, NOTE_UNRESOLVED_AND
    mine = {(s.protocol, s.number): s for s in b.services}
    found: list[RuleService] = []
    for item in a.services:
        other = mine.get((item.protocol, item.number))
        if other is None:
            continue
        ports = _intersect_ports(item.ports, other.ports)
        if ports is None:
            continue
        found.append(RuleService(item.protocol, ports, item.number))
    return (ServiceSet(tuple(found)) if found else None), None


def _union_services(parts: Iterable[ServiceSet]) -> ServiceSet:
    services: list[RuleService] = []
    names: list[str] = []
    for part in parts:
        if part.matches_any:
            return ServiceSet.any()
        services.extend(part.services)
        names.extend(part.unresolved)
    return ServiceSet(tuple(services), unresolved=tuple(names))


def _and(a: _Cube, b: _Cube) -> _Cube | None:
    src, note1 = _and_addresses(a.src, b.src)
    dst, note2 = _and_addresses(a.dst, b.dst)
    svc, note3 = _and_services(a.svc, b.svc)
    if src is None or dst is None or svc is None:
        return None
    notes = a.notes | b.notes | {n for n in (note1, note2, note3) if n}
    return _Cube(src, dst, svc, frozenset(notes))


def _merge(cubes: Sequence[_Cube]) -> _Cube:
    """One cube that matches at least everything the ``cubes`` match."""
    notes = frozenset().union(*(c.notes for c in cubes)) | {NOTE_MERGED}
    return _Cube(
        _union_sets(c.src for c in cubes),
        _union_sets(c.dst for c in cubes),
        _union_services(c.svc for c in cubes),
        frozenset(notes),
    )


def _exact_union(a: AddressSet, b: AddressSet) -> AddressSet | None:
    """The union of two address sets when it is exactly that (no negation involved)."""
    if a.matches_any or b.matches_any:
        return AddressSet.any()
    if a.negated or b.negated:
        return None
    return _union_sets((a, b))


def _joined(cubes: list[_Cube]) -> list[_Cube]:
    """Alternatives that differ in one of source, destination and service are one alternative
    with the two joined. Nothing is widened: the union has to be exact."""
    changed = True
    while changed and len(cubes) > 1:
        changed = False
        for i, a in enumerate(cubes):
            for j in range(i + 1, len(cubes)):
                b = cubes[j]
                joined: _Cube | None = None
                notes = a.notes | b.notes
                if a.src == b.src and a.dst == b.dst:
                    joined = _Cube(a.src, a.dst, _union_services((a.svc, b.svc)), notes)
                elif a.src == b.src and a.svc == b.svc:
                    dst = _exact_union(a.dst, b.dst)
                    joined = _Cube(a.src, dst, a.svc, notes) if dst else None
                elif a.dst == b.dst and a.svc == b.svc:
                    src = _exact_union(a.src, b.src)
                    joined = _Cube(src, a.dst, a.svc, notes) if src else None
                if joined is not None:
                    cubes = [c for k, c in enumerate(cubes) if k not in (i, j)] + [joined]
                    changed = True
                    break
            if changed:
                break
    return cubes


def _protocol_services(
    names: list[Any], ports: tuple[PortRange, ...], excluded: list[Any]
) -> tuple[ServiceSet, set[str]]:
    """The services of a header space's protocols and destination ports."""
    notes: set[str] = set()
    if excluded:
        notes.add(NOTE_EXCLUDED_PROTOCOLS)
    if not names:
        if not ports:
            return ServiceSet.any(), notes
        return (
            ServiceSet(
                (RuleService(RuleProtocol.TCP, ports), RuleService(RuleProtocol.UDP, ports))
            ),
            notes,
        )
    services: list[RuleService] = []
    unresolved: list[str] = []
    for raw in names:
        name = _text(raw).upper()
        if name == "TCP":
            services.append(RuleService(RuleProtocol.TCP, ports))
        elif name == "UDP":
            services.append(RuleService(RuleProtocol.UDP, ports))
        elif name == "ICMP":
            services.append(RuleService(RuleProtocol.ICMP))
        elif name == "IPV6_ICMP":
            services.append(RuleService(RuleProtocol.ICMPV6))
        elif name in _PROTOCOL_NUMBERS:
            services.append(RuleService(RuleProtocol.OTHER, number=_PROTOCOL_NUMBERS[name]))
        elif (unnamed := _UNNAMED.fullmatch(name)) and int(unnamed.group(1)) <= 255:
            services.append(RuleService(RuleProtocol.OTHER, number=int(unnamed.group(1))))
        else:
            unresolved.append(clean_text(f"protocol {name}", 100))
    return ServiceSet(tuple(services), unresolved=tuple(unresolved)), notes


def _parse_ports(values: list[Any]) -> tuple[PortRange, ...]:
    found: list[PortRange] = []
    for raw in values:
        if isinstance(raw, int) and not isinstance(raw, bool):
            first = last = raw
        else:
            parts = _text(raw).split("-")
            if len(parts) not in (1, 2) or not all(p.isdecimal() for p in parts):
                raise _Unreadable
            first, last = int(parts[0]), int(parts[-1])
        if not 1 <= first <= last <= MAX_PORT:
            raise _Unreadable
        found.append(PortRange(first, last))
    return tuple(found)


def _port_text(value: object) -> tuple[PortRange, ...]:
    """Ports written as Batfish writes an integer space: ``22``, ``80-90,443``."""
    found: list[PortRange] = []
    for piece in _text(value).split(","):
        parts = piece.strip().split("-")
        if len(parts) not in (1, 2) or not all(p.isdecimal() for p in parts):
            raise _Unreadable
        first, last = int(parts[0]), int(parts[-1])
        if not 1 <= first <= last <= MAX_PORT:
            raise _Unreadable
        found.append(PortRange(first, last))
    return tuple(found)


def _offset_ranges(value: object) -> list[tuple[int, int]]:
    """Fragment offsets as (first, last) pairs."""
    found: list[tuple[int, int]] = []
    for raw in _list(value):
        if isinstance(raw, int) and not isinstance(raw, bool):
            first = last = raw
        else:
            parts = _text(raw).split("-")
            if len(parts) not in (1, 2) or not all(p.isdecimal() for p in parts):
                raise _Unreadable
            first, last = int(parts[0]), int(parts[-1])
        if first > last:
            raise _Unreadable
        found.append((first, last))
    return found


def _only_later_fragments(space: Mapping[str, Any]) -> bool:
    """Whether a header space can match only non-initial fragments (fragment offset above 0).

    Such a packet carries no port and continues a flow whose first packet was already judged,
    so it adds no flow of its own. NX-OS, for one, adds this alternative to every ACL line.
    """
    wanted = _offset_ranges(space.get("fragmentOffsets"))
    if wanted and not any(first <= 0 <= last for first, last in wanted):
        return True
    unwanted = _offset_ranges(space.get("notFragmentOffsets"))
    return any(first <= 0 <= last for first, last in unwanted)


def _without_ports(
    ports: tuple[PortRange, ...], taken: tuple[PortRange, ...]
) -> tuple[PortRange, ...]:
    """``ports`` (empty is all) without ``taken``. Raises when nothing is left."""
    left = list(_ports_all(ports))
    for cut in sorted(taken):
        nxt: list[PortRange] = []
        for r in left:
            if cut.last < r.first or cut.first > r.last:
                nxt.append(r)
                continue
            if r.first < cut.first:
                nxt.append(PortRange(r.first, cut.first - 1))
            if cut.last < r.last:
                nxt.append(PortRange(cut.last + 1, r.last))
        left = nxt
    if not left:
        raise _Unreadable
    return tuple(left)


class _Reader:
    """Reads the match expressions of one device. One instance per device; ``spaces`` are the
    device's named address sets and ``acls`` its filters."""

    def __init__(self, model: DeviceModel, zone_policies: frozenset[str]) -> None:
        self._spaces = model.ip_spaces
        self._acls = model.access_lists
        self._zone_policies = zone_policies
        self._steps = 0
        self._space_cache: dict[str, tuple[AddressSet | None, frozenset[str]]] = {}
        self._space_stack: list[str] = []
        self._space_notes: set[str] = set()  # what address spaces left out, for this line
        self._permit_cache: dict[tuple[str, bool], list[_Cube]] = {}
        self._acl_stack: list[str] = []
        self._in_zone_policy = False

    # -- entry point -------------------------------------------------------------------

    def line(self, expr: object, *, zone_policy: bool) -> list[_Cube]:
        """The alternatives a line's condition comes to. Never empty unless the line can match
        nothing at all."""
        self._steps = 0
        self._in_zone_policy = zone_policy
        self._space_notes = set()
        try:
            cubes = self._expr(expr, 0)
            if self._space_notes:
                extra = frozenset(self._space_notes)
                cubes = [replace(c, notes=c.notes | extra) for c in cubes]
            return cubes
        except _Unreadable:
            return [_anything(NOTE_UNREADABLE)]
        except _TooComplex:
            return [_anything(NOTE_TOO_COMPLEX)]

    # -- expressions -------------------------------------------------------------------

    def _step(self) -> None:
        self._steps += 1
        if self._steps > MAX_STEPS:
            raise _TooComplex

    def _expr(self, expr: object, depth: int) -> list[_Cube]:
        self._step()
        body = _mapping(expr)
        kind = _kind(body)
        if kind == "TrueExpr":
            return [_anything()]
        if kind == "FalseExpr":
            return [_anything(NOTE_NEVER)]
        if kind == "AndMatchExpr":
            result = [_anything()]
            for part in _list(body.get("conjuncts")):
                result = self._product(result, self._expr(part, depth + 1))
            return result
        if kind == "OrMatchExpr":
            parts = _list(body.get("disjuncts"))
            if not parts:
                return [_anything(NOTE_NEVER)]
            joined = [c for part in parts for c in self._expr(part, depth + 1)]
            return self._capped(joined)
        if kind == "NotMatchExpr":
            return self._negated(self._expr(body.get("operand"), depth + 1))
        if kind == "MatchHeaderSpace":
            return self._header_space(_mapping(body.get("headerSpace")))
        if kind in ("MatchSourceIp", "MatchDestinationIp"):
            space = self._space(body.get("ips"))
            if space is None:
                return []
            cube = _anything()
            if kind == "MatchSourceIp":
                return [_Cube(space, cube.dst, cube.svc)]
            return [_Cube(cube.src, space, cube.svc)]
        if kind == "MatchSrcInterface":
            # In a zone-pair policy this only says the packet came from the zone's interfaces,
            # which the rule's source zone already says.
            return [_anything()] if self._in_zone_policy else [_anything(NOTE_SOURCE_INTERFACE)]
        if kind == "MatchDestinationPort":
            ports = _port_text(body.get("ports"))
            both = ServiceSet(
                (RuleService(RuleProtocol.TCP, ports), RuleService(RuleProtocol.UDP, ports))
            )
            return [_Cube(AddressSet.any(), AddressSet.any(), both)]
        if kind == "PermittedByAcl":
            return self._permitted_by(_text(body.get("aclName")), depth)
        if kind == "DeniedByAcl":
            return [_anything(NOTE_DENIED_BY)]
        if kind == "OriginatingFromDevice":
            return [_anything(NOTE_ORIGIN)]
        name = kind if _SAFE_CLASS.fullmatch(kind) else "unknown"
        return [_anything(f"a condition of kind {name} was not understood")]

    def _product(self, left: list[_Cube], right: list[_Cube]) -> list[_Cube]:
        found: list[_Cube] = []
        for a in left:
            for b in right:
                self._step()
                both = _and(a, b)
                if both is not None:
                    found.append(both)
        return self._capped(found)

    @staticmethod
    def _capped(cubes: list[_Cube]) -> list[_Cube]:
        unique = _joined(list(dict.fromkeys(cubes)))
        return [_merge(unique)] if len(unique) > MAX_ALTERNATIVES else unique

    def _negated(self, cubes: list[_Cube]) -> list[_Cube]:
        """Not ``cubes``. Exact for nothing (so everything) and for a plain condition on one side;
        otherwise true, with a note."""
        if not cubes:
            return [_anything()]
        if len(cubes) != 1 or cubes[0].notes:
            return [_anything(NOTE_NEGATION)]
        cube = cubes[0]
        only_src = cube.dst.matches_any and cube.svc.matches_any and not cube.src.matches_any
        only_dst = cube.src.matches_any and cube.svc.matches_any and not cube.dst.matches_any
        try:
            if only_src:
                return [_Cube(_negate_addresses(cube.src), cube.dst, cube.svc)]
            if only_dst:
                return [_Cube(cube.src, _negate_addresses(cube.dst), cube.svc)]
        except _Unreadable:
            pass
        return [_anything(NOTE_NEGATION)]

    def _permitted_by(self, name: str, depth: int) -> list[_Cube]:
        key = (name, self._in_zone_policy)
        if key in self._permit_cache:
            return self._permit_cache[key]
        lines = self._acls.get(name)
        if lines is None:
            return [_anything(NOTE_MISSING_FILTER)]
        if name in self._acl_stack or depth > MAX_REFERENCE_DEPTH:
            return [_anything(NOTE_FILTER_LOOP)]
        self._acl_stack.append(name)
        try:
            cubes: list[_Cube] = []
            for line in _list(lines.get("lines")):
                if _mapping(line).get("action") == "PERMIT":
                    cubes.extend(self._expr(_mapping(line).get("matchCondition"), depth + 1))
            result = self._capped(cubes) if cubes else [_anything(NOTE_NEVER)]
        finally:
            self._acl_stack.pop()
        self._permit_cache[key] = result
        return result

    # -- header spaces -----------------------------------------------------------------

    def _header_space(self, space: Mapping[str, Any]) -> list[_Cube]:
        cubes = self._header_cubes(space)
        if space.get("negate") is True:
            return self._negated(cubes)
        return cubes

    def _header_cubes(self, space: Mapping[str, Any]) -> list[_Cube]:
        """What the header space matches, before its own ``negate`` is applied."""
        if _only_later_fragments(space):
            return []
        notes: set[str] = set()
        for key, value in space.items():
            if key in _UNMODELLED_FIELDS and not _empty(value):
                notes.add(_UNMODELLED_FIELDS[key])
            elif key not in _KNOWN_FIELDS and not _empty(value):
                notes.add("a header condition was not understood")
        src = AddressSet.any()
        dst = AddressSet.any()
        if not _empty(space.get("srcIps")):
            found = self._space(space["srcIps"])
            if found is None:
                return []
            src = found
        if not _empty(space.get("dstIps")):
            found = self._space(space["dstIps"])
            if found is None:
                return []
            dst = found
        for key in ("notSrcIps", "notDstIps"):
            if _empty(space.get(key)):
                continue
            excluded = self._space(space[key])
            if excluded is None:
                continue  # excluding nothing excludes nothing
            if excluded.matches_any:
                return []  # excluding everything leaves nothing
            joined, note = _and_addresses(
                src if key == "notSrcIps" else dst, _negate_addresses(excluded)
            )
            if joined is None:
                return []
            if note:
                notes.add(note)
            if key == "notSrcIps":
                src = joined
            else:
                dst = joined
        sides = [(src, dst)]
        if not _empty(space.get("srcOrDstIps")):
            wanted = self._space(space["srcOrDstIps"])
            if wanted is None:
                return []
            sides = []
            for on_source in (True, False):
                one, note = _and_addresses(src if on_source else dst, wanted)
                if one is None:
                    continue
                if note:
                    notes.add(note)
                sides.append((one, dst) if on_source else (src, one))
            if not sides:
                return []
        ports = _parse_ports(_list(space.get("dstPorts")))
        if not _empty(space.get("notDstPorts")):
            taken = _parse_ports(_list(space["notDstPorts"]))
            try:
                ports = _without_ports(ports, taken)
            except _Unreadable:
                return []  # every port is excluded
        services, more = _protocol_services(
            _list(space.get("ipProtocols")), ports, _list(space.get("notIpProtocols"))
        )
        notes |= more
        return [_Cube(s, d, services, frozenset(notes)) for s, d in sides]

    # -- address spaces ----------------------------------------------------------------

    def _space(self, raw: object) -> AddressSet | None:
        """The addresses of a Batfish address space, or None if it holds none."""
        self._step()
        body = _mapping(raw)
        kind = _kind(body)
        if kind == "UniverseIpSpace":
            return AddressSet.any()
        if kind == "EmptyIpSpace":
            return None
        if kind == "IpWildcardIpSpace":
            return _wildcard(_text(body.get("ipWildcard"))) or AddressSet.any()
        if kind == "IpWildcardSetIpSpace":
            white = [_wildcard(_text(w)) for w in _list(body.get("whitelist"))]
            if not white:
                return None
            parts = [w if w is not None else AddressSet.any() for w in white]
            if _list(body.get("blacklist")):
                self._space_notes.add(NOTE_EXCLUSION)
            return _union_sets(parts)
        if kind == "PrefixIpSpace":
            return _wildcard(_text(body.get("prefix"))) or AddressSet.any()
        if kind == "IpIpSpace":
            return _wildcard(_text(body.get("ip"))) or AddressSet.any()
        if kind == "IpSpaceReference":
            return self._reference(_text(body.get("name")))
        if kind == "AclIpSpace":
            parts = []
            for line in _list(body.get("lines")):
                entry = _mapping(line)
                if entry.get("action") == "PERMIT":
                    inner = self._space(entry.get("ipSpace"))
                    if inner is not None:
                        parts.append(inner)
                else:
                    self._space_notes.add(NOTE_EXCLUSION)
            return _union_sets(parts) if parts else None
        name = kind if _SAFE_CLASS.fullmatch(kind) else "unknown"
        return AddressSet(unresolved=(f"address space of kind {name}",))

    def _reference(self, name: str) -> AddressSet | None:
        if name in self._space_cache:
            found, notes = self._space_cache[name]
            self._space_notes |= notes
            return found
        shown = clean_text(name, 100)
        if name not in self._spaces or name in self._space_stack or len(self._space_stack) > 20:
            return AddressSet(unresolved=(shown,))
        outer, self._space_notes = self._space_notes, set()
        self._space_stack.append(name)
        try:
            found = self._space(self._spaces[name])
            produced = frozenset(self._space_notes)
        finally:
            self._space_stack.pop()
            self._space_notes = outer
        self._space_notes |= produced
        self._space_cache[name] = (found, produced)
        return found


# -- from a device to rules -----------------------------------------------------------------


def _references(value: object, found: set[str], depth: int = 0) -> None:
    """Every filter a match expression or line refers to (by name)."""
    if depth > 120:
        return
    if isinstance(value, dict):
        name = value.get("aclName")
        if isinstance(name, str):
            found.add(name)
        for item in value.values():
            _references(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _references(item, found, depth + 1)


def _is_generated(name: str) -> bool:
    """Batfish names the filters it builds itself with a leading ``~``."""
    return name.startswith("~")


def _zone_policies(model: DeviceModel) -> dict[str, tuple[set[str], set[str]]]:
    """The filters that are zone-pair policies, with the zones they go from and to."""
    found: dict[str, tuple[set[str], set[str]]] = {}
    for zone_name, zone in sorted(model.zones.items()):
        policies = zone.get("toZonePolicies")
        if not isinstance(policies, dict):
            continue
        for to_zone, acl in sorted(policies.items()):
            if not isinstance(acl, str):
                continue
            sources, targets = found.setdefault(acl, (set(), set()))
            sources.add(str(zone.get("name", zone_name)))
            targets.add(str(to_zone))
    return found


def _bound(model: DeviceModel, zone_policies: Iterable[str]) -> set[str]:
    """Filters applied on an interface or as a zone-pair policy, and every filter they refer to,
    directly or through others."""
    reached: set[str] = set()
    todo = [f.access_list for f in model.filters] + list(zone_policies)
    while todo:
        name = todo.pop()
        if name in reached:
            continue
        reached.add(name)
        body = model.access_lists.get(name)
        if body is not None:
            more: set[str] = set()
            _references(body.get("lines"), more)
            todo.extend(more - reached)
    return reached


def _rule_name(text: object, index: int) -> str:
    name = clean_text(text, _NAME_LIMIT).strip() if isinstance(text, str) else ""
    return name or f"line {index + 1}"


def _unique(base: str, used: set[str]) -> str:
    """``base``, or ``base (#2)``, ``base (#3)``... whichever is not used yet in the policy."""
    name, count = base, 1
    while name in used:
        count += 1
        name = f"{base} (#{count})"
    used.add(name)
    return name


def _zone_name(text: str) -> str:
    return clean_text(text, 255).strip() or "(unnamed)"


def extract_device(model: DeviceModel) -> Extraction:
    """The rules of one device."""
    node = model.node
    notes: list[ExtractionNote] = []
    rules: list[Rule] = []
    unbound: list[tuple[str, str]] = []
    zone_map = _zone_policies(model)
    reader = _Reader(model, frozenset(zone_map))
    reached = _bound(model, zone_map)
    for policy in sorted(model.access_lists):
        if _is_generated(policy):
            continue
        zone_policy = policy in zone_map
        sources = ZoneSet.any()
        targets = ZoneSet.any()
        if zone_policy:
            sources = ZoneSet.of(*(_zone_name(z) for z in zone_map[policy][0]))
            targets = ZoneSet.of(*(_zone_name(z) for z in zone_map[policy][1]))
            if len(zone_map[policy][0]) > 1 or len(zone_map[policy][1]) > 1:
                notes.append(
                    ExtractionNote(
                        NoteKind.AMBIGUOUS_ZONES,
                        node,
                        clean_text(policy, 120),
                        "one policy is used for several zone pairs; its rules list all the zones",
                    )
                )
        if policy not in reached:
            unbound.append((node, clean_text(policy, 255) or "(unnamed)"))
            notes.append(
                ExtractionNote(
                    NoteKind.UNBOUND_POLICY,
                    node,
                    clean_text(policy, 120),
                    "the policy is not applied to any interface or zone pair that Batfish models",
                )
            )
        rules.extend(
            _policy_rules(
                node,
                policy,
                model.access_lists[policy],
                reader,
                sources,
                targets,
                notes,
                zone_policy,
            )
        )
    try:
        rule_set = RuleSet(tuple(rules))
    except RuleError as exc:  # names and positions are made unique above; this is a bug guard
        raise RuleError(f"the rules of {node!r} could not be put together: {exc.problems}") from exc
    return Extraction(
        rules=rule_set,
        notes=tuple(notes),
        filters=tuple((node, f) for f in model.filters),
        unbound=tuple(unbound),
    )


def _policy_rules(
    device: str,
    policy: str,
    body: Mapping[str, Any],
    reader: _Reader,
    sources: ZoneSet,
    targets: ZoneSet,
    notes: list[ExtractionNote],
    zone_policy: bool,
) -> list[Rule]:
    shown = clean_text(policy, 120)
    policy_name = clean_text(policy, 255) or "(unnamed)"
    lines = body.get("lines")
    if not isinstance(lines, list):
        notes.append(
            ExtractionNote(
                NoteKind.UNREADABLE_LINE, device, shown, "the policy's lines could not be read"
            )
        )
        return []
    used: set[str] = set()
    position = 0
    out: list[Rule] = []
    for index, line in enumerate(lines):
        if not isinstance(line, dict):
            notes.append(
                ExtractionNote(
                    NoteKind.UNREADABLE_LINE,
                    device,
                    shown,
                    f"line {index + 1} could not be read and is not in the rules",
                )
            )
            continue
        action = {"PERMIT": Action.PERMIT, "DENY": Action.DENY}.get(str(line.get("action")))
        if action is None or "matchCondition" not in line:
            notes.append(
                ExtractionNote(
                    NoteKind.UNREADABLE_LINE,
                    device,
                    shown,
                    f"line {index + 1} has no action Terminus knows and is not in the rules",
                )
            )
            continue
        name = _unique(_rule_name(line.get("name"), index), used)
        cubes = reader.line(line["matchCondition"], zone_policy=zone_policy)
        if not cubes:
            notes.append(
                ExtractionNote(
                    NoteKind.NEVER_MATCHES,
                    device,
                    shown,
                    f"line {index + 1} matches no flow as modelled (no packet at all, or only "
                    "non-initial fragments)",
                )
            )
            continue
        for part, cube in enumerate(cubes, start=1):
            position += 1
            out.append(
                Rule(
                    device=device,
                    policy=policy_name,
                    name=name if part == 1 else _unique(f"{name} (part {part})", used),
                    position=position,
                    action=action,
                    sources=cube.src,
                    destinations=cube.dst,
                    services=cube.svc,
                    source_zones=sources,
                    destination_zones=targets,
                    unmodelled=tuple(sorted(cube.notes)),
                )
            )
    return out


def extract_rules(models: Iterable[DeviceModel]) -> Extraction:
    """The rules of every device, with every note and binding."""
    parts = [extract_device(model) for model in models]
    return combine(parts)


def combine(parts: Sequence[Extraction]) -> Extraction:
    """Put the extractions of several devices together."""
    return Extraction(
        rules=RuleSet(tuple(r for p in parts for r in p.rules)),
        notes=tuple(n for p in parts for n in p.notes),
        filters=tuple(f for p in parts for f in p.filters),
        unbound=tuple(u for p in parts for u in p.unbound),
    )


def extract_snapshot(
    service: BatfishService, network: str, snapshot: str, devices: Iterable[str]
) -> Extraction:
    """Read the model of each device from Batfish and extract its rules.

    A device whose model cannot be read is a gap in the result (reported by the class name of
    the failure only), and the others go on. A service that cannot be reached at all raises
    :class:`~terminus.analysis.batfish.BatfishUnavailable`, since nothing more can be read.
    """
    parts: list[Extraction] = []
    failed: list[ExtractionNote] = []
    for device in dict.fromkeys(devices):
        try:
            model = service.device_model(network, snapshot, device)
        except BatfishUnavailable:
            raise
        except BatfishError as exc:
            failed.append(
                ExtractionNote(
                    NoteKind.DEVICE_FAILED,
                    clean_text(device, 120),
                    "",
                    f"Batfish's model of the device could not be read ({type(exc).__name__}), "
                    "so it has no rules",
                )
            )
            continue
        parts.append(extract_device(model))
    result = combine(parts)
    return Extraction(result.rules, (*result.notes, *failed), result.filters, result.unbound)


__all__ = [
    "GAP_KINDS",
    "MAX_ALTERNATIVES",
    "Extraction",
    "ExtractionNote",
    "NoteKind",
    "combine",
    "extract_device",
    "extract_rules",
    "extract_snapshot",
]
