# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
"""Extraction never describes a line as narrower than it is.

Random match-expression trees are read two ways over a small universe of packets: by an
independent oracle that implements the semantics of the expression directly, and by asking the
extracted rules whether they cover each packet. Every packet the expression matches must be
covered. For trees built only from plain conditions (no negation, no exclusions) the rules must
cover exactly the packets the expression matches, so the extraction is not just wide.
"""

import ipaddress
import random
from dataclasses import dataclass
from typing import Any

import pytest

from terminus.analysis.batfish import DeviceModel, InterfaceFilter
from terminus.analysis.extract import NOTE_MERGED, extract_device
from terminus.analysis.rules import AddressSet, Rule, RuleProtocol, ServiceSet

CLS = "org.batfish.datamodel."

ADDRESSES = ["192.0.2.1", "192.0.2.200", "198.51.100.5", "203.0.113.7", "10.1.1.1", "172.16.0.9"]
WILDCARDS = ["192.0.2.0/24", "192.0.2.0/25", "198.51.100.5", "10.0.0.0/8", "203.0.113.0/24"]
SERVICES = [("tcp", 80), ("tcp", 443), ("tcp", 2000), ("udp", 53), ("udp", 2000), ("icmp", 0)]
PROTOCOLS = [[], ["TCP"], ["UDP"], ["TCP", "UDP"], ["ICMP"]]
PORTS = [[], ["80-80"], ["443-443"], ["1-1024"], ["53-53"], ["2000-2000", "53-53"]]

Packet = tuple[str, str, tuple[str, int]]
PACKETS: list[Packet] = [(s, d, v) for s in ADDRESSES for d in ADDRESSES for v in SERVICES]


# -- the oracle: what an expression means -----------------------------------------------------


def in_wildcard(address: str, wildcard: str) -> bool:
    net = ipaddress.ip_network(wildcard if "/" in wildcard else wildcard + "/32")
    return ipaddress.ip_address(address) in net


def in_ports(port: int, ranges: list[str]) -> bool:
    if not ranges:
        return True
    return any(int(r.split("-")[0]) <= port <= int(r.split("-")[1]) for r in ranges)


def header_matches(space: dict[str, Any], packet: Packet) -> bool:
    src, dst, (proto, port) = packet
    if space.get("srcIps") and not in_wildcard(src, space["srcIps"]):
        return False
    if space.get("dstIps") and not in_wildcard(dst, space["dstIps"]):
        return False
    if space.get("notSrcIps") and in_wildcard(src, space["notSrcIps"]):
        return False
    if space.get("notDstIps") and in_wildcard(dst, space["notDstIps"]):
        return False
    if space.get("srcOrDstIps") and not (
        in_wildcard(src, space["srcOrDstIps"]) or in_wildcard(dst, space["srcOrDstIps"])
    ):
        return False
    protocols = [p.lower() for p in space.get("ipProtocols", [])]
    if protocols and proto not in protocols:
        return False
    has_ports = bool(space.get("dstPorts")) or bool(space.get("notDstPorts"))
    if has_ports:
        if proto not in ("tcp", "udp"):
            return False
        if not in_ports(port, space.get("dstPorts", [])):
            return False
        if space.get("notDstPorts") and in_ports(port, space["notDstPorts"]):
            return False
    return True


def matches(expr: dict[str, Any], packet: Packet) -> bool:
    kind = expr["class"].rsplit(".", 1)[-1]
    if kind == "TrueExpr":
        return True
    if kind == "AndMatchExpr":
        return all(matches(c, packet) for c in expr["conjuncts"])
    if kind == "OrMatchExpr":
        return any(matches(c, packet) for c in expr["disjuncts"])
    if kind == "NotMatchExpr":
        return not matches(expr["operand"], packet)
    if kind == "MatchHeaderSpace":
        space = expr["headerSpace"]
        inside = header_matches(space, packet)
        return (not inside) if space.get("negate") else inside
    raise AssertionError(kind)


# -- what the extracted rules cover ----------------------------------------------------------


def address_covered(addresses: AddressSet, address: str) -> bool:
    if addresses.matches_any:
        return True
    ip = ipaddress.ip_address(address)
    inside = any(ip in n for n in addresses.networks)
    if addresses.negated:
        return not inside or bool(addresses.unresolved)
    return inside or bool(addresses.unresolved)


def service_covered(services: ServiceSet, service: tuple[str, int]) -> bool:
    if services.matches_any or services.unresolved:
        return True
    proto, port = service
    for item in services.services:
        if item.protocol is not RuleProtocol(proto):
            continue
        if not item.ports or any(r.first <= port <= r.last for r in item.ports):
            return True
    return False


def covered(rules: tuple[Rule, ...], packet: Packet) -> bool:
    src, dst, service = packet
    return any(
        address_covered(r.sources, src)
        and address_covered(r.destinations, dst)
        and service_covered(r.services, service)
        for r in rules
    )


# -- random trees -----------------------------------------------------------------------------


@dataclass
class Draw:
    rng: random.Random
    plain: bool  # only conditions whose meaning the rule model can hold exactly

    def header(self) -> dict[str, Any]:
        r = self.rng
        space: dict[str, Any] = {"negate": False}
        if r.random() < 0.5:
            space["srcIps"] = r.choice(WILDCARDS)
        if r.random() < 0.5:
            space["dstIps"] = r.choice(WILDCARDS)
        protocols = r.choice(PROTOCOLS)
        ports = r.choice(PORTS)
        if "ICMP" in protocols:
            ports = []  # a port on ICMP is meaningless; the extraction is wider there
        if protocols:
            space["ipProtocols"] = protocols
        if ports:
            space["dstPorts"] = ports
        if not self.plain:
            if r.random() < 0.15:
                space["notSrcIps"] = r.choice(WILDCARDS)
            if r.random() < 0.15:
                space["notDstIps"] = r.choice(WILDCARDS)
            if r.random() < 0.1:
                space["srcOrDstIps"] = r.choice(WILDCARDS)
            if r.random() < 0.15 and ports:
                space["notDstPorts"] = r.choice(PORTS[1:])
            if r.random() < 0.15:
                space["negate"] = True
        return self._expr_from(space)

    @staticmethod
    def _expr_from(space: dict[str, Any]) -> dict[str, Any]:
        # The wildcard strings stand for IpWildcardIpSpace bodies, as Batfish sends them.
        body = dict(space)
        for key in ("srcIps", "dstIps", "notSrcIps", "notDstIps", "srcOrDstIps"):
            if key in body:
                body[key] = {"class": CLS + "IpWildcardIpSpace", "ipWildcard": body[key]}
        return {"class": CLS + "acl.MatchHeaderSpace", "headerSpace": body, "_plain": space}

    def tree(self, depth: int) -> dict[str, Any]:
        r = self.rng
        if depth == 0 or r.random() < 0.35:
            return self.header() if r.random() < 0.9 else {"class": CLS + "acl.TrueExpr"}
        kind = r.choice(["and", "or", "or", "and"] + ([] if self.plain else ["not"]))
        count = r.randint(2, 3)
        children = [self.tree(depth - 1) for _ in range(count)]
        if kind == "and":
            return {"class": CLS + "acl.AndMatchExpr", "conjuncts": children}
        if kind == "or":
            return {"class": CLS + "acl.OrMatchExpr", "disjuncts": children}
        return {"class": CLS + "acl.NotMatchExpr", "operand": children[0]}


def oracle_form(expr: dict[str, Any]) -> dict[str, Any]:
    """The tree with each header space in the simple form the oracle reads."""
    out = dict(expr)
    if "_plain" in expr:
        out["headerSpace"] = expr["_plain"]
        del out["_plain"]
        return out
    for key in ("conjuncts", "disjuncts"):
        if key in out:
            out[key] = [oracle_form(c) for c in out[key]]
    if "operand" in out:
        out["operand"] = oracle_form(out["operand"])
    return out


def strip_plain(expr: dict[str, Any]) -> dict[str, Any]:
    """The tree as Batfish would send it (without the oracle's own copy)."""
    out = {k: v for k, v in expr.items() if k != "_plain"}
    for key in ("conjuncts", "disjuncts"):
        if key in out:
            out[key] = [strip_plain(c) for c in out[key]]
    if "operand" in out:
        out["operand"] = strip_plain(out["operand"])
    return out


def extracted(expr: dict[str, Any]) -> tuple[Rule, ...]:
    line = {
        "class": CLS + "ExprAclLine",
        "action": "PERMIT",
        "name": "l",
        "matchCondition": strip_plain(expr),
    }
    model = DeviceModel("fw1", {"P": {"lines": [line]}}, {}, {}, (InterfaceFilter("e", "in", "P"),))
    return extract_device(model).rules.rules


def check(seed: int, plain: bool, exact: bool) -> tuple[int, int]:
    draw = Draw(random.Random(seed), plain)
    expr = draw.tree(3)
    oracle = oracle_form(expr)
    rules = extracted(expr)
    if any(NOTE_MERGED in r.unmodelled for r in rules):
        return (0, 0)  # merged alternatives are wider on purpose
    wanted = [p for p in PACKETS if matches(oracle, p)]
    for packet in wanted:
        assert covered(rules, packet), f"seed {seed}: {packet} is matched but not covered"
    if exact:
        for packet in PACKETS:
            assert covered(rules, packet) == matches(oracle, packet), (
                f"seed {seed}: {packet} is covered differently from the tree"
            )
    return (len(wanted), len(rules))


@pytest.mark.parametrize("seed", range(400))
def test_no_tree_is_read_narrower_than_it_is(seed: int) -> None:
    check(seed, plain=False, exact=False)


@pytest.mark.parametrize("seed", range(400))
def test_plain_trees_are_read_exactly(seed: int) -> None:
    check(seed, plain=True, exact=True)


def test_the_random_trees_are_not_all_empty_or_all_full() -> None:
    sizes: list[tuple[int, int]] = [check(seed, plain=True, exact=True) for seed in range(400)]
    matched = [m for m, _ in sizes]
    assert any(m == 0 for m in matched) and any(0 < m < len(PACKETS) for m in matched)
    assert any(m == len(PACKETS) for m in matched)
    assert max(r for _, r in sizes) > 2  # some trees become several rules


def test_the_oracle_itself_reads_negation_and_exclusion() -> None:
    expr = {
        "class": CLS + "acl.MatchHeaderSpace",
        "headerSpace": {"negate": True, "srcIps": "192.0.2.0/24"},
    }
    assert matches(expr, ("10.1.1.1", "10.1.1.1", ("tcp", 80)))
    assert not matches(expr, ("192.0.2.1", "10.1.1.1", ("tcp", 80)))
    space = {"notDstPorts": ["80-80"], "ipProtocols": ["TCP"]}
    assert matches({"class": "x.MatchHeaderSpace", "headerSpace": space}, ("a", "b", ("tcp", 81)))
    assert not matches(
        {"class": "x.MatchHeaderSpace", "headerSpace": space}, ("a", "b", ("tcp", 80))
    )
