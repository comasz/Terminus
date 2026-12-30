"""How broad a rule is, by the thresholds in the ``[analysis]`` settings.

:func:`assess_breadth` states facts about what a rule *matches*: whether a side is wide, whether
the services are unbounded or span many ports, and which high-risk and management ports it
reaches. It does not decide whether any of that is a problem (a deny rule can be as wide as it
likes); the findings built on top choose which rules to look at, and what a wide rule means
for a permit.

Where the model cannot tell how much a rule matches, it answers *wide*: ``any``, a negated set
and an unresolved name are all wide, and a service set with an unresolved name is unbounded.
When ``unbounded_services`` is true, ``high_risk_ports`` and ``management_ports`` list only what
the resolved services reach; the rule may reach any port.
"""

from __future__ import annotations

from dataclasses import dataclass

from terminus.analysis.rules import (
    MAX_PORT,
    AddressSet,
    Rule,
    RuleError,
    RuleProtocol,
    ServiceSet,
)
from terminus.settings import Settings


@dataclass(frozen=True)
class BreadthRules:
    """The ``[analysis]`` thresholds, checked."""

    wide_ipv4_prefix_length: int
    wide_ipv6_prefix_length: int
    wide_port_count: int
    high_risk_ports: tuple[int, ...]
    management_ports: tuple[int, ...]


@dataclass(frozen=True)
class Breadth:
    """What one rule matches, in terms of the thresholds. ``reasons`` is plain language."""

    wide_sources: bool
    wide_destinations: bool
    unbounded_services: bool
    wide_ports: bool
    high_risk_ports: tuple[int, ...]
    management_ports: tuple[int, ...]
    reasons: tuple[str, ...]

    @property
    def wide(self) -> bool:
        """Whether anything about the rule is wide."""
        return (
            self.wide_sources
            or self.wide_destinations
            or self.unbounded_services
            or self.wide_ports
        )


def load_breadth_rules(settings: Settings) -> BreadthRules:
    """The ``[analysis]`` thresholds, or a :class:`RuleError` listing every bad value."""
    s = settings.analysis
    problems: list[str] = []

    def check(name: str, value: object, low: int, high: int) -> None:
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            problems.append(f"[analysis] {name} must be a whole number from {low} to {high}")

    def check_ports(name: str, values: tuple[int, ...]) -> tuple[int, ...]:
        for value in values:
            check(name, value, 1, MAX_PORT)
        return tuple(sorted(set(values)))

    check("wide_ipv4_prefix_length", s.wide_ipv4_prefix_length, 1, 32)
    check("wide_ipv6_prefix_length", s.wide_ipv6_prefix_length, 1, 128)
    check("wide_port_count", s.wide_port_count, 1, MAX_PORT)
    high_risk = check_ports("high_risk_ports", s.high_risk_ports)
    management = check_ports("management_ports", s.management_ports)
    if problems:
        raise RuleError(tuple(dict.fromkeys(problems)))
    return BreadthRules(
        wide_ipv4_prefix_length=s.wide_ipv4_prefix_length,
        wide_ipv6_prefix_length=s.wide_ipv6_prefix_length,
        wide_port_count=s.wide_port_count,
        high_risk_ports=high_risk,
        management_ports=management,
    )


def assess_breadth(rule: Rule, rules: BreadthRules) -> Breadth:
    """What ``rule`` matches, by ``rules``. Reads nothing but its arguments."""
    reasons: list[str] = []
    wide_sources = _wide_side("source", rule.sources, rules, reasons)
    wide_destinations = _wide_side("destination", rule.destinations, rules, reasons)
    services = rule.services
    unbounded = not services.bounded
    if services.matches_any:
        reasons.append("the service is any")
    elif services.unresolved:
        reasons.append(
            "the services include names that could not be resolved: "
            + ", ".join(services.unresolved)
        )
    wide_ports = services.matches_any or _wide_ports(services, rules, reasons)
    return Breadth(
        wide_sources=wide_sources,
        wide_destinations=wide_destinations,
        unbounded_services=unbounded,
        wide_ports=wide_ports,
        high_risk_ports=_reached(services, rules.high_risk_ports),
        management_ports=_reached(services, rules.management_ports),
        reasons=tuple(reasons),
    )


def _wide_side(role: str, side: AddressSet, rules: BreadthRules, reasons: list[str]) -> bool:
    if side.matches_any:
        reasons.append(f"the {role} is any")
        return True
    wide = False
    if side.negated:
        reasons.append(f"the {role} is everything except {side.members()}")
        wide = True
    if side.unresolved:
        reasons.append(
            f"the {role} includes names that could not be resolved: " + ", ".join(side.unresolved)
        )
        wide = True
    if side.negated:
        return True  # the listed networks are what is left out, so their length says nothing
    for network in side.networks:
        limit = (
            rules.wide_ipv4_prefix_length if network.version == 4 else rules.wide_ipv6_prefix_length
        )
        if network.prefixlen < limit:
            reasons.append(f"the {role} {network} is wider than /{limit}")
            wide = True
    return wide


def _wide_ports(services: ServiceSet, rules: BreadthRules, reasons: list[str]) -> bool:
    wide = False
    for service in services.services:
        if service.port_count > rules.wide_port_count:
            reasons.append(
                f"{service.describe()} covers {service.port_count} ports; the most before it is "
                f"wide is {rules.wide_port_count}"
            )
            wide = True
    return wide


def _reached(services: ServiceSet, listed: tuple[int, ...]) -> tuple[int, ...]:
    """The listed ports that some TCP or UDP service of the set includes."""
    if services.matches_any:
        return listed
    found: set[int] = set()
    for service in services.services:
        if service.protocol not in (RuleProtocol.TCP, RuleProtocol.UDP):
            continue
        for port in listed:
            if service.all_ports or any(port in r for r in service.ports):
                found.add(port)
    return tuple(sorted(found))


__all__ = ["Breadth", "BreadthRules", "assess_breadth", "load_breadth_rules"]
