# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import random
from dataclasses import replace
from typing import Any

import pytest

from terminus.analysis import (
    Action,
    AddressSet,
    Rule,
    RuleError,
    RuleProtocol,
    RuleService,
    ServiceSet,
)
from terminus.analysis.breadth import Breadth, BreadthRules, assess_breadth, load_breadth_rules
from terminus.register import PortRange
from terminus.settings import AnalysisSettings, Settings

RULES = BreadthRules(
    wide_ipv4_prefix_length=16,
    wide_ipv6_prefix_length=48,
    wide_port_count=1000,
    high_risk_ports=(23, 445, 3389),
    management_ports=(22, 443),
)


def tcp(*ranges: tuple[int, int]) -> RuleService:
    return RuleService(RuleProtocol.TCP, tuple(PortRange(a, b) for a, b in ranges))


def sset(*items: RuleService) -> ServiceSet:
    return ServiceSet(tuple(items))


def rule(**changes: Any) -> Rule:
    fields: dict[str, Any] = {
        "device": "fw1.example.com",
        "policy": "trust-to-untrust",
        "name": "r1",
        "position": 1,
        "action": Action.PERMIT,
        "sources": AddressSet.of("192.0.2.0/24"),
        "destinations": AddressSet.of("198.51.100.10"),
        "services": ServiceSet((tcp((8080, 8080)),)),
    }
    fields.update(changes)
    return Rule(**fields)


def assess(**changes: Any) -> Breadth:
    return assess_breadth(rule(**changes), RULES)


class TestNarrowRule:
    def test_nothing_is_wide(self) -> None:
        b = assess()
        assert not b.wide
        assert (b.wide_sources, b.wide_destinations) == (False, False)
        assert (b.unbounded_services, b.wide_ports) == (False, False)
        assert b.high_risk_ports == ()
        assert b.management_ports == ()
        assert b.reasons == ()


class TestSides:
    @pytest.mark.parametrize("side", ["sources", "destinations"])
    def test_any_is_wide(self, side: str) -> None:
        b = assess(**{side: AddressSet.any()})
        assert getattr(b, f"wide_{side}")
        assert b.wide
        assert b.reasons == (f"the {side[:-1]} is any",)

    @pytest.mark.parametrize(
        "network,wide",
        [
            ("10.0.0.0/16", False),  # exactly the limit is not wider
            ("10.0.0.0/15", True),
            ("10.0.0.0/8", True),
            ("0.0.0.0/0", True),
            ("10.0.0.5/32", False),
            ("2001:db8::/48", False),
            ("2001:db8::/47", True),
            ("2001:db8::/32", True),
            ("::/0", True),
            ("2001:db8::1/128", False),
        ],
    )
    def test_prefix_limit_by_family(self, network: str, wide: bool) -> None:
        b = assess(sources=AddressSet.of(network))
        assert b.wide_sources is wide
        assert b.wide_destinations is False

    def test_one_wide_network_among_narrow_ones_is_enough(self) -> None:
        b = assess(destinations=AddressSet.of("192.0.2.5", "10.0.0.0/8", "2001:db8::1"))
        assert b.wide_destinations
        assert b.reasons == ("the destination 10.0.0.0/8 is wider than /16",)

    def test_a_pair_of_halves_is_judged_as_the_merged_network(self) -> None:
        # two /16 halves of a /15 are one /15
        b = assess(sources=AddressSet.of("10.0.0.0/16", "10.1.0.0/16"))
        assert b.wide_sources

    def test_a_negated_set_is_wide_however_small_the_listed_network(self) -> None:
        b = assess(sources=AddressSet.of("192.0.2.5", negated=True))
        assert b.wide_sources
        assert b.reasons == ("the source is everything except 192.0.2.5/32",)

    def test_a_negated_wide_network_gets_one_reason_not_two(self) -> None:
        b = assess(sources=AddressSet.of("10.0.0.0/8", negated=True))
        assert b.reasons == ("the source is everything except 10.0.0.0/8",)

    def test_unresolved_names_make_a_side_wide(self) -> None:
        b = assess(destinations=AddressSet.of("198.51.100.10", unresolved=["partners-fqdn"]))
        assert b.wide_destinations
        assert b.reasons == (
            "the destination includes names that could not be resolved: partners-fqdn",
        )

    def test_only_unresolved_names_make_a_side_wide(self) -> None:
        assert assess(sources=AddressSet(unresolved=("x",))).wide_sources

    def test_limits_come_from_the_rules(self) -> None:
        strict = replace(RULES, wide_ipv4_prefix_length=25)
        assert assess_breadth(rule(sources=AddressSet.of("192.0.2.0/24")), strict).wide_sources
        loose = replace(RULES, wide_ipv4_prefix_length=8)
        assert not assess_breadth(rule(sources=AddressSet.of("10.0.0.0/8")), loose).wide_sources
        v6 = replace(RULES, wide_ipv6_prefix_length=64)
        assert assess_breadth(rule(sources=AddressSet.of("2001:db8::/48")), v6).wide_sources


class TestServices:
    def test_any_is_unbounded_and_wide_and_reaches_every_listed_port(self) -> None:
        b = assess(services=ServiceSet.any())
        assert b.unbounded_services
        assert b.wide_ports
        assert b.high_risk_ports == (23, 445, 3389)
        assert b.management_ports == (22, 443)
        assert b.reasons == ("the service is any",)

    def test_unresolved_services_are_unbounded_but_not_a_wide_range(self) -> None:
        b = assess(services=ServiceSet((tcp((8080, 8080)),), unresolved=("app:ssl",)))
        assert b.unbounded_services
        assert not b.wide_ports
        assert b.wide
        assert b.reasons == ("the services include names that could not be resolved: app:ssl",)

    def test_only_unresolved_services_reach_no_listed_port_but_are_unbounded(self) -> None:
        b = assess(services=ServiceSet(unresolved=("app:ssl",)))
        assert b.unbounded_services
        assert b.high_risk_ports == ()

    @pytest.mark.parametrize(
        "ranges,wide",
        [
            (((1, 1000),), False),  # exactly the limit is not wider
            (((1, 1001),), True),
            (((1024, 65535),), True),
            (((1, 500), (600, 1099)), False),  # 500 + 500 ports
            (((1, 500), (600, 1100)), True),  # 500 + 501 ports
        ],
    )
    def test_port_count(self, ranges: tuple[tuple[int, int], ...], wide: bool) -> None:
        assert assess(services=ServiceSet((tcp(*ranges),))).wide_ports is wide

    def test_ports_of_one_protocol_add_up_across_listed_services(self) -> None:
        s = ServiceSet((tcp((1, 600)), tcp((2000, 2600))))  # 1201 ports of tcp in all
        assert assess(services=s).wide_ports

    def test_each_protocol_is_counted_apart(self) -> None:
        udp = RuleService(RuleProtocol.UDP, (PortRange(1, 600),))
        s = ServiceSet((tcp((1, 600)), udp))
        assert not assess(services=s).wide_ports

    def test_all_ports_is_wide(self) -> None:
        b = assess(services=ServiceSet((RuleService(RuleProtocol.UDP),)))
        assert b.wide_ports
        assert not b.unbounded_services
        assert b.reasons == (
            "udp/all ports covers 65535 ports; the most before it is wide is 1000",
        )

    def test_icmp_and_other_protocols_are_never_a_wide_range(self) -> None:
        s = ServiceSet((RuleService(RuleProtocol.ICMP), RuleService(RuleProtocol.OTHER, number=50)))
        b = assess(services=s)
        assert not b.wide

    def test_the_limit_comes_from_the_rules(self) -> None:
        tight = replace(RULES, wide_port_count=10)
        assert assess_breadth(rule(services=ServiceSet((tcp((1, 11)),))), tight).wide_ports


class TestReachedPorts:
    def test_listed_ports_inside_ranges_are_found(self) -> None:
        b = assess(services=ServiceSet((tcp((20, 25), (3389, 3389)),)))
        assert b.high_risk_ports == (23, 3389)
        assert b.management_ports == (22,)

    def test_range_edges_are_included(self) -> None:
        assert assess(services=sset(tcp((22, 22)))).management_ports == (22,)
        assert assess(services=sset(tcp((442, 443)))).management_ports == (443,)
        assert assess(services=sset(tcp((444, 500)))).management_ports == ()
        assert assess(services=sset(tcp((20, 21)))).management_ports == ()

    def test_all_ports_reach_every_listed_port(self) -> None:
        b = assess(services=ServiceSet((RuleService(RuleProtocol.TCP),)))
        assert b.high_risk_ports == (23, 445, 3389)

    def test_icmp_reaches_no_port(self) -> None:
        b = assess(services=ServiceSet((RuleService(RuleProtocol.ICMP),)))
        assert b.high_risk_ports == ()

    def test_udp_counts_too(self) -> None:
        b = assess(services=ServiceSet((RuleService(RuleProtocol.UDP, (PortRange(22, 22),)),)))
        assert b.management_ports == (22,)

    def test_a_port_is_listed_once_when_tcp_and_udp_both_reach_it(self) -> None:
        two = ServiceSet((tcp((22, 22)), RuleService(RuleProtocol.UDP, (PortRange(22, 22),))))
        assert assess(services=two).management_ports == (22,)

    def test_a_deny_or_disabled_rule_is_assessed_like_any_other(self) -> None:
        assert assess(action=Action.DENY, sources=AddressSet.any()).wide_sources
        assert assess(enabled=False, sources=AddressSet.any()).wide_sources

    def test_seeded_comparison_with_a_port_by_port_reading(self) -> None:
        rng = random.Random(5)
        for _ in range(300):
            ranges = []
            for _ in range(rng.randrange(1, 5)):
                first = rng.randrange(1, 3500)
                ranges.append((first, min(65535, first + rng.randrange(0, 900))))
            picked = {p for a, b in ranges for p in range(a, b + 1)}
            got = assess(services=ServiceSet((tcp(*ranges),)))
            assert got.high_risk_ports == tuple(p for p in RULES.high_risk_ports if p in picked)
            assert got.management_ports == tuple(p for p in RULES.management_ports if p in picked)
            assert got.wide_ports is (len(picked) > RULES.wide_port_count)


class TestReasons:
    def test_every_wide_part_gets_a_reason_in_a_fixed_order(self) -> None:
        b = assess(
            sources=AddressSet.of("10.0.0.0/8"),
            destinations=AddressSet.any(),
            services=ServiceSet((tcp((1, 2000)),)),
        )
        assert b.reasons == (
            "the source 10.0.0.0/8 is wider than /16",
            "the destination is any",
            "tcp/1-2000 covers 2000 ports; the most before it is wide is 1000",
        )

    def test_assessing_twice_gives_the_same_answer(self) -> None:
        r = rule(sources=AddressSet.of("10.0.0.0/8", negated=True), services=ServiceSet.any())
        assert assess_breadth(r, RULES) == assess_breadth(r, RULES)


class TestLoadBreadthRules:
    def test_defaults_are_valid_and_carry_over(self) -> None:
        r = load_breadth_rules(Settings())
        assert (r.wide_ipv4_prefix_length, r.wide_ipv6_prefix_length) == (16, 48)
        assert r.wide_port_count == 1000
        assert r.high_risk_ports == (21, 23, 69, 135, 139, 445, 3389)
        assert r.management_ports == (22, 23, 161, 443, 8443)

    def test_ports_are_sorted_and_deduplicated(self) -> None:
        s = Settings(analysis=AnalysisSettings(high_risk_ports=(445, 23, 445), management_ports=()))
        r = load_breadth_rules(s)
        assert r.high_risk_ports == (23, 445)
        assert r.management_ports == ()

    @pytest.mark.parametrize(
        "field,value",
        [
            ("wide_ipv4_prefix_length", 0),
            ("wide_ipv4_prefix_length", 33),
            ("wide_ipv6_prefix_length", 0),
            ("wide_ipv6_prefix_length", 129),
            ("wide_port_count", 0),
            ("wide_port_count", 65536),
            ("high_risk_ports", (0,)),
            ("high_risk_ports", (65536,)),
            ("high_risk_ports", (-1, 23)),
            ("management_ports", (70000,)),
        ],
    )
    def test_a_bad_value_is_refused_and_named(self, field: str, value: Any) -> None:
        s = Settings(analysis=replace(AnalysisSettings(), **{field: value}))
        with pytest.raises(RuleError) as caught:
            load_breadth_rules(s)
        assert any(f"[analysis] {field}" in p for p in caught.value.problems)

    @pytest.mark.parametrize("value", [True, "16", 16.0])
    def test_values_of_the_wrong_type_are_refused(self, value: Any) -> None:
        s = Settings(analysis=replace(AnalysisSettings(), wide_ipv4_prefix_length=value))
        with pytest.raises(RuleError, match="wide_ipv4_prefix_length"):
            load_breadth_rules(s)

    def test_every_problem_is_reported_once(self) -> None:
        s = Settings(
            analysis=replace(
                AnalysisSettings(),
                wide_ipv4_prefix_length=0,
                wide_port_count=0,
                high_risk_ports=(0, 70000),
            )
        )
        with pytest.raises(RuleError) as caught:
            load_breadth_rules(s)
        assert len(caught.value.problems) == 3
