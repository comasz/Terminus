# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import random
from ipaddress import ip_network
from typing import Any

import pytest

from terminus.analysis.rules import (
    MAX_NAME_LENGTH,
    MAX_SET_SIZE,
    Action,
    AddressSet,
    Rule,
    RuleError,
    RuleKey,
    RuleProtocol,
    RuleService,
    RuleSet,
    ServiceSet,
    ZoneSet,
)
from terminus.register import PortRange, Protocol, Service

BAD_NAMES: list[Any] = [
    "",
    " lead",
    "trail ",
    "two\nlines",
    "tab\there",
    "nul\x00byte",
    "esc\x1b[31m",
    "x" * (MAX_NAME_LENGTH + 1),
    None,
    5,
    b"bytes",
]


def tcp(*ranges: tuple[int, int]) -> RuleService:
    return RuleService(RuleProtocol.TCP, tuple(PortRange(a, b) for a, b in ranges))


def udp(*ranges: tuple[int, int]) -> RuleService:
    return RuleService(RuleProtocol.UDP, tuple(PortRange(a, b) for a, b in ranges))


def services(*items: RuleService, unresolved: tuple[str, ...] = ()) -> ServiceSet:
    return ServiceSet(tuple(items), unresolved=unresolved)


def make_rule(**changes: Any) -> Rule:
    fields: dict[str, Any] = {
        "device": "fw1.example.com",
        "policy": "trust-to-untrust",
        "name": "allow-web",
        "position": 1,
        "action": Action.PERMIT,
        "sources": AddressSet.of("192.0.2.0/24"),
        "destinations": AddressSet.of("198.51.100.10"),
        "services": services(tcp((443, 443))),
    }
    fields.update(changes)
    return Rule(**fields)


class TestAddressSet:
    def test_hosts_and_networks(self) -> None:
        s = AddressSet.of("192.0.2.10", "198.51.100.0/24", "2001:db8::1")
        assert s.networks == (
            ip_network("192.0.2.10/32"),
            ip_network("198.51.100.0/24"),
            ip_network("2001:db8::1/128"),
        )
        assert s.bounded

    def test_order_and_nesting_do_not_matter(self) -> None:
        a = AddressSet.of("192.0.2.0/25", "192.0.2.128/25", "198.51.100.5", "198.51.100.0/24")
        b = AddressSet.of("198.51.100.0/24", "192.0.2.0/24")
        assert a == b
        assert a.networks == (ip_network("192.0.2.0/24"), ip_network("198.51.100.0/24"))
        assert hash(a) == hash(b)

    def test_ipv4_comes_before_ipv6(self) -> None:
        s = AddressSet.of("2001:db8::/32", "192.0.2.0/24")
        assert [n.version for n in s.networks] == [4, 6]

    def test_ipv4_mapped_is_read_as_ipv4(self) -> None:
        assert AddressSet.of("::ffff:192.0.2.0/120") == AddressSet.of("192.0.2.0/24")

    def test_whole_mapped_block_is_ipv4_everything_not_any(self) -> None:
        s = AddressSet.of("::ffff:0:0/96")
        assert s.networks == (ip_network("0.0.0.0/0"),)
        assert not s.matches_any  # a /0 of one family is still not "any"

    def test_any(self) -> None:
        s = AddressSet.any()
        assert s.matches_any
        assert not s.bounded
        assert s.networks == ()
        assert s.describe() == "any"

    def test_nothing_cannot_be_built(self) -> None:
        with pytest.raises(RuleError, match="matches nothing"):
            AddressSet()
        with pytest.raises(RuleError, match="matches nothing"):
            AddressSet(negated=True)

    @pytest.mark.parametrize(
        "extra",
        [
            {"networks": (ip_network("192.0.2.0/24"),)},
            {"unresolved": ("web-servers",)},
            {"negated": True},
        ],
    )
    def test_any_has_nothing_else(self, extra: dict[str, Any]) -> None:
        with pytest.raises(RuleError, match="matches any"):
            AddressSet(matches_any=True, **extra)

    @pytest.mark.parametrize(
        "text", ["", "not-an-address", "192.0.2.5/24", "192.0.2.0/33", "2001:db8::1/32", "1.2.3"]
    )
    def test_bad_text_is_refused(self, text: str) -> None:
        with pytest.raises(RuleError):
            AddressSet.of(text)

    def test_refusal_names_the_text_but_bounds_it(self) -> None:
        with pytest.raises(RuleError) as caught:
            AddressSet.of("x" * 500)
        assert len(str(caught.value)) < 200

    @pytest.mark.parametrize("item", ["192.0.2.0/24", 3, None, ("192.0.2.0", 24)])
    def test_only_network_objects_are_accepted(self, item: Any) -> None:
        with pytest.raises(RuleError, match="is not a network"):
            AddressSet((item,))

    def test_a_bare_string_is_not_a_list_of_networks(self) -> None:
        with pytest.raises(RuleError, match="list of networks"):
            AddressSet("192.0.2.0/24")  # type: ignore[arg-type]

    def test_unresolved_names_make_it_unbounded(self) -> None:
        s = AddressSet.of("192.0.2.0/24", unresolved=["partners.example.com"])
        assert not s.bounded
        assert s.unresolved == ("partners.example.com",)

    def test_only_unresolved_is_allowed(self) -> None:
        s = AddressSet(unresolved=("web-servers",))
        assert s.networks == ()
        assert not s.bounded

    def test_unresolved_names_are_sorted_and_deduplicated(self) -> None:
        s = AddressSet(unresolved=("b", "a", "b"))
        assert s.unresolved == ("a", "b")

    @pytest.mark.parametrize("bad", BAD_NAMES)
    def test_bad_unresolved_names_are_refused(self, bad: Any) -> None:
        with pytest.raises(RuleError):
            AddressSet(unresolved=(bad,))

    def test_negated_is_never_bounded(self) -> None:
        s = AddressSet.of("192.0.2.0/24", negated=True)
        assert not s.bounded
        assert s.describe() == "anything except 192.0.2.0/24"
        assert s != AddressSet.of("192.0.2.0/24")

    def test_too_many_networks_are_refused(self) -> None:
        nets = tuple(ip_network((i * 256, 32)) for i in range(MAX_SET_SIZE + 1))
        with pytest.raises(RuleError, match="more than"):
            AddressSet(nets)

    def test_describe_lists_everything(self) -> None:
        s = AddressSet.of("192.0.2.0/24", unresolved=["dyn-list"])
        assert s.describe() == "192.0.2.0/24, dyn-list (not resolved)"

    def test_seeded_merge_matches_an_address_by_address_reading(self) -> None:
        rng = random.Random(7)
        for _ in range(200):
            hosts = {rng.randrange(0, 64) for _ in range(rng.randrange(1, 20))}
            s = AddressSet(tuple(ip_network((0xC0000200 + h, 32)) for h in hosts))
            covered = {int(a) - 0xC0000200 for n in s.networks for a in n}
            assert covered == hosts
            assert len(s.networks) <= len(hosts)


class TestZoneSet:
    def test_names_and_membership_ignore_case(self) -> None:
        z = ZoneSet.of("Trust", "DMZ")
        assert "trust" in z
        assert "TRUST" in z
        assert "dMz" in z
        assert "dmz" in z
        assert "untrust" not in z
        assert not z.matches_any

    def test_first_spelling_is_kept_deterministically(self) -> None:
        a = ZoneSet.of("TRUST", "trust")
        b = ZoneSet.of("trust", "TRUST")
        assert a == b
        assert len(a.names) == 1

    def test_any_contains_every_zone(self) -> None:
        assert "whatever" in ZoneSet.any()
        assert 5 not in ZoneSet.any()

    def test_empty_is_not_any(self) -> None:
        with pytest.raises(RuleError, match="matches nothing"):
            ZoneSet()

    def test_any_has_nothing_else(self) -> None:
        with pytest.raises(RuleError, match="matches any"):
            ZoneSet(("trust",), matches_any=True)

    @pytest.mark.parametrize("bad", BAD_NAMES)
    def test_bad_names_are_refused(self, bad: Any) -> None:
        with pytest.raises(RuleError):
            ZoneSet((bad,))

    def test_a_bare_string_is_not_a_list(self) -> None:
        with pytest.raises(RuleError, match="list of names"):
            ZoneSet("trust")  # type: ignore[arg-type]

    def test_non_text_is_never_a_member(self) -> None:
        assert None not in ZoneSet.of("trust")

    def test_describe(self) -> None:
        assert ZoneSet.any().describe() == "any"
        assert ZoneSet.of("b", "a").describe() == "a, b"


class TestRuleService:
    def test_empty_tcp_ports_mean_every_port(self) -> None:
        s = RuleService(RuleProtocol.TCP)
        assert s.all_ports
        assert s.port_count == 65535
        assert s.describe() == "tcp/all ports"

    def test_full_range_is_written_as_every_port(self) -> None:
        assert tcp((1, 65535)) == RuleService(RuleProtocol.TCP)
        assert tcp((1, 100), (101, 65535)) == RuleService(RuleProtocol.TCP)

    def test_ranges_are_sorted_and_merged(self) -> None:
        s = tcp((443, 443), (80, 80), (81, 90), (85, 100), (200, 200))
        assert s.ports == (PortRange(80, 100), PortRange(200, 200), PortRange(443, 443))
        assert s.port_count == 21 + 1 + 1
        assert s.describe() == "tcp/80-100,200,443"

    @pytest.mark.parametrize("first,last", [(0, 10), (10, 5), (1, 65536), (-1, 5), (70000, 70001)])
    def test_bad_ports_are_refused(self, first: int, last: int) -> None:
        with pytest.raises(RuleError, match="not within"):
            tcp((first, last))

    def test_non_integer_ports_are_refused(self) -> None:
        with pytest.raises(RuleError, match="not within"):
            RuleService(RuleProtocol.UDP, (PortRange("80", 90),))  # type: ignore[arg-type]
        with pytest.raises(RuleError, match="not within"):
            RuleService(RuleProtocol.UDP, (PortRange(True, 90),))

    def test_ports_must_be_port_ranges(self) -> None:
        with pytest.raises(RuleError, match="not a port range"):
            RuleService(RuleProtocol.TCP, ((80, 90),))  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "protocol", [RuleProtocol.ICMP, RuleProtocol.ICMPV6, RuleProtocol.OTHER]
    )
    def test_portless_protocols_take_no_ports(self, protocol: RuleProtocol) -> None:
        number = 50 if protocol is RuleProtocol.OTHER else None
        with pytest.raises(RuleError, match="no ports"):
            RuleService(protocol, (PortRange(1, 2),), number)

    def test_other_needs_a_number(self) -> None:
        for number in (None, -1, 256, True, "50"):
            with pytest.raises(RuleError, match="protocol number"):
                RuleService(RuleProtocol.OTHER, number=number)  # type: ignore[arg-type]

    @pytest.mark.parametrize("number", [1, 6, 17, 58])
    def test_named_numbers_cannot_hide_in_other(self, number: int) -> None:
        with pytest.raises(RuleError, match="written as"):
            RuleService(RuleProtocol.OTHER, number=number)

    def test_zero_is_a_valid_protocol_number(self) -> None:
        assert RuleService(RuleProtocol.OTHER, number=0).describe() == "ip-protocol 0"

    def test_only_other_has_a_number(self) -> None:
        with pytest.raises(RuleError, match="no protocol number"):
            RuleService(RuleProtocol.TCP, number=6)

    def test_protocol_must_be_a_protocol(self) -> None:
        with pytest.raises(RuleError, match="not a protocol"):
            RuleService("tcp")  # type: ignore[arg-type]

    def test_port_count_is_zero_without_ports(self) -> None:
        assert RuleService(RuleProtocol.ICMP).port_count == 0
        assert not RuleService(RuleProtocol.ICMP).all_ports


class TestServiceSet:
    def test_services_of_one_protocol_are_merged(self) -> None:
        s = services(tcp((80, 80)), tcp((443, 443)), udp((53, 53)), tcp((81, 81)))
        assert s.services == (tcp((80, 81), (443, 443)), udp((53, 53)))

    def test_all_ports_absorbs_the_rest(self) -> None:
        s = services(tcp((80, 80)), RuleService(RuleProtocol.TCP))
        assert s.services == (RuleService(RuleProtocol.TCP),)

    def test_order_does_not_matter(self) -> None:
        a = services(udp((53, 53)), RuleService(RuleProtocol.ICMP), tcp((80, 80)))
        b = services(tcp((80, 80)), RuleService(RuleProtocol.ICMP), udp((53, 53)))
        assert a == b
        assert hash(a) == hash(b)

    def test_other_protocols_are_kept_apart_by_number(self) -> None:
        a = RuleService(RuleProtocol.OTHER, number=50)
        b = RuleService(RuleProtocol.OTHER, number=51)
        assert services(a, b, a).services == (a, b)

    def test_any(self) -> None:
        s = ServiceSet.any()
        assert s.matches_any
        assert not s.bounded
        assert s.other_protocols

    def test_bounded_and_unresolved(self) -> None:
        assert services(tcp((80, 80))).bounded
        s = services(tcp((80, 80)), unresolved=("app:web-browsing",))
        assert not s.bounded
        assert s.describe() == "tcp/80, app:web-browsing (not resolved)"

    def test_only_unresolved_is_allowed(self) -> None:
        assert not ServiceSet(unresolved=("app:ssl",)).bounded

    def test_nothing_cannot_be_built(self) -> None:
        with pytest.raises(RuleError, match="matches nothing"):
            ServiceSet()

    def test_any_has_nothing_else(self) -> None:
        with pytest.raises(RuleError, match="matches any"):
            ServiceSet((tcp((80, 80)),), matches_any=True)
        with pytest.raises(RuleError, match="matches any"):
            ServiceSet(matches_any=True, unresolved=("x",))

    def test_items_must_be_services(self) -> None:
        with pytest.raises(RuleError, match="not a service"):
            ServiceSet(("tcp/80",))  # type: ignore[arg-type]
        with pytest.raises(RuleError, match="list of services"):
            ServiceSet(tcp((80, 80)))  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad", BAD_NAMES)
    def test_bad_unresolved_names_are_refused(self, bad: Any) -> None:
        with pytest.raises(RuleError):
            ServiceSet(unresolved=(bad,))

    def test_other_protocols_flag(self) -> None:
        assert services(RuleService(RuleProtocol.OTHER, number=50)).other_protocols
        assert not services(tcp((80, 80))).other_protocols

    def test_register_services_for_listed_services(self) -> None:
        s = services(
            tcp((443, 443), (80, 80)),
            RuleService(RuleProtocol.UDP),
            RuleService(RuleProtocol.ICMP),
            RuleService(RuleProtocol.ICMPV6),
            RuleService(RuleProtocol.OTHER, number=50),
        )
        assert s.register_services() == (
            Service(Protocol.TCP, (PortRange(80, 80), PortRange(443, 443))),
            Service(Protocol.UDP, (PortRange(1, 65535),)),
            Service(Protocol.ICMP),
            Service(Protocol.ICMPV6),
        )

    def test_register_services_for_any(self) -> None:
        found = ServiceSet.any().register_services()
        assert [s.protocol for s in found] == [
            Protocol.TCP,
            Protocol.UDP,
            Protocol.ICMP,
            Protocol.ICMPV6,
        ]
        assert found[0].ports == (PortRange(1, 65535),)

    def test_register_services_leave_out_what_is_unresolved(self) -> None:
        s = services(tcp((80, 80)), unresolved=("app:web",))
        assert s.register_services() == (Service(Protocol.TCP, (PortRange(80, 80),)),)
        assert not s.bounded

    def test_seeded_merge_matches_a_port_by_port_reading(self) -> None:
        rng = random.Random(11)
        for _ in range(200):
            picked: set[int] = set()
            items: list[RuleService] = []
            for _ in range(rng.randrange(1, 6)):
                first = rng.randrange(1, 60)
                last = min(60, first + rng.randrange(0, 8))
                picked.update(range(first, last + 1))
                items.append(tcp((first, last)))
            merged = ServiceSet(tuple(items)).services[0]
            covered = {p for r in merged.ports for p in range(r.first, r.last + 1)}
            assert covered == picked
            assert merged.port_count == len(picked)
            for left, right in zip(merged.ports, merged.ports[1:], strict=False):
                assert left.last + 1 < right.first  # none touch


class TestRule:
    def test_defaults_are_any_zone_and_on(self) -> None:
        r = make_rule()
        assert r.source_zones.matches_any
        assert r.destination_zones.matches_any
        assert r.enabled
        assert r.unmodelled == ()
        assert r.key == RuleKey("fw1.example.com", "trust-to-untrust", "allow-web")

    def test_an_enabled_permit_permits(self) -> None:
        assert make_rule().permits

    def test_a_disabled_permit_permits_nothing(self) -> None:
        assert not make_rule(enabled=False).permits

    def test_a_deny_permits_nothing(self) -> None:
        assert not make_rule(action=Action.DENY).permits

    def test_unmodelled_conditions_are_kept_sorted(self) -> None:
        r = make_rule(unmodelled=("schedule", "source-port", "schedule"))
        assert r.unmodelled == ("schedule", "source-port")

    @pytest.mark.parametrize("field", ["device", "policy", "name"])
    @pytest.mark.parametrize("bad", BAD_NAMES)
    def test_bad_names_are_refused(self, field: str, bad: Any) -> None:
        with pytest.raises(RuleError):
            make_rule(**{field: bad})

    @pytest.mark.parametrize("bad", [0, -1, 1_000_001, True, 1.0, "1", None])
    def test_bad_positions_are_refused(self, bad: Any) -> None:
        with pytest.raises(RuleError, match="position"):
            make_rule(position=bad)

    @pytest.mark.parametrize("bad", ["permit", "allow", None, True])
    def test_action_must_be_an_action(self, bad: Any) -> None:
        with pytest.raises(RuleError, match="not an action"):
            make_rule(action=bad)

    @pytest.mark.parametrize("bad", [1, "yes", None])
    def test_enabled_must_be_a_bool(self, bad: Any) -> None:
        with pytest.raises(RuleError, match="enabled"):
            make_rule(enabled=bad)

    @pytest.mark.parametrize(
        "field,bad",
        [
            ("sources", "192.0.2.0/24"),
            ("destinations", ZoneSet.any()),
            ("services", AddressSet.any()),
            ("source_zones", ["trust"]),
            ("destination_zones", None),
        ],
    )
    def test_each_dimension_has_its_own_type(self, field: str, bad: Any) -> None:
        with pytest.raises(RuleError, match="must be a"):
            make_rule(**{field: bad})

    def test_rules_are_immutable(self) -> None:
        r = make_rule()
        with pytest.raises(AttributeError):
            r.enabled = False  # type: ignore[misc]
        with pytest.raises(AttributeError):
            r.sources.matches_any = True  # type: ignore[misc]


class TestRuleSet:
    def rules(self) -> RuleSet:
        return RuleSet(
            (
                make_rule(device="fw2.example.com", name="b", position=2),
                make_rule(
                    device="fw1.example.com", name="deny-rest", position=2, action=Action.DENY
                ),
                make_rule(device="fw1.example.com", name="allow-web", position=1),
                make_rule(
                    device="FW2.example.com", name="a", position=1, policy="other", enabled=False
                ),
            )
        )

    def test_rules_come_in_device_policy_position_order(self) -> None:
        assert [(r.device, r.policy, r.position) for r in self.rules()] == [
            ("fw1.example.com", "trust-to-untrust", 1),
            ("fw1.example.com", "trust-to-untrust", 2),
            ("FW2.example.com", "other", 1),
            ("fw2.example.com", "trust-to-untrust", 2),
        ]
        assert len(self.rules()) == 4

    def test_input_order_does_not_matter(self) -> None:
        items = list(self.rules())
        rng = random.Random(3)
        for _ in range(20):
            rng.shuffle(items)
            assert RuleSet(tuple(items)) == self.rules()

    def test_devices_ignore_case(self) -> None:
        assert self.rules().devices == ("fw1.example.com", "FW2.example.com")

    def test_for_device_ignores_case(self) -> None:
        assert [r.name for r in self.rules().for_device("fw2.EXAMPLE.com")] == ["a", "b"]
        assert self.rules().for_device("fw9.example.com") == ()

    def test_get(self) -> None:
        rs = self.rules()
        found = rs.get("FW1.example.com", "trust-to-untrust", "deny-rest")
        assert found is not None
        assert found.action is Action.DENY
        assert rs.get("fw1.example.com", "trust-to-untrust", "missing") is None
        assert (
            rs.get("fw1.example.com", "TRUST-TO-UNTRUST", "deny-rest") is None
        )  # policies are exact

    def test_permitting_leaves_out_denies_and_disabled_rules(self) -> None:
        assert [(r.device, r.name) for r in self.rules().permitting] == [
            ("fw1.example.com", "allow-web"),
            ("fw2.example.com", "b"),
        ]

    def test_empty_set(self) -> None:
        rs = RuleSet()
        assert len(rs) == 0
        assert rs.devices == ()
        assert rs.permitting == ()

    def test_every_duplicate_is_reported_together(self) -> None:
        with pytest.raises(RuleError) as caught:
            RuleSet(
                (
                    make_rule(),
                    make_rule(device="FW1.example.com", position=2),  # same key, other position
                    make_rule(name="other", position=1),  # same position, other name
                )
            )
        assert len(caught.value.problems) == 2
        assert any("appears twice" in p for p in caught.value.problems)
        assert any("position 1" in p and "used twice" in p for p in caught.value.problems)

    def test_the_same_position_in_another_policy_is_fine(self) -> None:
        RuleSet((make_rule(), make_rule(policy="other")))

    def test_items_must_be_rules(self) -> None:
        with pytest.raises(RuleError, match="not a rule"):
            RuleSet(("rule",))  # type: ignore[arg-type]
        with pytest.raises(RuleError, match="list of rules"):
            RuleSet(make_rule())  # type: ignore[arg-type]


def test_rule_error_is_a_value_error_with_its_problems() -> None:
    err = RuleError(("a", "b"))
    assert isinstance(err, ValueError)
    assert err.problems == ("a", "b")
    assert str(err) == "invalid rule: a; b"
    assert RuleError("one").problems == ("one",)
