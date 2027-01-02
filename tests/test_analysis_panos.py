"""Rules read from PAN-OS XML, with small hand-written synthetic configurations.

Addresses are reserved example ones (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32) and private ranges. The element names follow the PAN-OS configuration schema.
"""

# ruff: noqa: E501  (XML documents are data and are not wrapped)
# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)

import ipaddress
import random
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path

import pytest

from terminus.analysis import panos_xml
from terminus.analysis.extract import Extraction, NoteKind
from terminus.analysis.panos import (
    MAX_EXPANSION,
    PREDEFINED_SERVICES,
    extract_panos,
    extract_panos_snapshot,
)
from terminus.analysis.rules import (
    Action,
    AddressSet,
    Rule,
    RuleProtocol,
    RuleService,
    ServiceSet,
    ZoneSet,
)
from terminus.collect.snapshot import SnapshotItem, SnapshotStore
from terminus.gateway.policy import Vendor
from terminus.redact import redact_config
from terminus.register.model import PortRange

T0 = datetime(2026, 12, 31, 2, 0, 0, tzinfo=UTC)


def members(*names: str) -> str:
    return "".join(f"<member>{n}</member>" for n in names)


def address(name: str, kind: str, value: str) -> str:
    return f'<entry name="{name}"><{kind}>{value}</{kind}></entry>'


def group(name: str, *names: str) -> str:
    return f'<entry name="{name}"><static>{members(*names)}</static></entry>'


def service(name: str, protocol: str, port: str, extra: str = "") -> str:
    return f'<entry name="{name}"><protocol><{protocol}><port>{port}</port>{extra}</{protocol}></protocol></entry>'


def rule(
    name: str = "r1",
    *,
    frm: Sequence[str] = ("any",),
    to: Sequence[str] = ("any",),
    source: Sequence[str] = ("any",),
    destination: Sequence[str] = ("any",),
    svc: Sequence[str] = ("any",),
    action: str = "allow",
    extra: str = "",
) -> str:
    return (
        f'<entry name="{name}">'
        f"<from>{members(*frm)}</from><to>{members(*to)}</to>"
        f"<source>{members(*source)}</source><destination>{members(*destination)}</destination>"
        f"<application>{members('any')}</application><service>{members(*svc)}</service>"
        f"<action>{action}</action>{extra}</entry>"
    )


def vsys(
    rules: str = "",
    objects: str = "",
    name: str = "vsys1",
) -> str:
    return f'<entry name="{name}">{objects}<rulebase><security><rules>{rules}</rules></security></rulebase></entry>'


def config(
    *systems: str, shared: str = "", unit_extra: str = "", wrap: bool = False, pre: str = ""
) -> str:
    body = (
        f'<config version="10.1.0">{pre}<devices><entry name="localhost.localdomain">'
        f"<vsys>{''.join(systems)}</vsys>{unit_extra}</entry></devices>"
        f"{f'<shared>{shared}</shared>' if shared else ''}</config>"
    )
    if wrap:
        return f'<response status="success"><result total-count="1" count="1">{body}</result></response>'
    return body


def one(text: str) -> Extraction:
    return extract_panos("fw1", text)


def only_rule(text: str) -> Rule:
    result = one(text)
    assert [n.text for n in result.notes] == []
    (found,) = result.rules
    return found


def book(addresses: Iterable[str] = (), groups: Iterable[str] = ()) -> str:
    """Address objects and address groups, each under its own container."""
    return objects_of(*addresses) + objects_of(*groups, kind="address-group")


def objects_of(*parts: str, kind: str = "address") -> str:
    return f"<{kind}>{''.join(parts)}</{kind}>"


def networks(rule_: Rule, side: str = "sources") -> list[str]:
    return [str(n) for n in getattr(rule_, side).networks]


# -- the basic shape ---------------------------------------------------------------------------


def test_one_rule_is_read_field_by_field() -> None:
    objects = book(
        [address("web", "ip-netmask", "192.0.2.10"), address("lan", "ip-netmask", "10.1.0.0/16")],
        [group("servers", "web")],
    ) + objects_of(service("svc-app", "tcp", "8080,9000-9002"), kind="service")
    text = config(
        vsys(
            rule(
                "allow-web",
                frm=("trust",),
                to=("dmz",),
                source=("lan",),
                destination=("servers",),
                svc=("svc-app",),
            ),
            objects,
        )
    )
    result = one(text)
    assert result.notes == ()
    assert result.filters == () and result.unbound == ()
    (found,) = result.rules
    assert found.device == "fw1"
    assert found.policy == "vsys1 security rules"
    assert found.name == "allow-web"
    assert found.position == 1
    assert found.action is Action.PERMIT
    assert found.enabled
    assert networks(found) == ["10.1.0.0/16"]
    assert networks(found, "destinations") == ["192.0.2.10/32"]
    assert found.services.services == (
        RuleService(RuleProtocol.TCP, (PortRange(8080, 8080), PortRange(9000, 9002))),
    )
    assert found.services.bounded
    assert found.source_zones == ZoneSet.of("trust")
    assert found.destination_zones == ZoneSet.of("dmz")
    assert found.unmodelled == ()


def test_the_api_answer_and_the_exported_file_give_the_same_rules() -> None:
    body = vsys(rule("a") + rule("b", action="deny"))
    assert one(config(body)).rules == one(config(body, wrap=True)).rules
    assert len(one(config(body)).rules) == 2


def test_rules_keep_their_order_and_positions() -> None:
    result = one(config(vsys(rule("first") + rule("second", action="drop") + rule("third"))))
    assert [(r.name, r.position, r.action) for r in result.rules] == [
        ("first", 1, Action.PERMIT),
        ("second", 2, Action.DENY),
        ("third", 3, Action.PERMIT),
    ]


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        ("allow", Action.PERMIT),
        ("deny", Action.DENY),
        ("drop", Action.DENY),
        ("reset-client", Action.DENY),
        ("reset-server", Action.DENY),
        ("reset-both", Action.DENY),
    ],
)
def test_actions(action: str, expected: Action) -> None:
    assert only_rule(config(vsys(rule(action=action)))).action is expected


@pytest.mark.parametrize("action", ["", "Allow", "permit", "allow-all", "unknown"])
def test_an_unknown_action_is_a_gap_and_the_next_rule_still_counts(action: str) -> None:
    result = one(config(vsys(rule("bad", action=action) + rule("good"))))
    assert [(r.name, r.position) for r in result.rules] == [("good", 2)]
    (note,) = result.gaps
    assert note.kind is NoteKind.UNREADABLE_LINE
    assert note.device == "fw1" and note.policy == "vsys1 security rules"
    assert "rule 1" in note.text


def test_a_rule_with_no_action_element_is_a_gap() -> None:
    text = config(vsys('<entry name="x"><from>' + members("any") + "</from></entry>"))
    result = one(text)
    assert len(result.rules) == 0 and len(result.gaps) == 1


def test_a_disabled_rule_is_kept_but_permits_nothing() -> None:
    found = only_rule(config(vsys(rule(extra="<disabled>yes</disabled>"))))
    assert not found.enabled and not found.permits
    assert only_rule(config(vsys(rule(extra="<disabled>no</disabled>")))).enabled


def test_an_empty_rulebase_and_a_missing_rulebase_have_no_rules() -> None:
    assert len(one(config(vsys())).rules) == 0
    assert len(one(config('<entry name="vsys1"/>')).rules) == 0
    assert one(config(vsys())).notes == ()


def test_names_are_made_unique_and_never_empty() -> None:
    result = one(
        config(
            vsys(
                rule("dup")
                + rule("dup")
                + rule("dup")
                + '<entry name=" ">'
                + rule("x")[len('<entry name="x">') :]
            )
        )
    )
    names = [r.name for r in result.rules]
    assert names[:3] == ["dup", "dup (2)", "dup (3)"]
    assert len(set(names)) == len(names)
    assert names[3] == "rule 4"


def test_several_virtual_systems_each_have_their_own_policy_zones_and_objects() -> None:
    one_sys = vsys(
        rule("a", source=("x",)), objects_of(address("x", "ip-netmask", "192.0.2.1")), "vsys1"
    )
    two_sys = vsys(
        rule("a", source=("x",)), objects_of(address("x", "ip-netmask", "198.51.100.1")), "vsys2"
    )
    result = one(config(one_sys, two_sys))
    assert [(r.policy, networks(r)) for r in result.rules] == [
        ("vsys1 security rules", ["192.0.2.1/32"]),
        ("vsys2 security rules", ["198.51.100.1/32"]),
    ]


def test_rules_of_two_device_entries_with_the_same_vsys_name_keep_distinct_policies() -> None:
    inner = vsys(rule("a"))
    text = (
        '<config><devices><entry name="d1"><vsys>' + inner + "</vsys></entry>"
        '<entry name="d2"><vsys>' + inner + "</vsys></entry></devices></config>"
    )
    result = one(text)
    assert [r.policy for r in result.rules] == ["vsys1 security rules", "vsys1 security rules (2)"]


# -- addresses ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("ip-netmask", "192.0.2.10", ["192.0.2.10/32"]),
        ("ip-netmask", "192.0.2.0/24", ["192.0.2.0/24"]),
        ("ip-netmask", "192.0.2.77/24", ["192.0.2.0/24"]),  # host bits: the network that holds it
        ("ip-netmask", " 198.51.100.0/24 ", ["198.51.100.0/24"]),
        ("ip-netmask", "2001:db8::1", ["2001:db8::1/128"]),
        ("ip-netmask", "2001:db8::/32", ["2001:db8::/32"]),
        ("ip-netmask", "0.0.0.0/0", ["0.0.0.0/0"]),
        ("ip-range", "192.0.2.1-192.0.2.2", ["192.0.2.1/32", "192.0.2.2/32"]),
        ("ip-range", "192.0.2.0-192.0.2.255", ["192.0.2.0/24"]),
        ("ip-range", "192.0.2.5 - 192.0.2.5", ["192.0.2.5/32"]),
        ("ip-range", "2001:db8::1-2001:db8::2", ["2001:db8::1/128", "2001:db8::2/128"]),
        ("ip-wildcard", "192.0.2.0/0.0.0.255", ["192.0.2.0/24"]),
        ("ip-wildcard", "192.0.2.7/0.0.0.255", ["192.0.2.0/24"]),
        ("ip-wildcard", "10.0.0.0/0.255.255.255", ["10.0.0.0/8"]),
        ("ip-wildcard", "192.0.2.9/0.0.0.0", ["192.0.2.9/32"]),
    ],
)
def test_address_objects(kind: str, value: str, expected: list[str]) -> None:
    text = config(vsys(rule(source=("obj",)), objects_of(address("obj", kind, value))))
    found = only_rule(text)
    assert networks(found) == expected
    assert found.sources.bounded


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("fqdn", "example.com"),
        ("ip-netmask", "not-an-address"),
        ("ip-netmask", ""),
        ("ip-netmask", "192.0.2.0/33"),
        ("ip-range", "192.0.2.9-192.0.2.1"),
        ("ip-range", "2001:db8::9-2001:db8::1"),
        ("ip-range", "192.0.2.1-2001:db8::1"),
        ("ip-range", "192.0.2.1"),
        ("ip-wildcard", "192.0.2.0/0.0.255.0"),  # a wildcard mask with a gap
        ("ip-wildcard", "192.0.2.0"),
        ("ip-wildcard", "2001:db8::/::ffff"),
        ("something-new", "192.0.2.1"),
    ],
)
def test_an_address_object_that_cannot_be_read_is_unresolved_and_wide(
    kind: str, value: str
) -> None:
    text = config(vsys(rule(source=("obj",)), objects_of(address("obj", kind, value))))
    found = only_rule(text)
    assert found.sources.unresolved == ("obj",)
    assert found.sources.networks == ()
    assert not found.sources.bounded


def test_an_object_with_nothing_in_it_is_unresolved() -> None:
    found = only_rule(config(vsys(rule(source=("obj",)), objects_of('<entry name="obj"/>'))))
    assert found.sources.unresolved == ("obj",)
    objects = objects_of('<entry name="obj"/>', address("a", "ip-netmask", "192.0.2.1"))
    found = only_rule(config(vsys(rule(source=("obj", "a")), objects)))
    assert found.sources.unresolved == ("obj",) and networks(found) == ["192.0.2.1/32"]


def test_a_fqdn_object_is_unresolved_even_next_to_others() -> None:
    objects = objects_of(
        address("name", "fqdn", "example.com"), address("a", "ip-netmask", "192.0.2.1")
    )
    found = only_rule(config(vsys(rule(source=("name", "a")), objects)))
    assert found.sources.unresolved == ("name",) and networks(found) == ["192.0.2.1/32"]


def test_the_limits_are_inclusive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("terminus.analysis.panos.MAX_SET_SIZE", 3)
    found = only_rule(config(vsys(rule(source=("192.0.2.1", "192.0.2.3", "192.0.2.5")))))
    assert len(found.sources.networks) == 3 and found.sources.bounded
    monkeypatch.setattr("terminus.analysis.panos.MAX_EXPANSION", 3)
    objects = book(
        [address("a", "ip-netmask", "192.0.2.1"), address("b", "ip-netmask", "192.0.2.2")],
        [group("g", "a", "b")],
    )
    assert only_rule(config(vsys(rule(source=("g",)), objects))).sources.bounded  # 3 names
    objects = book(
        [address("a", "ip-netmask", "192.0.2.1"), address("b", "ip-netmask", "192.0.2.2")],
        [group("g", "a", "b", "c"), group("c", "a")],
    )
    assert not only_rule(config(vsys(rule(source=("g",)), objects))).sources.bounded  # 4 names


def test_literal_addresses_in_a_rule_are_read_and_other_names_are_unresolved() -> None:
    found = only_rule(
        config(
            vsys(
                rule(
                    source=(
                        "192.0.2.0/24",
                        "198.51.100.1-198.51.100.2",
                        "203.0.113.9",
                        "europe-list",
                        "US",
                    )
                )
            )
        )
    )
    assert networks(found) == [
        "192.0.2.0/24",
        "198.51.100.1/32",
        "198.51.100.2/32",
        "203.0.113.9/32",
    ]
    assert found.sources.unresolved == ("US", "europe-list")


def test_the_name_of_an_object_wins_over_a_literal() -> None:
    objects = objects_of(address("192.0.2.1", "ip-netmask", "198.51.100.0/24"))
    found = only_rule(config(vsys(rule(source=("192.0.2.1",)), objects)))
    assert networks(found) == ["198.51.100.0/24"]


def test_any_wins_over_the_other_members() -> None:
    found = only_rule(config(vsys(rule(source=("any", "192.0.2.1")))))
    assert found.sources.matches_any


def test_groups_nest_and_loop_without_trouble() -> None:
    objects = book(
        [
            address("a", "ip-netmask", "192.0.2.1"),
            address("b", "ip-netmask", "192.0.2.2"),
            address("c", "ip-netmask", "198.51.100.0/24"),
        ],
        [
            group("g1", "a", "g2"),
            group("g2", "b", "g3", "g1"),  # loops back to g1
            group("g3", "c", "g3"),  # and to itself
        ],
    )
    found = only_rule(config(vsys(rule(source=("g1",)), objects)))
    assert networks(found) == ["192.0.2.1/32", "192.0.2.2/32", "198.51.100.0/24"]
    assert found.sources.bounded
    found_g3 = only_rule(config(vsys(rule(source=("g3",)), objects)))
    assert networks(found_g3) == ["198.51.100.0/24"]


def test_a_dynamic_group_is_unresolved() -> None:
    objects = book(
        [address("a", "ip-netmask", "192.0.2.1")],
        [
            "<entry name=\"tagged\"><dynamic><filter>'web' and 'prod'</filter></dynamic></entry>",
            group("mixed", "a", "tagged"),
        ],
    )
    found = only_rule(config(vsys(rule(source=("tagged",)), objects)))
    assert found.sources.unresolved == ("tagged",)
    assert found.sources.networks == ()
    mixed = only_rule(config(vsys(rule(source=("mixed",)), objects)))
    assert networks(mixed) == ["192.0.2.1/32"]
    assert mixed.sources.unresolved == ("tagged",)


def test_a_group_with_static_and_dynamic_members_is_unresolved_and_keeps_the_static_ones() -> None:
    both = (
        '<entry name="both"><static>'
        + members("a")
        + "</static><dynamic><filter>'x'</filter></dynamic></entry>"
    )
    objects = book([address("a", "ip-netmask", "192.0.2.1")], [both])
    found = only_rule(config(vsys(rule(source=("both",)), objects)))
    assert found.sources.unresolved == ("both",) and networks(found) == ["192.0.2.1/32"]


def test_an_empty_group_next_to_other_members_is_unresolved() -> None:
    objects = book([address("a", "ip-netmask", "192.0.2.1")], ['<entry name="empty"/>'])
    found = only_rule(config(vsys(rule(source=("empty", "a")), objects)))
    assert found.sources.unresolved == ("empty",) and networks(found) == ["192.0.2.1/32"]


def test_a_group_with_neither_static_nor_dynamic_members_is_unresolved() -> None:
    found = only_rule(
        config(
            vsys(rule(source=("empty",)), objects_of('<entry name="empty"/>', kind="address-group"))
        )
    )
    assert found.sources.unresolved == ("empty",)


def test_a_group_member_that_is_undefined_is_unresolved() -> None:
    objects = objects_of(group("g", "ghost"), kind="address-group")
    found = only_rule(config(vsys(rule(source=("g",)), objects)))
    assert found.sources.unresolved == ("ghost",)


def test_shared_objects_are_visible_and_the_virtual_system_overrides_them() -> None:
    shared = objects_of(
        address("both", "ip-netmask", "192.0.2.1"),
        address("only-shared", "ip-netmask", "192.0.2.2"),
    )
    own = objects_of(address("both", "ip-netmask", "198.51.100.1"))
    text = config(vsys(rule(source=("both", "only-shared")), own), shared=shared)
    assert networks(only_rule(text)) == ["192.0.2.2/32", "198.51.100.1/32"]


def test_a_shared_group_sees_the_overriding_object() -> None:
    shared = objects_of(address("a", "ip-netmask", "192.0.2.1")) + objects_of(
        group("g", "a"), kind="address-group"
    )
    own = objects_of(address("a", "ip-netmask", "198.51.100.1"))
    assert networks(only_rule(config(vsys(rule(source=("g",)), own), shared=shared))) == [
        "198.51.100.1/32"
    ]


def test_negation_is_kept() -> None:
    objects = objects_of(address("a", "ip-netmask", "192.0.2.1"))
    found = only_rule(
        config(
            vsys(
                rule(source=("a",), destination=("a",), extra="<negate-source>yes</negate-source>"),
                objects,
            )
        )
    )
    assert found.sources.negated and not found.sources.bounded
    assert not found.destinations.negated
    found = only_rule(
        config(
            vsys(
                rule(
                    source=("a",),
                    destination=("a",),
                    extra="<negate-destination>yes</negate-destination>",
                ),
                objects,
            )
        )
    )
    assert found.destinations.negated and not found.sources.negated


def test_a_negated_any_is_read_as_any_and_says_so() -> None:
    found = only_rule(
        config(vsys(rule(source=("any",), extra="<negate-source>yes</negate-source>")))
    )
    assert found.sources.matches_any
    assert found.unmodelled == ("a negated 'any' was read as any",)


def test_very_large_address_lists_become_unresolved_not_an_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("terminus.analysis.panos.MAX_SET_SIZE", 3)
    many = ("192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.7")
    found = only_rule(config(vsys(rule(source=many))))
    assert found.sources.networks == ()
    assert found.sources.unresolved == ("more than 3 networks in the source",)


def test_an_expansion_that_is_too_large_is_unresolved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("terminus.analysis.panos.MAX_EXPANSION", 3)
    objects = book(
        [
            address("a", "ip-netmask", "192.0.2.1"),
            address("b", "ip-netmask", "192.0.2.2"),
            address("c", "ip-netmask", "192.0.2.3"),
            address("d", "ip-netmask", "192.0.2.4"),
        ],
        [group("g", "a", "b", "c", "d")],
    )
    found = only_rule(config(vsys(rule(source=("g",)), objects)))
    assert "g" in found.sources.unresolved
    assert MAX_EXPANSION == 100_000


def test_a_group_that_reaches_no_address_is_unresolved_not_empty() -> None:
    objects = book([], [group("loop", "loop")])
    found = only_rule(config(vsys(rule(source=("loop",)), objects)))
    assert found.sources.unresolved == ("loop",)
    assert not found.sources.bounded


# -- services ----------------------------------------------------------------------------------


def test_service_any_and_application_default() -> None:
    assert only_rule(config(vsys(rule(svc=("any",))))).services == ServiceSet.any()
    found = only_rule(config(vsys(rule(svc=("application-default",)))))
    assert found.services.unresolved == ("application-default",)
    assert found.services.services == ()
    assert not found.services.bounded


def test_an_object_cannot_redefine_application_default() -> None:
    objects = objects_of(service("application-default", "tcp", "80"), kind="service")
    found = only_rule(config(vsys(rule(svc=("application-default",)), objects)))
    assert found.services.unresolved == ("application-default",)
    assert found.services.services == ()


def test_any_wins_over_the_other_services() -> None:
    assert only_rule(config(vsys(rule(svc=("application-default", "any"))))).services.matches_any


def test_application_default_next_to_real_services_keeps_both() -> None:
    objects = objects_of(service("svc", "udp", "53"), kind="service")
    found = only_rule(config(vsys(rule(svc=("svc", "application-default")), objects)))
    assert found.services.services == (RuleService(RuleProtocol.UDP, (PortRange(53, 53),)),)
    assert found.services.unresolved == ("application-default",)


def test_predefined_services() -> None:
    found = only_rule(config(vsys(rule(svc=("service-http", "service-https")))))
    assert found.services.services == (
        RuleService(
            RuleProtocol.TCP, (PortRange(80, 80), PortRange(443, 443), PortRange(8080, 8080))
        ),
    )
    assert found.services.bounded
    assert set(PREDEFINED_SERVICES) == {"service-http", "service-https"}


def test_a_defined_service_replaces_the_predefined_one() -> None:
    objects = objects_of(service("service-http", "tcp", "81"), kind="service")
    found = only_rule(config(vsys(rule(svc=("service-http",)), objects)))
    assert found.services.services == (RuleService(RuleProtocol.TCP, (PortRange(81, 81),)),)


@pytest.mark.parametrize(
    ("port", "expected"),
    [
        ("80", [(80, 80)]),
        ("80,443", [(80, 80), (443, 443)]),
        ("8000-8010, 22", [(22, 22), (8000, 8010)]),
        ("1-65535", []),  # every port is written as no ports
        ("65535", [(65535, 65535)]),
    ],
)
def test_service_ports(port: str, expected: list[tuple[int, int]]) -> None:
    objects = objects_of(service("svc", "tcp", port), kind="service")
    found = only_rule(config(vsys(rule(svc=("svc",)), objects)))
    (read,) = found.services.services
    assert read.protocol is RuleProtocol.TCP
    assert [(r.first, r.last) for r in read.ports] == expected
    assert found.services.bounded


@pytest.mark.parametrize(
    "port", ["", "0", "65536", "80-", "-80", "90-80", "http", "80;443", "1,,2", "80,dynamic"]
)
def test_a_port_list_that_cannot_be_read_means_every_port(port: str) -> None:
    objects = objects_of(service("svc", "tcp", port), kind="service")
    found = only_rule(config(vsys(rule(svc=("svc",)), objects)))
    (read,) = found.services.services
    assert read.all_ports


def test_udp_and_both_protocols() -> None:
    objects = objects_of(
        service("dns", "udp", "53"),
        '<entry name="both"><protocol><tcp><port>53</port></tcp><udp><port>53</port></udp></protocol></entry>',
        kind="service",
    )
    assert only_rule(config(vsys(rule(svc=("dns",)), objects))).services.services == (
        RuleService(RuleProtocol.UDP, (PortRange(53, 53),)),
    )
    found = only_rule(config(vsys(rule(svc=("both",)), objects)))
    assert [s.protocol for s in found.services.services] == [RuleProtocol.TCP, RuleProtocol.UDP]


def test_a_service_group_nests_and_loops() -> None:
    objects = objects_of(
        service("a", "tcp", "80"), service("b", "tcp", "443"), kind="service"
    ) + objects_of(
        '<entry name="g1"><members>' + members("a", "g2") + "</members></entry>",
        '<entry name="g2"><members>' + members("b", "g1") + "</members></entry>",
        kind="service-group",
    )
    found = only_rule(config(vsys(rule(svc=("g1",)), objects)))
    assert found.services.services == (
        RuleService(RuleProtocol.TCP, (PortRange(80, 80), PortRange(443, 443))),
    )


def test_a_service_expansion_that_is_too_large_is_unresolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("terminus.analysis.panos.MAX_EXPANSION", 3)
    names = ("a", "b", "c", "d")
    objects = objects_of(*(service(n, "tcp", "80") for n in names), kind="service") + objects_of(
        '<entry name="g"><members>' + members(*names) + "</members></entry>",
        kind="service-group",
    )
    found = only_rule(config(vsys(rule(svc=("g",)), objects)))
    assert "g" in found.services.unresolved


def test_unknown_services_and_protocols_are_unresolved() -> None:
    objects = objects_of(
        '<entry name="sctp-svc"><protocol><sctp><port>5000</port></sctp></protocol></entry>',
        '<entry name="bare"/>',
        kind="service",
    )
    found = only_rule(config(vsys(rule(svc=("sctp-svc", "bare", "ghost")), objects)))
    assert found.services.unresolved == ("bare", "ghost", "sctp-svc")
    assert found.services.services == ()


def test_a_source_port_is_not_applied_and_says_so() -> None:
    objects = objects_of(
        service("svc", "tcp", "443", "<source-port>1024-65535</source-port>"), kind="service"
    )
    found = only_rule(config(vsys(rule(svc=("svc",)), objects)))
    assert found.services.services == (RuleService(RuleProtocol.TCP, (PortRange(443, 443),)),)
    assert found.unmodelled == ("a condition on the source port was not applied",)


# -- zones and conditions ----------------------------------------------------------------------


def test_zones_any_and_named() -> None:
    found = only_rule(config(vsys(rule(frm=("any",), to=("dmz", "Trust")))))
    assert found.source_zones.matches_any
    assert found.destination_zones == ZoneSet.of("dmz", "Trust")
    found = only_rule(config(vsys(rule(frm=("a", "any"), to=("any", "b")))))
    assert found.source_zones.matches_any and found.destination_zones.matches_any


def test_missing_parts_of_a_rule_are_read_as_any_and_say_so() -> None:
    text = config(vsys('<entry name="bare"><action>allow</action></entry>'))
    found = only_rule_with_notes(text)
    assert found.sources.matches_any and found.destinations.matches_any
    assert found.services.matches_any
    assert found.source_zones.matches_any and found.destination_zones.matches_any
    assert found.unmodelled == (
        "the rule has no destination zone, read as any",
        "the rule has no destination, read as any",
        "the rule has no service, read as any",
        "the rule has no source zone, read as any",
        "the rule has no source, read as any",
    )


def only_rule_with_notes(text: str) -> Rule:
    result = one(text)
    (found,) = result.rules
    return found


def test_conditions_that_are_not_applied_are_listed() -> None:
    extra = (
        f"<source-user>{members('alice')}</source-user>"
        f"<category>{members('gambling')}</category>"
        f"<source-hip>{members('managed')}</source-hip>"
        f"<destination-hip>{members('managed')}</destination-hip>"
        f"<hip-profiles>{members('managed')}</hip-profiles>"
        "<schedule>office-hours</schedule><rule-type>interzone</rule-type>"
    )
    inner = rule(extra=extra).replace(
        f"<application>{members('any')}</application>",
        f"<application>{members('ssl', 'web-browsing')}</application>",
    )
    found = only_rule(config(vsys(inner)))
    assert found.unmodelled == (
        "a condition on HIP profiles was not applied",
        "a condition on the URL category was not applied",
        "a condition on the application (ssl, web-browsing) was not applied",
        "a condition on the destination's HIP profile was not applied",
        "a condition on the source's HIP profile was not applied",
        "a condition on the user was not applied",
        "a schedule was not applied",
        "the rule type interzone was not applied",
    )


def test_conditions_set_to_any_or_universal_are_not_listed() -> None:
    extra = (
        f"<source-user>{members('any')}</source-user><category>{members('any')}</category>"
        "<rule-type>universal</rule-type><schedule/>"
    )
    assert only_rule(config(vsys(rule(extra=extra)))).unmodelled == ()


def test_many_applications_are_cut_short() -> None:
    apps = tuple(f"app{i}" for i in range(8))
    inner = rule().replace(
        f"<application>{members('any')}</application>",
        f"<application>{members(*apps)}</application>",
    )
    (text,) = only_rule(config(vsys(inner))).unmodelled
    assert (
        text
        == "a condition on the application (app0, app1, app2, app3, app4 and 3 more) was not applied"
    )


def test_any_among_applications_is_no_condition() -> None:
    inner = rule().replace(
        f"<application>{members('any')}</application>",
        f"<application>{members('any', 'ssl')}</application>",
    )
    assert only_rule(config(vsys(inner))).unmodelled == ()


def test_control_characters_in_names_are_replaced() -> None:
    found = only_rule(config(vsys(rule("bad&#9;name", frm=("zo&#10;ne",)))))
    assert found.name == "bad?name"
    assert found.source_zones == ZoneSet.of("zo?ne")


# -- the document ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("", "not well-formed"),
        ("hostname fw1\n", "not well-formed"),
        ("<config><devices>", "not well-formed"),
        ('<!DOCTYPE config [<!ENTITY x "y">]><config/>', "document type"),
        ("<html><body/></html>", "not a PAN-OS configuration"),
        ("<response><result/></response>", "not a PAN-OS configuration"),
        ("<config/>", "no virtual system"),
        ("<config><devices><entry name='x'/></devices></config>", "no virtual system"),
        (
            "<config><devices><entry name='x'><vsys/></entry></devices></config>",
            "no virtual system",
        ),
    ],
)
def test_a_document_that_cannot_be_read_is_a_gap_not_an_empty_list(text: str, why: str) -> None:
    result = one(text)
    assert len(result.rules) == 0
    (note,) = result.notes
    assert note.kind is NoteKind.DEVICE_FAILED and note.is_gap
    assert note.device == "fw1"
    assert why in note.text


def test_a_gap_message_never_quotes_the_document() -> None:
    marker = "SENTINEL-DEVICE-TEXT"
    for text in (f"<config>{marker}", f"<{marker}/>", f"<!DOCTYPE {marker}><config/>"):
        (note,) = one(text).notes
        assert marker not in note.text


def test_panorama_rules_are_reported_as_not_read() -> None:
    result = one(
        config(vsys(rule()), shared="<pre-rulebase><security><rules/></security></pre-rulebase>")
    )
    assert len(result.rules) == 1
    (note,) = result.gaps
    assert note.kind is NoteKind.UNREADABLE_LINE and "Panorama" in note.text
    result = one(config(vsys(rule()), unit_extra='<device-group><entry name="dg"/></device-group>'))
    assert len(result.gaps) == 1 and "device group" in result.gaps[0].text
    result = one(config(vsys(rule()), shared="<post-rulebase/>"))
    assert len(result.gaps) == 1


def test_a_rule_that_cannot_be_built_is_a_gap_and_the_others_go_on(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 5 distinct source networks are more than the model allows once the limit is made tiny
    monkeypatch.setattr("terminus.analysis.rules.MAX_SET_SIZE", 2)
    monkeypatch.setattr("terminus.analysis.panos.MAX_SET_SIZE", 10)
    objects = objects_of(service("svc", "tcp", "1,3,5,7"), kind="service")
    result = one(config(vsys(rule("big", svc=("svc",)) + rule("small"), objects)))
    assert [r.name for r in result.rules] == ["small"]
    (note,) = result.gaps
    assert "rule 1" in note.text and note.kind is NoteKind.UNREADABLE_LINE


def test_the_reader_limits_apply(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(panos_xml, "MAX_DEPTH", 3)
    (note,) = one(config(vsys(rule()))).notes
    assert note.kind is NoteKind.DEVICE_FAILED and "nested too deeply" in note.text


# -- from the store ----------------------------------------------------------------------------


def stored(tmp_path: Path, items: Iterable[tuple[str, Vendor, str]]) -> tuple[SnapshotStore, str]:
    store = SnapshotStore(tmp_path / "snapshots")
    built = [SnapshotItem(d, v, "running-config", redact_config(v, t)) for d, v, t in items]
    return store, store.save(T0, built).id


SYNTHETIC_SECRET = "FAKEPASSWORDVALUE"  # noqa: S105


def test_rules_come_from_the_redacted_copy_in_the_store(tmp_path: Path) -> None:
    text = config(
        vsys(rule("a", source=("192.0.2.0/24",))),
        unit_extra=f"<deviceconfig><system><password>{SYNTHETIC_SECRET}</password></system></deviceconfig>",
    )
    store, sid = stored(
        tmp_path, [("fw1", Vendor.PANOS, text), ("fw2", Vendor.PANOS, config(vsys(rule("b"))))]
    )
    result = extract_panos_snapshot(store, sid, ["fw1", "fw2"])
    assert [(r.device, r.name) for r in result.rules] == [("fw1", "a"), ("fw2", "b")]
    assert store.read(sid, "fw1", "running-config").count(SYNTHETIC_SECRET) == 0


def test_a_device_missing_from_the_store_is_a_gap_and_the_others_go_on(tmp_path: Path) -> None:
    store, sid = stored(tmp_path, [("fw1", Vendor.PANOS, config(vsys(rule("a"))))])
    result = extract_panos_snapshot(store, sid, ["fw1", "ghost", "fw1"])
    assert [r.device for r in result.rules] == ["fw1"]
    (note,) = result.gaps
    assert note.kind is NoteKind.DEVICE_FAILED and note.device == "ghost"
    assert "SnapshotNotFound" in note.text


def test_a_snapshot_that_does_not_exist_is_a_gap(tmp_path: Path) -> None:
    store = SnapshotStore(tmp_path / "snapshots")
    result = extract_panos_snapshot(store, "20200101T000000Z", ["fw1"])
    assert len(result.rules) == 0 and len(result.gaps) == 1


# -- a seeded comparison with an independent oracle ------------------------------------------


def _hosts(text: str) -> set[int]:
    net = ipaddress.ip_network(text, strict=False)
    return {int(a) for a in net}


def _covered(found: AddressSet) -> set[int]:
    covered: set[int] = set()
    for net in found.networks:
        covered |= _hosts(str(net))
    return covered


def test_groups_resolve_to_exactly_the_members_they_reach() -> None:
    """Random groups (with loops and repeats) over a small space resolve to what a plain
    fixpoint computation says they reach."""
    rng = random.Random(20270102)  # noqa: S311
    for _ in range(300):
        leaves: dict[str, set[int]] = {}
        parts: list[str] = []
        for i in range(rng.randint(1, 5)):
            name = f"o{i}"
            kind = rng.choice(["net", "range", "host"])
            base = rng.randint(0, 200)
            if kind == "net":
                text = f"192.0.2.{base // 8 * 8}/29"
                leaves[name] = _hosts(text)
                parts.append(address(name, "ip-netmask", text))
            elif kind == "range":
                high = min(base + rng.randint(0, 20), 255)
                leaves[name] = {
                    int(ipaddress.ip_address(f"192.0.2.{n}")) for n in range(base, high + 1)
                }
                parts.append(address(name, "ip-range", f"192.0.2.{base}-192.0.2.{high}"))
            else:
                leaves[name] = _hosts(f"192.0.2.{base}")
                parts.append(address(name, "ip-netmask", f"192.0.2.{base}"))
        groups: dict[str, list[str]] = {}
        names = list(leaves)
        group_names = [f"g{i}" for i in range(rng.randint(1, 4))]
        for g in group_names:
            groups[g] = rng.sample(
                names + group_names, rng.randint(1, min(4, len(names) + len(group_names)))
            )
            parts.append(group(g, *groups[g]))
        wanted = rng.choice(group_names)
        # oracle: what is reachable from the group, by repeated expansion until nothing changes
        reach = {wanted}
        while True:
            more = {m for n in reach for m in groups.get(n, [])} | reach
            if more == reach:
                break
            reach = more
        expected: set[int] = set()
        for n in reach:
            expected |= leaves.get(n, set())
        objects = book(
            (p for p in parts if "<static>" not in p), (p for p in parts if "<static>" in p)
        )
        found = only_rule(config(vsys(rule(source=(wanted,)), objects))).sources
        if not expected:  # a group that reaches no address: the model cannot say "nothing"
            assert found.unresolved == (wanted,) and not found.bounded
            continue
        assert found.bounded
        assert _covered(found) == expected


def test_service_lists_resolve_to_exactly_their_ports() -> None:
    rng = random.Random(20270103)  # noqa: S311
    for _ in range(300):
        picks = [(rng.randint(1, 300), rng.randint(0, 40)) for _ in range(rng.randint(1, 5))]
        text = ",".join(f"{a}-{a + b}" if b else str(a) for a, b in picks)
        objects = objects_of(service("svc", "tcp", text), kind="service")
        found = only_rule(config(vsys(rule(svc=("svc",)), objects))).services
        (read,) = found.services
        expected = {p for a, b in picks for p in range(a, a + b + 1)}
        got = {p for r in read.ports for p in range(r.first, r.last + 1)}
        assert got == expected
