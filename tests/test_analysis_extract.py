"""Rule extraction from Batfish's model of a device, with hand-written synthetic answers.

The shapes follow what a real Batfish service returns for small synthetic configurations of each
platform (checked by the integration test); the addresses are reserved example ones.
"""

from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from terminus.analysis.batfish import (
    BatfishAnswerError,
    BatfishUnavailable,
    DeviceModel,
    InterfaceFilter,
)
from terminus.analysis.extract import (
    MAX_ALTERNATIVES,
    MAX_STEPS,
    NOTE_EXCLUSION,
    NOTE_MERGED,
    NOTE_NEGATION,
    NOTE_NEVER,
    NOTE_TOO_COMPLEX,
    NOTE_UNREADABLE,
    Extraction,
    NoteKind,
    combine,
    extract_device,
    extract_rules,
    extract_snapshot,
)
from terminus.analysis.rules import Action, AddressSet, Rule, RuleProtocol, ServiceSet, ZoneSet

CLS = "org.batfish.datamodel."


# -- builders for Batfish's JSON -------------------------------------------------------------


def hs(**fields: Any) -> dict[str, Any]:
    return {"class": CLS + "acl.MatchHeaderSpace", "headerSpace": {"negate": False, **fields}}


def ipw(text: str) -> dict[str, Any]:
    return {"class": CLS + "IpWildcardIpSpace", "ipWildcard": text}


def ref(name: str) -> dict[str, Any]:
    return {"class": CLS + "IpSpaceReference", "name": name}


def and_(*parts: Any) -> dict[str, Any]:
    return {"class": CLS + "acl.AndMatchExpr", "conjuncts": list(parts)}


def or_(*parts: Any) -> dict[str, Any]:
    return {"class": CLS + "acl.OrMatchExpr", "disjuncts": list(parts)}


def not_(part: Any) -> dict[str, Any]:
    return {"class": CLS + "acl.NotMatchExpr", "operand": part}


def simple(kind: str, **fields: Any) -> dict[str, Any]:
    return {"class": CLS + "acl." + kind, **fields}


TRUE = simple("TrueExpr")
FALSE = simple("FalseExpr")


def src_ip(space: Any) -> dict[str, Any]:
    return simple("MatchSourceIp", ips=space)


def dst_ip(space: Any) -> dict[str, Any]:
    return simple("MatchDestinationIp", ips=space)


def line(action: str, cond: Any, name: str | None = "line") -> dict[str, Any]:
    body: dict[str, Any] = {
        "class": CLS + "ExprAclLine",
        "action": action,
        "matchCondition": cond,
    }
    if name is not None:
        body["name"] = name
    return body


def acl(*lines: Any) -> dict[str, Any]:
    return {"lines": list(lines)}


def device(
    acls: Mapping[str, Any] | None = None,
    *,
    node: str = "fw1",
    zones: Mapping[str, Any] | None = None,
    spaces: Mapping[str, Any] | None = None,
    filters: Sequence[InterfaceFilter] = (InterfaceFilter("eth0", "in", "P"),),
) -> DeviceModel:
    return DeviceModel(
        node, dict(acls or {}), dict(zones or {}), dict(spaces or {}), tuple(filters)
    )


def one(cond: Any, action: str = "PERMIT") -> Rule:
    """The one rule the single line ``cond`` becomes."""
    found = extract_device(device({"P": acl(line(action, cond))})).rules.rules
    assert len(found) == 1, found
    return found[0]


def rules_of(cond: Any, action: str = "PERMIT") -> tuple[Rule, ...]:
    return extract_device(device({"P": acl(line(action, cond))})).rules.rules


def svc(rule: Rule) -> str:
    return rule.services.describe()


# -- the three shapes a platform gives (IOS/NX-OS ACLs, ASA access groups, Junos zone pairs) ----


def test_an_access_list_applied_to_an_interface_becomes_rules_in_order() -> None:
    model = device(
        {
            "EDGE": acl(
                line(
                    "PERMIT",
                    hs(
                        srcIps=ipw("10.0.0.0/8"),
                        dstIps=ipw("192.0.2.5"),
                        dstPorts=["443-443"],
                        ipProtocols=["TCP"],
                    ),
                    "permit tcp 10.0.0.0 0.255.255.255 host 192.0.2.5 eq 443",
                ),
                line("DENY", hs(), "deny ip any any"),
            )
        },
        node="rtr1",
        filters=[InterfaceFilter("GigabitEthernet0/0", "in", "EDGE")],
    )
    result = extract_device(model)
    first, second = result.rules.rules
    assert (first.device, first.policy, first.position, first.action) == (
        "rtr1",
        "EDGE",
        1,
        Action.PERMIT,
    )
    assert first.name == "permit tcp 10.0.0.0 0.255.255.255 host 192.0.2.5 eq 443"
    assert first.sources.describe() == "10.0.0.0/8"
    assert first.destinations.describe() == "192.0.2.5/32"
    assert svc(first) == "tcp/443"
    assert first.source_zones.matches_any and first.destination_zones.matches_any
    assert first.unmodelled == ()
    assert (second.position, second.action, second.permits) == (2, Action.DENY, False)
    assert second.sources.matches_any and second.services.matches_any
    assert result.notes == () and result.unbound == ()
    assert result.filters == (("rtr1", InterfaceFilter("GigabitEthernet0/0", "in", "EDGE")),)


def test_an_asa_access_group_is_found_through_the_generated_filters() -> None:
    combined = "~COMBINED_OUTGOING_ACL~outside~"
    model = device(
        {
            "OUT": acl(
                line(
                    "PERMIT",
                    hs(dstIps=ipw("192.0.2.9"), dstPorts=["443-443"], ipProtocols=["TCP"]),
                    "permit tcp any host 192.0.2.9 eq 443",
                )
            ),
            combined: acl(line("PERMIT", or_(simple("PermittedByAcl", aclName="~ZONE~"), FALSE))),
            "~ZONE~": acl(line("PERMIT", TRUE, "Allow traffic originating from this device")),
        },
        node="asa1",
        filters=[
            InterfaceFilter("outside", "in", "OUT"),
            InterfaceFilter("outside", "out", combined),
        ],
    )
    result = extract_device(model)
    assert [r.policy for r in result.rules] == ["OUT"]  # generated filters are not policies
    assert result.unbound == ()
    assert svc(result.rules.rules[0]) == "tcp/443"


def test_a_zone_pair_policy_carries_its_zones_and_drops_the_source_interface_condition() -> None:
    name = "zone~trust~to~zone~untrust"
    model = device(
        {
            name: acl(
                line(
                    "PERMIT",
                    and_(
                        and_(dst_ip(ipw("0.0.0.0/0")), src_ip(ipw("0.0.0.0/0"))),
                        simple("MatchSrcInterface", srcInterfaces=["ge-0/0/0.0"]),
                    ),
                    "p1",
                )
            ),
            "~INBOUND_ZONE_FILTER~trust": acl(line("PERMIT", TRUE, "x")),
        },
        node="srx1",
        zones={
            "trust": {"name": "trust", "toZonePolicies": {"untrust": name}},
            "untrust": {"name": "untrust"},
        },
        filters=[],
    )
    (rule,) = extract_device(model).rules.rules
    assert rule.policy == name and rule.name == "p1"
    assert rule.source_zones == ZoneSet.of("trust")
    assert rule.destination_zones == ZoneSet.of("untrust")
    assert rule.sources.matches_any and rule.destinations.matches_any
    assert rule.unmodelled == ()  # the interface condition is the zone


def test_a_source_interface_condition_outside_a_zone_policy_is_noted() -> None:
    rule = one(and_(hs(dstPorts=["22-22"]), simple("MatchSrcInterface", srcInterfaces=["eth1"])))
    assert rule.unmodelled == ("a condition on the incoming interface was not applied",)
    assert svc(rule) == "tcp/22, udp/22"


def test_named_address_sets_and_applications_of_a_junos_policy_are_resolved() -> None:
    spaces = {
        "global~web-all": {
            "class": CLS + "AclIpSpace",
            "lines": [
                {"action": "PERMIT", "ipSpace": ref("global~web-servers")},
                {"action": "PERMIT", "ipSpace": ref("global~web2")},
            ],
        },
        "global~web-servers": {
            "class": CLS + "IpWildcardSetIpSpace",
            "blacklist": [],
            "whitelist": ["203.0.113.0/28"],
        },
        "global~web2": {
            "class": CLS + "IpWildcardSetIpSpace",
            "blacklist": [],
            "whitelist": ["203.0.113.64/28"],
        },
    }
    cond = and_(
        and_(
            and_(dst_ip(ref("global~web-all")), src_ip(ipw("0.0.0.0/0"))),
            or_(
                hs(dstPorts=["8080-8090"], ipProtocols=["TCP"]),
                or_(hs(dstPorts=["443-443"], ipProtocols=["TCP"])),
            ),
        ),
        simple("MatchSrcInterface", srcInterfaces=["ge-0/0/0.0"]),
    )
    name = "zone~trust~to~zone~dmz"
    model = device(
        {name: acl(line("PERMIT", cond, "allow-web"))},
        spaces=spaces,
        zones={"trust": {"name": "trust", "toZonePolicies": {"dmz": name}}},
        filters=[],
    )
    (rule,) = extract_device(model).rules.rules
    assert rule.destinations.describe() == "203.0.113.0/28, 203.0.113.64/28"
    assert svc(rule) == "tcp/443,8080-8090"  # two alternatives that differ only in service join
    assert rule.sources.matches_any
    assert rule.unmodelled == ()


def test_an_fqdn_batfish_cannot_model_keeps_the_line_wide_and_says_so() -> None:
    # The real service answers FalseExpr for a destination it could not model (a dns-name).
    cond = and_(FALSE, src_ip(ipw("0.0.0.0/0")), hs(dstPorts=["22-22"], ipProtocols=["TCP"]))
    rule = one(cond)
    assert rule.destinations.matches_any
    assert rule.unmodelled == (NOTE_NEVER,)
    assert svc(rule) == "tcp/22"


# -- policies that are not applied, and generated ones --------------------------------------


def test_a_policy_applied_nowhere_is_still_extracted_and_listed_as_unbound() -> None:
    model = device(
        {"P": acl(line("PERMIT", hs())), "SPARE": acl(line("PERMIT", hs(dstPorts=["80-80"])))}
    )
    result = extract_device(model)
    assert sorted(r.policy for r in result.rules) == ["P", "SPARE"]
    assert result.unbound == (("fw1", "SPARE"),)
    (note,) = [n for n in result.notes if n.kind is NoteKind.UNBOUND_POLICY]
    assert (note.device, note.policy, note.is_gap) == ("fw1", "SPARE", False)


def test_a_policy_reached_through_another_is_bound() -> None:
    model = device(
        {
            "P": acl(line("PERMIT", simple("PermittedByAcl", aclName="INNER"))),
            "INNER": acl(line("PERMIT", hs(dstPorts=["80-80"], ipProtocols=["TCP"]))),
            "LOOSE": acl(line("PERMIT", hs())),
        }
    )
    result = extract_device(model)
    assert result.unbound == (("fw1", "LOOSE"),)


def test_generated_filters_are_never_policies_even_when_unbound() -> None:
    model = device({"P": acl(line("PERMIT", hs())), "~GENERATED~": acl(line("PERMIT", TRUE))})
    result = extract_device(model)
    assert [r.policy for r in result.rules] == ["P"]
    assert result.unbound == ()


def test_a_policy_used_for_two_zone_pairs_lists_all_its_zones_and_says_so() -> None:
    model = device(
        {"shared": acl(line("PERMIT", hs()))},
        zones={
            "a": {"name": "a", "toZonePolicies": {"c": "shared"}},
            "b": {"name": "b", "toZonePolicies": {"c": "shared"}},
        },
        filters=[],
    )
    result = extract_device(model)
    (rule,) = result.rules.rules
    assert rule.source_zones == ZoneSet.of("a", "b")
    assert [n.kind for n in result.notes] == [NoteKind.AMBIGUOUS_ZONES]


# -- addresses ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("wildcard", "described"),
    [
        ("192.0.2.5", "192.0.2.5/32"),
        ("198.51.100.0/24", "198.51.100.0/24"),
        ("10.0.0.0:0.255.255.255", "10.0.0.0/8"),
        ("192.0.2.0:0.0.0.63", "192.0.2.0/26"),
        ("192.0.2.7:0.0.0.0", "192.0.2.7/32"),
        ("0.0.0.0/0", "any"),
        ("0.0.0.0:255.255.255.255", "any"),
    ],
)
def test_wildcards_become_networks(wildcard: str, described: str) -> None:
    assert one(src_ip(ipw(wildcard))).sources.describe() == described


@pytest.mark.parametrize(
    "wildcard",
    ["10.0.0.1:0.255.0.0", "10.0.0.5/8", "10.0.0.0:0.0.0.5", "2001:db8::/32", "nonsense"],
)
def test_a_wildcard_with_gaps_or_that_is_not_understood_is_unresolved(wildcard: str) -> None:
    rule = one(src_ip(ipw(wildcard)))
    assert not rule.sources.bounded
    assert len(rule.sources.unresolved) == 1 and not rule.sources.networks


def test_a_wildcard_set_is_the_union_and_its_exclusions_are_noted() -> None:
    space = {
        "class": CLS + "IpWildcardSetIpSpace",
        "whitelist": ["192.0.2.0/24", "198.51.100.0/24"],
        "blacklist": ["192.0.2.128/25"],
    }
    rule = one(dst_ip(space))
    assert rule.destinations.describe() == "192.0.2.0/24, 198.51.100.0/24"
    assert rule.unmodelled == (NOTE_EXCLUSION,)


def test_an_empty_address_space_means_the_line_matches_nothing() -> None:
    model = device({"P": acl(line("PERMIT", dst_ip({"class": CLS + "EmptyIpSpace"}), "empty"))})
    result = extract_device(model)
    assert result.rules.rules == ()
    (note,) = result.notes
    assert note.kind is NoteKind.NEVER_MATCHES and not note.is_gap
    assert "line 1" in note.text


def test_an_acl_ip_space_takes_its_permits_and_notes_its_denies() -> None:
    space = {
        "class": CLS + "AclIpSpace",
        "lines": [
            {"action": "DENY", "ipSpace": ipw("192.0.2.9")},
            {"action": "PERMIT", "ipSpace": ipw("192.0.2.0/24")},
        ],
    }
    rule = one(src_ip(space))
    assert rule.sources.describe() == "192.0.2.0/24"
    assert rule.unmodelled == (NOTE_EXCLUSION,)


def test_the_universe_space_is_any() -> None:
    assert one(src_ip({"class": CLS + "UniverseIpSpace"})).sources.matches_any


def test_a_reference_to_an_address_set_batfish_did_not_report_is_unresolved() -> None:
    rule = one(dst_ip(ref("global~gone")))
    assert rule.destinations.unresolved == ("global~gone",)


def test_a_reference_loop_in_address_sets_is_unresolved_not_endless() -> None:
    spaces = {"a": ref("b"), "b": ref("a")}
    model = device({"P": acl(line("PERMIT", dst_ip(ref("a"))))}, spaces=spaces)
    (rule,) = extract_device(model).rules.rules
    assert not rule.destinations.bounded


def test_an_address_space_of_an_unknown_kind_is_unresolved_and_the_kind_is_named() -> None:
    rule = one(src_ip({"class": CLS + "SomethingNew"}))
    assert rule.sources.unresolved == ("address space of kind SomethingNew",)


def test_a_shared_address_set_leaves_its_notes_on_every_use() -> None:
    spaces = {
        "s": {
            "class": CLS + "IpWildcardSetIpSpace",
            "whitelist": ["192.0.2.0/24"],
            "blacklist": ["192.0.2.1"],
        }
    }
    model = device(
        {"P": acl(line("PERMIT", src_ip(ref("s")), "a"), line("PERMIT", dst_ip(ref("s")), "b"))},
        spaces=spaces,
    )
    first, second = extract_device(model).rules.rules
    assert first.unmodelled == second.unmodelled == (NOTE_EXCLUSION,)


def test_header_space_addresses_and_exclusions() -> None:
    rule = one(hs(srcIps=ipw("10.0.0.0/8"), notSrcIps=ipw("10.1.0.0/16")))
    assert rule.sources.describe() == "10.0.0.0/8"  # kept wide: the exclusion is not applied
    assert rule.unmodelled == (NOTE_EXCLUSION,)
    only_not = one(hs(notDstIps=ipw("192.0.2.0/24")))
    assert only_not.destinations.negated and only_not.destinations.describe() == (
        "anything except 192.0.2.0/24"
    )
    assert only_not.unmodelled == ()


def test_excluding_everything_or_nothing() -> None:
    assert rules_of(hs(notSrcIps=ipw("0.0.0.0/0"))) == ()
    assert one(hs(notSrcIps={"class": CLS + "EmptyIpSpace"})).sources.matches_any


def test_source_or_destination_is_two_alternatives_that_stay_two_when_they_differ() -> None:
    found = rules_of(hs(srcOrDstIps=ipw("192.0.2.1"), dstPorts=["80-80"], ipProtocols=["TCP"]))
    assert len(found) == 2
    by_source = {r.sources.describe(): r for r in found}
    assert by_source["192.0.2.1/32"].destinations.matches_any
    assert by_source["any"].destinations.describe() == "192.0.2.1/32"
    assert found[0].name != found[1].name and found[1].position == 2


# -- services -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("space", "described"),
    [
        ({}, "any"),
        ({"ipProtocols": ["TCP"]}, "tcp/all ports"),
        ({"ipProtocols": ["TCP"], "dstPorts": ["443-443"]}, "tcp/443"),
        ({"ipProtocols": ["UDP"], "dstPorts": ["53-53", "123-123"]}, "udp/53,123"),
        (
            {"ipProtocols": ["TCP", "UDP"], "dstPorts": ["1000-1010", "1005-1020"]},
            "tcp/1000-1020, udp/1000-1020",
        ),
        ({"dstPorts": ["8080-8080"]}, "tcp/8080, udp/8080"),
        ({"ipProtocols": ["ICMP"]}, "icmp"),
        ({"ipProtocols": ["IPV6_ICMP"]}, "icmpv6"),
        ({"ipProtocols": ["ICMP"], "dstPorts": ["80-80"]}, "icmp"),
        ({"ipProtocols": ["ESP"]}, "ip-protocol 50"),
        ({"ipProtocols": ["GRE", "AHP"]}, "ip-protocol 47, ip-protocol 51"),
        ({"ipProtocols": ["UNNAMED_200"]}, "ip-protocol 200"),
        ({"ipProtocols": ["tcp"], "dstPorts": [22]}, "tcp/22"),
        ({"ipProtocols": ["TCP"], "dstPorts": ["1-65535"]}, "tcp/all ports"),
    ],
)
def test_protocols_and_ports_become_services(space: dict[str, Any], described: str) -> None:
    assert svc(one(hs(**space))) == described


def test_a_protocol_not_known_is_an_unresolved_service_not_a_guess() -> None:
    rule = one(hs(ipProtocols=["TCP", "QNX"]))
    assert rule.services.unresolved == ("protocol QNX",)
    assert not rule.services.bounded
    assert one(hs(ipProtocols=["UNNAMED_300"])).services.unresolved == ("protocol UNNAMED_300",)


def test_ports_that_are_excluded_are_cut_out_exactly() -> None:
    rule = one(hs(ipProtocols=["TCP"], dstPorts=["1-1000"], notDstPorts=["22-22", "500-600"]))
    assert svc(rule) == "tcp/1-21,23-499,601-1000"
    everything_but = one(hs(ipProtocols=["UDP"], notDstPorts=["1-1023"]))
    assert svc(everything_but) == "udp/1024-65535"


@pytest.mark.parametrize(
    ("ports", "taken", "left"),
    [
        (["100-200"], ["200-300"], "tcp/100-199"),
        (["100-200"], ["50-100"], "tcp/101-200"),
        (["100-200"], ["150-150"], "tcp/100-149,151-200"),
        (["100-200"], ["201-300"], "tcp/100-200"),
        (["100-200"], ["1-99"], "tcp/100-200"),
        (["100-200"], ["99-99", "201-201"], "tcp/100-200"),
        (["22-22", "80-80"], ["22-22"], "tcp/80"),
    ],
)
def test_excluding_ports_is_exact_at_the_edges(
    ports: list[str], taken: list[str], left: str
) -> None:
    assert svc(one(hs(ipProtocols=["TCP"], dstPorts=ports, notDstPorts=taken))) == left


def test_excluding_every_port_leaves_nothing() -> None:
    assert rules_of(hs(ipProtocols=["TCP"], dstPorts=["80-80"], notDstPorts=["80-80"])) == ()
    assert rules_of(hs(ipProtocols=["TCP"], dstPorts=["80-90"], notDstPorts=["1-100"])) == ()


def test_excluded_protocols_are_noted_and_not_applied() -> None:
    rule = one(hs(notIpProtocols=["ICMP"]))
    assert rule.services.matches_any
    assert rule.unmodelled == ("an exclusion of protocols was not applied",)


@pytest.mark.parametrize(
    ("field", "phrase"),
    [
        ("srcPorts", "source port"),
        ("notSrcPorts", "source port"),
        ("icmpTypes", "ICMP type"),
        ("icmpCodes", "ICMP code"),
        ("tcpFlagsMatchConditions", "TCP flags"),
        ("dscps", "DSCP"),
        ("ecns", "ECN"),
        ("packetLengths", "packet length"),
    ],
)
def test_conditions_the_model_cannot_express_are_left_out_and_noted(
    field: str, phrase: str
) -> None:
    rule = one(hs(ipProtocols=["TCP"], **{field: ["x"]}))
    assert rule.unmodelled == (phrase,)
    assert svc(rule) == "tcp/all ports"
    assert one(hs(**{field: []})).unmodelled == ()  # an empty condition is no condition


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("fragmentOffsets", ["1-8191"]),
        ("fragmentOffsets", [5]),
        ("fragmentOffsets", ["1-10", "20-30"]),
        ("notFragmentOffsets", ["0-0"]),
        ("notFragmentOffsets", ["0-8191"]),
        ("notFragmentOffsets", [0]),
    ],
)
def test_a_condition_that_only_non_initial_fragments_meet_matches_no_flow(
    field: str, value: list[Any]
) -> None:
    assert rules_of(hs(ipProtocols=["TCP"], **{field: value})) == ()
    model = device({"P": acl(line("PERMIT", hs(**{field: value}), "fragments only"))})
    result = extract_device(model)
    (note,) = result.notes
    assert note.kind is NoteKind.NEVER_MATCHES and "non-initial fragments" in note.text


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("fragmentOffsets", ["0-0"]),
        ("fragmentOffsets", ["0-8191"]),
        ("notFragmentOffsets", ["1-8191"]),
        ("fragmentOffsets", []),
    ],
)
def test_a_fragment_condition_that_initial_packets_meet_changes_nothing(
    field: str, value: list[Any]
) -> None:
    rule = one(hs(ipProtocols=["TCP"], dstPorts=["22-22"], **{field: value}))
    assert svc(rule) == "tcp/22" and rule.unmodelled == ()


@pytest.mark.parametrize("value", [["a"], ["5-1"], ["1-2-3"], "1", [None]])
def test_a_fragment_condition_that_cannot_be_read_is_unreadable(value: Any) -> None:
    assert one(hs(fragmentOffsets=value)).unmodelled == (NOTE_UNREADABLE,)


def test_the_nxos_shape_of_a_port_line_is_read_as_its_port() -> None:
    # NX-OS: (fragments of any port) or (destination port), both after the protocol and addresses.
    prefix = "org.batfish.datamodel.PrefixIpSpace"
    cond = and_(
        hs(
            srcIps={"class": prefix, "prefix": "198.51.100.0/24"},
            dstIps={"class": prefix, "prefix": "192.0.2.0/24"},
            ipProtocols=["TCP"],
        ),
        or_(
            hs(fragmentOffsets=["1-8191"]),
            and_(simple("MatchDestinationPort", ports="22"), hs()),
        ),
    )
    rule = one(cond)
    assert rule.sources.describe() == "198.51.100.0/24"
    assert rule.destinations.describe() == "192.0.2.0/24"
    assert svc(rule) == "tcp/22" and rule.unmodelled == ()


@pytest.mark.parametrize(
    ("ports", "described"),
    [
        ("22", "tcp/22, udp/22"),
        ("80-90,443", "tcp/80-90,443, udp/80-90,443"),
        (" 22 , 23 ", "tcp/22-23, udp/22-23"),
    ],
)
def test_a_destination_port_match_is_tcp_and_udp_on_those_ports(ports: str, described: str) -> None:
    assert svc(one(simple("MatchDestinationPort", ports=ports))) == described


@pytest.mark.parametrize("ports", ["", "0", "70000", "a", "5-1", "1-2-3", 22, None, "22,"])
def test_a_destination_port_match_that_cannot_be_read_is_unreadable(ports: Any) -> None:
    assert one(simple("MatchDestinationPort", ports=ports)).unmodelled == (NOTE_UNREADABLE,)


def test_prefix_and_single_address_spaces_are_networks() -> None:
    assert one(
        src_ip({"class": CLS + "PrefixIpSpace", "prefix": "192.0.2.0/24"})
    ).sources.describe() == ("192.0.2.0/24")
    assert one(dst_ip({"class": CLS + "IpIpSpace", "ip": "192.0.2.7"})).destinations.describe() == (
        "192.0.2.7/32"
    )
    assert one(
        dst_ip({"class": CLS + "PrefixIpSpace", "prefix": "0.0.0.0/0"})
    ).destinations.matches_any


def test_a_header_field_nobody_knows_is_noted_not_ignored() -> None:
    assert one(hs(newField=["x"])).unmodelled == ("a header condition was not understood",)
    assert one(hs(newField=None)).unmodelled == ()


@pytest.mark.parametrize(
    "ports",
    [["0-10"], ["80-79"], ["1-65536"], ["a-b"], ["1-2-3"], [True], [None], "80", [{"a": 1}]],
)
def test_unreadable_ports_make_the_condition_unreadable_and_the_line_wide(ports: Any) -> None:
    rule = one(hs(ipProtocols=["TCP"], dstPorts=ports))
    assert rule.unmodelled == (NOTE_UNREADABLE,)
    assert rule.sources.matches_any and rule.services.matches_any


# -- the tree: and, or, not, references -------------------------------------------------------


def test_and_of_two_header_spaces_intersects_networks_and_ports() -> None:
    rule = one(
        and_(
            hs(srcIps=ipw("10.0.0.0/8"), ipProtocols=["TCP"], dstPorts=["1-1000"]),
            hs(srcIps=ipw("10.1.0.0/16"), ipProtocols=["TCP"], dstPorts=["900-2000"]),
        )
    )
    assert rule.sources.describe() == "10.1.0.0/16"
    assert svc(rule) == "tcp/900-1000"


def test_and_of_disjoint_conditions_matches_nothing() -> None:
    assert rules_of(and_(hs(srcIps=ipw("10.0.0.0/8")), hs(srcIps=ipw("192.0.2.0/24")))) == ()
    assert rules_of(and_(hs(ipProtocols=["TCP"]), hs(ipProtocols=["UDP"]))) == ()
    assert (
        rules_of(
            and_(
                hs(ipProtocols=["TCP"], dstPorts=["80-80"]),
                hs(ipProtocols=["TCP"], dstPorts=["443-443"]),
            )
        )
        == ()
    )


def test_or_keeps_alternatives_that_differ_in_two_places() -> None:
    found = rules_of(
        or_(
            hs(srcIps=ipw("192.0.2.0/24"), ipProtocols=["TCP"], dstPorts=["80-80"]),
            hs(srcIps=ipw("198.51.100.0/24"), ipProtocols=["UDP"], dstPorts=["53-53"]),
        )
    )
    assert [(r.sources.describe(), svc(r)) for r in found] == [
        ("192.0.2.0/24", "tcp/80"),
        ("198.51.100.0/24", "udp/53"),
    ]
    assert [r.position for r in found] == [1, 2]
    assert found[1].name == "line (part 2)"


def test_or_of_networks_differing_only_in_source_joins_them() -> None:
    found = rules_of(or_(hs(srcIps=ipw("192.0.2.0/25")), hs(srcIps=ipw("192.0.2.128/25"))))
    assert [r.sources.describe() for r in found] == ["192.0.2.0/24"]


def test_alternatives_are_not_joined_when_the_union_could_not_be_said_exactly() -> None:
    found = rules_of(
        or_(
            hs(notSrcIps=ipw("192.0.2.0/24"), dstPorts=["80-80"], ipProtocols=["TCP"]),
            hs(srcIps=ipw("10.0.0.0/8"), dstPorts=["80-80"], ipProtocols=["TCP"]),
        )
    )
    assert len(found) == 2
    assert sorted(r.sources.negated for r in found) == [False, True]


def test_an_empty_or_is_a_condition_batfish_could_not_model() -> None:
    assert one(or_()).unmodelled == (NOTE_NEVER,)


def test_not_of_a_plain_address_condition_is_exact() -> None:
    rule = one(not_(src_ip(ipw("192.0.2.0/24"))))
    assert rule.sources.negated and rule.sources.describe() == "anything except 192.0.2.0/24"
    assert rule.unmodelled == ()
    back = one(not_(not_(src_ip(ipw("192.0.2.0/24")))))
    assert back.sources.describe() == "192.0.2.0/24" and not back.sources.negated
    assert one(not_(dst_ip(ipw("192.0.2.1")))).destinations.negated


@pytest.mark.parametrize(
    "operand",
    [
        hs(dstPorts=["80-80"], ipProtocols=["TCP"]),
        or_(src_ip(ipw("192.0.2.1")), dst_ip(ipw("192.0.2.2"))),
        and_(src_ip(ipw("192.0.2.1")), dst_ip(ipw("192.0.2.2"))),
        hs(srcIps=ipw("192.0.2.1"), srcPorts=["80-80"]),
        FALSE,
        src_ip(ipw("0.0.0.0/0")),
    ],
)
def test_not_of_anything_else_is_true_and_says_so(operand: Any) -> None:
    rule = one(not_(operand))
    assert rule.sources.matches_any and rule.destinations.matches_any and rule.services.matches_any
    assert NOTE_NEGATION in rule.unmodelled or NOTE_NEVER in rule.unmodelled


def test_not_of_nothing_is_everything_and_exact() -> None:
    nothing = hs(notSrcIps=ipw("0.0.0.0/0"))  # excludes every source: matches nothing
    assert rules_of(nothing) == ()
    for everything in (not_(nothing), hs(notSrcIps=ipw("0.0.0.0/0"), negate=True)):
        rule = one(everything)
        assert rule.sources.matches_any and rule.services.matches_any and rule.unmodelled == ()


def test_a_negated_header_space_is_read_as_a_not() -> None:
    rule = one(hs(srcIps=ipw("192.0.2.0/24"), negate=True))
    assert rule.sources.negated
    wide = one(hs(ipProtocols=["TCP"], negate=True))
    assert wide.services.matches_any and NOTE_NEGATION in wide.unmodelled


def test_two_negated_sources_combine_into_one_negation() -> None:
    rule = one(and_(not_(src_ip(ipw("192.0.2.0/24"))), not_(src_ip(ipw("198.51.100.0/24")))))
    assert rule.sources.negated
    assert [str(n) for n in rule.sources.networks] == ["192.0.2.0/24", "198.51.100.0/24"]
    assert rule.unmodelled == ()


def test_a_negated_source_with_a_list_keeps_the_list_and_says_the_exclusion_is_not_applied() -> (
    None
):
    rule = one(and_(not_(src_ip(ipw("192.0.2.0/25"))), src_ip(ipw("192.0.2.0/24"))))
    assert rule.sources.describe() == "192.0.2.0/24"
    assert rule.unmodelled == (NOTE_EXCLUSION,)


def test_an_unresolved_name_combined_with_a_list_keeps_the_list() -> None:
    rule = one(and_(src_ip(ref("gone")), src_ip(ipw("192.0.2.0/24"))))
    assert rule.sources.describe() == "192.0.2.0/24"
    assert rule.unmodelled == (
        "an address name that could not be resolved was combined with a list",
    )


def test_a_negated_source_with_an_unresolved_one_keeps_the_unresolved_name() -> None:
    for parts in (
        [not_(src_ip(ipw("192.0.2.0/24"))), src_ip(ref("gone"))],
        [src_ip(ref("gone")), not_(src_ip(ipw("192.0.2.0/24")))],
    ):
        rule = one(and_(*parts))
        assert rule.sources.unresolved == ("gone",) and not rule.sources.negated


def test_false_is_a_condition_dropped_not_a_line_dropped() -> None:
    assert one(FALSE).unmodelled == (NOTE_NEVER,)
    both = one(or_(src_ip(ipw("192.0.2.1")), FALSE))
    assert both.sources.matches_any  # the real device may permit what Batfish could not model
    assert both.unmodelled == (NOTE_NEVER,)


def test_a_class_nobody_knows_is_a_noted_condition() -> None:
    rule = one(simple("MatchSomethingNew"))
    assert rule.unmodelled == ("a condition of kind MatchSomethingNew was not understood",)
    hostile = one({"class": "x.y." + "bad name \n" * 3})
    assert hostile.unmodelled == ("a condition of kind unknown was not understood",)


def test_traffic_the_device_sends_itself_and_denied_by_are_noted() -> None:
    assert "traffic the device itself sends" in one(simple("OriginatingFromDevice")).unmodelled[0]
    assert "another filter denies" in one(simple("DeniedByAcl", aclName="X")).unmodelled[0]


def test_permitted_by_another_filter_takes_its_permit_lines_only() -> None:
    model = device(
        {
            "P": acl(
                line(
                    "PERMIT",
                    and_(
                        simple("PermittedByAcl", aclName="INNER"),
                        hs(dstPorts=["80-80"], ipProtocols=["TCP"]),
                    ),
                )
            ),
            "INNER": acl(
                line("DENY", hs(srcIps=ipw("192.0.2.9")), "deny"),
                line("PERMIT", hs(srcIps=ipw("192.0.2.0/24")), "permit"),
                line("PERMIT", hs(srcIps=ipw("198.51.100.0/24")), "permit2"),
            ),
        }
    )
    (rule,) = [r for r in extract_device(model).rules if r.policy == "P"]
    assert rule.sources.describe() == "192.0.2.0/24, 198.51.100.0/24"  # the deny is not applied
    assert svc(rule) == "tcp/80"


def test_a_shared_filter_is_read_again_for_each_kind_of_policy() -> None:
    inner = acl(
        line(
            "PERMIT", and_(hs(dstPorts=["80-80"]), simple("MatchSrcInterface", srcInterfaces=["e"]))
        )
    )
    model = device(
        {
            "A-zone": acl(line("PERMIT", simple("PermittedByAcl", aclName="INNER"))),
            "B-plain": acl(line("PERMIT", simple("PermittedByAcl", aclName="INNER"))),
            "INNER": inner,
        },
        zones={"x": {"name": "x", "toZonePolicies": {"y": "A-zone"}}},
        filters=[InterfaceFilter("e", "in", "B-plain")],
    )
    by_policy = {r.policy: r for r in extract_device(model).rules if r.policy != "INNER"}
    assert by_policy["A-zone"].unmodelled == ()
    assert by_policy["B-plain"].unmodelled == (
        "a condition on the incoming interface was not applied",
    )


def test_a_reference_to_a_filter_batfish_did_not_report_is_wide_and_noted() -> None:
    rule = one(simple("PermittedByAcl", aclName="nope"))
    assert rule.sources.matches_any
    assert rule.unmodelled == ("the line refers to a filter Batfish did not report",)


def test_filters_that_refer_to_each_other_do_not_loop() -> None:
    model = device(
        {
            "P": acl(line("PERMIT", simple("PermittedByAcl", aclName="A"))),
            "A": acl(line("PERMIT", simple("PermittedByAcl", aclName="B"))),
            "B": acl(line("PERMIT", simple("PermittedByAcl", aclName="A"))),
        }
    )
    result = extract_device(model)
    assert all(r.sources.matches_any for r in result.rules)
    assert any("refer back to each other" in " ".join(r.unmodelled) for r in result.rules)


def test_a_filter_with_no_permit_lines_permits_nothing_as_modelled() -> None:
    model = device(
        {
            "P": acl(line("PERMIT", simple("PermittedByAcl", aclName="D"))),
            "D": acl(line("DENY", TRUE)),
        }
    )
    (rule,) = [r for r in extract_device(model).rules if r.policy == "P"]
    assert rule.unmodelled == (NOTE_NEVER,)  # not silently narrowed to nothing


# -- limits ----------------------------------------------------------------------------------


def test_too_many_alternatives_are_merged_into_one_wider_rule_and_noted() -> None:
    parts = [
        hs(srcIps=ipw(f"10.{2 * i}.0.0/16"), ipProtocols=["TCP"], dstPorts=[f"{i + 1}-{i + 1}"])
        for i in range(MAX_ALTERNATIVES + 1)
    ]
    (rule,) = rules_of(or_(*parts))
    assert NOTE_MERGED in rule.unmodelled
    assert len(rule.sources.networks) == MAX_ALTERNATIVES + 1
    assert rule.services.services[0].port_count == MAX_ALTERNATIVES + 1


def test_as_many_alternatives_as_the_limit_stay_separate() -> None:
    parts = [
        hs(srcIps=ipw(f"10.{2 * i}.0.0/16"), ipProtocols=["TCP"], dstPorts=[f"{i + 1}-{i + 1}"])
        for i in range(MAX_ALTERNATIVES)
    ]
    found = rules_of(or_(*parts))
    assert len(found) == MAX_ALTERNATIVES
    assert all(NOTE_MERGED not in r.unmodelled for r in found)


def test_merging_keeps_a_negated_side_wide_not_narrow() -> None:
    parts = [
        hs(notSrcIps=ipw(f"10.{2 * i}.0.0/16"), ipProtocols=["TCP"], dstPorts=[f"{i + 1}-{i + 1}"])
        for i in range(MAX_ALTERNATIVES + 1)
    ]
    (rule,) = rules_of(or_(*parts))
    assert rule.sources.matches_any


def test_a_line_that_takes_too_many_steps_is_one_as_wide_as_it_can_be() -> None:
    wide = one(and_(*[TRUE] * MAX_STEPS))
    assert wide.unmodelled == (NOTE_TOO_COMPLEX,)
    assert wide.sources.matches_any and wide.services.matches_any
    assert one(and_(*[TRUE] * 100)).unmodelled == ()


def test_the_step_limit_is_per_line_not_per_policy() -> None:
    model = device({"P": acl(*[line("PERMIT", and_(*[TRUE] * 20_000), f"l{i}") for i in range(4)])})
    assert all(r.unmodelled == () for r in extract_device(model).rules)


# -- malformed answers ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "cond",
    [
        None,
        "text",
        [],
        {},
        {"class": 3},
        {"class": CLS + "acl.AndMatchExpr", "conjuncts": "x"},
        {"class": CLS + "acl.OrMatchExpr", "disjuncts": [3]},
        {"class": CLS + "acl.NotMatchExpr"},
        {"class": CLS + "acl.MatchHeaderSpace", "headerSpace": []},
        {"class": CLS + "acl.MatchSourceIp", "ips": "x"},
        {"class": CLS + "acl.MatchSourceIp", "ips": {"class": CLS + "IpWildcardIpSpace"}},
        {"class": CLS + "acl.PermittedByAcl", "aclName": 4},
        hs(srcIps={"class": CLS + "IpWildcardSetIpSpace", "whitelist": "x"}),
        hs(srcIps={"class": CLS + "IpSpaceReference", "name": None}),
        hs(ipProtocols="TCP"),
        hs(ipProtocols=[3]),
    ],
)
def test_a_condition_that_cannot_be_read_keeps_the_line_as_wide_as_possible(cond: Any) -> None:
    model = device({"P": acl(line("PERMIT", cond))})
    (rule,) = extract_device(model).rules.rules
    assert rule.permits and rule.unmodelled == (NOTE_UNREADABLE,)
    assert rule.sources.matches_any and rule.destinations.matches_any and rule.services.matches_any


def test_a_line_with_no_usable_action_is_a_gap_and_the_others_go_on() -> None:
    model = device(
        {
            "P": {
                "lines": [
                    line("PERMIT", hs(dstPorts=["80-80"], ipProtocols=["TCP"]), "good"),
                    {"class": CLS + "AclAclLine", "aclName": "X", "name": "composite"},
                    line("ALLOW", TRUE, "odd action"),
                    "not a line",
                    {"action": "PERMIT", "name": "no condition"},
                    line("DENY", TRUE, "last"),
                ]
            }
        }
    )
    result = extract_device(model)
    assert [r.name for r in result.rules] == ["good", "last"]
    assert [r.position for r in result.rules] == [1, 2]
    assert [n.kind for n in result.gaps] == [NoteKind.UNREADABLE_LINE] * 4
    assert all(n.is_gap and "line" in n.text for n in result.gaps)
    assert "composite" not in " ".join(n.text for n in result.notes)  # no quoted configuration


def test_a_policy_whose_lines_are_not_a_list_is_a_gap() -> None:
    result = extract_device(device({"P": {"lines": "x"}, "Q": {}}))
    assert result.rules.rules == ()
    assert [n.policy for n in result.gaps] == ["P", "Q"]


def test_a_zone_entry_of_the_wrong_shape_is_ignored_not_fatal() -> None:
    model = device(
        {"P": acl(line("PERMIT", TRUE))},
        zones={"a": {"toZonePolicies": "x"}, "b": {"toZonePolicies": {"c": 7}}, "c": {}},
    )
    assert len(extract_device(model).rules) == 1


# -- names and positions --------------------------------------------------------------------


def test_rule_names_are_unique_within_a_policy_and_stable() -> None:
    model = device(
        {
            "P": acl(
                line("PERMIT", hs(dstPorts=["1-1"], ipProtocols=["TCP"]), "same"),
                line("PERMIT", hs(dstPorts=["2-2"], ipProtocols=["TCP"]), "same"),
                line("PERMIT", hs(dstPorts=["3-3"], ipProtocols=["TCP"]), "same (#2)"),
                line("PERMIT", TRUE, None),
                line("PERMIT", TRUE, "  "),
            )
        }
    )
    names = [r.name for r in extract_device(model).rules]
    assert len(set(names)) == 5 == len(names)
    assert names[:2] == ["same", "same (#2)"]
    assert names[3:] == ["line 4", "line 5"]


def test_an_odd_or_long_line_name_is_made_printable_and_cut() -> None:
    (rule,) = extract_device(
        device({"P": acl(line("PERMIT", TRUE, " x\ty" + "z" * 400))})
    ).rules.rules
    assert rule.name.isprintable() and len(rule.name) <= 255 and rule.name.startswith("x?y")


def test_positions_count_the_rules_not_the_lines() -> None:
    model = device(
        {
            "P": acl(
                line(
                    "PERMIT",
                    or_(
                        hs(srcIps=ipw("192.0.2.1"), dstPorts=["1-1"]),
                        hs(srcIps=ipw("198.51.100.1"), dstPorts=["2-2"]),
                    ),
                ),
                line("DENY", hs(), "last"),
            )
        }
    )
    assert [(r.position, r.name) for r in extract_device(model).rules] == [
        (1, "line"),
        (2, "line (part 2)"),
        (3, "last"),
    ]


def test_a_name_made_for_a_second_alternative_never_collides_with_a_real_one() -> None:
    two = or_(
        hs(srcIps=ipw("192.0.2.1"), dstPorts=["1-1"]),
        hs(srcIps=ipw("198.51.100.1"), dstPorts=["2-2"]),
    )
    model = device({"P": acl(line("PERMIT", two, "l"), line("PERMIT", TRUE, "l (part 2)"))})
    names = [r.name for r in extract_device(model).rules]
    assert len(set(names)) == len(names) == 3


def test_zone_names_are_made_printable() -> None:
    model = device(
        {"P": acl(line("PERMIT", TRUE))},
        zones={"a\n": {"name": "a\n", "toZonePolicies": {" ": "P"}}},
        filters=[],
    )
    (rule,) = extract_device(model).rules.rules
    assert rule.source_zones.names == ("a?",) and rule.destination_zones.names == ("(unnamed)",)


# -- several devices, and the service ---------------------------------------------------------


def test_devices_are_extracted_together_and_in_rule_order() -> None:
    a = device({"P": acl(line("PERMIT", hs()))}, node="b-fw")
    b = device(
        {"Q": acl(line("PERMIT", hs()))}, node="a-fw", filters=[InterfaceFilter("e", "in", "Q")]
    )
    result = extract_rules([a, b])
    assert result.rules.devices == ("a-fw", "b-fw")
    assert len(result.filters) == 2
    assert combine([]).rules.rules == ()


class FakeService:
    def __init__(self, models: Mapping[str, DeviceModel | Exception]) -> None:
        self.models = models
        self.asked: list[tuple[str, str, str]] = []

    def device_model(self, network: str, snapshot: str, node: str) -> DeviceModel:
        self.asked.append((network, snapshot, node))
        found = self.models[node]
        if isinstance(found, Exception):
            raise found
        return found


def test_a_snapshot_is_extracted_device_by_device() -> None:
    service = FakeService(
        {
            "a": device({"P": acl(line("PERMIT", hs()))}, node="a"),
            "b": device({"P": acl(line("DENY", hs()))}, node="b"),
        }
    )
    result = extract_snapshot(service, "terminus", "snap1", ["a", "b", "a"])  # type: ignore[arg-type]
    assert [(r.device, r.action) for r in result.rules] == [
        ("a", Action.PERMIT),
        ("b", Action.DENY),
    ]
    assert service.asked == [("terminus", "snap1", "a"), ("terminus", "snap1", "b")]


def test_a_device_whose_model_cannot_be_read_is_a_gap_and_the_rest_go_on() -> None:
    secret = "SYNTHETIC-fake-secret-text"  # noqa: S105 (proves an error's text is not repeated)
    service = FakeService(
        {
            "a": device({"P": acl(line("PERMIT", hs()))}, node="a"),
            "bad": BatfishAnswerError(f"text with {secret}"),
        }
    )
    result = extract_snapshot(service, "terminus", "snap1", ["a", "bad"])  # type: ignore[arg-type]
    assert [r.device for r in result.rules] == ["a"]
    (gap,) = result.gaps
    assert (gap.kind, gap.device, gap.is_gap) == (NoteKind.DEVICE_FAILED, "bad", True)
    assert "BatfishAnswerError" in gap.text and secret not in gap.text


def test_an_unreachable_service_stops_the_extraction() -> None:
    service = FakeService({"a": BatfishUnavailable("down")})
    with pytest.raises(BatfishUnavailable):
        extract_snapshot(service, "terminus", "snap1", ["a"])  # type: ignore[arg-type]


def test_a_snapshot_of_no_devices_has_no_rules() -> None:
    result = extract_snapshot(FakeService({}), "terminus", "snap1", [])  # type: ignore[arg-type]
    assert isinstance(result, Extraction) and result.rules.rules == () and result.notes == ()


def test_sets_built_here_are_the_rule_models_own() -> None:
    rule = one(hs(srcIps=ipw("192.0.2.0/24")))
    assert isinstance(rule.sources, AddressSet) and isinstance(rule.services, ServiceSet)
    assert rule.services.matches_any and RuleProtocol.TCP not in {
        s.protocol for s in rule.services.services
    }
