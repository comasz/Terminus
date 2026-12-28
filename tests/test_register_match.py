# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import dataclasses
import json
import random
from datetime import date
from ipaddress import ip_network
from typing import Any

import pytest

from terminus.envmodel.model import EnvironmentModel, build_environment_model
from terminus.register import (
    Entry,
    EntryState,
    EnvironmentEndpoint,
    NetworkEndpoint,
    PortRange,
    Protocol,
    Register,
    ReviewRules,
    Service,
    ZoneEndpoint,
    review_register,
)
from terminus.register.match import FlowQuery, Party, RegisterMatcher
from terminus.settings import (
    DeviceSettings,
    EnvironmentSettings,
    NetBoxRule,
    NetBoxSettings,
    Settings,
    SubnetMapping,
    ZoneMapping,
    ZonePatterns,
)

RULES = ReviewRules(30, 366, 16, 48, 1000)
TODAY = date(2026, 6, 1)
TCP_443 = Service(Protocol.TCP, (PortRange(443, 443),))
DEVICES = (
    DeviceSettings(name="fw-1", vendor="panos", address="fw-1.example.com"),
    DeviceSettings(name="fw-2", vendor="ios", address="192.0.2.20"),
)


def build_model(
    subnets: tuple[tuple[str, str], ...] = (
        ("10.1.0.0/16", "prod"),
        ("10.2.0.0/16", "dev"),
        ("10.2.9.0/24", "prod"),
    ),
    zones: tuple[tuple[str, str, str], ...] = (("dmz", "fw-1", "prod"),),
    patterns: tuple[ZonePatterns, ...] = (),
) -> EnvironmentModel:
    env = dataclasses.replace(
        EnvironmentSettings(),
        subnets=tuple(SubnetMapping(net, name) for net, name in subnets),
        zones=tuple(ZoneMapping(zone, name, device) for zone, device, name in zones),
        zone_patterns=patterns,
    )
    return build_environment_model(Settings(devices=DEVICES, environments=env))


def entry(entry_id: str = "e1", **changes: Any) -> Entry:
    base = Entry(
        id=entry_id,
        source=NetworkEndpoint(ip_network("192.0.2.0/24")),
        destination=NetworkEndpoint(ip_network("198.51.100.0/24")),
        services=(TCP_443,),
        owner="Example Team",
        reason="Example reason.",
        reference="",
        approved=date(2026, 1, 1),
        expires=date(2026, 12, 31),
    )
    return dataclasses.replace(base, **changes)


def matcher(
    *entries: Entry, model: EnvironmentModel | None = None, day: date = TODAY
) -> RegisterMatcher:
    review = review_register(Register(entries), day, RULES)
    return RegisterMatcher(review, model or build_model())


def query(
    source: Party | str = "192.0.2.10",
    destination: Party | str = "198.51.100.5",
    service: Service = TCP_443,
) -> FlowQuery:
    src = Party.of(source) if isinstance(source, str) else source
    dst = Party.of(destination) if isinstance(destination, str) else destination
    return FlowQuery(src, dst, service)


# --- networks ---------------------------------------------------------------------------


def test_host_inside_both_networks_is_approved() -> None:
    result = matcher(entry()).match(query())
    assert result.approved
    assert [r.entry.id for r in result.holding] == ["e1"]
    assert result.expired == () and result.not_yet_approved == ()


def test_network_equal_to_the_endpoint_is_covered() -> None:
    assert matcher(entry()).is_approved(query("192.0.2.0/24", "198.51.100.0/24"))


def test_wider_network_is_not_covered() -> None:
    m = matcher(entry())
    assert not m.is_approved(query("192.0.2.0/23", "198.51.100.5"))
    assert not m.is_approved(query("192.0.2.10", "198.51.100.0/23"))
    assert not m.is_approved(query("0.0.0.0/0", "198.51.100.5"))


def test_network_next_door_is_not_covered() -> None:
    m = matcher(entry())
    assert not m.is_approved(query("192.0.3.10", "198.51.100.5"))
    assert not m.is_approved(query("192.0.2.10", "198.51.101.5"))


def test_direction_matters() -> None:
    assert not matcher(entry()).is_approved(query("198.51.100.5", "192.0.2.10"))


def test_ip_versions_do_not_mix() -> None:
    e = entry(source=NetworkEndpoint(ip_network("2001:db8::/32")))
    m = matcher(e)
    assert m.is_approved(query("2001:db8::5", "198.51.100.5"))
    assert not m.is_approved(query("192.0.2.10", "198.51.100.5"))


def test_ipv6_network_inside_a_v4_looking_number_is_not_confused() -> None:
    # ::c000:200 has the same low bits as 192.0.2.0 but is not IPv4.
    assert not matcher(entry()).is_approved(query("::c000:20a", "198.51.100.5"))


def test_ipv4_mapped_address_is_read_as_ipv4() -> None:
    assert matcher(entry()).is_approved(query("::ffff:192.0.2.10", "::ffff:198.51.100.5"))


def test_ipv4_mapped_flow_does_not_match_an_ipv6_entry_by_accident() -> None:
    e = entry(source=NetworkEndpoint(ip_network("::ffff:0:0/96")))
    # An entry cannot hold a mapped network (the parser refuses it); a hand-built one still
    # must not approve unrelated IPv4 traffic.
    assert not matcher(e).is_approved(query("192.0.2.10", "198.51.100.5"))


def test_party_without_network_matches_no_network_endpoint() -> None:
    assert not matcher(entry()).is_approved(query(Party(zone="dmz"), "198.51.100.5"))
    assert not matcher(entry()).is_approved(query(Party(), Party()))


# --- services ---------------------------------------------------------------------------


def test_other_port_or_protocol_is_not_covered() -> None:
    m = matcher(entry())
    assert not m.is_approved(query(service=Service(Protocol.TCP, (PortRange(444, 444),))))
    assert not m.is_approved(query(service=Service(Protocol.UDP, (PortRange(443, 443),))))
    assert not m.is_approved(query(service=Service(Protocol.ICMP)))


def test_port_range_inside_an_approved_range() -> None:
    e = entry(services=(Service(Protocol.TCP, (PortRange(8000, 8100),)),))
    m = matcher(e)
    assert m.is_approved(query(service=Service(Protocol.TCP, (PortRange(8010, 8020),))))
    assert not m.is_approved(query(service=Service(Protocol.TCP, (PortRange(7990, 8020),))))


def test_icmp_entry_covers_icmp_only() -> None:
    e = entry(services=(Service(Protocol.ICMP),))
    m = matcher(e)
    assert m.is_approved(query(service=Service(Protocol.ICMP)))
    assert not m.is_approved(query(service=Service(Protocol.ICMPV6)))


# --- zones ------------------------------------------------------------------------------


def zone_entry(zone: str = "dmz", device: str | None = None, **changes: Any) -> Entry:
    return entry(
        source=ZoneEndpoint(zone, device),
        destination=NetworkEndpoint(ip_network("198.51.100.0/24")),
        **changes,
    )


def test_zone_without_device_matches_that_zone_on_any_device() -> None:
    m = matcher(zone_entry())
    assert m.is_approved(query(Party.of("192.0.2.10", zone="dmz", device="fw-1")))
    assert m.is_approved(query(Party.of("192.0.2.10", zone="dmz", device="fw-2")))
    assert m.is_approved(query(Party(zone="dmz")))


def test_zone_names_are_compared_without_case() -> None:
    assert matcher(zone_entry("DMZ")).is_approved(query(Party(zone="dmz")))
    assert matcher(zone_entry("dmz")).is_approved(query(Party(zone="DmZ")))


def test_zone_with_device_needs_that_device() -> None:
    m = matcher(zone_entry(device="fw-1"))
    assert m.is_approved(query(Party(zone="dmz", device="fw-1")))
    assert m.is_approved(query(Party(zone="dmz", device="FW-1")))
    assert not m.is_approved(query(Party(zone="dmz", device="fw-2")))
    assert not m.is_approved(query(Party(zone="dmz")))  # device not known: not covered


def test_other_zone_is_not_covered() -> None:
    assert not matcher(zone_entry()).is_approved(query(Party(zone="dmz2")))
    assert not matcher(zone_entry()).is_approved(query(Party(zone="dm")))
    assert not matcher(zone_entry()).is_approved(query(Party.of("192.0.2.10")))


def test_zone_to_zone_entry_covers_a_rule_with_any_address() -> None:
    e = entry(source=ZoneEndpoint("dmz"), destination=ZoneEndpoint("inside"))
    assert matcher(e).is_approved(query(Party(zone="dmz"), Party(zone="inside")))
    assert not matcher(e).is_approved(query(Party(zone="inside"), Party(zone="dmz")))


# --- environments -----------------------------------------------------------------------


def env_entry(source: str = "prod", destination: str = "dev", **changes: Any) -> Entry:
    return entry(
        source=EnvironmentEndpoint(source), destination=EnvironmentEndpoint(destination), **changes
    )


def test_hosts_in_the_named_environments_are_covered() -> None:
    assert matcher(env_entry()).is_approved(query("10.1.5.5", "10.2.5.5"))


def test_wrong_environment_is_not_covered() -> None:
    m = matcher(env_entry())
    assert not m.is_approved(query("10.2.5.5", "10.2.6.6"))
    assert not m.is_approved(query("10.1.5.5", "10.1.6.6"))
    assert not m.is_approved(query("10.2.5.5", "10.1.5.5"))


def test_address_in_no_environment_matches_no_environment_endpoint() -> None:
    assert not matcher(env_entry()).is_approved(query("203.0.113.9", "10.2.5.5"))
    assert not matcher(env_entry()).is_approved(query("10.1.5.5", "203.0.113.9"))


def test_network_wholly_inside_an_environment_is_covered() -> None:
    assert matcher(env_entry()).is_approved(query("10.1.0.0/24", "10.2.0.0/24"))


def test_network_wider_than_the_mapped_subnet_is_not_covered() -> None:
    assert not matcher(env_entry()).is_approved(query("10.0.0.0/8", "10.2.5.5"))


def test_network_that_contains_a_part_of_another_environment_is_not_covered() -> None:
    # 10.2.0.0/16 is dev, but 10.2.9.0/24 inside it is prod.
    m = matcher(env_entry("dev", "prod"))
    assert not m.is_approved(query("10.2.0.0/16", "10.1.5.5"))
    assert m.is_approved(query("10.2.5.0/24", "10.1.5.5"))
    assert not matcher(env_entry("prod", "prod")).is_approved(query("10.2.9.5", "10.2.0.0/16"))


def test_more_specific_mapping_wins_for_a_host() -> None:
    m = matcher(env_entry("prod", "prod"))
    assert m.is_approved(query("10.2.9.5", "10.1.1.1"))


def test_zone_placed_by_the_model_covers_an_environment_entry() -> None:
    m = matcher(env_entry())
    assert m.is_approved(query(Party(zone="dmz", device="fw-1"), "10.2.5.5"))


def test_zone_is_not_placed_without_a_device() -> None:
    assert not matcher(env_entry()).is_approved(query(Party(zone="dmz"), "10.2.5.5"))


def test_zone_of_another_device_is_not_placed() -> None:
    m = matcher(env_entry())
    assert not m.is_approved(query(Party(zone="dmz", device="fw-2"), "10.2.5.5"))


def test_zone_name_inference_places_a_zone() -> None:
    model = build_model(zones=(), patterns=(ZonePatterns("prod", ("prd",)),))
    m = matcher(env_entry(), model=model)
    assert m.is_approved(query(Party(zone="prd-web", device="fw-1"), "10.2.5.5"))


def test_address_and_zone_in_different_environments_place_nothing() -> None:
    m = matcher(env_entry("prod", "dev"))
    # The address is dev, the zone prod: the party is in no one environment.
    assert not m.is_approved(query(Party.of("10.2.5.5", zone="dmz", device="fw-1"), "10.2.6.6"))
    m2 = matcher(env_entry("dev", "dev"))
    assert not m2.is_approved(query(Party.of("10.2.5.5", zone="dmz", device="fw-1"), "10.2.6.6"))


def test_address_and_zone_in_the_same_environment_agree() -> None:
    m = matcher(env_entry("prod", "dev"))
    assert m.is_approved(query(Party.of("10.1.5.5", zone="dmz", device="fw-1"), "10.2.6.6"))


def test_unplaced_zone_does_not_hide_a_placed_address() -> None:
    m = matcher(env_entry("prod", "dev"))
    assert m.is_approved(query(Party.of("10.1.5.5", zone="other", device="fw-1"), "10.2.6.6"))


def test_placed_zone_alone_cannot_rescue_a_network_spanning_environments() -> None:
    m = matcher(env_entry("prod", "dev"))
    spanning = Party.of("10.2.0.0/16", zone="dmz", device="fw-1")
    assert not m.is_approved(query(spanning, "10.2.6.6"))


def test_wide_network_overlapping_placed_networks_is_not_rescued_by_its_zone() -> None:
    m = matcher(env_entry("prod", "dev"))
    wide = Party.of("10.0.0.0/8", zone="dmz", device="fw-1")
    assert not m.is_approved(query(wide, "10.2.6.6"))


def test_address_placed_nowhere_takes_the_environment_of_its_zone() -> None:
    m = matcher(env_entry("prod", "dev"))
    assert m.is_approved(query(Party.of("203.0.113.9", zone="dmz", device="fw-1"), "10.2.6.6"))
    assert m.is_approved(query(Party.of("203.0.113.0/24", zone="dmz", device="fw-1"), "10.2.6.6"))


def test_environment_and_network_entries_are_independent() -> None:
    e = entry(source=EnvironmentEndpoint("prod"))
    m = matcher(e)
    assert not m.is_approved(query("192.0.2.10", "198.51.100.5"))  # not placed in prod


# --- states -----------------------------------------------------------------------------


def test_expired_entry_does_not_approve_but_is_reported() -> None:
    e = entry(expires=date(2026, 5, 31))
    result = matcher(e).match(query())
    assert not result.approved
    assert result.holding == ()
    assert [r.entry.id for r in result.expired] == ["e1"]
    assert result.expired[0].state is EntryState.EXPIRED


def test_entry_not_yet_approved_does_not_approve_but_is_reported() -> None:
    e = entry(approved=date(2026, 6, 2))
    result = matcher(e).match(query())
    assert not result.approved
    assert [r.entry.id for r in result.not_yet_approved] == ["e1"]


def test_last_day_still_approves() -> None:
    e = entry(expires=TODAY)
    result = matcher(e).match(query())
    assert result.approved
    assert result.holding[0].state is EntryState.EXPIRING_SOON


def test_the_day_is_the_reviews_day() -> None:
    e = entry(expires=date(2026, 6, 30))
    assert matcher(e, day=date(2026, 6, 30)).is_approved(query())
    assert not matcher(e, day=date(2026, 7, 1)).is_approved(query())


def test_concerns_do_not_stop_an_entry_approving() -> None:
    wide = entry(source=NetworkEndpoint(ip_network("192.0.0.0/8")))
    result = matcher(wide).match(query())
    assert result.approved
    assert result.holding[0].concerns


def test_one_holding_entry_is_enough_beside_an_expired_one() -> None:
    old = entry("old", expires=date(2026, 1, 31))
    new = entry("new")
    result = matcher(old, new).match(query())
    assert result.approved
    assert [r.entry.id for r in result.holding] == ["new"]
    assert [r.entry.id for r in result.expired] == ["old"]


def test_entries_are_listed_in_file_order() -> None:
    result = matcher(entry("b"), entry("a"), entry("c")).match(query())
    assert [r.entry.id for r in result.holding] == ["b", "a", "c"]


def test_a_query_is_not_covered_by_adding_up_two_entries() -> None:
    first = entry("a", source=NetworkEndpoint(ip_network("192.0.2.0/25")))
    second = entry("b", source=NetworkEndpoint(ip_network("192.0.2.128/25")))
    m = matcher(first, second)
    assert m.is_approved(query("192.0.2.1", "198.51.100.5"))
    assert m.is_approved(query("192.0.2.200", "198.51.100.5"))
    assert not m.is_approved(query("192.0.2.0/24", "198.51.100.5"))


def test_entry_with_two_services_covers_either() -> None:
    e = entry(services=(TCP_443, Service(Protocol.UDP, (PortRange(53, 53),))))
    m = matcher(e)
    assert m.is_approved(query())
    assert m.is_approved(query(service=Service(Protocol.UDP, (PortRange(53, 53),))))
    assert not m.is_approved(query(service=Service(Protocol.UDP, (PortRange(54, 54),))))


def test_empty_register_approves_nothing() -> None:
    result = matcher().match(query())
    assert not result.approved
    assert result.holding == result.expired == result.not_yet_approved == ()


def test_match_keeps_the_query_and_exposes_the_review() -> None:
    m = matcher(entry())
    q = query()
    assert m.match(q).query is q
    assert m.review.day == TODAY


# --- the model's own answers are not changed --------------------------------------------


@pytest.mark.parametrize("name", ["prod", "dev"])
def test_environment_names_are_matched_exactly(name: str) -> None:
    other = "PROD" if name == "prod" else "DEV"
    e = entry(source=EnvironmentEndpoint(other), destination=EnvironmentEndpoint(name))
    assert not matcher(e).is_approved(query("10.1.5.5", "10.2.5.5"))


# --- a slow reading of "every address is in the environment" ------------------------------


def _netbox_page_fetcher(prefixes: list[tuple[str, str]]) -> Any:
    """Serves synthetic NetBox prefixes; a tag "tagged-<env>" is mapped to <env> by the rules."""
    items = [
        {
            "id": number,
            "prefix": cidr,
            "status": {"value": "active"},
            "vrf": None,
            "tenant": None,
            "tags": [{"id": 1, "name": tag, "slug": tag, "color": "aa1409"}] if tag else [],
        }
        for number, (cidr, tag) in enumerate(prefixes, start=1)
    ]

    def fetch(endpoint: Any, limit: int, offset: int) -> bytes:
        rows = items if endpoint.value == "prefixes" else []
        return json.dumps({"count": len(rows), "results": rows[offset : offset + limit]}).encode()

    return fetch


def test_environment_endpoint_never_covers_more_than_an_address_by_address_reading() -> None:
    rng = random.Random(2024)
    base = ip_network("10.0.0.0/22")
    names = ("prod", "dev", "shared")
    rules = tuple(NetBoxRule("tag", f"tagged-{name}", name) for name in names)
    approved = 0
    for _ in range(25):
        pool = list(base.subnets(new_prefix=24)) + list(base.subnets(new_prefix=26))
        pool += list(base.subnets(new_prefix=23)) + [base]
        mapped = [(str(net), rng.choice(names)) for net in rng.sample(pool, rng.randint(1, 5))]
        listed = [
            (str(net), rng.choice(["", *(f"tagged-{n}" for n in names)]))
            for net in rng.sample(pool, rng.randint(0, 5))
        ]
        env = dataclasses.replace(
            EnvironmentSettings(),
            subnets=tuple(SubnetMapping(net, name) for net, name in mapped),
            netbox=NetBoxSettings(enabled=True, url="https://netbox.example.com", rules=rules),
        )
        model = build_environment_model(
            Settings(devices=DEVICES, environments=env), fetcher=_netbox_page_fetcher(listed)
        )
        for _ in range(40):
            length = rng.randint(22, 32)
            net = ip_network((int(base.network_address) + rng.randrange(0, 1024), 32)).supernet(
                new_prefix=length
            )
            placed = {model.address(host).environment for host in net}
            for name in names:
                e = entry(
                    source=EnvironmentEndpoint(name),
                    destination=NetworkEndpoint(ip_network("198.51.100.0/24")),
                )
                found = matcher(e, model=model).is_approved(query(Party(net), "198.51.100.5"))
                if found:
                    approved += 1
                    assert placed == {name}, (net, name, mapped, listed)
    assert approved > 100  # the comparison is not vacuous
