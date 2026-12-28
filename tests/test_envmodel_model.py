# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import dataclasses
import ipaddress
import json
import random
from pathlib import Path
from typing import Any

import pytest

from terminus.envmodel.model import EnvironmentModel, Overlap, build_environment_model
from terminus.envmodel.netbox import Endpoint, NetBoxError
from terminus.envmodel.settings_map import UNRESOLVED, EnvironmentModelError, Resolution, Source
from terminus.settings import (
    DeviceMapping,
    DeviceSettings,
    EnvironmentSettings,
    NetBoxRule,
    NetBoxSettings,
    Settings,
    SubnetMapping,
    VlanMapping,
    ZoneMapping,
    ZonePatterns,
    load_settings,
)

EXAMPLE = Path(__file__).parent.parent / "settings.example.toml"
DEVICES = (
    DeviceSettings(name="fw-1", vendor="panos", address="fw-1.example.com"),
    DeviceSettings(name="rtr-2", vendor="ios", address="192.0.2.20"),
)
NETBOX = NetBoxSettings(
    enabled=True,
    url="https://netbox.example.com",
    rules=(NetBoxRule("tag", "production", "prod"), NetBoxRule("tag", "lab", "dev")),
)


def settings(netbox: bool = True, **changes: Any) -> Settings:
    env = dataclasses.replace(
        EnvironmentSettings(), netbox=NETBOX if netbox else NetBoxSettings(), **changes
    )
    return Settings(devices=DEVICES, environments=env)


def prefix(cidr: str, *tags: str) -> dict[str, Any]:
    return {
        "id": 1,
        "prefix": cidr,
        "status": {"value": "active"},
        "vrf": None,
        "tenant": None,
        "tags": [{"id": 7, "name": t, "slug": t, "color": "aa1409"} for t in tags],
    }


def vlan(vid: int, *tags: str) -> dict[str, Any]:
    item = prefix("192.0.2.0/24", *tags)
    del item["prefix"]
    item["vid"] = vid
    return item


class FakeNetBox:
    """Serves synthetic NetBox pages and records every request."""

    def __init__(self, prefixes: list[Any] | None = None, vlans: list[Any] | None = None) -> None:
        self.data = {Endpoint.PREFIXES: prefixes or [], Endpoint.VLANS: vlans or []}
        self.calls: list[tuple[Endpoint, int, int]] = []

    def __call__(self, endpoint: Endpoint, limit: int, offset: int) -> bytes:
        self.calls.append((endpoint, limit, offset))
        items = self.data[endpoint]
        page = {"count": len(items), "results": items[offset : offset + limit]}
        return json.dumps(page).encode()


def model(fake: FakeNetBox | None = None, **changes: Any) -> EnvironmentModel:
    return build_environment_model(settings(**changes), fetcher=fake or FakeNetBox())


def subnets(*pairs: tuple[str, str]) -> tuple[SubnetMapping, ...]:
    return tuple(SubnetMapping(prefix_, env) for prefix_, env in pairs)


# --- building ---


def test_the_defaults_build_a_model_that_places_nothing_and_reads_no_network() -> None:
    built = build_environment_model(Settings())
    assert built.notes == ()
    assert built.netbox is None
    assert built.address("192.0.2.1") == UNRESOLVED
    assert built.zone("fw-1", "PROD") == UNRESOLVED
    assert built.environments == ("prod", "staging", "dev", "shared", "external")


def test_the_example_settings_build_a_model() -> None:
    built = build_environment_model(load_settings(EXAMPLE))
    assert built.notes == ()


def test_a_disabled_netbox_is_never_fetched() -> None:
    fake = FakeNetBox([prefix("192.0.2.0/24", "production")])
    built = build_environment_model(settings(netbox=False), fetcher=fake)
    assert fake.calls == []
    assert built.netbox is None
    assert built.address("192.0.2.1") == UNRESOLVED


def test_netbox_is_read_once_when_the_model_is_built_and_never_again() -> None:
    fake = FakeNetBox([prefix("192.0.2.0/24", "production")], [vlan(120, "lab")])
    built = model(fake)
    assert fake.calls == [(Endpoint.PREFIXES, 200, 0), (Endpoint.VLANS, 200, 0)]
    for _ in range(3):
        built.address("192.0.2.1")
        built.network("192.0.2.0/25")
        built.vlan("fw-1", 120)
        built.overlapping("192.0.2.0/24")
        built.unplaced_networks(["198.51.100.0/24"])
    assert len(fake.calls) == 2
    assert built.netbox is not None
    assert built.netbox.report.prefixes_placed == 1


def test_every_problem_of_every_source_is_reported_together() -> None:
    bad = settings(
        subnets=subnets(("192.0.2.1/24", "prod")),
        zone_patterns=(ZonePatterns("nope", ("x",)),),
        netbox=True,
    )
    bad = dataclasses.replace(
        bad,
        environments=dataclasses.replace(
            bad.environments, netbox=dataclasses.replace(NETBOX, url="http://x", rules=())
        ),
    )
    fake = FakeNetBox()
    with pytest.raises(EnvironmentModelError) as caught:
        build_environment_model(bad, fetcher=fake)
    text = "\n".join(caught.value.problems)
    assert "[[environments.subnets]] #0" in text
    assert "[environments.netbox] url" in text
    assert "[[environments.zone_patterns]] #0" in text
    assert fake.calls == []  # nothing is read until the settings are right


def test_a_netbox_that_cannot_be_read_degrades_with_a_note() -> None:
    def broken(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        raise NetBoxError("NetBox answered 503")

    built = build_environment_model(
        settings(subnets=subnets(("192.0.2.0/24", "prod"))), fetcher=broken
    )
    assert built.netbox is None
    assert built.notes == ("NetBox is not used: NetBox answered 503",)
    assert built.address("192.0.2.9").environment == "prod"  # the settings map still answers
    assert built.address("198.51.100.1") == UNRESOLVED


def test_a_malformed_netbox_answer_degrades_with_a_note_not_a_partial_read() -> None:
    def junk(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        return b"<html>not json</html>"

    built = build_environment_model(settings(), fetcher=junk)
    assert built.netbox is None
    assert len(built.notes) == 1
    assert built.notes[0].startswith("NetBox is not used: ")


def test_a_missing_token_degrades_with_a_note_and_sends_nothing() -> None:
    built = build_environment_model(settings(), environ={})
    assert built.netbox is None
    (note,) = built.notes
    assert note.startswith(
        "NetBox is not used: the environment variable TERMINUS_NETBOX_TOKEN holds no NetBox token"
    )


def test_a_fetcher_that_fails_in_another_way_is_not_hidden() -> None:
    def crashing(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        raise RuntimeError("a bug")

    with pytest.raises(RuntimeError):
        build_environment_model(settings(), fetcher=crashing)


# --- precedence ---


def test_settings_beat_netbox_and_netbox_covers_the_rest() -> None:
    fake = FakeNetBox(
        [prefix("192.0.2.0/24", "lab"), prefix("198.51.100.0/24", "production")],
    )
    built = model(fake, subnets=subnets(("192.0.2.0/25", "prod")))
    first = built.address("192.0.2.10")
    assert first == Resolution("prod", Source.SETTINGS, "subnet 192.0.2.0/25")
    # The other half of the NetBox /24 is only in NetBox.
    second = built.address("192.0.2.200")
    assert (second.environment, second.source) == ("dev", Source.NETBOX)
    third = built.address("198.51.100.1")
    assert (third.environment, third.source) == ("prod", Source.NETBOX)
    assert built.address("203.0.113.1") == UNRESOLVED


def test_a_wide_settings_subnet_beats_a_narrower_netbox_prefix() -> None:
    built = model(
        FakeNetBox([prefix("10.1.2.0/24", "lab")]), subnets=subnets(("10.0.0.0/8", "prod"))
    )
    assert built.address("10.1.2.3").environment == "prod"
    assert built.address("10.1.2.3").source is Source.SETTINGS
    assert built.network("10.1.2.0/24").source is Source.SETTINGS


def test_an_unplaced_netbox_prefix_still_hides_a_wider_netbox_prefix() -> None:
    built = model(FakeNetBox([prefix("10.0.0.0/24", "production"), prefix("10.0.0.0/28")]))
    assert built.address("10.0.0.5") == UNRESOLVED
    assert built.address("10.0.0.100").environment == "prod"


def test_ipv6_and_mapped_addresses_follow_the_same_order() -> None:
    built = model(
        FakeNetBox([prefix("2001:db8:1::/48", "lab"), prefix("192.0.2.0/24", "production")]),
        subnets=subnets(("2001:db8::/32", "prod")),
    )
    assert built.address("2001:db8:1::1").source is Source.SETTINGS
    assert built.address("2001:db9::1") == UNRESOLVED
    assert built.address("::ffff:192.0.2.5").environment == "prod"
    assert built.address("::ffff:192.0.2.5").source is Source.NETBOX


def test_bad_text_is_an_error_not_a_guess() -> None:
    built = model()
    with pytest.raises(ValueError):
        built.address("not an address")
    with pytest.raises(ValueError):
        built.network("192.0.2.1/24")


def test_a_vlan_is_settings_for_the_device_then_settings_global_then_netbox() -> None:
    built = model(
        FakeNetBox(vlans=[vlan(120, "production"), vlan(130, "lab"), vlan(140, "lab")]),
        vlans=(
            VlanMapping(120, "dev", "fw-1"),
            VlanMapping(120, "staging"),
            VlanMapping(140, "shared"),
        ),
    )
    assert built.vlan("fw-1", 120) == Resolution("dev", Source.SETTINGS, "vlan 120 on fw-1")
    assert built.vlan("RTR-2", 120).environment == "staging"
    assert built.vlan("rtr-2", 130).source is Source.NETBOX
    assert built.vlan("rtr-2", 130).environment == "dev"
    assert built.vlan("rtr-2", 140).environment == "shared"  # settings beat NetBox's "dev"
    assert built.vlan("rtr-2", 999) == UNRESOLVED


def test_a_zone_is_settings_then_its_name_and_never_netbox() -> None:
    built = model(
        FakeNetBox([prefix("192.0.2.0/24", "production")]),
        zones=(ZoneMapping("PROD-DMZ", "external"), ZoneMapping("lab-core", "dev", "fw-1")),
        zone_patterns=(
            ZonePatterns("prod", ("PROD",)),
            ZonePatterns("staging", ("pre-prod",)),
            ZonePatterns("dev", ("DEV", "LAB")),
        ),
    )
    mapped = built.zone("fw-1", "prod-dmz")
    assert (mapped.environment, mapped.source) == ("external", Source.SETTINGS)
    inferred = built.zone("fw-1", "PROD-APP")
    assert inferred == Resolution("prod", Source.ZONE_NAME, "zone name pattern 'PROD'")
    assert built.zone("fw-1", "pre-prod").environment == "staging"
    assert built.zone("rtr-2", "Lab-Core").source is Source.ZONE_NAME  # mapped for fw-1 only
    assert built.zone("fw-1", "Lab-Core").source is Source.SETTINGS
    assert built.zone("fw-1", "DMZ") == UNRESOLVED


def test_a_zone_whose_name_names_two_environments_is_unplaced_and_the_clash_is_listed() -> None:
    built = model(
        zone_patterns=(ZonePatterns("prod", ("PROD",)), ZonePatterns("dev", ("DEV",))),
        zones=(ZoneMapping("DEV-PROD", "shared"),),
    )
    assert built.zone("fw-1", "prod-dev") == UNRESOLVED
    assert built.zone_conflicts("fw-1", "prod-dev") == ("dev", "prod")
    assert built.zone_conflicts("fw-1", "PROD") == ()
    # The map placed this one by hand, so its name is not consulted and there is no clash.
    assert built.zone("fw-1", "dev-prod").environment == "shared"
    assert built.zone_conflicts("fw-1", "dev-prod") == ()


def test_a_whole_device_mapping_is_not_applied_to_its_zones() -> None:
    built = model(devices=(DeviceMapping("fw-1", "prod"),))
    assert built.device("FW-1") == Resolution("prod", Source.SETTINGS, "device fw-1")
    assert built.device("rtr-2") == UNRESOLVED
    assert built.zone("fw-1", "DMZ") == UNRESOLVED


def test_pair_decisions_come_from_the_settings() -> None:
    built = model()
    assert built.pair("shared", "prod").allowed
    assert not built.pair("dev", "prod").allowed
    assert built.pair("dev", "dev").allowed
    assert not built.pair("unknown", "unknown").allowed


# --- overlapping ---


def test_overlapping_merges_both_sources_and_leaves_out_what_the_settings_override() -> None:
    fake = FakeNetBox(
        [
            prefix("10.0.0.0/8", "lab"),  # contains the settings subnets: kept
            prefix("10.1.0.0/24", "production"),  # inside a settings subnet: left out
            prefix("10.2.0.0/24", "production"),
            prefix("10.2.0.0/28"),  # not placed: never listed
            prefix("172.16.0.0/12", "lab"),  # does not overlap the question
        ]
    )
    built = model(
        fake,
        subnets=subnets(("10.1.0.0/16", "staging"), ("10.3.0.0/16", "shared")),
    )
    result = built.overlapping("10.0.0.0/8")
    assert result == (
        Overlap(ipaddress.ip_network("10.0.0.0/8"), "dev", Source.NETBOX),
        Overlap(ipaddress.ip_network("10.1.0.0/16"), "staging", Source.SETTINGS),
        Overlap(ipaddress.ip_network("10.2.0.0/24"), "prod", Source.NETBOX),
        Overlap(ipaddress.ip_network("10.3.0.0/16"), "shared", Source.SETTINGS),
    )
    assert {item.environment for item in result} == {"dev", "staging", "prod", "shared"}


def test_overlapping_without_netbox_is_the_settings_map() -> None:
    built = model(netbox=False, subnets=subnets(("192.0.2.0/25", "prod")))
    assert built.overlapping("192.0.2.0/24") == (
        Overlap(ipaddress.ip_network("192.0.2.0/25"), "prod", Source.SETTINGS),
    )
    assert built.overlapping("198.51.100.0/24") == ()


# --- sole environment ---


def test_sole_environment_of_a_network_inside_one_settings_subnet() -> None:
    built = model(netbox=False, subnets=subnets(("10.1.0.0/16", "prod")))
    assert built.sole_environment("10.1.2.0/24") == "prod"
    assert built.sole_environment("10.1.0.0/16") == "prod"
    assert built.sole_environment(ipaddress.ip_network("10.1.2.3/32")) == "prod"


def test_sole_environment_is_none_when_nothing_places_the_network() -> None:
    built = model(netbox=False, subnets=subnets(("10.1.0.0/16", "prod")))
    assert built.sole_environment("192.0.2.0/24") is None
    assert built.sole_environment("10.0.0.0/8") is None  # wider than the mapped subnet


def test_sole_environment_is_none_when_a_part_belongs_to_another_environment() -> None:
    built = model(
        netbox=False,
        subnets=subnets(("10.1.0.0/16", "prod"), ("10.1.9.0/24", "dev"), ("10.1.8.0/24", "prod")),
    )
    assert built.sole_environment("10.1.0.0/16") is None
    assert built.sole_environment("10.1.8.0/24") == "prod"
    assert built.sole_environment("10.1.9.0/25") == "dev"
    assert built.sole_environment("10.1.0.0/21") == "prod"


def test_sole_environment_ignores_a_part_in_the_same_environment() -> None:
    built = model(netbox=False, subnets=subnets(("10.1.0.0/16", "prod"), ("10.1.9.0/24", "prod")))
    assert built.sole_environment("10.1.0.0/16") == "prod"


def test_sole_environment_of_a_netbox_prefix() -> None:
    built = model(FakeNetBox([prefix("10.2.0.0/16", "production")]))
    assert built.sole_environment("10.2.1.0/24") == "prod"
    assert built.sole_environment("10.2.0.0/16") == "prod"


def test_unplaced_netbox_prefix_inside_the_network_makes_it_uncertain() -> None:
    built = model(FakeNetBox([prefix("10.2.0.0/16", "production"), prefix("10.2.5.0/28")]))
    assert built.sole_environment("10.2.0.0/16") is None
    assert built.sole_environment("10.2.5.0/24") is None
    assert built.sole_environment("10.2.6.0/24") == "prod"
    assert built.sole_environment("10.2.5.0/28") is None  # hides the wider placed prefix


def test_netbox_part_in_another_environment_makes_it_uncertain() -> None:
    built = model(FakeNetBox([prefix("10.2.0.0/16", "production"), prefix("10.2.5.0/24", "lab")]))
    assert built.sole_environment("10.2.0.0/16") is None
    assert built.sole_environment("10.2.5.0/24") == "dev"


def test_settings_answer_over_netbox_parts_inside_a_settings_subnet() -> None:
    fake = FakeNetBox([prefix("10.3.7.0/24"), prefix("10.3.8.0/24", "lab")])
    built = model(fake, subnets=subnets(("10.3.0.0/16", "prod")))
    assert built.sole_environment("10.3.0.0/16") == "prod"


def test_settings_part_inside_a_netbox_prefix_makes_it_uncertain() -> None:
    built = model(
        FakeNetBox([prefix("10.4.0.0/16", "production")]),
        subnets=subnets(("10.4.1.0/24", "dev")),
    )
    assert built.sole_environment("10.4.0.0/16") is None
    assert built.sole_environment("10.4.1.0/24") == "dev"
    assert built.sole_environment("10.4.2.0/24") == "prod"


def test_sole_environment_never_claims_more_than_an_address_by_address_reading() -> None:
    rng = random.Random(99)
    base = ipaddress.ip_network("10.0.0.0/22")
    pool = list(base.subnets(new_prefix=24)) + list(base.subnets(new_prefix=26)) + [base]
    names = ("prod", "dev", "shared")
    tags = {"prod": "production", "dev": "lab"}
    certain = 0
    for _ in range(40):
        listed = [
            prefix(str(net), *([tags[pick]] if (pick := rng.choice(["prod", "dev", ""])) else []))
            for net in rng.sample(pool, rng.randint(0, 5))
        ]
        mapped = tuple(
            SubnetMapping(str(net), rng.choice(names))
            for net in rng.sample(pool, rng.randint(0, 4))
        )
        built = model(FakeNetBox(listed), subnets=mapped)
        for _ in range(30):
            net = ipaddress.ip_network((int(base.network_address) + rng.randrange(1024), 32))
            net = net.supernet(new_prefix=rng.randint(22, 32))
            answer = built.sole_environment(net)
            placed = {built.address(host).environment for host in net}
            if answer is not None:
                certain += 1
                assert placed == {answer}, (net, listed, mapped)
    assert certain > 100  # the comparison is not vacuous


# --- gaps ---


def test_unplaced_networks_are_listed_once_in_a_fixed_order() -> None:
    built = model(
        FakeNetBox([prefix("198.51.100.0/24", "production")]),
        subnets=subnets(("192.0.2.0/24", "prod")),
    )
    asked = [
        "203.0.113.0/24",
        "192.0.2.0/25",
        "198.51.100.128/25",
        "10.0.0.0/8",
        "203.0.113.0/24",
        ipaddress.ip_network("2001:db8::/32"),
        "192.0.2.0/24",
        "0.0.0.0/0",
    ]
    result = built.unplaced_networks(asked)
    assert [str(net) for net in result] == [
        "0.0.0.0/0",
        "10.0.0.0/8",
        "203.0.113.0/24",
        "2001:db8::/32",
    ]
    assert built.unplaced_networks(reversed(asked)) == result
    assert built.unplaced_networks([]) == ()


def test_unplaced_vlans_and_zones_are_listed_once_and_case_is_ignored() -> None:
    built = model(
        vlans=(VlanMapping(120, "dev"),),
        zones=(ZoneMapping("DMZ", "external"),),
        zone_patterns=(ZonePatterns("prod", ("prod",)),),
    )
    asked = [("fw-1", 120), ("FW-1", 7), ("fw-1", 7), ("rtr-2", 8)]
    assert built.unplaced_vlans(asked) == (("FW-1", 7), ("rtr-2", 8))
    assert built.unplaced_vlans(reversed(asked)) == (("fw-1", 7), ("rtr-2", 8))
    zones = [
        ("fw-1", "DMZ"),
        ("fw-1", "Trust"),
        ("FW-1", "TRUST"),
        ("fw-1", "prod-a"),
        ("rtr-2", "x"),
    ]
    assert built.unplaced_zones(zones) == (("fw-1", "Trust"), ("rtr-2", "x"))
    assert built.unplaced_zones([("fw-1", "dmz")]) == ()


def test_a_zone_that_names_two_environments_is_listed_as_unplaced() -> None:
    built = model(zone_patterns=(ZonePatterns("prod", ("prod",)), ZonePatterns("dev", ("dev",))))
    assert built.unplaced_zones([("fw-1", "prod-dev")]) == (("fw-1", "prod-dev"),)


# --- a comparison with a slow reading of the rules ---


def test_addresses_agree_with_a_slow_reading_on_random_data() -> None:
    rng = random.Random(99)
    envs = ["prod", "dev", "staging", "shared"]
    tag_of = {"prod": "production", "dev": "lab"}
    for round_ in range(60):
        own: dict[str, str] = {}
        remote: dict[str, str | None] = {}
        for _ in range(rng.randint(0, 6)):
            length = rng.randint(24, 30)
            net = ipaddress.ip_network((0xC0000200 + rng.randint(0, 255), 32)).supernet(
                new_prefix=length
            )
            own[str(net)] = rng.choice(envs)
        for _ in range(rng.randint(0, 6)):
            length = rng.randint(24, 30)
            net = ipaddress.ip_network((0xC0000200 + rng.randint(0, 255), 32)).supernet(
                new_prefix=length
            )
            remote[str(net)] = rng.choice(["prod", "dev", None])
        fake = FakeNetBox([prefix(net, *([tag_of[e]] if e else [])) for net, e in remote.items()])
        built = model(fake, subnets=subnets(*own.items()))
        for number in range(0xC0000200, 0xC0000200 + 256):
            address = ipaddress.IPv4Address(number)
            expected = _slow(address, own, remote)
            got = built.address(address)
            assert (got.environment, got.source) == expected, (round_, str(address))


def _slow(
    address: ipaddress.IPv4Address, own: dict[str, str], remote: dict[str, str | None]
) -> tuple[str, Source]:
    for table, source in ((own, Source.SETTINGS), (remote, Source.NETBOX)):
        hits = [ipaddress.ip_network(n) for n in table if address in ipaddress.ip_network(n)]
        if hits:
            best = max(hits, key=lambda n: n.prefixlen)
            environment = table[str(best)]
            if environment is None:
                return "unknown", Source.NONE
            return environment, source
    return "unknown", Source.NONE
