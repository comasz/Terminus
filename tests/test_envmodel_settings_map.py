# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import dataclasses
import ipaddress
import random
from pathlib import Path

import pytest

from terminus.envmodel.settings_map import (
    UNKNOWN,
    UNRESOLVED,
    EnvironmentModelError,
    PairDecision,
    Resolution,
    SettingsMap,
    Source,
    load_settings_map,
)
from terminus.settings import (
    DeviceMapping,
    DeviceSettings,
    EnvironmentSettings,
    PairRule,
    Settings,
    SubnetMapping,
    VlanMapping,
    ZoneMapping,
    load_settings,
)

EXAMPLE = Path(__file__).parent.parent / "settings.example.toml"
DEVICES = (
    DeviceSettings(name="fw-1", vendor="panos", address="fw-1.example.com"),
    DeviceSettings(name="Rtr-2", vendor="ios", address="192.0.2.20"),
)


def build(**changes: object) -> SettingsMap:
    env = dataclasses.replace(EnvironmentSettings(), **changes)  # type: ignore[arg-type]
    return load_settings_map(Settings(devices=DEVICES, environments=env))


def problems_of(**changes: object) -> tuple[str, ...]:
    env = dataclasses.replace(EnvironmentSettings(), **changes)  # type: ignore[arg-type]
    with pytest.raises(EnvironmentModelError) as info:
        load_settings_map(Settings(devices=DEVICES, environments=env))
    return info.value.problems


def subnets(*pairs: tuple[str, str]) -> tuple[SubnetMapping, ...]:
    return tuple(SubnetMapping(prefix, env) for prefix, env in pairs)


# --- the defaults and the example file ---


def test_defaults_build_an_empty_map() -> None:
    model = load_settings_map(Settings())
    assert model.environments == ("prod", "staging", "dev", "shared", "external")
    assert model.subnets == ()
    assert model.address("192.0.2.1") == UNRESOLVED


def test_example_file_builds() -> None:
    assert load_settings_map(load_settings(EXAMPLE)).environments[0] == "prod"


def test_unresolved_is_unknown_with_no_source() -> None:
    assert Resolution(UNKNOWN, Source.NONE, "") == UNRESOLVED


# --- addresses and networks ---

SUBNETS = subnets(
    ("10.0.0.0/8", "shared"),
    ("10.20.0.0/16", "prod"),
    ("10.20.30.0/24", "dev"),
    ("192.0.2.0/24", "external"),
    ("2001:db8::/32", "staging"),
    ("2001:db8:1::/48", "prod"),
)


def test_most_specific_subnet_wins() -> None:
    model = build(subnets=SUBNETS)
    assert model.address("10.20.30.5") == Resolution("dev", Source.SETTINGS, "subnet 10.20.30.0/24")
    assert model.address("10.20.31.5").environment == "prod"
    assert model.address("10.99.0.1").environment == "shared"
    assert model.address("192.0.2.255").environment == "external"
    assert model.address("198.51.100.1") == UNRESOLVED


def test_subnet_edges() -> None:
    model = build(subnets=SUBNETS)
    assert model.address("192.0.2.0").environment == "external"
    assert model.address("192.0.3.0") == UNRESOLVED
    assert model.address("192.0.1.255") == UNRESOLVED


def test_ipv6_and_ipv4_do_not_mix() -> None:
    model = build(subnets=SUBNETS)
    assert model.address("2001:db8:1::5").environment == "prod"
    assert model.address("2001:db8:2::5").environment == "staging"
    assert model.address("2001:db9::1") == UNRESOLVED
    # "::a14:1e05" is the number of 10.20.30.5 but is not an IPv4 address
    assert model.address("::a14:1e05") == UNRESOLVED
    assert model.address(ipaddress.ip_address("10.20.30.5")).environment == "dev"


def test_ipv4_mapped_ipv6_is_looked_up_as_ipv4() -> None:
    model = build(subnets=SUBNETS)
    assert model.address("::ffff:10.20.30.5").environment == "dev"
    assert model.address("::ffff:198.51.100.1") == UNRESOLVED


@pytest.mark.parametrize(
    "text", ["", "192.0.2", "192.0.2.256", "example.com", "192.0.2.1/24", " 192.0.2.1"]
)
def test_address_that_does_not_parse_is_an_error_not_unknown(text: str) -> None:
    with pytest.raises(ValueError):
        build(subnets=SUBNETS).address(text)


def test_network_lookup_needs_a_containing_subnet() -> None:
    model = build(subnets=SUBNETS)
    assert model.network("10.20.30.0/25").environment == "dev"
    assert model.network("10.20.30.0/24").environment == "dev"
    assert model.network("10.20.0.0/17").environment == "prod"
    # wider than the /24 and the /16 but inside the /8
    assert model.network("10.0.0.0/12").environment == "shared"
    assert model.network("10.0.0.0/8").environment == "shared"
    # wider than every mapped subnet that touches it
    assert model.network("192.0.0.0/16") == UNRESOLVED
    assert model.network(ipaddress.ip_network("2001:db8:1:2::/64")).environment == "prod"


def test_network_with_host_bits_is_an_error() -> None:
    with pytest.raises(ValueError):
        build(subnets=SUBNETS).network("10.20.30.5/24")


def test_overlapping_shows_every_environment_a_wide_network_reaches() -> None:
    model = build(subnets=SUBNETS)
    got = [(str(net), env) for net, env in model.overlapping("10.20.0.0/16")]
    assert got == [("10.0.0.0/8", "shared"), ("10.20.0.0/16", "prod"), ("10.20.30.0/24", "dev")]
    assert model.overlapping("198.51.100.0/24") == ()
    assert [str(n) for n, _ in model.overlapping("2001::/16")] == [
        "2001:db8::/32",
        "2001:db8:1::/48",
    ]
    assert [e for _, e in model.overlapping("0.0.0.0/0")] == [
        "shared",
        "prod",
        "dev",
        "external",
    ]


def test_address_lookup_matches_a_brute_force_search() -> None:
    rng = random.Random(20261223)
    envs = ("prod", "staging", "dev", "shared", "external")
    mapped: dict[ipaddress.IPv4Network, str] = {}
    while len(mapped) < 40:
        length = rng.randint(1, 30)
        base = ipaddress.IPv4Address(rng.getrandbits(32) & 0xFFFF0000 | rng.getrandbits(8))
        mapped[ipaddress.IPv4Network((base, length), strict=False)] = rng.choice(envs)
    model = build(subnets=tuple(SubnetMapping(str(n), e) for n, e in mapped.items()))
    for _ in range(3000):
        ip = ipaddress.IPv4Address(rng.getrandbits(32) & 0xFFFF00FF | rng.getrandbits(8) << 8)
        covering = [n for n in mapped if ip in n]
        expected = mapped[max(covering, key=lambda n: n.prefixlen)] if covering else UNKNOWN
        assert model.address(ip).environment == expected
    for _ in range(500):
        net = ipaddress.IPv4Network((rng.getrandbits(32), rng.randint(0, 32)), strict=False)
        inside = [n for n in mapped if net.subnet_of(n)]
        expected = mapped[max(inside, key=lambda n: n.prefixlen)] if inside else UNKNOWN
        assert model.network(net).environment == expected
        assert {n for n, _ in model.overlapping(net)} == {n for n in mapped if n.overlaps(net)}


# --- VLANs, zones, devices ---


def test_vlan_device_mapping_beats_a_global_one() -> None:
    model = build(
        vlans=(
            VlanMapping(120, "dev"),
            VlanMapping(120, "prod", "fw-1"),
            VlanMapping(130, "staging", "rtr-2"),
        )
    )
    assert model.vlan("fw-1", 120) == Resolution("prod", Source.SETTINGS, "vlan 120 on fw-1")
    assert model.vlan("other", 120) == Resolution("dev", Source.SETTINGS, "vlan 120")
    assert model.vlan("RTR-2", 130).environment == "staging"  # device names ignore case
    assert model.vlan("fw-1", 130) == UNRESOLVED
    assert model.vlan("fw-1", 121) == UNRESOLVED


def test_zone_lookup_ignores_case_and_prefers_the_device() -> None:
    model = build(
        zones=(ZoneMapping("DMZ", "external"), ZoneMapping("dmz", "dev", "fw-1")),
    )
    assert model.zone("rtr-2", "dmz") == Resolution("external", Source.SETTINGS, "zone DMZ")
    assert model.zone("fw-1", "Dmz") == Resolution("dev", Source.SETTINGS, "zone dmz on fw-1")
    assert model.zone("fw-1", "DMZ2") == UNRESOLVED
    assert model.zone("fw-1", "") == UNRESOLVED


def test_zone_must_match_exactly_not_as_a_pattern() -> None:
    model = build(zones=(ZoneMapping("PROD", "prod"),))
    assert model.zone("fw-1", "PROD-WEB") == UNRESOLVED
    assert model.zone("fw-1", "PRO") == UNRESOLVED


def test_device_mapping() -> None:
    model = build(devices=(DeviceMapping("Fw-1", "shared"),))
    assert model.device("fw-1") == Resolution("shared", Source.SETTINGS, "device Fw-1")
    assert model.device("rtr-2") == UNRESOLVED


# --- environment pairs ---


def rules(*items: tuple[str, str, bool]) -> tuple[PairRule, ...]:
    return tuple(PairRule(*item) for item in items)


def test_default_pairs() -> None:
    model = build()
    assert model.pair("prod", "prod") == PairDecision(True, None)
    assert model.pair("dev", "prod") == PairDecision(False, None)
    assert model.pair("shared", "prod") == PairDecision(True, PairRule("shared", "*"))
    assert model.pair("prod", "shared") == PairDecision(True, PairRule("*", "shared"))
    assert model.pair("external", "shared").allowed
    assert not model.pair("external", "dev").allowed


def test_unknown_is_never_allowed_with_itself_or_others_by_default() -> None:
    model = build()
    assert model.pair(UNKNOWN, UNKNOWN) == PairDecision(False, None)
    assert model.pair(UNKNOWN, "prod") == PairDecision(False, None)
    assert model.pair("prod", UNKNOWN) == PairDecision(False, None)
    # the default shared rules still say shared may talk to anything, unknown included
    assert model.pair("shared", UNKNOWN).allowed


def test_a_rule_can_forbid_the_same_environment() -> None:
    model = build(pairs=rules(("dev", "dev", False)))
    assert model.pair("dev", "dev") == PairDecision(False, PairRule("dev", "dev", False))
    assert model.pair("prod", "prod").allowed


def test_most_specific_pair_rule_wins() -> None:
    model = build(
        pairs=rules(
            ("*", "*", False),
            ("dev", "*", True),
            ("dev", "prod", False),
        )
    )
    assert not model.pair("dev", "prod").allowed
    assert model.pair("dev", "staging").allowed
    assert not model.pair("prod", "prod").allowed  # "*" -> "*" overrides the same-environment rule
    assert model.pair("dev", "prod").rule == PairRule("dev", "prod", False)


def test_equal_specificity_prefers_not_allowed() -> None:
    both = rules(("dev", "*", True), ("*", "prod", False))
    assert not build(pairs=both).pair("dev", "prod").allowed
    assert not build(pairs=both[::-1]).pair("dev", "prod").allowed
    flipped = rules(("dev", "*", False), ("*", "prod", True))
    assert not build(pairs=flipped).pair("dev", "prod").allowed
    assert not build(pairs=flipped[::-1]).pair("dev", "prod").allowed


def test_pair_with_a_name_that_is_not_an_environment_is_an_error() -> None:
    model = build()
    for source, destination in (("*", "prod"), ("prod", "*"), ("qa", "prod"), ("prod", "")):
        with pytest.raises(ValueError):
            model.pair(source, destination)


def test_pair_decisions_match_a_brute_force_reading_of_the_rules() -> None:
    rng = random.Random(7)
    names = ("prod", "dev", "shared", UNKNOWN)
    wild = (*names, "*")
    for _ in range(300):
        picked = {
            (rng.choice(wild), rng.choice(wild)): rng.random() < 0.5
            for _ in range(rng.randint(0, 6))
        }
        model = build(pairs=tuple(PairRule(s, d, a) for (s, d), a in picked.items()))
        for source in names:
            for destination in names:
                matching = [
                    (rule, (rule[0] != "*") + (rule[1] != "*"))
                    for rule in picked
                    if rule[0] in ("*", source) and rule[1] in ("*", destination)
                ]
                if matching:
                    top = max(score for _, score in matching)
                    verdicts = [picked[r] for r, score in matching if score == top]
                    expected = all(verdicts)
                else:
                    expected = source == destination and source != UNKNOWN
                assert model.pair(source, destination).allowed is expected


# --- validation ---


def test_every_problem_is_reported_together() -> None:
    problems = problems_of(
        names=("prod", "prod", "Dev", UNKNOWN),
        subnets=subnets(("192.0.2.0/24", "nope"), ("192.0.2.5/24", "prod")),
        vlans=(VlanMapping(0, "prod"),),
    )
    assert len(problems) >= 6
    joined = " | ".join(problems)
    assert "listed twice" in joined and "reserved" in joined and "lower-case" in joined


@pytest.mark.parametrize(
    "names",
    [
        ("Prod",),
        ("1prod",),
        ("pr od",),
        ("",),
        ("a" * 33,),
        ("prod\n",),
        ("prød",),
        (UNKNOWN,),
        ("*",),
    ],
)
def test_bad_environment_names(names: tuple[str, ...]) -> None:
    assert problems_of(names=names, pairs=())


def test_a_name_of_32_characters_is_fine() -> None:
    name = "a" * 32
    assert build(names=(name,), pairs=()).environments == (name,)


@pytest.mark.parametrize(
    "prefix",
    [
        "192.0.2.0",  # no length
        "192.0.2.0/",
        "192.0.2.0/33",
        "192.0.2.5/24",  # host bits
        "192.0.2.0/255.255.255.0",
        "192.0.2.0/24 ",
        " 192.0.2.0/24",
        "192.0.2.0/024x",
        "example.com/24",
        "0.0.0.0/0",
        "::/0",
        "2001:db8::/129",
        "2001:db8::1/64",
        "fe80::%eth0/64",
        "::ffff:192.0.2.0/120",  # IPv4-mapped
        "::ffff:0:0/96",
        "１９２.0.2.0/24",  # full-width digits
        "",
        "/24",
        "192.0.2.0/24\n",
    ],
)
def test_bad_subnets(prefix: str) -> None:
    assert problems_of(subnets=subnets((prefix, "prod")))


def test_good_subnet_spellings() -> None:
    model = build(
        subnets=subnets(
            ("192.0.2.5/32", "prod"), ("2001:db8::/32", "dev"), ("128.0.0.0/1", "shared")
        )
    )
    assert model.address("192.0.2.5").environment == "prod"
    assert model.address("192.0.2.6").environment == "shared"


def test_subnet_twice_is_an_error_even_in_another_spelling() -> None:
    assert problems_of(subnets=subnets(("192.0.2.0/24", "prod"), ("192.0.2.0/24", "dev")))
    assert problems_of(subnets=subnets(("192.0.2.0/24", "prod"), ("192.0.2.0/24", "prod")))
    assert problems_of(subnets=subnets(("2001:db8::/32", "prod"), ("2001:0DB8:0::/32", "dev")))


def test_subnet_target_must_be_declared_and_not_unknown() -> None:
    assert "not in [environments] names" in " ".join(
        problems_of(subnets=subnets(("192.0.2.0/24", "qa")))
    )
    assert "reserved" in " ".join(problems_of(subnets=subnets(("192.0.2.0/24", UNKNOWN))))
    assert problems_of(subnets=subnets(("192.0.2.0/24", "*")))
    assert problems_of(subnets=subnets(("192.0.2.0/24", "Prod")))


@pytest.mark.parametrize("vlan", [0, -1, 4095, 65536, 10**9])
def test_vlan_out_of_range(vlan: int) -> None:
    assert problems_of(vlans=(VlanMapping(vlan, "prod"),))


def test_vlan_range_edges_are_fine() -> None:
    model = build(vlans=(VlanMapping(1, "prod"), VlanMapping(4094, "dev")))
    assert model.vlan("fw-1", 4094).environment == "dev"


def test_vlan_scope_and_duplicates() -> None:
    assert problems_of(vlans=(VlanMapping(5, "prod", "not-a-device"),))
    assert problems_of(vlans=(VlanMapping(5, "prod"), VlanMapping(5, "dev")))
    assert problems_of(vlans=(VlanMapping(5, "prod", "fw-1"), VlanMapping(5, "dev", "FW-1")))
    assert build(vlans=(VlanMapping(5, "prod"), VlanMapping(5, "dev", "fw-1")))


@pytest.mark.parametrize(
    "zone", ["", " ", " DMZ", "DMZ ", "D\tMZ", "DMZ\n", "Zöne", "x" * 65, "a\x00b"]
)
def test_bad_zone_names(zone: str) -> None:
    assert problems_of(zones=(ZoneMapping(zone, "prod"),))


def test_zone_names_with_inner_spaces_and_64_characters_are_fine() -> None:
    model = build(zones=(ZoneMapping("web tier", "prod"), ZoneMapping("z" * 64, "dev")))
    assert model.zone("fw-1", "WEB TIER").environment == "prod"
    assert model.zone("fw-1", "z" * 64).environment == "dev"


def test_zone_duplicates_and_scope() -> None:
    assert problems_of(zones=(ZoneMapping("DMZ", "prod"), ZoneMapping("dmz", "dev")))
    assert problems_of(zones=(ZoneMapping("DMZ", "prod", "nope"),))
    assert build(zones=(ZoneMapping("DMZ", "prod"), ZoneMapping("DMZ", "dev", "fw-1")))


def test_device_mapping_problems() -> None:
    assert problems_of(devices=(DeviceMapping("nope", "prod"),))
    assert problems_of(devices=(DeviceMapping("", "prod"),))
    assert problems_of(devices=(DeviceMapping("fw-1", "prod"), DeviceMapping("FW-1", "dev")))
    assert problems_of(devices=(DeviceMapping("fw-1", UNKNOWN),))


def test_pair_problems() -> None:
    assert problems_of(pairs=rules(("qa", "prod", True)))
    assert problems_of(pairs=rules(("prod", "qa", True)))
    assert problems_of(pairs=rules(("prod", "dev", True), ("prod", "dev", False)))
    assert problems_of(pairs=rules(("prod", "dev", True), ("prod", "dev", True)))
    assert build(pairs=rules((UNKNOWN, "*", False), ("*", UNKNOWN, False)))


def test_removing_an_environment_the_default_pairs_name_is_reported() -> None:
    problems = problems_of(names=("prod", "dev"))
    assert any("'shared'" in p and "pairs" in p for p in problems)


def test_messages_bound_and_escape_what_they_quote() -> None:
    nasty = "x\x1b[31m" + "a" * 500 + "\n"
    problems = problems_of(subnets=subnets((nasty, "prod")), zones=(ZoneMapping(nasty, "prod"),))
    for problem in problems:
        assert len(problem) < 300
        assert "\x1b" not in problem and "\n" not in problem


def test_settings_that_are_not_valid_do_not_partly_load() -> None:
    with pytest.raises(EnvironmentModelError) as info:
        load_settings_map(
            Settings(
                environments=EnvironmentSettings(
                    subnets=subnets(("192.0.2.0/24", "prod"), ("bad", "prod"))
                )
            )
        )
    assert len(info.value.problems) == 1
    assert "subnets" in info.value.problems[0]


def test_equally_specific_rules_that_agree_report_the_first_listed() -> None:
    first = PairRule("dev", "*", True)
    second = PairRule("*", "prod", True)
    assert build(pairs=(first, second)).pair("dev", "prod").rule == first
    assert build(pairs=(second, first)).pair("dev", "prod").rule == second
