import dataclasses
import random
from datetime import date, timedelta
from ipaddress import ip_network

import pytest

from terminus.register import (
    ConcernKind,
    Entry,
    EntryState,
    EnvironmentEndpoint,
    NetworkEndpoint,
    PortRange,
    Protocol,
    Register,
    RegisterError,
    ReviewRules,
    Service,
    ZoneEndpoint,
    load_review_rules,
    parse_register,
    review_entry,
    review_register,
)
from terminus.settings import RegisterSettings, Settings

RULES = ReviewRules(
    warn_days=30,
    max_lifetime_days=366,
    wide_ipv4_prefix_length=16,
    wide_ipv6_prefix_length=48,
    wide_port_count=1000,
)
APPROVED = date(2026, 3, 1)
EXPIRES = date(2026, 9, 1)
TCP_443 = Service(Protocol.TCP, (PortRange(443, 443),))


def make(
    entry_id: str = "e1",
    approved: date = APPROVED,
    expires: date = EXPIRES,
    **changes: object,
) -> Entry:
    base = Entry(
        id=entry_id,
        source=EnvironmentEndpoint("dev"),
        destination=NetworkEndpoint(ip_network("192.0.2.0/24")),
        services=(TCP_443,),
        owner="Example Team",
        reason="Reporting reads the database.",
        reference="",
        approved=approved,
        expires=expires,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def state_on(day: date, rules: ReviewRules = RULES) -> EntryState:
    return review_entry(make(), day, rules).state


# --- state by day -------------------------------------------------------------------------


def test_day_before_approval_is_not_yet_approved() -> None:
    review = review_entry(make(), APPROVED - timedelta(days=1), RULES)
    assert review.state is EntryState.NOT_YET_APPROVED
    assert (review.starts_in_days, review.days_left, review.days_expired) == (1, None, None)
    assert not review.holds


def test_approval_day_holds() -> None:
    review = review_entry(make(), APPROVED, RULES)
    assert review.state is EntryState.ACTIVE
    assert review.holds
    assert review.days_left == (EXPIRES - APPROVED).days
    assert (review.starts_in_days, review.days_expired) == (None, None)


def test_entry_holds_through_its_expiry_day() -> None:
    review = review_entry(make(), EXPIRES, RULES)
    assert review.state is EntryState.EXPIRING_SOON
    assert review.holds
    assert review.days_left == 0


def test_day_after_expiry_is_expired() -> None:
    review = review_entry(make(), EXPIRES + timedelta(days=1), RULES)
    assert review.state is EntryState.EXPIRED
    assert not review.holds
    assert (review.days_expired, review.days_left, review.starts_in_days) == (1, None, None)


def test_long_after_expiry_counts_the_days() -> None:
    assert review_entry(make(), EXPIRES + timedelta(days=400), RULES).days_expired == 400


def test_warning_window_boundary() -> None:
    inside = EXPIRES - timedelta(days=30)
    outside = EXPIRES - timedelta(days=31)
    assert state_on(inside) is EntryState.EXPIRING_SOON
    assert state_on(outside) is EntryState.ACTIVE


def test_zero_warning_days_only_warns_on_the_last_day() -> None:
    rules = dataclasses.replace(RULES, warn_days=0)
    assert state_on(EXPIRES, rules) is EntryState.EXPIRING_SOON
    assert state_on(EXPIRES - timedelta(days=1), rules) is EntryState.ACTIVE


def test_one_day_entry_holds_on_its_single_day() -> None:
    entry = make(approved=APPROVED, expires=APPROVED)
    assert review_entry(entry, APPROVED, RULES).holds
    assert not review_entry(entry, APPROVED + timedelta(days=1), RULES).holds
    assert not review_entry(entry, APPROVED - timedelta(days=1), RULES).holds


def test_states_match_a_slow_reading_over_many_days() -> None:
    rng = random.Random(7)  # noqa: S311 - test data, not security
    for _ in range(300):
        approved = date(2026, 1, 1) + timedelta(days=rng.randrange(0, 400))
        expires = approved + timedelta(days=rng.randrange(0, 500))
        warn = rng.randrange(0, 60)
        rules = dataclasses.replace(RULES, warn_days=warn)
        day = date(2026, 1, 1) + timedelta(days=rng.randrange(-30, 1000))
        review = review_entry(make(approved=approved, expires=expires), day, rules)
        holds = approved <= day <= expires
        assert review.holds is holds
        if day < approved:
            assert review.state is EntryState.NOT_YET_APPROVED
        elif day > expires:
            assert review.state is EntryState.EXPIRED
        elif (expires - day).days <= warn:
            assert review.state is EntryState.EXPIRING_SOON
        else:
            assert review.state is EntryState.ACTIVE
        counts = (review.starts_in_days, review.days_left, review.days_expired)
        assert sum(c is not None for c in counts) == 1


# --- concerns -----------------------------------------------------------------------------


def kinds(entry: Entry) -> list[ConcernKind]:
    return [c.kind for c in review_entry(entry, APPROVED, RULES).concerns]


def test_ordinary_entry_has_no_concerns() -> None:
    assert kinds(make()) == []


def test_lifetime_at_the_cap_is_fine_and_one_day_more_is_reported() -> None:
    at_cap = make(expires=APPROVED + timedelta(days=366))
    over = make(expires=APPROVED + timedelta(days=367))
    assert kinds(at_cap) == []
    review = review_entry(over, APPROVED, RULES)
    assert [c.kind for c in review.concerns] == [ConcernKind.LIFETIME_TOO_LONG]
    assert review.concerns[0].detail == (
        "it is approved for 367 days; the most before a review is 366"
    )


def test_over_long_entry_still_holds() -> None:
    review = review_entry(make(expires=APPROVED + timedelta(days=2000)), APPROVED, RULES)
    assert review.holds
    assert review.state is EntryState.ACTIVE


def test_concerns_are_reported_for_expired_and_future_entries_too() -> None:
    entry = make(expires=APPROVED + timedelta(days=900))
    before = review_entry(entry, APPROVED - timedelta(days=5), RULES)
    after = review_entry(entry, APPROVED + timedelta(days=1000), RULES)
    assert before.state is EntryState.NOT_YET_APPROVED
    assert after.state is EntryState.EXPIRED
    assert before.concerns == after.concerns != ()


@pytest.mark.parametrize(
    ("network", "wide"),
    [
        ("10.0.0.0/8", True),
        ("10.0.0.0/15", True),
        ("10.0.0.0/16", False),
        ("10.0.0.0/32", False),
        ("2001:db8::/32", True),
        ("2001:db8::/47", True),
        ("2001:db8::/48", False),
        ("2001:db8::1/128", False),
    ],
)
def test_wide_network_threshold_by_family(network: str, wide: bool) -> None:
    entry = make(destination=NetworkEndpoint(ip_network(network)))
    assert (ConcernKind.WIDE_NETWORK in kinds(entry)) is wide


def test_ipv4_and_ipv6_limits_are_separate() -> None:
    rules = dataclasses.replace(RULES, wide_ipv4_prefix_length=8, wide_ipv6_prefix_length=64)
    v4 = make(source=NetworkEndpoint(ip_network("10.0.0.0/12")))
    v6 = make(source=NetworkEndpoint(ip_network("2001:db8::/56")))
    assert review_entry(v4, APPROVED, rules).concerns == ()
    assert [c.kind for c in review_entry(v6, APPROVED, rules).concerns] == [
        ConcernKind.WIDE_NETWORK
    ]


def test_wide_network_names_the_side_and_the_network() -> None:
    entry = make(
        source=NetworkEndpoint(ip_network("10.0.0.0/8")),
        destination=NetworkEndpoint(ip_network("172.16.0.0/12")),
    )
    details = [c.detail for c in review_entry(entry, APPROVED, RULES).concerns]
    assert details == [
        "the source 10.0.0.0/8 is wider than /16",
        "the destination 172.16.0.0/12 is wider than /16",
    ]


def test_environment_and_zone_endpoints_are_never_wide() -> None:
    entry = make(source=EnvironmentEndpoint("prod"), destination=ZoneEndpoint("dmz", "fw1"))
    assert kinds(entry) == []


@pytest.mark.parametrize(("ports", "wide"), [((1, 1000), False), ((1, 1001), True)])
def test_wide_port_threshold(ports: tuple[int, int], wide: bool) -> None:
    service = Service(Protocol.TCP, (PortRange(*ports),))
    assert (ConcernKind.WIDE_PORTS in kinds(make(services=(service,)))) is wide


def test_port_count_adds_up_ranges_of_one_service_not_services() -> None:
    split = Service(Protocol.TCP, (PortRange(1, 600), PortRange(1000, 1600)))
    two = (
        Service(Protocol.TCP, (PortRange(1, 600),)),
        Service(Protocol.UDP, (PortRange(1, 600),)),
    )
    assert ConcernKind.WIDE_PORTS in kinds(make(services=(split,)))
    assert ConcernKind.WIDE_PORTS not in kinds(make(services=two))


def test_icmp_service_has_no_port_concern() -> None:
    assert kinds(make(services=(Service(Protocol.ICMP),))) == []


def test_wide_ports_detail_names_the_service() -> None:
    service = Service(Protocol.UDP, (PortRange(2000, 4999),))
    (concern,) = review_entry(make(services=(service,)), APPROVED, RULES).concerns
    assert concern.detail == "udp/2000-4999 covers 3000 ports; the most before a review is 1000"


def test_every_concern_of_an_entry_is_listed_in_a_fixed_order() -> None:
    entry = make(
        expires=APPROVED + timedelta(days=1000),
        source=NetworkEndpoint(ip_network("10.0.0.0/8")),
        services=(Service(Protocol.TCP, (PortRange(1, 5000),)),),
    )
    assert kinds(entry) == [
        ConcernKind.LIFETIME_TOO_LONG,
        ConcernKind.WIDE_NETWORK,
        ConcernKind.WIDE_PORTS,
    ]


# --- whole register -----------------------------------------------------------------------


def register_review() -> tuple[Register, date]:
    day = date(2026, 6, 1)
    entries = (
        make("active", day - timedelta(days=10), day + timedelta(days=200)),
        make("soon-late", day - timedelta(days=100), day + timedelta(days=20)),
        make("soon-early", day - timedelta(days=100), day + timedelta(days=3)),
        make("old-1", day - timedelta(days=300), day - timedelta(days=10)),
        make("old-2", day - timedelta(days=300), day - timedelta(days=2)),
        make("later-b", day + timedelta(days=9), day + timedelta(days=90)),
        make("later-a", day + timedelta(days=2), day + timedelta(days=90)),
        make(
            "wide",
            day - timedelta(days=1),
            day + timedelta(days=100),
            source=NetworkEndpoint(ip_network("10.0.0.0/8")),
        ),
    )
    return Register(entries), day


def ids(reviews: tuple[object, ...]) -> list[str]:
    return [r.entry.id for r in reviews]  # type: ignore[attr-defined]


def test_register_review_groups_and_orders_entries() -> None:
    register, day = register_review()
    review = review_register(register, day, RULES)
    assert review.day == day
    assert ids(review.entries) == [e.id for e in register]
    assert ids(review.holding) == ["active", "soon-late", "soon-early", "wide"]
    assert ids(review.expiring_soon) == ["soon-early", "soon-late"]
    assert ids(review.expired) == ["old-2", "old-1"]
    assert ids(review.not_yet_approved) == ["later-a", "later-b"]
    assert ids(review.with_concerns) == ["wide"]


def test_register_review_lookup_by_id() -> None:
    register, day = register_review()
    review = review_register(register, day, RULES)
    found = review.get("old-1")
    assert found is not None and found.state is EntryState.EXPIRED
    assert review.get("missing") is None


def test_empty_register_reviews_to_nothing() -> None:
    review = review_register(Register(), date(2026, 1, 1), RULES)
    assert review.entries == review.holding == review.expired == ()


def test_tie_breaks_use_the_id() -> None:
    day = date(2026, 6, 1)
    entries = (
        make("b", day, day + timedelta(days=5)),
        make("a", day, day + timedelta(days=5)),
    )
    review = review_register(Register(entries), day, RULES)
    assert ids(review.expiring_soon) == ["a", "b"]
    later = (
        make("d", day + timedelta(days=3), day + timedelta(days=9)),
        make("c", day + timedelta(days=3), day + timedelta(days=9)),
    )
    assert ids(review_register(Register(later), day, RULES).not_yet_approved) == ["c", "d"]
    lapsed = (
        make("y", day - timedelta(days=9), day - timedelta(days=3)),
        make("x", day - timedelta(days=9), day - timedelta(days=3)),
    )
    assert ids(review_register(Register(lapsed), day, RULES).expired) == ["x", "y"]


def test_review_of_a_parsed_register_file() -> None:
    text = """
version = 1

[[entries]]
id = "reports-to-db"
source = { environment = "dev" }
destination = { network = "192.0.2.0/24" }
services = [{ protocol = "tcp", ports = [5432] }]
owner = "Example Team"
reason = "Reporting reads the database."
approved = 2026-01-15
expires = 2026-07-01
"""
    register = parse_register(text, environments=("dev",), devices=())
    review = review_register(register, date(2026, 6, 20), RULES)
    assert ids(review.expiring_soon) == ["reports-to-db"]
    assert review.expiring_soon[0].days_left == 11


# --- settings -----------------------------------------------------------------------------


def test_default_settings_give_the_documented_rules() -> None:
    assert load_review_rules(Settings()) == RULES


def test_settings_values_carry_over() -> None:
    settings = Settings(
        register=RegisterSettings(
            warn_days=5,
            max_lifetime_days=90,
            wide_ipv4_prefix_length=24,
            wide_ipv6_prefix_length=56,
            wide_port_count=10,
        )
    )
    assert load_review_rules(settings) == ReviewRules(5, 90, 24, 56, 10)


@pytest.mark.parametrize(
    ("name", "bad"),
    [
        ("warn_days", -1),
        ("warn_days", 3651),
        ("max_lifetime_days", 0),
        ("max_lifetime_days", 3651),
        ("wide_ipv4_prefix_length", 0),
        ("wide_ipv4_prefix_length", 33),
        ("wide_ipv6_prefix_length", 0),
        ("wide_ipv6_prefix_length", 129),
        ("wide_port_count", 0),
        ("wide_port_count", 65536),
    ],
)
def test_out_of_range_settings_are_refused(name: str, bad: int) -> None:
    settings = Settings(register=dataclasses.replace(RegisterSettings(), **{name: bad}))
    with pytest.raises(RegisterError) as caught:
        load_review_rules(settings)
    assert caught.value.problems == (
        f"[register] {name} must be from {_low(name)} to {_high(name)}",
    )


@pytest.mark.parametrize(
    ("name", "edge"),
    [
        ("warn_days", 0),
        ("warn_days", 3650),
        ("max_lifetime_days", 1),
        ("max_lifetime_days", 3650),
        ("wide_ipv4_prefix_length", 1),
        ("wide_ipv4_prefix_length", 32),
        ("wide_ipv6_prefix_length", 1),
        ("wide_ipv6_prefix_length", 128),
        ("wide_port_count", 1),
        ("wide_port_count", 65535),
    ],
)
def test_range_edges_are_accepted(name: str, edge: int) -> None:
    settings = Settings(register=dataclasses.replace(RegisterSettings(), **{name: edge}))
    assert getattr(load_review_rules(settings), name) == edge


def test_every_bad_setting_is_reported_together() -> None:
    settings = Settings(
        register=RegisterSettings(
            warn_days=-1,
            max_lifetime_days=0,
            wide_ipv4_prefix_length=33,
            wide_ipv6_prefix_length=0,
            wide_port_count=0,
        )
    )
    with pytest.raises(RegisterError) as caught:
        load_review_rules(settings)
    assert len(caught.value.problems) == 5


def _low(name: str) -> int:
    return 1 if name != "warn_days" else 0


def _high(name: str) -> int:
    return {
        "wide_ipv4_prefix_length": 32,
        "wide_ipv6_prefix_length": 128,
        "wide_port_count": 65535,
    }.get(name, 3650)
