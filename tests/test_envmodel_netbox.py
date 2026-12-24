import dataclasses
import json
from typing import Any

import pytest

from terminus.envmodel.netbox import (
    Endpoint,
    NetBoxConfig,
    NetBoxError,
    build_netbox_map,
    check_netbox_url,
    load_netbox_config,
    read_netbox,
)
from terminus.envmodel.settings_map import (
    UNRESOLVED,
    EnvironmentModelError,
    Resolution,
    Source,
)
from terminus.settings import EnvironmentSettings, NetBoxRule, NetBoxSettings, Settings

RULES = {
    ("tag", "production"): "prod",
    ("tag", "lab"): "dev",
    ("tenant", "payments"): "prod",
    ("tenant", "shared-services"): "shared",
}


def settings(**changes: Any) -> Settings:
    base = NetBoxSettings(
        enabled=True,
        url="https://netbox.example.com",
        rules=(
            NetBoxRule("tag", "production", "prod"),
            NetBoxRule("tag", "lab", "dev"),
            NetBoxRule("tenant", "shared-services", "shared"),
        ),
    )
    netbox = dataclasses.replace(base, **changes)
    return Settings(environments=dataclasses.replace(EnvironmentSettings(), netbox=netbox))


def config(**changes: Any) -> NetBoxConfig:
    return load_netbox_config(settings(**changes))


def problems_of(**changes: Any) -> tuple[str, ...]:
    with pytest.raises(EnvironmentModelError) as caught:
        config(**changes)
    return caught.value.problems


def prefix(cidr: str, tags: list[str] | None = None, tenant: str | None = None) -> dict[str, Any]:
    return {
        "id": 1,
        "prefix": cidr,
        "status": {"value": "active"},
        "vrf": None,
        "tenant": None if tenant is None else {"id": 3, "name": tenant, "slug": tenant},
        "tags": [{"id": 7, "name": t, "slug": t, "color": "aa1409"} for t in tags or []],
    }


def vlan(vid: int, tags: list[str] | None = None, tenant: str | None = None) -> dict[str, Any]:
    item = prefix("192.0.2.0/24", tags, tenant)
    del item["prefix"]
    item["vid"] = vid
    return item


# -- settings validation ------------------------------------------------------------------


def test_the_defaults_are_valid_and_disabled() -> None:
    loaded = load_netbox_config(Settings())
    assert loaded.enabled is False
    assert loaded.rules == {}


def test_a_complete_configuration_loads_into_a_rule_table() -> None:
    loaded = config()
    assert loaded.enabled
    assert loaded.rules == {
        ("tag", "production"): "prod",
        ("tag", "lab"): "dev",
        ("tenant", "shared-services"): "shared",
    }


@pytest.mark.parametrize(
    "url",
    [
        "https://netbox.example.com",
        "https://netbox.example.com/",
        "https://netbox.example.com:8443/netbox",
        "https://192.0.2.10",
        "https://[2001:db8::10]:8443",
    ],
)
def test_good_urls(url: str) -> None:
    assert check_netbox_url(url) is None


@pytest.mark.parametrize(
    "url",
    [
        "",
        "http://netbox.example.com",  # clear text
        "ftp://netbox.example.com",
        "netbox.example.com",
        "https://",
        "https://user@netbox.example.com",
        "https://user:pw@netbox.example.com",
        "https://@netbox.example.com",
        "https://netbox.example.com?x=1",
        "https://netbox.example.com/?",
        "https://netbox.example.com#top",
        "https://netbox.example.com:99999",
        "https://netbox.example.com:abc",
        "https://netbox.example.com:0",
        "https://net box.example.com",
        "https://netbox.example.com/a b",
        "https://netbox.example.com/../x",
        "https://netbox.example.com/a/./b",
        "https://netbox.example.com/a%2fb",
        "https://netbox.example.com\\@evil.example.com",
        "https://netbox.exämple.com",
        "https://netbox.example.com/\n",
        "https://" + "a" * 300,
        "https://netbox.example.com/" + "p" * 240,  # valid characters, too long
        "https://-bad-.example.com",
    ],
)
def test_bad_urls(url: str) -> None:
    assert check_netbox_url(url) is not None


def test_an_enabled_source_needs_an_address_and_rules() -> None:
    found = problems_of(url="http://netbox.example.com", rules=())
    assert any("url" in p and "https://" in p for p in found)
    assert any("no rules" in p for p in found)


def test_a_disabled_source_does_not_need_an_address() -> None:
    assert load_netbox_config(settings(enabled=False, url="", rules=())).enabled is False


@pytest.mark.parametrize(
    "name", ["", "lower_case", "AWS_SECRET_ACCESS_KEY", "TERMINUS_x", "TERMINUS_"]
)
def test_the_token_variable_must_be_one_of_ours(name: str) -> None:
    assert any("token_env" in p for p in problems_of(token_env=name))


def test_the_token_variable_name_is_checked_even_when_disabled() -> None:
    with pytest.raises(EnvironmentModelError):
        config(enabled=False, token_env="HOME")  # noqa: S106 (a variable name)


@pytest.mark.parametrize(
    ("change", "word"),
    [
        ({"timeout_seconds": 0.0}, "timeout_seconds"),
        ({"timeout_seconds": 121.0}, "timeout_seconds"),
        ({"timeout_seconds": float("nan")}, "timeout_seconds"),
        ({"timeout_seconds": float("inf")}, "timeout_seconds"),
        ({"page_size": 0}, "page_size"),
        ({"page_size": 1001}, "page_size"),
        ({"max_objects": 0}, "max_objects"),
        ({"max_objects": 1_000_001}, "max_objects"),
        ({"max_response_bytes": 1023}, "max_response_bytes"),
        ({"max_response_bytes": 67_108_865}, "max_response_bytes"),
        ({"ca_file_path": "a\x00b"}, "ca_file_path"),
    ],
)
def test_limits_are_bounded(change: dict[str, Any], word: str) -> None:
    assert any(word in p for p in problems_of(**change))


def test_rule_problems_are_all_reported_together() -> None:
    found = problems_of(
        rules=(
            NetBoxRule("label", "x", "prod"),
            NetBoxRule("tag", "bad slug!", "prod"),
            NetBoxRule("tag", "a", "nowhere"),
            NetBoxRule("tag", "b", "unknown"),
            NetBoxRule("tag", "c", "prod"),
            NetBoxRule("tag", "c", "dev"),
        )
    )
    assert len(found) == 5
    assert "kind" in found[0] and "#0" in found[0]
    assert "slug" in found[1] and "#1" in found[1]
    assert "not in [environments] names" in found[2]
    assert "reserved" in found[3]
    assert "listed twice" in found[4] and "#5" in found[4]


def test_messages_quote_and_cut_setting_values() -> None:
    found = problems_of(rules=(NetBoxRule("tag", "x\n" + "y" * 200, "prod"),))
    assert "\n" not in found[0]
    assert len(found[0]) < 200


# -- placing prefixes and VLANs -------------------------------------------------------------


def test_a_tag_places_a_prefix_and_says_why() -> None:
    built = build_netbox_map([prefix("192.0.2.0/24", ["production"])], [], RULES)
    assert built.address("192.0.2.77") == Resolution(
        "prod", Source.NETBOX, "prefix 192.0.2.0/24 tag production"
    )
    assert built.network("192.0.2.128/25").environment == "prod"
    assert built.address("198.51.100.1") == UNRESOLVED
    assert built.report.problems == ()


def test_a_tenant_places_a_prefix_and_agreeing_rules_are_one_answer() -> None:
    built = build_netbox_map(
        [
            prefix("198.51.100.0/24", ["production"], "payments"),
            prefix("10.1.0.0/16", [], "payments"),
        ],
        [],
        RULES,
    )
    assert built.address("198.51.100.5") == Resolution(
        "prod", Source.NETBOX, "prefix 198.51.100.0/24 tag production, tenant payments"
    )
    assert built.address("10.1.2.3").matched == "prefix 10.1.0.0/16 tenant payments"


def test_rules_for_two_environments_leave_the_prefix_unplaced_and_reported() -> None:
    built = build_netbox_map([prefix("192.0.2.0/24", ["production", "lab"])], [], RULES)
    assert built.address("192.0.2.1") == UNRESOLVED
    assert built.report.prefixes_placed == 0
    assert len(built.report.problems) == 1
    assert "192.0.2.0/24" in built.report.problems[0]
    assert "dev and prod" in built.report.problems[0]


def test_a_prefix_with_no_matching_rule_is_simply_unknown() -> None:
    built = build_netbox_map([prefix("192.0.2.0/24", ["unrelated"], "someone")], [], RULES)
    assert built.address("192.0.2.1") == UNRESOLVED
    assert built.report.problems == ()
    assert built.report.prefixes_read == 1
    assert built.report.prefixes_placed == 0


def test_the_most_specific_prefix_wins() -> None:
    built = build_netbox_map(
        [
            prefix("10.0.0.0/8", ["production"]),
            prefix("10.5.0.0/16", ["lab"]),
            prefix("10.5.5.0/24", ["production"]),
        ],
        [],
        RULES,
    )
    assert built.address("10.5.5.5").environment == "prod"
    assert built.address("10.5.6.5").environment == "dev"
    assert built.address("10.9.9.9").environment == "prod"


def test_a_more_specific_prefix_that_is_not_placed_hides_the_wider_one() -> None:
    built = build_netbox_map(
        [prefix("10.5.0.0/16", ["production"]), prefix("10.5.5.0/28", ["unrelated"])],
        [],
        RULES,
    )
    assert built.address("10.5.5.3") == UNRESOLVED
    assert built.address("10.5.5.200").environment == "prod"
    assert built.network("10.5.5.0/28") == UNRESOLVED


def test_the_same_prefix_in_two_vrfs_must_agree() -> None:
    agree = build_netbox_map(
        [prefix("10.0.0.0/24", ["production"]), prefix("10.0.0.0/24", ["production"])], [], RULES
    )
    assert agree.address("10.0.0.1").environment == "prod"
    assert agree.report.problems == ()
    differ = build_netbox_map(
        [prefix("10.0.0.0/24", ["production"]), prefix("10.0.0.0/24", ["lab"])], [], RULES
    )
    assert differ.address("10.0.0.1") == UNRESOLVED
    assert "disagree" in differ.report.problems[0]
    half = build_netbox_map(
        [prefix("10.0.0.0/24", ["production"]), prefix("10.0.0.0/24", [])], [], RULES
    )
    assert half.address("10.0.0.1") == UNRESOLVED


def test_ipv6_and_mapped_addresses() -> None:
    built = build_netbox_map(
        [prefix("2001:db8::/32", ["lab"]), prefix("192.0.2.0/24", ["production"])], [], RULES
    )
    assert built.address("2001:db8::1").environment == "dev"
    assert built.address("::ffff:192.0.2.9").environment == "prod"
    assert built.address("2001:db9::1") == UNRESOLVED
    with pytest.raises(ValueError, match="does not appear"):
        built.address("not an address")
    with pytest.raises(ValueError, match="host bits"):
        built.network("192.0.2.1/24")


def test_overlapping_lists_only_placed_prefixes() -> None:
    built = build_netbox_map(
        [
            prefix("10.1.0.0/16", ["production"]),
            prefix("10.2.0.0/16", ["lab"]),
            prefix("10.3.0.0/16", ["unrelated"]),
        ],
        [],
        RULES,
    )
    found = built.overlapping("10.0.0.0/8")
    assert [(str(n), e) for n, e in found] == [("10.1.0.0/16", "prod"), ("10.2.0.0/16", "dev")]


@pytest.mark.parametrize(
    "bad",
    [
        {"tags": []},  # no prefix
        {"prefix": 5, "tags": []},
        {"prefix": "10.0.0.1/24", "tags": []},  # host bits
        {"prefix": "10.0.0.0/33", "tags": []},
        {"prefix": "0.0.0.0/0", "tags": [{"slug": "production"}]},
        {"prefix": "::/0", "tags": [{"slug": "production"}]},
        {"prefix": "::ffff:10.0.0.0/104", "tags": [{"slug": "production"}]},
        {"prefix": "not-a-prefix/24", "tags": []},
        {"prefix": "10.0.0.0/24", "tags": "production"},
        {"prefix": "10.0.0.0/24", "tags": [{"name": "production"}]},
        {"prefix": "10.0.0.0/24", "tags": ["production"]},
        {"prefix": "10.0.0.0/24", "tags": [{"slug": 5}]},
        {"prefix": "10.0.0.0/24", "tenant": "payments"},
        {"prefix": "10.0.0.0/24", "tenant": {"name": "payments"}},
        "10.0.0.0/24",
        None,
        [],
    ],
)
def test_malformed_prefix_objects_are_skipped_and_reported(bad: object) -> None:
    built = build_netbox_map([bad, prefix("192.0.2.0/24", ["production"])], [], RULES)
    assert built.address("192.0.2.1").environment == "prod"
    assert built.address("10.0.0.1") == UNRESOLVED
    assert len(built.report.problems) == 1
    assert "#0" in built.report.problems[0] or "prefix" in built.report.problems[0]
    assert built.report.prefixes_read == 2
    assert built.report.prefixes_placed == 1


def test_a_missing_tags_list_means_no_tags() -> None:
    item = prefix("10.0.0.0/24", [], "payments")
    del item["tags"]
    assert build_netbox_map([item], [], RULES).address("10.0.0.1").environment == "prod"


def test_vlans_are_placed_by_number() -> None:
    built = build_netbox_map([], [vlan(120, ["lab"]), vlan(10, [], "shared-services")], RULES)
    assert built.vlan(120) == Resolution("dev", Source.NETBOX, "vlan 120 tag lab")
    assert built.vlan(10).environment == "shared"
    assert built.vlan(11) == UNRESOLVED
    assert built.report.vlans_read == 2
    assert built.report.vlans_placed == 2


def test_a_vlan_number_is_placed_only_when_every_vlan_with_it_agrees() -> None:
    same = build_netbox_map([], [vlan(30, ["lab"]), vlan(30, ["lab"])], RULES)
    assert same.vlan(30).environment == "dev"
    differ = build_netbox_map([], [vlan(30, ["lab"]), vlan(30, ["production"])], RULES)
    assert differ.vlan(30) == UNRESOLVED
    assert "disagree" in differ.report.problems[0]
    half = build_netbox_map([], [vlan(30, ["lab"]), vlan(30, [])], RULES)
    assert half.vlan(30) == UNRESOLVED


def test_conflicting_rules_on_a_vlan_leave_it_unplaced() -> None:
    built = build_netbox_map([], [vlan(40, ["lab", "production"])], RULES)
    assert built.vlan(40) == UNRESOLVED
    assert "vlan 40" in built.report.problems[0]


def test_the_vlan_number_limits_are_inclusive() -> None:
    built = build_netbox_map([], [vlan(1, ["lab"]), vlan(4094, ["lab"])], RULES)
    assert built.vlan(1).environment == built.vlan(4094).environment == "dev"
    assert built.report.problems == ()


@pytest.mark.parametrize(
    "bad",
    [
        {"tags": []},
        {"vid": "120"},
        {"vid": True},
        {"vid": 1.0},
        {"vid": 0},
        {"vid": 4095},
        {"vid": -1},
        {"vid": 10, "tags": 3},
        "120",
        None,
    ],
)
def test_malformed_vlan_objects_are_skipped_and_reported(bad: object) -> None:
    built = build_netbox_map([], [bad, vlan(20, ["lab"])], RULES)
    assert built.vlan(20).environment == "dev"
    assert len(built.report.problems) == 1
    assert (built.report.vlans_read, built.report.vlans_placed) == (2, 1)


def test_the_problem_list_is_capped_and_the_rest_counted() -> None:
    built = build_netbox_map([{"prefix": "x"}] * 150, [], RULES)
    assert len(built.report.problems) == 100
    assert built.report.problems_not_listed == 50


def test_netbox_text_in_messages_is_bounded_and_escaped() -> None:
    built = build_netbox_map([{"prefix": "10.0.0.1/24\n" + "z" * 300}], [], RULES)
    assert built.report.problems  # skipped
    for message in built.report.problems:
        assert "\n" not in message
        assert len(message) < 200


# -- reading through a fetcher --------------------------------------------------------------


class FakeNetBox:
    """Serves synthetic NetBox pages and records every request."""

    def __init__(self, prefixes: list[Any], vlans: list[Any]) -> None:
        self.data = {Endpoint.PREFIXES: prefixes, Endpoint.VLANS: vlans}
        self.calls: list[tuple[Endpoint, int, int]] = []

    def __call__(self, endpoint: Endpoint, limit: int, offset: int) -> bytes:
        self.calls.append((endpoint, limit, offset))
        items = self.data[endpoint]
        page = {
            "count": len(items),
            "next": "https://evil.example.org/api/ipam/prefixes/?offset=1",
            "previous": None,
            "results": items[offset : offset + limit],
        }
        return json.dumps(page).encode()


def test_read_pages_through_both_endpoints_with_our_own_offsets() -> None:
    prefixes = [prefix(f"10.{i}.0.0/16", ["production"]) for i in range(5)]
    fake = FakeNetBox(prefixes, [vlan(120, ["lab"]), vlan(121, ["lab"]), vlan(122, ["lab"])])
    built = read_netbox(config(page_size=2), fake)
    assert fake.calls == [
        (Endpoint.PREFIXES, 2, 0),
        (Endpoint.PREFIXES, 2, 2),
        (Endpoint.PREFIXES, 2, 4),
        (Endpoint.VLANS, 2, 0),
        (Endpoint.VLANS, 2, 2),
    ]
    assert built.address("10.4.0.1").environment == "prod"
    assert built.vlan(122).environment == "dev"
    assert (built.report.prefixes_read, built.report.vlans_read) == (5, 3)


def test_an_empty_netbox_is_fine() -> None:
    fake = FakeNetBox([], [])
    built = read_netbox(config(), fake)
    assert fake.calls == [(Endpoint.PREFIXES, 200, 0), (Endpoint.VLANS, 200, 0)]
    assert built.address("192.0.2.1") == UNRESOLVED


def test_a_disabled_source_is_never_read() -> None:
    fake = FakeNetBox([], [])
    with pytest.raises(NetBoxError, match="not enabled"):
        read_netbox(config(enabled=False), fake)
    assert fake.calls == []


def serving(body: bytes) -> Any:
    def fetch(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        return body

    return fetch


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        b"null",
        b'"text"',
        b"{}",
        b'{"count": 1}',
        b'{"results": []}',
        b'{"count": "1", "results": []}',
        b'{"count": true, "results": []}',
        b'{"count": -1, "results": []}',
        b'{"count": 0, "results": {}}',
        b"[" * 100_000,
        b'{"count": 0, "results": ' + b"[" * 100_000,
    ],
)
def test_a_response_that_is_not_a_page_stops_the_read(body: bytes) -> None:
    with pytest.raises(NetBoxError):
        read_netbox(config(), serving(body))


def test_a_boolean_count_is_not_a_count() -> None:
    with pytest.raises(NetBoxError, match="usable count"):
        read_netbox(config(), serving(b'{"count": true, "results": [{}]}'))


def test_a_page_larger_than_asked_for_stops_the_read() -> None:
    items = [prefix(f"10.{i}.0.0/16") for i in range(3)]
    body = json.dumps({"count": 3, "results": items}).encode()
    with pytest.raises(NetBoxError, match="more prefixes than the page size"):
        read_netbox(config(page_size=2), serving(body))


def test_more_objects_than_the_limit_stops_the_read_before_reading_them_all() -> None:
    body = json.dumps({"count": 10, "results": [prefix("10.0.0.0/16")]}).encode()
    calls = []

    def fetch(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        calls.append(offset)
        return body

    with pytest.raises(NetBoxError, match="max_objects"):
        read_netbox(config(max_objects=5), fetch)
    assert calls == [0]


def test_a_server_that_keeps_sending_more_than_it_counted_stops_the_read() -> None:
    body = json.dumps({"count": 2, "results": [prefix("10.0.0.0/16")] * 3}).encode()
    with pytest.raises(NetBoxError, match="max_objects|page size"):
        read_netbox(config(max_objects=2, page_size=5), serving(body))


def test_a_list_that_ends_before_its_count_stops_the_read() -> None:
    first = json.dumps({"count": 4, "results": [prefix("10.0.0.0/16")] * 2}).encode()
    empty = json.dumps({"count": 4, "results": []}).encode()
    pages = iter([first, empty])

    def fetch(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        return next(pages)

    with pytest.raises(NetBoxError, match="ended"):
        read_netbox(config(page_size=2), fetch)


def test_a_count_that_shrinks_between_pages_ends_the_read_cleanly() -> None:
    first = json.dumps({"count": 4, "results": [prefix("10.0.0.0/16")] * 2}).encode()
    second = json.dumps({"count": 3, "results": [prefix("10.1.0.0/16")]}).encode()
    empty = json.dumps({"count": 0, "results": []}).encode()
    pages = iter([first, second, empty])

    def fetch(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        return next(pages)

    assert read_netbox(config(page_size=2), fetch).report.prefixes_read == 3


def test_a_response_over_the_byte_limit_stops_the_read() -> None:
    body = json.dumps({"count": 0, "results": [], "pad": "x" * 2000}).encode()
    with pytest.raises(NetBoxError, match="max_response_bytes"):
        read_netbox(config(max_response_bytes=1024), serving(body))


def test_a_failure_of_the_fetcher_passes_through() -> None:
    def broken(endpoint: Endpoint, limit: int, offset: int) -> bytes:
        raise NetBoxError("NetBox answered with status 403")

    with pytest.raises(NetBoxError, match="403"):
        read_netbox(config(), broken)


def test_what_netbox_sends_is_never_used_to_choose_a_request() -> None:
    fake = FakeNetBox([prefix("10.0.0.0/16", ["production"])] * 3, [])
    read_netbox(config(page_size=2), fake)
    assert {call[0] for call in fake.calls} == {Endpoint.PREFIXES, Endpoint.VLANS}
    assert [call[2] for call in fake.calls if call[0] is Endpoint.PREFIXES] == [0, 2]
