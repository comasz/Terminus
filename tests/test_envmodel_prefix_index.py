# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import ipaddress
import random

from terminus.envmodel.prefix_index import Network, PrefixIndex


def net(text: str) -> Network:
    return ipaddress.ip_network(text)


def spans(outer: Network, inner: Network) -> bool:
    """``inner`` lies wholly inside ``outer``, worked out from the address ranges."""
    return (
        outer.version == inner.version
        and int(outer.network_address) <= int(inner.network_address)
        and int(inner.broadcast_address) <= int(outer.broadcast_address)
    )


def test_an_empty_index_finds_nothing() -> None:
    index: PrefixIndex[str] = PrefixIndex()
    assert len(index) == 0
    assert index.containing_address(ipaddress.ip_address("192.0.2.1")) is None
    assert index.containing_network(net("192.0.2.0/24")) is None
    assert index.overlapping(net("0.0.0.0/0")) == ()


def test_the_most_specific_network_wins_whatever_the_order_added() -> None:
    entries = [(net("10.0.0.0/8"), "wide"), (net("10.1.0.0/16"), "mid"), (net("10.1.2.0/24"), "x")]
    for order in (entries, entries[::-1]):
        index = PrefixIndex(order)
        hit = index.containing_address(ipaddress.ip_address("10.1.2.9"))
        assert hit == (net("10.1.2.0/24"), "x")
        assert index.containing_address(ipaddress.ip_address("10.9.9.9")) == (
            net("10.0.0.0/8"),
            "wide",
        )
        assert index.items == tuple(sorted(entries, key=lambda e: int(e[0].network_address)))


def test_a_wider_network_is_not_inside_a_narrower_one() -> None:
    index = PrefixIndex([(net("10.1.0.0/16"), "a")])
    assert index.containing_network(net("10.0.0.0/8")) is None
    assert index.containing_network(net("10.1.0.0/16")) == (net("10.1.0.0/16"), "a")
    assert index.containing_network(net("10.1.4.0/24")) == (net("10.1.0.0/16"), "a")
    assert [n for n, _ in index.overlapping(net("10.0.0.0/8"))] == [net("10.1.0.0/16")]


def test_versions_are_kept_apart() -> None:
    index = PrefixIndex([(net("::/1"), "v6"), (net("0.0.0.0/1"), "v4")])
    assert index.containing_address(ipaddress.ip_address("::1")) == (net("::/1"), "v6")
    assert index.containing_address(ipaddress.ip_address("1.2.3.4")) == (net("0.0.0.0/1"), "v4")
    assert index.overlapping(net("2001:db8::/32")) == ((net("::/1"), "v6"),)


def test_the_last_value_added_for_a_network_wins() -> None:
    index = PrefixIndex([(net("192.0.2.0/24"), "a"), (net("192.0.2.0/24"), "b")])
    assert index.items == ((net("192.0.2.0/24"), "b"),)


def test_lookups_match_a_brute_force_search() -> None:
    rng = random.Random(20261224)
    for _ in range(40):
        entries: dict[Network, int] = {}
        for i in range(rng.randint(0, 30)):
            if rng.random() < 0.7:
                length = rng.randint(1, 32)
                number = rng.getrandbits(32) >> (32 - length) << (32 - length)
                entries[ipaddress.IPv4Network((number, length))] = i
            else:
                length = rng.randint(1, 128)
                number = rng.getrandbits(128) >> (128 - length) << (128 - length)
                entries[ipaddress.IPv6Network((number, length))] = i
        index = PrefixIndex(entries.items())
        for _ in range(60):
            if rng.random() < 0.5:
                ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.IPv4Address(
                    rng.getrandbits(32)
                )
            else:
                ip = ipaddress.IPv6Address(rng.getrandbits(128))
            expected = max(
                ((n, v) for n, v in entries.items() if ip in n),
                key=lambda e: e[0].prefixlen,
                default=None,
            )
            assert index.containing_address(ip) == expected
        for network in list(entries)[:10]:
            inside = max(
                ((n, v) for n, v in entries.items() if spans(n, network)),
                key=lambda e: e[0].prefixlen,
            )
            assert index.containing_network(network) == inside
            overlap = {n for n, _ in index.overlapping(network)}
            assert overlap == {n for n in entries if spans(n, network) or spans(network, n)}
