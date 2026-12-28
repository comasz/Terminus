# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import random
from ipaddress import ip_network

import pytest

from terminus.register import PortRange, Protocol, Service
from terminus.register.match import FlowQuery, Party, normalise_network, service_covers


def tcp(*ranges: tuple[int, int]) -> Service:
    return Service(Protocol.TCP, tuple(PortRange(a, b) for a, b in ranges))


class TestNormaliseNetwork:
    def test_mapped_host_becomes_ipv4_host(self) -> None:
        assert normalise_network(ip_network("::ffff:192.0.2.10/128")) == ip_network("192.0.2.10/32")

    def test_mapped_network_keeps_its_length(self) -> None:
        assert normalise_network(ip_network("::ffff:192.0.2.0/120")) == ip_network("192.0.2.0/24")

    def test_whole_mapped_block_is_the_whole_ipv4_space(self) -> None:
        assert normalise_network(ip_network("::ffff:0:0/96")) == ip_network("0.0.0.0/0")

    @pytest.mark.parametrize("text", ["::/0", "::fffe:0:0/95", "2001:db8::/32", "2001:db8::1/128"])
    def test_other_ipv6_is_unchanged(self, text: str) -> None:
        assert normalise_network(ip_network(text)) == ip_network(text)

    def test_ipv4_is_unchanged(self) -> None:
        assert normalise_network(ip_network("192.0.2.0/24")) == ip_network("192.0.2.0/24")

    def test_network_just_outside_the_mapped_block(self) -> None:
        # ::fffe:... is not ::ffff:...
        assert normalise_network(ip_network("::fffe:c000:200/128")) == ip_network(
            "::fffe:c000:200/128"
        )


class TestParty:
    def test_of_host_and_network(self) -> None:
        assert Party.of("192.0.2.10").network == ip_network("192.0.2.10/32")
        assert Party.of("198.51.100.0/24").network == ip_network("198.51.100.0/24")
        assert Party.of("2001:db8::1").network == ip_network("2001:db8::1/128")

    def test_of_normalises_mapped_addresses(self) -> None:
        assert Party.of("::ffff:192.0.2.10").network == ip_network("192.0.2.10/32")

    def test_constructor_normalises_mapped_networks(self) -> None:
        assert Party(ip_network("::ffff:192.0.2.0/120")).network == ip_network("192.0.2.0/24")

    def test_zone_and_device_are_kept(self) -> None:
        party = Party.of("192.0.2.10", zone="dmz", device="fw1")
        assert (party.zone, party.device) == ("dmz", "fw1")

    def test_no_network_is_allowed(self) -> None:
        assert Party(zone="dmz").network is None

    @pytest.mark.parametrize("text", ["", "not-an-address", "192.0.2.1/24", "192.0.2.0/33"])
    def test_bad_network_text_is_refused(self, text: str) -> None:
        with pytest.raises(ValueError):
            Party.of(text)

    @pytest.mark.parametrize("field", ["zone", "device"])
    def test_empty_name_is_refused(self, field: str) -> None:
        with pytest.raises(ValueError, match=field):
            Party.of("192.0.2.10", **{field: ""})

    def test_is_hashable_and_equal_by_value(self) -> None:
        assert Party.of("192.0.2.10") == Party.of("192.0.2.10")
        assert len({Party.of("192.0.2.10"), Party.of("192.0.2.10")}) == 1


class TestFlowQueryChecks:
    def test_valid_query(self) -> None:
        FlowQuery(Party.of("192.0.2.10"), Party.of("198.51.100.5"), tcp((443, 443)))

    def test_tcp_without_ports_is_refused(self) -> None:
        with pytest.raises(ValueError, match="needs at least one port"):
            FlowQuery(Party(), Party(), Service(Protocol.TCP))

    def test_udp_without_ports_is_refused(self) -> None:
        with pytest.raises(ValueError, match="needs at least one port"):
            FlowQuery(Party(), Party(), Service(Protocol.UDP))

    @pytest.mark.parametrize("protocol", [Protocol.ICMP, Protocol.ICMPV6])
    def test_icmp_with_ports_is_refused(self, protocol: Protocol) -> None:
        with pytest.raises(ValueError, match="no ports"):
            FlowQuery(Party(), Party(), Service(protocol, (PortRange(1, 2),)))

    @pytest.mark.parametrize("protocol", [Protocol.ICMP, Protocol.ICMPV6])
    def test_icmp_without_ports_is_fine(self, protocol: Protocol) -> None:
        FlowQuery(Party(), Party(), Service(protocol))

    @pytest.mark.parametrize(
        "ports", [(0, 0), (0, 10), (5, 4), (1, 65536), (65536, 65536), (-1, 3)]
    )
    def test_port_outside_range_is_refused(self, ports: tuple[int, int]) -> None:
        with pytest.raises(ValueError, match="not within 1-65535"):
            FlowQuery(Party(), Party(), tcp(ports))

    @pytest.mark.parametrize("ports", [(1, 1), (65535, 65535), (1, 65535)])
    def test_edge_ports_are_fine(self, ports: tuple[int, int]) -> None:
        FlowQuery(Party(), Party(), tcp(ports))


class TestServiceCovers:
    def test_exact_match(self) -> None:
        assert service_covers((tcp((443, 443)),), tcp((443, 443)))

    def test_port_inside_range(self) -> None:
        assert service_covers((tcp((8000, 8010)),), tcp((8005, 8005)))

    def test_range_edges(self) -> None:
        approved = (tcp((8000, 8010)),)
        assert service_covers(approved, tcp((8000, 8010)))
        assert not service_covers(approved, tcp((7999, 8010)))
        assert not service_covers(approved, tcp((8000, 8011)))
        assert not service_covers(approved, tcp((7999, 7999)))
        assert not service_covers(approved, tcp((8011, 8011)))

    def test_wider_query_is_not_covered(self) -> None:
        assert not service_covers((tcp((443, 443)),), tcp((1, 65535)))

    def test_every_queried_range_must_be_covered(self) -> None:
        approved = (tcp((80, 80), (443, 443)),)
        assert service_covers(approved, tcp((80, 80), (443, 443)))
        assert not service_covers(approved, tcp((80, 80), (8080, 8080)))

    def test_ranges_of_two_services_of_one_protocol_add_up(self) -> None:
        approved = (tcp((100, 200)), tcp((201, 300)))
        assert service_covers(approved, tcp((150, 250)))

    def test_ragged_unsorted_overlapping_ranges_add_up(self) -> None:
        approved = (tcp((300, 400)), tcp((100, 250)), tcp((200, 310)))
        assert service_covers(approved, tcp((100, 400)))

    def test_gap_between_ranges_is_not_covered(self) -> None:
        approved = (tcp((100, 200)), tcp((202, 300)))
        assert not service_covers(approved, tcp((150, 250)))
        assert service_covers(approved, tcp((150, 200)))
        assert service_covers(approved, tcp((202, 250)))

    def test_protocol_must_be_the_same(self) -> None:
        udp = Service(Protocol.UDP, (PortRange(53, 53),))
        assert not service_covers((tcp((53, 53)),), udp)
        assert service_covers((tcp((53, 53)), udp), udp)
        assert not service_covers((udp,), tcp((53, 53)))

    def test_icmp_is_not_icmpv6(self) -> None:
        assert service_covers((Service(Protocol.ICMP),), Service(Protocol.ICMP))
        assert not service_covers((Service(Protocol.ICMP),), Service(Protocol.ICMPV6))
        assert not service_covers((Service(Protocol.ICMPV6),), Service(Protocol.ICMP))

    def test_nothing_approved_covers_nothing(self) -> None:
        assert not service_covers((), tcp((443, 443)))
        assert not service_covers((), Service(Protocol.ICMP))

    def test_matches_a_port_by_port_reading(self) -> None:
        rng = random.Random(1234)
        for _ in range(400):
            approved = tuple(_random_service(rng, 40) for _ in range(rng.randint(0, 3)))
            wanted = _random_service(rng, 40)
            have = {
                port
                for service in approved
                if service.protocol is wanted.protocol
                for r in service.ports
                for port in range(r.first, r.last + 1)
            }
            need = {port for r in wanted.ports for port in range(r.first, r.last + 1)}
            assert service_covers(approved, wanted) == need.issubset(have)


def _random_service(rng: random.Random, top: int) -> Service:
    protocol = rng.choice([Protocol.TCP, Protocol.UDP])
    ranges = []
    for _ in range(rng.randint(1, 3)):
        first = rng.randint(1, top)
        ranges.append(PortRange(first, rng.randint(first, top)))
    return Service(protocol, tuple(ranges))
