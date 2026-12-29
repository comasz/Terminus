"""The example register shipped in the repository stays valid and uses reserved values only."""

from datetime import date
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path

from terminus.register import EnvironmentEndpoint, NetworkEndpoint, ZoneEndpoint, load_register
from terminus.register.review import EntryState, load_review_rules, review_register
from terminus.settings import load_settings

ROOT = Path(__file__).parent.parent
EXAMPLE_REGISTER = ROOT / "register.example.toml"
EXAMPLE_SETTINGS = ROOT / "settings.example.toml"

RESERVED = tuple(
    ip_network(text)
    for text in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def _inside(network: IPv4Network | IPv6Network, outer: IPv4Network | IPv6Network) -> bool:
    if isinstance(network, IPv4Network) and isinstance(outer, IPv4Network):
        return network.subnet_of(outer)
    if isinstance(network, IPv6Network) and isinstance(outer, IPv6Network):
        return network.subnet_of(outer)
    return False


def test_the_example_register_is_valid_for_the_example_settings() -> None:
    settings = load_settings(EXAMPLE_SETTINGS)
    register = load_register(EXAMPLE_REGISTER, settings)
    assert [entry.id for entry in register.entries] == [
        "dev-reports-to-db",
        "monitoring-dns",
        "ops-ping-dmz",
    ]


def test_the_example_register_uses_reserved_networks_only() -> None:
    register = load_register(EXAMPLE_REGISTER, load_settings(EXAMPLE_SETTINGS))
    networks = [
        endpoint.network
        for entry in register.entries
        for endpoint in (entry.source, entry.destination)
        if isinstance(endpoint, NetworkEndpoint)
    ]
    assert networks
    for network in networks:
        assert any(_inside(network, reserved) for reserved in RESERVED)


def test_the_example_register_shows_each_kind_of_endpoint() -> None:
    register = load_register(EXAMPLE_REGISTER, load_settings(EXAMPLE_SETTINGS))
    kinds = {
        type(endpoint)
        for entry in register.entries
        for endpoint in (entry.source, entry.destination)
    }
    assert kinds == {EnvironmentEndpoint, NetworkEndpoint, ZoneEndpoint}


def test_the_example_register_has_no_concerns_and_a_sensible_review() -> None:
    settings = load_settings(EXAMPLE_SETTINGS)
    register = load_register(EXAMPLE_REGISTER, settings)
    review = review_register(register, date(2026, 6, 1), load_review_rules(settings))
    assert not review.with_concerns
    assert {item.entry.id for item in review.holding} == {
        "dev-reports-to-db",
        "monitoring-dns",
        "ops-ping-dmz",
    }
    ping = review.get("ops-ping-dmz")
    assert ping is not None
    assert ping.state in {EntryState.ACTIVE, EntryState.EXPIRING_SOON}
