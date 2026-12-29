from pathlib import Path

import pytest

import check_data


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.production",
        "data/snapshot.txt",
        "snapshots/fw1.txt",
        "app.log",
        "state.sqlite3",
        "capture.pcap",
        "nested/flows.nfcapd",
        "tests/fixtures/id.pem",
        "running.cfg",
        "ops/firewall.conf",
    ],
)
def test_collected_data_is_flagged(path: str) -> None:
    assert check_data.violations([path])


@pytest.mark.parametrize(
    "path",
    [
        ".env.example",
        "src/terminus/settings.py",
        "tests/fixtures/asa_synthetic.cfg",
        "tests/fixtures/junos_synthetic.conf",
        "docs/example.conf",
        "settings.example.toml",
    ],
)
def test_normal_files_pass(path: str) -> None:
    assert check_data.violations([path]) == []


@pytest.mark.parametrize(
    "path",
    [
        "register.local.toml",
        "register.local.yaml",
        "REGISTER.LOCAL.TOML",
        "ops/register.local.toml",
        "tests/fixtures/register.local.toml",
        "settings.local.toml",
        "config/settings.local.toml",
        "register.toml",
        "register.yaml",
        "register.yml",
        "ops/register-prod.toml",
        "docs/register.example.toml",
    ],
)
def test_operator_files_and_registers_are_flagged(path: str) -> None:
    assert check_data.violations([path])


@pytest.mark.parametrize(
    "path",
    [
        "register.example.toml",
        "settings.example.toml",
        "tests/fixtures/register.toml",
        "tests/test_register_example.py",
        "src/terminus/register/parse.py",
        "src/terminus/register/__init__.py",
        "docs/02-analysis-spec.md",
    ],
)
def test_the_example_register_and_register_code_pass(path: str) -> None:
    assert check_data.violations([path]) == []


def _register(*, source: str = "198.51.100.0/24", destination: str = "203.0.113.5/32") -> str:
    return f"""
version = 1

[[entries]]
id = "a"
source = {{ network = "{source}" }}
destination = {{ network = "{destination}" }}
services = [{{ protocol = "tcp", ports = [443] }}]
owner = "Example Team"
reason = "Example."
approved = 2026-01-01
expires = 2026-06-01
"""


def test_the_shipped_example_register_passes_the_content_check() -> None:
    text = (Path(__file__).parent.parent / "register.example.toml").read_text("utf-8")
    assert check_data.register_violations("register.example.toml", text) == []


def test_reserved_networks_in_the_example_pass() -> None:
    assert check_data.register_violations("register.example.toml", _register()) == []
    ipv6 = _register(source="2001:db8:10::/48", destination="2001:db8::1/128")
    assert check_data.register_violations("register.example.toml", ipv6) == []
    zone = _register().replace(
        'destination = { network = "203.0.113.5/32" }', 'destination = { zone = "dmz" }'
    )
    assert check_data.register_violations("register.example.toml", zone) == []


@pytest.mark.parametrize(
    "network",
    [
        "10.0.0.0/8",
        "192.168.1.0/24",
        "8.8.8.0/24",
        "192.0.0.0/16",
        "0.0.0.0/0",
        "2001:db9::/32",
        "fd00::/8",
        "2000::/3",
    ],
)
@pytest.mark.parametrize("side", ["source", "destination"])
def test_other_networks_in_the_example_are_flagged(network: str, side: str) -> None:
    text = _register(**{side: network})
    found = check_data.register_violations("register.example.toml", text)
    assert found == [f"register.example.toml: entry 1 {side} is not a reserved example network"]


def test_a_reserved_network_of_the_other_family_is_not_reserved() -> None:
    # 192.0.2.0/24 reserved for IPv4 must not make an IPv6 network pass, and vice versa.
    assert check_data.register_violations(
        "register.example.toml", _register(source="::ffff:192.0.2.0/120")
    )


def test_a_network_that_is_not_one_is_reported_not_skipped() -> None:
    text = _register(source="example.com")
    assert check_data.register_violations("register.example.toml", text) == [
        "register.example.toml: entry 1 source is not a network"
    ]


def test_each_entry_is_numbered() -> None:
    text = _register() + _register().split("version = 1", 1)[1].replace(
        "198.51.100.0/24", "10.1.0.0/16"
    )
    assert check_data.register_violations("register.example.toml", text) == [
        "register.example.toml: entry 2 source is not a reserved example network"
    ]


def test_an_example_register_that_is_not_toml_is_reported() -> None:
    assert check_data.register_violations("register.example.toml", "[[entries]]\nid = \n")


def test_a_register_under_another_name_is_flagged_by_content() -> None:
    found = check_data.register_violations("config/flows.toml", _register())
    assert found and "approved-flow register" in found[0]


def test_other_toml_files_and_test_fixtures_are_not_registers() -> None:
    assert check_data.register_violations("pyproject.toml", "[project]\nname = 'x'\n") == []
    assert (
        check_data.register_violations("settings.example.toml", "[[devices]]\nname = 'a'\n") == []
    )
    assert (
        check_data.register_violations("tests/fixtures/r.toml", _register(source="10.0.0.0/8"))
        == []
    )
