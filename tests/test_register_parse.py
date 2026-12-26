import dataclasses
import os
import threading
from datetime import date
from ipaddress import ip_network
from pathlib import Path

import pytest

from terminus.register import (
    Entry,
    EnvironmentEndpoint,
    NetworkEndpoint,
    PortRange,
    Protocol,
    Register,
    RegisterError,
    Service,
    ZoneEndpoint,
    load_register,
    parse_register,
)
from terminus.register.parse import (
    MAX_ENTRIES,
    MAX_PORT_ITEMS,
    MAX_PROBLEMS,
    MAX_REGISTER_BYTES,
    MAX_SERVICES,
)
from terminus.settings import DeviceSettings, EnvironmentSettings, Settings

ENVS = ("prod", "dev", "shared")
DEVICES = ("fw1", "edge2")

GOOD = """
version = 1

[[entries]]
id = "web-to-db"
source = { environment = "dev" }
destination = { network = "192.0.2.0/24" }
services = [{ protocol = "tcp", ports = [5432, "8000-8010"] }]
owner = "Example Team"
reason = "Reporting reads the database."
reference = "TICKET-1"
approved = 2026-01-15
expires = 2027-01-15
"""


def parse(text: str) -> Register:
    return parse_register(text, environments=ENVS, devices=DEVICES)


def entry_text(**changes: str | None) -> str:
    """One valid entry with some lines replaced (or removed with ``None``)."""
    lines = {
        "id": 'id = "e1"',
        "source": 'source = { environment = "dev" }',
        "destination": 'destination = { environment = "prod" }',
        "services": 'services = [{ protocol = "tcp", ports = [443] }]',
        "owner": 'owner = "Example Team"',
        "reason": 'reason = "Because."',
        "reference": 'reference = "TICKET-2"',
        "approved": "approved = 2026-01-01",
        "expires": "expires = 2026-12-31",
    }
    for key, value in changes.items():
        if value is None:
            del lines[key]
        else:
            lines[key] = value
    return "[[entries]]\n" + "\n".join(lines.values()) + "\n"


def problems_of(text: str) -> tuple[str, ...]:
    with pytest.raises(RegisterError) as caught:
        parse(text)
    return caught.value.problems


def only_problem(text: str) -> str:
    found = problems_of(text)
    assert len(found) == 1, found
    return found[0]


def test_a_complete_entry_is_read() -> None:
    register = parse(GOOD)
    assert len(register) == 1
    assert register.entries[0] == Entry(
        id="web-to-db",
        source=EnvironmentEndpoint("dev"),
        destination=NetworkEndpoint(ip_network("192.0.2.0/24")),
        services=(Service(Protocol.TCP, (PortRange(5432, 5432), PortRange(8000, 8010))),),
        owner="Example Team",
        reason="Reporting reads the database.",
        reference="TICKET-1",
        approved=date(2026, 1, 15),
        expires=date(2027, 1, 15),
    )


def test_an_empty_register_is_valid_and_has_no_entries() -> None:
    assert parse("version = 1\n") == Register()
    assert len(parse("version = 1\nentries = []\n")) == 0


def test_entries_keep_file_order_and_can_be_found_by_id() -> None:
    text = "version = 1\n" + entry_text(id='id = "b"') + entry_text(id='id = "a"')
    register = parse(text)
    assert [e.id for e in register] == ["b", "a"]
    found = register.get("a")
    assert found is not None and found.id == "a"
    assert register.get("missing") is None


def test_the_reference_is_optional() -> None:
    register = parse("version = 1\n" + entry_text(reference=None))
    assert register.entries[0].reference == ""


def test_text_fields_are_trimmed() -> None:
    register = parse("version = 1\n" + entry_text(owner='owner = "  Example Team  "'))
    assert register.entries[0].owner == "Example Team"


@pytest.mark.parametrize(
    "text", ["", "version = 2\n", 'version = "1"\n', "version = true\n", "version = 1.0\n"]
)
def test_the_version_must_be_one(text: str) -> None:
    assert "version must be 1" in problems_of(text)


def test_broken_toml_is_an_error_not_an_empty_register() -> None:
    (message,) = problems_of("version = [\n")
    assert message.startswith("not valid TOML")


def test_unknown_top_level_keys_are_reported() -> None:
    assert "unknown top-level key 'entires'" in problems_of("version = 1\nentires = []\n")


def test_entries_must_be_a_list_of_tables() -> None:
    assert "entries must be a list of [[entries]] tables" in problems_of(
        'version = 1\nentries = "x"\n'
    )
    assert "entry 1 is not a table" in problems_of("version = 1\nentries = [1]\n")


@pytest.mark.parametrize(
    "key", ["id", "source", "destination", "services", "owner", "reason", "approved", "expires"]
)
def test_every_field_but_the_reference_is_required(key: str) -> None:
    found = problems_of("version = 1\n" + entry_text(**{key: None}))
    assert f"entry 1 (e1): {key} is required" in found or f"entry 1: {key} is required" in found


def test_a_misspelt_key_is_reported_not_ignored() -> None:
    text = "version = 1\n" + entry_text() + "expiry = 2030-01-01\n"
    assert only_problem(text) == "entry 1 (e1): unknown key 'expiry'"


@pytest.mark.parametrize(
    "value", ['"Web"', '"-web"', '""', '"a b"', '"' + "a" * 65 + '"', "5", '"e\\u00e9"']
)
def test_ids_must_be_simple_lower_case_names(value: str) -> None:
    found = problems_of("version = 1\n" + entry_text(id=f"id = {value}"))
    assert any("id must be 1-64 characters" in p for p in found)


def test_duplicate_ids_are_reported_on_the_later_entry() -> None:
    text = "version = 1\n" + entry_text() + entry_text()
    assert only_problem(text) == "entry 2 (e1): id 'e1' is used by an earlier entry"


# --- endpoints -------------------------------------------------------------------------


def endpoints(source: str, destination: str = '{ environment = "prod" }') -> Register:
    return parse(
        "version = 1\n"
        + entry_text(source=f"source = {source}", destination=f"destination = {destination}")
    )


def test_each_endpoint_kind_is_read() -> None:
    entry = endpoints('{ network = "198.51.100.7" }', '{ zone = "DMZ", device = "fw1" }').entries[0]
    assert entry.source == NetworkEndpoint(ip_network("198.51.100.7/32"))
    assert entry.destination == ZoneEndpoint("DMZ", "fw1")
    assert endpoints('{ zone = "dmz" }').entries[0].source == ZoneEndpoint("dmz", None)
    assert endpoints('{ network = "2001:db8::/32" }').entries[0].source == NetworkEndpoint(
        ip_network("2001:db8::/32")
    )


def test_endpoints_are_directional_and_described() -> None:
    entry = endpoints('{ network = "192.0.2.0/24" }', '{ zone = "DMZ", device = "fw1" }').entries[0]
    assert entry.source.describe() == "network 192.0.2.0/24"
    assert entry.destination.describe() == "zone DMZ on fw1"
    assert EnvironmentEndpoint("dev").describe() == "environment dev"
    assert ZoneEndpoint("DMZ").describe() == "zone DMZ"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('"192.0.2.0/24"', "source must be a table such as"),
        ("{}", "source must have exactly one of network, environment or zone"),
        ('{ network = "192.0.2.0/24", zone = "x" }', "source must have exactly one of"),
        ('{ environment = "dev", network = "192.0.2.0/24" }', "source must have exactly one of"),
        (
            '{ network = "192.0.2.0/24", device = "fw1" }',
            "source can only name a device together with a zone",
        ),
        (
            '{ environment = "dev", device = "fw1" }',
            "source can only name a device together with a zone",
        ),
        ('{ network = "192.0.2.0/24", mask = 1 }', "source has an unknown key 'mask'"),
        ("{ network = 5 }", "source network must be text"),
        ('{ network = "0.0.0.0/0" }', "source network must not be /0"),
        ('{ network = "::/0" }', "source network must not be /0"),
        ('{ network = "192.0.2.5/24" }', "without host bits"),
        ('{ network = "example.com" }', "is not an address or a network"),
        ('{ network = "192.0.2.0/24/8" }', "is not an address or a network"),
        ('{ network = "fe80::1%eth0" }', "is not an address or a network"),
        ('{ network = "::ffff:192.0.2.0/120" }', "IPv4-mapped range"),
        ('{ network = "::ffff:0:0/96" }', "IPv4-mapped range"),
        ('{ environment = "unknown" }', "cannot approve the reserved environment 'unknown'"),
        ('{ environment = "qa" }', "environment 'qa' is not declared"),
        ('{ environment = "Prod" }', "environment 'Prod' is not declared"),
        ('{ zone = "" }', "zone '' must be 1-64 printable"),
        ('{ zone = " DMZ" }', "must be 1-64 printable"),
        ('{ zone = "a\\nb" }', "must be 1-64 printable"),
        ('{ zone = "DMZ", device = "nope" }', "device 'nope' is not in the [[devices]] inventory"),
        ('{ zone = "DMZ", device = 3 }', "is not in the [[devices]] inventory"),
    ],
)
def test_bad_endpoints_are_refused_with_the_reason(source: str, expected: str) -> None:
    message = only_problem("version = 1\n" + entry_text(source=f"source = {source}"))
    assert message.startswith("entry 1 (e1): ")
    assert expected in message


def test_the_destination_is_checked_the_same_way() -> None:
    message = only_problem(
        "version = 1\n" + entry_text(destination='destination = { network = "0.0.0.0/0" }')
    )
    assert message.startswith("entry 1 (e1): destination network must not be /0")


def test_a_host_route_and_a_single_address_are_the_same_endpoint() -> None:
    a = endpoints('{ network = "192.0.2.1" }').entries[0].source
    b = endpoints('{ network = "192.0.2.1/32" }').entries[0].source
    assert a == b


# --- services --------------------------------------------------------------------------


def services(text: str) -> tuple[Service, ...]:
    return parse("version = 1\n" + entry_text(services=f"services = {text}")).entries[0].services


def test_ports_are_sorted_and_overlapping_or_touching_ranges_are_joined() -> None:
    (service,) = services('[{ protocol = "udp", ports = [53, "1-10", 11, "5-20", 443, 443] }]')
    assert service.ports == (PortRange(1, 20), PortRange(53, 53), PortRange(443, 443))
    assert service.describe() == "udp/1-20,53,443"


def test_equal_port_sets_compare_equal_whatever_the_spelling() -> None:
    a = services('[{ protocol = "tcp", ports = [1, 2, 3] }]')
    b = services('[{ protocol = "tcp", ports = ["1-3"] }]')
    assert a == b


def test_the_whole_port_space_can_be_written_but_nothing_wider() -> None:
    (service,) = services('[{ protocol = "tcp", ports = ["1-65535"] }]')
    assert service.ports == (PortRange(1, 65535),)


def test_icmp_has_no_ports() -> None:
    assert services('[{ protocol = "icmp" }, { protocol = "icmpv6" }]') == (
        Service(Protocol.ICMP),
        Service(Protocol.ICMPV6),
    )
    assert Service(Protocol.ICMP).describe() == "icmp"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[]", "services must be a non-empty list of tables"),
        ('"tcp"', "services must be a non-empty list of tables"),
        ("[5]", "service 1 is not a table"),
        ("[{}]", "service 1 protocol must be one of tcp, udp, icmp, icmpv6"),
        ('[{ protocol = "any" }]', "protocol must be one of"),
        ('[{ protocol = "TCP", ports = [1] }]', "protocol must be one of"),
        ("[{ protocol = 6 }]", "protocol must be one of"),
        ('[{ protocol = "tcp" }]', "needs ports"),
        ('[{ protocol = "tcp", ports = [] }]', "needs ports"),
        ('[{ protocol = "tcp", ports = 443 }]', "needs ports"),
        ('[{ protocol = "icmp", ports = [1] }]', "service 1 cannot have ports: icmp has none"),
        ('[{ protocol = "tcp", ports = [0] }]', "service 1 has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = [65536] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = [-1] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = [true] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = [4.0] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = ["443"] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = ["10-5"] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = ["0-5"] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = ["1-65536"] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = ["1 - 5"] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = ["1-5-9"] }]', "has a port that is not 1-65535"),
        ('[{ protocol = "tcp", ports = [1], extra = 1 }]', "service 1 has an unknown key 'extra'"),
        ('[{ protocol = "tcp", ports = [1] }, { protocol = "tcp", ports = ["1"] }]', "has a port"),
        (
            '[{ protocol = "tcp", ports = [1] }, { protocol = "tcp", ports = [1] }]',
            "service 2 repeats an earlier one",
        ),
    ],
)
def test_bad_services_are_refused_with_the_reason(text: str, expected: str) -> None:
    message = only_problem("version = 1\n" + entry_text(services=f"services = {text}"))
    assert message.startswith("entry 1 (e1): ")
    assert expected in message


def test_service_and_port_counts_are_bounded() -> None:
    many = ", ".join(f'{{ protocol = "tcp", ports = [{n}] }}' for n in range(1, MAX_SERVICES + 2))
    assert f"more than {MAX_SERVICES} services" in only_problem(
        "version = 1\n" + entry_text(services=f"services = [{many}]")
    )
    ports = ", ".join(str(n) for n in range(1, MAX_PORT_ITEMS + 2))
    assert "has more than" in only_problem(
        "version = 1\n"
        + entry_text(services=f'services = [{{ protocol = "tcp", ports = [{ports}] }}]')
    )
    exactly = ", ".join(str(n) for n in range(1, MAX_PORT_ITEMS + 1))
    assert services(f'[{{ protocol = "tcp", ports = [{exactly}] }}]')


# --- text and dates --------------------------------------------------------------------


@pytest.mark.parametrize("field", ["owner", "reason"])
@pytest.mark.parametrize(
    "value", ['""', '"   "', "5", '"a\\nb"', '"a\\tb"', '"a\\u0000b"', '"a\\u202eb"']
)
def test_owner_and_reason_must_be_plain_non_empty_text(field: str, value: str) -> None:
    found = problems_of("version = 1\n" + entry_text(**{field: f"{field} = {value}"}))
    assert len(found) == 1 and found[0].startswith(f"entry 1 (e1): {field} must ")


def test_text_limits_are_exact() -> None:
    ok = parse(
        "version = 1\n"
        + entry_text(
            owner=f'owner = "{"o" * 100}"',
            reason=f'reason = "{"r" * 500}"',
            reference=f'reference = "{"f" * 200}"',
        )
    )
    assert len(ok.entries[0].owner) == 100
    for field, size, name in (
        ("owner", 101, "100"),
        ("reason", 501, "500"),
        ("reference", 201, "200"),
    ):
        message = only_problem("version = 1\n" + entry_text(**{field: f'{field} = "{"x" * size}"'}))
        assert message == f"entry 1 (e1): {field} is longer than {name} characters"


def test_a_reference_cannot_hide_a_line_break() -> None:
    message = only_problem("version = 1\n" + entry_text(reference='reference = "a\\nb"'))
    assert "reference must not contain control characters" in message


@pytest.mark.parametrize(
    "value", ['"2026-01-01"', "2026-01-01T10:00:00", "2026-01-01T10:00:00Z", "20260101", "10:00:00"]
)
def test_dates_must_be_plain_toml_dates(value: str) -> None:
    for field in ("approved", "expires"):
        message = only_problem("version = 1\n" + entry_text(**{field: f"{field} = {value}"}))
        assert f"{field} must be a date written like 2027-01-31" in message


def test_the_expiry_must_be_after_the_approval() -> None:
    for expires in ("2026-01-01", "2025-12-31"):
        message = only_problem("version = 1\n" + entry_text(expires=f"expires = {expires}"))
        assert message == "entry 1 (e1): expires must be after approved"
    assert parse("version = 1\n" + entry_text(expires="expires = 2026-01-02"))


def test_the_ordering_check_is_skipped_when_a_date_is_malformed() -> None:
    message = only_problem("version = 1\n" + entry_text(approved='approved = "x"'))
    assert "approved must be a date" in message


# --- reporting -------------------------------------------------------------------------


def test_all_problems_in_a_file_are_reported_together() -> None:
    text = (
        "version = 1\n"
        + entry_text(id='id = "a"', owner='owner = ""')
        + entry_text(id='id = "b"', source='source = { environment = "qa" }')
        + entry_text(id='id = "a"', expires="expires = 2025-01-01")
    )
    found = problems_of(text)
    assert len(found) == 4
    assert found[0].startswith("entry 1 (a): owner")
    assert found[1].startswith("entry 2 (b): source environment 'qa'")
    assert found[2].startswith("entry 3 (a): id 'a' is used")
    assert found[3] == "entry 3 (a): expires must be after approved"


def test_a_bad_entry_never_half_loads() -> None:
    text = (
        "version = 1\n"
        + entry_text(id='id = "good"')
        + entry_text(id='id = "bad"', owner='owner = ""')
    )
    with pytest.raises(RegisterError):
        parse(text)


def test_the_error_message_lists_the_problems() -> None:
    with pytest.raises(RegisterError) as caught:
        parse("version = 2\nx = 1\n")
    assert "unknown top-level key 'x'" in str(caught.value)
    assert "version must be 1" in str(caught.value)


def test_a_flood_of_problems_is_cut_short_and_counted() -> None:
    text = "version = 1\n" + "".join(
        entry_text(id=f'id = "e{n}"', owner='owner = ""') for n in range(MAX_PROBLEMS + 5)
    )
    found = problems_of(text)
    assert len(found) == MAX_PROBLEMS + 1
    assert found[-1] == "... and 5 more"


def test_values_are_escaped_and_shortened_in_messages() -> None:
    message = only_problem(
        "version = 1\n" + entry_text(source='source = { environment = "' + "x\\ny" * 40 + '" }')
    )
    assert "\n" not in message
    assert len(message) < 250


def test_the_entry_count_is_bounded() -> None:
    text = "version = 1\n" + "[[entries]]\n" * (MAX_ENTRIES + 1)
    assert problems_of(text) == (f"more than {MAX_ENTRIES} entries",)


def test_an_unknown_key_value_is_not_echoed_in_full() -> None:
    message = only_problem("version = 1\n" + entry_text() + f"{'k' * 500} = 1\n")
    assert len(message) < 200


# --- files -----------------------------------------------------------------------------


def settings_for(tmp_path: Path) -> Settings:
    environments = dataclasses.replace(EnvironmentSettings(), names=ENVS)
    devices = tuple(DeviceSettings(name=n, vendor="ios", address="192.0.2.1") for n in DEVICES)
    return Settings(environments=environments, devices=devices)


def test_load_register_reads_a_file(tmp_path: Path) -> None:
    path = tmp_path / "register.local.toml"
    path.write_text(GOOD, encoding="utf-8")
    assert len(load_register(path, settings_for(tmp_path))) == 1


def test_load_register_checks_names_against_the_settings(tmp_path: Path) -> None:
    path = tmp_path / "register.local.toml"
    path.write_text(
        "version = 1\n" + entry_text(source='source = { environment = "dev" }'), encoding="utf-8"
    )
    settings = Settings(environments=dataclasses.replace(EnvironmentSettings(), names=("prod",)))
    with pytest.raises(RegisterError, match="environment 'dev' is not declared"):
        load_register(path, settings)


def test_a_missing_register_is_an_error_not_an_empty_one(tmp_path: Path) -> None:
    with pytest.raises(RegisterError) as caught:
        load_register(tmp_path / "nope.toml", settings_for(tmp_path))
    assert caught.value.problems == ("the register cannot be read (FileNotFoundError)",)


def test_a_directory_is_not_a_register(tmp_path: Path) -> None:
    with pytest.raises(RegisterError, match="cannot be read"):
        load_register(tmp_path, settings_for(tmp_path))


def test_a_file_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "r.toml"
    path.write_bytes(b"version = 1\n# \xff\xfe\n")
    with pytest.raises(RegisterError, match="not valid UTF-8"):
        load_register(path, settings_for(tmp_path))


def test_an_oversized_file_is_refused_without_reading_it_all(tmp_path: Path) -> None:
    path = tmp_path / "r.toml"
    path.write_text("version = 1\n#" + "x" * MAX_REGISTER_BYTES, encoding="utf-8")
    with pytest.raises(RegisterError, match="larger than"):
        load_register(path, settings_for(tmp_path))


def test_a_file_of_exactly_the_limit_is_read(tmp_path: Path) -> None:
    path = tmp_path / "r.toml"
    head = "version = 1\n#"
    path.write_text(head + "x" * (MAX_REGISTER_BYTES - len(head)), encoding="utf-8")
    assert len(load_register(path, settings_for(tmp_path))) == 0


def test_a_fifo_is_not_read(tmp_path: Path) -> None:
    path = tmp_path / "fifo.toml"
    os.mkfifo(path)

    # Opening a FIFO for reading would block, so the test opens a writer in the background.
    def writer() -> None:
        with path.open("wb"):
            pass

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    with pytest.raises(RegisterError, match="not a regular file"):
        load_register(path, settings_for(tmp_path))
    thread.join(5)


def test_the_error_for_an_unreadable_file_does_not_leak_the_path(tmp_path: Path) -> None:
    with pytest.raises(RegisterError) as caught:
        load_register(tmp_path / "secret-name.toml", settings_for(tmp_path))
    assert "secret-name" not in str(caught.value)


def test_load_register_accepts_a_zone_on_an_inventory_device(tmp_path: Path) -> None:
    path = tmp_path / "register.local.toml"
    text = entry_text(destination='destination = { zone = "DMZ", device = "edge2" }')
    path.write_text("version = 1\n" + text, encoding="utf-8")
    entry = load_register(path, settings_for(tmp_path)).entries[0]
    assert entry.destination == ZoneEndpoint("DMZ", "edge2")


def test_ranges_with_a_gap_of_one_port_are_kept_apart() -> None:
    (service,) = services('[{ protocol = "tcp", ports = [1, 3, "6-7", 9] }]')
    assert service.ports == (PortRange(1, 1), PortRange(3, 3), PortRange(6, 7), PortRange(9, 9))


def test_the_limits_themselves_are_allowed() -> None:
    many = "".join(entry_text(id=f'id = "e{n}"') for n in range(MAX_ENTRIES))
    assert len(parse("version = 1\n" + many)) == MAX_ENTRIES
    items = ", ".join(f'{{ protocol = "tcp", ports = [{n}] }}' for n in range(1, MAX_SERVICES + 1))
    assert len(services(f"[{items}]")) == MAX_SERVICES


def test_exactly_the_problem_limit_is_listed_in_full() -> None:
    text = "version = 1\n" + "".join(
        entry_text(id=f'id = "e{n}"', owner='owner = ""') for n in range(MAX_PROBLEMS)
    )
    found = problems_of(text)
    assert len(found) == MAX_PROBLEMS
    assert not found[-1].startswith("...")


def test_the_example_in_the_analysis_spec_is_a_valid_register() -> None:
    spec = (Path(__file__).parent.parent / "docs" / "02-analysis-spec.md").read_text("utf-8")
    block = spec.split("### The register file", 1)[1].split("```toml\n", 1)[1].split("```", 1)[0]
    (entry,) = parse(block).entries
    assert entry.id == "reports-to-db"
