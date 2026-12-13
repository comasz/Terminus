import dataclasses
import random
import re
import string
from pathlib import Path

import pytest

from terminus.gateway.inventory import (
    Inventory,
    InventoryDevice,
    InventoryError,
    Method,
    gateway_settings_problems,
    load_inventory,
)
from terminus.gateway.policy import Vendor, session_setup_problems
from terminus.gateway.session import Device
from terminus.settings import DeviceSettings, GatewaySettings, Settings, load_settings

EXAMPLE = Path(__file__).parent.parent / "settings.example.toml"


def settings_with(*devices: DeviceSettings, gateway: GatewaySettings | None = None) -> Settings:
    return Settings(devices=devices, gateway=gateway or GatewaySettings())


def problems_of(settings: Settings) -> tuple[str, ...]:
    with pytest.raises(InventoryError) as info:
        load_inventory(settings)
    return info.value.problems


def one(**changes: object) -> DeviceSettings:
    base = DeviceSettings(name="fw1", vendor="ios", address="192.0.2.10")
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def test_no_devices_is_an_empty_inventory() -> None:
    inventory = load_inventory(Settings())
    assert len(inventory) == 0
    assert list(inventory) == []


def test_every_platform_gets_its_usual_method_and_port() -> None:
    devices = tuple(
        DeviceSettings(name=f"d-{v.value}", vendor=v.value, address=f"192.0.2.{i}")
        for i, v in enumerate(Vendor, start=1)
    )
    inventory = load_inventory(settings_with(*devices))
    by_vendor = {d.vendor: d for d in inventory}
    assert by_vendor[Vendor.PANOS].method is Method.API
    assert by_vendor[Vendor.PANOS].port == 443
    for vendor in (Vendor.ASA, Vendor.IOS, Vendor.NXOS, Vendor.JUNOS):
        assert by_vendor[vendor].method is Method.SSH
        assert by_vendor[vendor].port == 22


def test_the_credential_defaults_to_the_device_name() -> None:
    inventory = load_inventory(
        settings_with(one(name="fw-1"), one(name="fw2", address="192.0.2.2"))
    )
    assert [d.credential for d in inventory] == ["fw-1", "fw2"]


def test_explicit_values_are_kept_and_order_is_preserved() -> None:
    inventory = load_inventory(
        settings_with(
            DeviceSettings("b.example", "panos", "fw.example.com", "api", 8443, "edge"),
            one(name="a", method="ssh", port=2222, credential="core"),
        )
    )
    assert [d.name for d in inventory] == ["b.example", "a"]
    assert inventory.get("b.example") == InventoryDevice(
        "b.example", Vendor.PANOS, Method.API, "fw.example.com", 8443, "edge"
    )
    assert inventory.get("a").port == 2222
    assert inventory.get("a").credential == "core"


def test_get_raises_key_error_for_an_unknown_device() -> None:
    with pytest.raises(KeyError):
        Inventory().get("nope")


def test_a_device_converts_to_the_gateway_view() -> None:
    device = load_inventory(settings_with(one())).get("fw1")
    assert device.gateway_device() == Device("fw1", Vendor.IOS)


def test_inventory_and_devices_hold_no_secret_fields() -> None:
    names = {f.name for f in dataclasses.fields(InventoryDevice)}
    assert names == {"name", "vendor", "method", "host", "port", "credential"}


@pytest.mark.parametrize(
    "name",
    ["", " fw1", "fw 1", "fw/1", "../fw", ".fw", "-fw", "fw\n1", "fw1\n", "x" * 65, "fw;1", "fé"],
)
def test_bad_device_names_are_rejected(name: str) -> None:
    (problem,) = problems_of(settings_with(one(name=name, credential="ok")))
    assert "name must be" in problem


@pytest.mark.parametrize("name", ["a", "fw1", "FW-1", "fw_1", "fw.1", "x" * 64, "9"])
def test_plain_device_names_are_accepted(name: str) -> None:
    assert len(load_inventory(settings_with(one(name=name, credential="ok")))) == 1


def test_a_dotted_name_needs_an_explicit_credential() -> None:
    (problem,) = problems_of(settings_with(one(name="fw.example")))
    assert "credential name must be" in problem
    assert "set 'credential' explicitly" in problem
    assert len(load_inventory(settings_with(one(name="fw.example", credential="fw")))) == 1


@pytest.mark.parametrize("vendor", ["", "IOS", "cisco", "ios ", "junos-srx", "paloalto", "pan-os"])
def test_unknown_vendors_are_rejected(vendor: str) -> None:
    (problem,) = problems_of(settings_with(one(vendor=vendor)))
    assert "vendor must be one of" in problem


@pytest.mark.parametrize(
    ("vendor", "method"),
    [("panos", "ssh"), ("ios", "api"), ("asa", "api"), ("nxos", "api"), ("junos", "api")],
)
def test_a_platform_cannot_be_read_over_the_other_method(vendor: str, method: str) -> None:
    (problem,) = problems_of(settings_with(one(vendor=vendor, method=method)))
    assert "not " + method in problem


@pytest.mark.parametrize("method", ["SSH", "netconf", "telnet", "http", " ssh", "api "])
def test_unknown_methods_are_rejected(method: str) -> None:
    (problem,) = problems_of(settings_with(one(method=method)))
    assert "method must be" in problem


@pytest.mark.parametrize(
    "address",
    [
        "",
        "a b",
        "http://192.0.2.1",
        "192.0.2.1/24",
        "192.0.2.1;ls",
        "host\n",
        "-host",
        "ho$t",
        "höst",
        "x" * 254,
        "192.0.2.1:22 ",
        "user@192.0.2.1",
    ],
)
def test_bad_addresses_are_rejected(address: str) -> None:
    (problem,) = problems_of(settings_with(one(address=address)))
    assert "address must be" in problem


@pytest.mark.parametrize("address", ["192.0.2.1", "fw1.example.com", "2001:db8::1", "fw_1"])
def test_plain_addresses_are_accepted(address: str) -> None:
    assert len(load_inventory(settings_with(one(address=address)))) == 1


@pytest.mark.parametrize("port", [-1, 65536, 100000, -22])
def test_bad_ports_are_rejected(port: int) -> None:
    (problem,) = problems_of(settings_with(one(port=port)))
    assert "port must be" in problem


@pytest.mark.parametrize("port", [1, 22, 443, 65535])
def test_valid_explicit_ports_are_accepted(port: int) -> None:
    assert load_inventory(settings_with(one(port=port))).get("fw1").port == port


@pytest.mark.parametrize("credential", ["a b", "-x", "x" * 65, "a.b", "a/b", "a\n", "$HOME"])
def test_bad_credential_names_are_rejected(credential: str) -> None:
    (problem,) = problems_of(settings_with(one(credential=credential)))
    assert "credential name must be" in problem


def test_a_rejected_credential_name_is_not_echoed() -> None:
    canary = "fake canary value 1234"
    (problem,) = problems_of(settings_with(one(credential=canary)))
    assert "canary" not in problem
    assert "1234" not in problem


def test_duplicate_names_are_rejected_whatever_the_case() -> None:
    problem = problems_of(
        settings_with(one(), one(name="FW1", address="192.0.2.11", credential="other"))
    )
    assert len(problem) == 1
    assert "name is already used by devices[0]" in problem[0]


def test_two_names_for_one_management_endpoint_are_rejected() -> None:
    problem = problems_of(
        settings_with(
            one(address="fw.example.com"),
            one(name="fw2", address="FW.EXAMPLE.COM", credential="x"),
        )
    )
    assert len(problem) == 1
    assert "address and port are already used" in problem[0]


def test_the_same_address_on_another_port_is_a_different_endpoint() -> None:
    inventory = load_inventory(settings_with(one(), one(name="fw2", port=2222)))
    assert len(inventory) == 2


def test_the_default_port_counts_as_the_same_endpoint_as_the_explicit_one() -> None:
    problem = problems_of(settings_with(one(), one(name="fw2", port=22)))
    assert any("address and port are already used" in p for p in problem)


def test_devices_may_share_one_credential() -> None:
    inventory = load_inventory(
        settings_with(
            one(credential="shared"), one(name="fw2", address="192.0.2.2", credential="shared")
        )
    )
    assert {d.credential for d in inventory} == {"shared"}


def test_credential_names_that_read_the_same_variables_are_rejected() -> None:
    problem = problems_of(
        settings_with(
            one(credential="fw-edge"), one(name="fw2", address="192.0.2.2", credential="FW_EDGE")
        )
    )
    assert len(problem) == 1
    assert "same environment variables" in problem[0]


def test_every_problem_is_reported_together() -> None:
    problem = problems_of(
        settings_with(
            one(name="bad name", credential="a"),
            one(name="fw2", vendor="nope", address="192.0.2.2"),
            one(name="fw3", address="a b", port=70000, credential="b"),
        )
    )
    assert len(problem) == 4
    assert problem[0].startswith("devices[0] 'bad name': ")
    assert problem[1].startswith("devices[1] 'fw2': ")
    assert problem[2].startswith("devices[2] 'fw3': ")
    assert problem[3].startswith("devices[2] 'fw3': ")


def test_the_error_message_lists_the_problems() -> None:
    with pytest.raises(InventoryError, match="invalid device inventory: .*vendor must be"):
        load_inventory(settings_with(one(vendor="x")))


def test_a_device_with_a_problem_is_never_returned() -> None:
    with pytest.raises(InventoryError):
        load_inventory(
            settings_with(one(), one(name="fw2", address="192.0.2.2", port=0, method="x"))
        )


def test_a_label_with_odd_text_stays_on_one_line() -> None:
    (problem,) = problems_of(settings_with(one(name="a\nb\x1b[31m" + "x" * 1000, credential="ok")))
    assert "\n" not in problem
    assert "\x1b" not in problem
    assert len(problem) < 250  # the name is cut, not echoed whole


# --- gateway settings -------------------------------------------------------------------


def test_default_gateway_settings_have_no_problems() -> None:
    assert gateway_settings_problems(Settings().gateway) == []
    assert session_setup_problems(Settings().gateway) == {}


def test_the_gateway_tables_are_checked_even_without_devices() -> None:
    gateway = GatewaySettings(allowlists={"ios": ("show version", "reload")})
    (problem,) = problems_of(settings_with(gateway=gateway))
    assert "[gateway.allowlists] ios" in problem
    assert "'reload'" in problem
    assert "'show version'" not in problem


@pytest.mark.parametrize(
    "command", ["ping 192.0.2.1", "telnet 192.0.2.1", "pi", "configure terminal"]
)
def test_probing_and_non_read_allowlist_entries_are_reported(command: str) -> None:
    gateway = GatewaySettings(allowlists={"asa": ("show version", command)})
    (problem,) = gateway_settings_problems(gateway)
    assert repr(command) in problem


def test_session_setup_entries_that_are_not_pager_forms_are_reported() -> None:
    gateway = GatewaySettings(
        session_setup={"ios": ("terminal length 0", "configure terminal", "terminal length 24")}
    )
    assert session_setup_problems(gateway) == {"ios": ["configure terminal", "terminal length 24"]}
    (problem,) = gateway_settings_problems(gateway)
    assert "[gateway.session_setup] ios" in problem
    assert "'configure terminal'" in problem
    assert "'terminal length 24'" in problem


def test_an_unknown_platform_in_the_gateway_tables_is_reported() -> None:
    gateway = GatewaySettings(
        allowlists={"cisco": ("show version",)}, session_setup={"fortinet": ()}
    )
    problem = gateway_settings_problems(gateway)
    assert any("[gateway.allowlists] names an unknown platform 'cisco'" in p for p in problem)
    assert any("[gateway.session_setup] names an unknown platform 'fortinet'" in p for p in problem)
    assert len(problem) == 2


def test_a_device_whose_platform_has_an_empty_allowlist_is_rejected() -> None:
    gateway = GatewaySettings(allowlists={"ios": ()})
    (problem,) = problems_of(settings_with(one(), gateway=gateway))
    assert "the allowlist for ios is empty" in problem


def test_a_device_whose_platform_has_no_allowlist_at_all_is_rejected() -> None:
    gateway = GatewaySettings(allowlists={"asa": ("show version",)})
    (problem,) = problems_of(settings_with(one(), gateway=gateway))
    assert "the allowlist for ios is empty" in problem


def test_an_empty_allowlist_for_an_unused_platform_is_fine() -> None:
    gateway = GatewaySettings(allowlists={"ios": ("show version",), "asa": ()})
    assert len(load_inventory(settings_with(one(), gateway=gateway))) == 1


# --- the documented example -------------------------------------------------------------

_EXAMPLE_LINE = re.compile(
    r"^# (\[\[devices\]\]|(name|vendor|address|method|port|credential) =.*)$"
)


def test_the_commented_example_devices_load_and_validate(tmp_path: Path) -> None:
    text = EXAMPLE.read_text()
    uncommented = [m.group(1) for line in text.splitlines() if (m := _EXAMPLE_LINE.match(line))]
    assert uncommented.count("[[devices]]") == 2
    target = tmp_path / "settings.toml"
    target.write_text(text + "\n" + "\n".join(uncommented) + "\n")
    inventory = load_inventory(load_settings(target))
    assert [d.name for d in inventory] == ["fw-edge-1", "rtr-core-1"]
    assert inventory.get("fw-edge-1").method is Method.API
    assert inventory.get("rtr-core-1").port == 22


# --- fuzz -------------------------------------------------------------------------------


def test_random_device_settings_either_validate_or_raise_inventory_error() -> None:
    rng = random.Random(20261213)  # noqa: S311 - a seeded test generator, not security
    alphabet = string.ascii_letters + string.digits + " ._-/:;\n\t$'\"é"
    vendors = [v.value for v in Vendor] + ["", "x", "IOS"]
    methods = ["", "ssh", "api", "SSH", "x"]
    for _ in range(3000):
        devices = tuple(
            DeviceSettings(
                name=_text(rng, alphabet, 70),
                vendor=rng.choice(vendors),
                address=_text(rng, alphabet, 20),
                method=rng.choice(methods),
                port=rng.choice([0, 22, 443, -5, 70000, rng.randrange(0, 70000)]),
                credential=rng.choice(["", "ok", _text(rng, alphabet, 70)]),
            )
            for _ in range(rng.randrange(1, 4))
        )
        try:
            inventory = load_inventory(settings_with(*devices))
        except InventoryError as exc:
            assert exc.problems
            continue
        assert len({d.name.lower() for d in inventory}) == len(inventory)
        for device in inventory:
            assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", device.name)
            assert 1 <= device.port <= 65535
            assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:\-]*", device.host)
            assert (device.vendor is Vendor.PANOS) == (device.method is Method.API)


def _text(rng: random.Random, alphabet: str, limit: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, limit)))
