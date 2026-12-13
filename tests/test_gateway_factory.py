import dataclasses
import json
from pathlib import Path

import pytest

from terminus.gateway.audit import AuditLog
from terminus.gateway.credentials import Credential, CredentialError
from terminus.gateway.factory import build_transport
from terminus.gateway.inventory import InventoryDevice, Method, load_inventory
from terminus.gateway.panos import ApiRequest, ApiResponse, PanosApiTransport
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.session import Clock, CommandRefused, Gateway
from terminus.gateway.ssh import SshTransport
from terminus.gateway.transport import TransportConfigError
from terminus.settings import (
    CollectionSettings,
    DeviceSettings,
    GatewaySettings,
    PanosApiSettings,
    Settings,
    SshSettings,
)

# Obviously fake values for tests only.
CANARY = "fake-password-not-real"
API_KEY = "fake-api-key-not-real"
ENV = {
    "TERMINUS_CRED_RTR_USERNAME": "audit-user",
    "TERMINUS_CRED_RTR_PASSWORD": CANARY,
    "TERMINUS_CRED_FW_EDGE_API_KEY": API_KEY,
}
GATEWAY = GatewaySettings(
    ssh=SshSettings(known_hosts_path="data/test/known_hosts"),
    panos_api=PanosApiSettings(max_output_bytes=1234),
)
POLICY = CommandPolicy(GATEWAY)
OK_BODY = b'<response status="success" code="19"><result><system/></result></response>'


def device(**changes: object) -> InventoryDevice:
    base = InventoryDevice("rtr1", Vendor.IOS, Method.SSH, "192.0.2.10", 22, "rtr")
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


PANOS = device(
    name="fw1", vendor=Vendor.PANOS, method=Method.API, host="fw1.example.com", port=443,
    credential="fw-edge",
)  # fmt: skip


class FakeFetcher:
    def __init__(self) -> None:
        self.requests: list[ApiRequest] = []

    def __call__(self, request: ApiRequest, /) -> ApiResponse:
        self.requests.append(request)
        return ApiResponse(200, OK_BODY)


class FakeShell:
    def __init__(self) -> None:
        self.pending = bytearray(b"rtr1# ")
        self.written: list[bytes] = []
        self.timeout: float | None = None

    def settimeout(self, timeout: float | None, /) -> None:
        self.timeout = timeout

    def recv(self, nbytes: int, /) -> bytes:
        if self.pending:
            data = bytes(self.pending[:nbytes])
            del self.pending[:nbytes]
            return data
        raise TimeoutError

    def sendall(self, data: bytes, /) -> None:
        self.written.append(data)
        line = data.decode("ascii").strip()
        self.pending += f"{line}\r\nVersion 1.0\r\nrtr1# ".encode()

    def close(self) -> None:
        pass


class FakeConnection:
    def __init__(self, shell: FakeShell) -> None:
        self.shell = shell

    def open_shell(self, width: int, /) -> FakeShell:
        return self.shell

    def close(self) -> None:
        pass


class FakeConnector:
    def __init__(self) -> None:
        self.shell = FakeShell()
        self.calls: list[tuple[str, int, Credential, Path, float]] = []

    def __call__(
        self, host: str, port: int, credential: Credential, known_hosts: Path, timeout: float
    ) -> FakeConnection:
        self.calls.append((host, port, credential, known_hosts, timeout))
        return FakeConnection(self.shell)


def test_an_ssh_device_gets_an_ssh_transport_with_the_gateway_settings() -> None:
    connector = FakeConnector()
    transport = build_transport(device(port=2222), GATEWAY, POLICY, ENV, ssh_connector=connector)
    assert isinstance(transport, SshTransport)
    assert connector.calls == []  # nothing is opened by building
    transport.connect(5.0)
    ((host, port, credential, known_hosts, timeout),) = connector.calls
    assert (host, port, known_hosts, timeout) == (
        "192.0.2.10", 2222, Path("data/test/known_hosts"), 5.0
    )  # fmt: skip
    assert (credential.username, credential.password) == ("audit-user", CANARY)


def test_a_panos_device_gets_the_api_transport_and_sends_the_key_as_a_header() -> None:
    fetcher = FakeFetcher()
    transport = build_transport(PANOS, GATEWAY, POLICY, ENV, api_fetcher=fetcher)
    assert isinstance(transport, PanosApiTransport)
    assert fetcher.requests == []
    transport.connect(5.0)
    assert "<system" in transport.run("op show system info", 5.0)
    (request,) = fetcher.requests
    assert (request.host, request.port, request.max_bytes) == ("fw1.example.com", 443, 1234)
    assert request.headers["X-PAN-KEY"] == API_KEY
    assert API_KEY not in request.target


def test_the_port_of_the_inventory_entry_is_used_for_the_api() -> None:
    fetcher = FakeFetcher()
    transport = build_transport(
        dataclasses.replace(PANOS, port=8443), GATEWAY, POLICY, ENV, api_fetcher=fetcher
    )
    transport.connect(5.0)
    transport.run("op show system info", 5.0)
    assert fetcher.requests[0].port == 8443


@pytest.mark.parametrize("vendor", [Vendor.ASA, Vendor.IOS, Vendor.NXOS, Vendor.JUNOS])
def test_every_cli_platform_is_built_over_ssh(vendor: Vendor) -> None:
    transport = build_transport(
        device(vendor=vendor), GATEWAY, POLICY, ENV, ssh_connector=FakeConnector()
    )
    assert isinstance(transport, SshTransport)
    assert vendor.value in repr(transport)


def test_an_api_method_on_a_cli_platform_is_refused() -> None:
    with pytest.raises(TransportConfigError, match="PAN-OS is read through its API"):
        build_transport(device(method=Method.API), GATEWAY, POLICY, ENV)


def test_panos_over_ssh_is_refused_before_any_credential_is_read() -> None:
    with pytest.raises(TransportConfigError, match="PAN-OS is read through its API"):
        build_transport(
            dataclasses.replace(PANOS, method=Method.SSH), GATEWAY, POLICY, ENV,
            ssh_connector=FakeConnector(),
        )  # fmt: skip


def test_a_missing_ssh_credential_names_only_the_variable() -> None:
    env = {"TERMINUS_CRED_RTR_USERNAME": "audit-user"}
    with pytest.raises(CredentialError) as info:
        build_transport(device(), GATEWAY, POLICY, env)
    assert str(info.value) == "missing environment variable TERMINUS_CRED_RTR_PASSWORD"


def test_a_missing_api_key_names_only_the_variable() -> None:
    with pytest.raises(CredentialError) as info:
        build_transport(PANOS, GATEWAY, POLICY, {})
    assert str(info.value) == "missing environment variable TERMINUS_CRED_FW_EDGE_API_KEY"


def test_an_ssh_device_does_not_take_an_api_key_that_happens_to_be_set() -> None:
    env = {**ENV, "TERMINUS_CRED_RTR_API_KEY": API_KEY}
    transport = build_transport(device(), GATEWAY, POLICY, env, ssh_connector=FakeConnector())
    assert isinstance(transport, SshTransport)
    transport.connect(1.0)


def test_a_panos_device_does_not_fall_back_to_a_password() -> None:
    env = {
        "TERMINUS_CRED_FW_EDGE_USERNAME": "audit-user",
        "TERMINUS_CRED_FW_EDGE_PASSWORD": CANARY,
    }
    with pytest.raises(CredentialError) as info:
        build_transport(PANOS, GATEWAY, POLICY, env)
    assert CANARY not in str(info.value)


def test_credentials_never_appear_in_the_transport_repr() -> None:
    for transport in (
        build_transport(device(), GATEWAY, POLICY, ENV, ssh_connector=FakeConnector()),
        build_transport(PANOS, GATEWAY, POLICY, ENV, api_fetcher=FakeFetcher()),
    ):
        text = repr(transport) + str(transport)
        assert CANARY not in text
        assert API_KEY not in text
        assert "audit-user" not in text


def test_the_transport_carries_the_policy_so_a_direct_call_cannot_bypass_it() -> None:
    connector = FakeConnector()
    transport = build_transport(device(), GATEWAY, POLICY, ENV, ssh_connector=connector)
    transport.connect(1.0)
    with pytest.raises(Exception, match="policy"):
        transport.run("reload", 1.0)
    assert connector.shell.written == []


def test_the_transport_uses_the_policy_it_was_given() -> None:
    # A policy without any allowlist for IOS would refuse even "show version".
    strict = CommandPolicy(GatewaySettings(allowlists={"ios": ("show clock",)}))
    connector = FakeConnector()
    transport = build_transport(device(), GATEWAY, strict, ENV, ssh_connector=connector)
    transport.connect(1.0)
    with pytest.raises(Exception, match="policy"):
        transport.run("show version", 1.0)
    assert connector.shell.written == []


def test_inventory_to_session_end_to_end(tmp_path: Path) -> None:
    settings = Settings(
        gateway=GATEWAY,
        devices=(DeviceSettings("rtr1", "ios", "192.0.2.10", credential="rtr"),),
    )
    entry = load_inventory(settings).get("rtr1")
    connector = FakeConnector()
    transport = build_transport(entry, GATEWAY, POLICY, ENV, ssh_connector=connector)
    audit = AuditLog(tmp_path / "audit.jsonl")
    ticks = iter(range(1000))
    gateway = Gateway(
        POLICY,
        audit,
        CollectionSettings(min_seconds_between_commands=0.0),
        GATEWAY.session_setup,
        Clock(lambda: float(next(ticks)), lambda s: None),
    )
    with gateway.session(entry.gateway_device(), transport) as session:
        assert "Version 1.0" in session.execute("show version")
        with pytest.raises(CommandRefused):
            session.execute("configure terminal")
    assert connector.shell.written == [b"terminal length 0\n", b"show version\n"]
    log = (tmp_path / "audit.jsonl").read_text()
    rows = [json.loads(line) for line in log.splitlines()]
    assert [(r["device"], r["command"], r["outcome"]) for r in rows] == [
        ("rtr1", "terminal length 0", "sent"),
        ("rtr1", "show version", "sent"),
        ("rtr1", "configure terminal", "refused"),
    ]
    assert CANARY not in log
    assert "audit-user" not in log


def test_the_api_transport_uses_the_policy_it_was_given() -> None:
    strict = CommandPolicy(GatewaySettings(allowlists={"panos": ("op show system info",)}))
    fetcher = FakeFetcher()
    transport = build_transport(PANOS, GATEWAY, strict, ENV, api_fetcher=fetcher)
    transport.connect(1.0)
    with pytest.raises(Exception, match="policy"):
        transport.run("config show /config/devices", 1.0)
    assert fetcher.requests == []


def test_the_default_ssh_connector_path_keeps_the_port() -> None:
    # No connector given: the real one would be used on connect, which is never done here.
    transport = build_transport(device(port=2222), GATEWAY, POLICY, ENV)
    assert isinstance(transport, SshTransport)
    assert repr(transport) == "SshTransport(host='192.0.2.10', port=2222, vendor=ios)"
