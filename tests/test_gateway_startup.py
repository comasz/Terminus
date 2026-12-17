import dataclasses
import json
import os
import stat
from pathlib import Path

import pytest

from terminus.gateway.audit import AuditLog, Outcome
from terminus.gateway.credentials import Credential, CredentialError
from terminus.gateway.inventory import InventoryError
from terminus.gateway.panos import ApiRequest, ApiResponse
from terminus.gateway.session import Clock, CommandRefused, SessionBusy
from terminus.gateway.startup import GatewayRuntime, StartupError, start_gateway
from terminus.settings import (
    CollectionSettings,
    DeviceSettings,
    GatewaySettings,
    PanosApiSettings,
    Settings,
    SshSettings,
    load_settings,
)

# Obviously fake values for tests only.
API_KEY = "fake-api-key-not-real"
CANARY = "fake-password-not-real"
ENV = {
    "TERMINUS_CRED_FW1_API_KEY": API_KEY,
    "TERMINUS_CRED_RTR1_USERNAME": "audit-user",
    "TERMINUS_CRED_RTR1_PASSWORD": CANARY,
}
OK_BODY = b'<response status="success" code="19"><result><system/></result></response>'
NO_WAIT = Clock(monotonic=lambda: 0.0, sleep=lambda _seconds: None)


class FakeFetcher:
    def __init__(self) -> None:
        self.requests: list[ApiRequest] = []

    def __call__(self, request: ApiRequest, /) -> ApiResponse:
        self.requests.append(request)
        return ApiResponse(200, OK_BODY)


class FakeShell:
    def __init__(self) -> None:
        self.pending = bytearray(b"rtr1# ")
        self.written: list[str] = []

    def settimeout(self, timeout: float | None, /) -> None:
        pass

    def recv(self, nbytes: int, /) -> bytes:
        if self.pending:
            data = bytes(self.pending[:nbytes])
            del self.pending[:nbytes]
            return data
        raise TimeoutError

    def sendall(self, data: bytes, /) -> None:
        line = data.decode("ascii").strip()
        self.written.append(line)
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
        self.hosts: list[str] = []

    def __call__(
        self, host: str, port: int, credential: Credential, known_hosts: Path, timeout: float
    ) -> FakeConnection:
        self.hosts.append(host)
        return FakeConnection(self.shell)


def settings_for(tmp_path: Path, *devices: DeviceSettings) -> Settings:
    return Settings(
        collection=CollectionSettings(min_seconds_between_commands=0.0),
        gateway=GatewaySettings(audit_log_path=str(tmp_path / "audit" / "gateway.jsonl")),
        devices=devices,
    )


RTR = DeviceSettings(name="rtr1", vendor="ios", address="192.0.2.10")
FW = DeviceSettings(name="fw1", vendor="panos", address="fw1.example.com")


def records(runtime: GatewayRuntime) -> list[dict[str, object]]:
    text = runtime.audit.path.read_text(encoding="ascii")
    return [json.loads(line) for line in text.splitlines()]


def test_start_builds_the_inventory_policy_audit_and_gateway(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR, FW))
    assert [d.name for d in runtime.inventory] == ["rtr1", "fw1"]
    assert runtime.audit.path == tmp_path / "audit" / "gateway.jsonl"
    assert runtime.policy.check("ios", "show version").allowed
    assert not runtime.policy.check("ios", "configure terminal").allowed


def test_start_reads_no_credential_and_sends_nothing(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR, FW))
    assert records(runtime) == []  # the log exists, with no record


def test_start_creates_the_audit_log_owner_only(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR))
    mode = stat.S_IMODE(os.stat(runtime.audit.path).st_mode)
    assert mode == 0o600


def test_start_keeps_the_records_already_in_the_audit_log(tmp_path: Path) -> None:
    path = tmp_path / "audit" / "gateway.jsonl"
    path.parent.mkdir()
    path.write_text('{"earlier": true}\n', encoding="ascii")
    start_gateway(settings_for(tmp_path, RTR))
    assert path.read_text(encoding="ascii") == '{"earlier": true}\n'


def test_the_audit_command_length_setting_is_used(tmp_path: Path) -> None:
    base = settings_for(tmp_path, RTR)
    gateway = GatewaySettings(
        audit_log_path=base.gateway.audit_log_path, audit_command_max_length=8
    )
    runtime = start_gateway(Settings(collection=base.collection, gateway=gateway, devices=(RTR,)))
    runtime.audit.record(
        device="rtr1", vendor="ios", command="show running-config", outcome=Outcome.SENT
    )
    assert records(runtime)[0]["command"] == "show run...[truncated]"


def test_an_invalid_inventory_stops_start_up_with_every_problem(tmp_path: Path) -> None:
    bad = DeviceSettings(name="bad name", vendor="vax", address="192.0.2.1")
    worse = DeviceSettings(name="x", vendor="ios", address="not a host!")
    with pytest.raises(InventoryError) as info:
        start_gateway(settings_for(tmp_path, bad, worse))
    assert len(info.value.problems) >= 3
    assert not (tmp_path / "audit").exists()  # nothing was created


def test_an_allowlist_entry_that_could_never_be_sent_stops_start_up(tmp_path: Path) -> None:
    allowlists: dict[str, tuple[str, ...]] = {"ios": ("show version", "configure terminal")}
    gateway = GatewaySettings(allowlists=allowlists, audit_log_path=str(tmp_path / "audit.jsonl"))
    settings = Settings(gateway=gateway, devices=(RTR,))
    with pytest.raises(InventoryError, match="always refuse"):
        start_gateway(settings)


def test_an_audit_log_that_cannot_be_written_stops_start_up(tmp_path: Path) -> None:
    blocker = tmp_path / "audit"
    blocker.write_text("not a directory", encoding="ascii")
    with pytest.raises(StartupError, match="no command is sent when it cannot be recorded") as info:
        start_gateway(settings_for(tmp_path, RTR))
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__


def test_an_audit_log_path_that_is_a_directory_stops_start_up(tmp_path: Path) -> None:
    (tmp_path / "audit" / "gateway.jsonl").mkdir(parents=True)
    with pytest.raises(StartupError):
        start_gateway(settings_for(tmp_path, RTR))


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write anywhere")
def test_a_read_only_audit_directory_stops_start_up(tmp_path: Path) -> None:
    locked = tmp_path / "audit"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        with pytest.raises(StartupError):
            start_gateway(settings_for(tmp_path, RTR))
    finally:
        locked.chmod(0o700)


def test_ensure_writable_writes_nothing(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "a" / "b.jsonl")
    log.ensure_writable()
    log.ensure_writable()
    assert log.path.read_bytes() == b""


def test_a_session_runs_an_ssh_command_and_audits_it(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR), clock=NO_WAIT)
    connector = FakeConnector()
    with runtime.session("rtr1", ENV, ssh_connector=connector) as session:
        assert "Version 1.0" in session.execute("show version")
    assert connector.hosts == ["192.0.2.10"]
    assert connector.shell.written == ["terminal length 0", "show version"]
    rows = records(runtime)
    assert [(r["device"], r["command"], r["outcome"]) for r in rows] == [
        ("rtr1", "terminal length 0", "sent"),
        ("rtr1", "show version", "sent"),
    ]


def test_the_gateway_settings_reach_the_transports(tmp_path: Path) -> None:
    base = settings_for(tmp_path, RTR, FW)
    gateway = dataclasses.replace(
        base.gateway,
        ssh=SshSettings(known_hosts_path=str(tmp_path / "hosts")),
        panos_api=PanosApiSettings(max_output_bytes=4321),
    )
    runtime = start_gateway(dataclasses.replace(base, gateway=gateway), clock=NO_WAIT)
    fetcher = FakeFetcher()
    with runtime.session("fw1", ENV, api_fetcher=fetcher) as session:
        session.execute("op show system info")
    assert fetcher.requests[0].max_bytes == 4321
    seen: list[Path] = []

    def connector(
        host: str, port: int, credential: Credential, known_hosts: Path, timeout: float
    ) -> FakeConnection:
        seen.append(known_hosts)
        return FakeConnection(FakeShell())

    with runtime.session("rtr1", ENV, ssh_connector=connector):
        pass
    assert seen == [tmp_path / "hosts"]


def test_a_session_runs_a_panos_request_and_audits_it(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, FW), clock=NO_WAIT)
    fetcher = FakeFetcher()
    with runtime.session("fw1", ENV, api_fetcher=fetcher) as session:
        assert "<system" in session.execute("op show system info")
    assert fetcher.requests[0].headers["X-PAN-KEY"] == API_KEY
    assert [r["outcome"] for r in records(runtime)] == ["sent"]


def test_a_refused_command_is_audited_and_never_reaches_the_device(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR), clock=NO_WAIT)
    connector = FakeConnector()
    with runtime.session("rtr1", ENV, ssh_connector=connector) as session:
        with pytest.raises(CommandRefused):
            session.execute("configure terminal")
        with pytest.raises(CommandRefused):
            session.execute("show version | include x ; reload")
    assert connector.shell.written == ["terminal length 0"]
    assert [r["outcome"] for r in records(runtime)] == ["sent", "refused", "refused"]


def test_credentials_never_reach_the_audit_log(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR, FW), clock=NO_WAIT)
    with runtime.session("rtr1", ENV, ssh_connector=FakeConnector()) as session:
        session.execute("show version")
    with runtime.session("fw1", ENV, api_fetcher=FakeFetcher()) as session:
        session.execute("op show system info")
    text = runtime.audit.path.read_text(encoding="ascii")
    assert CANARY not in text
    assert API_KEY not in text
    assert "audit-user" not in text


def test_an_unknown_device_name_fails_before_any_credential_is_read(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR))

    class Spy(dict[str, str]):
        reads = 0

        def __getitem__(self, key: str) -> str:
            Spy.reads += 1
            return super().__getitem__(key)

        def get(self, key: str, default: object = None) -> object:  # type: ignore[override]
            Spy.reads += 1
            return super().get(key, default)

    with pytest.raises(KeyError):
        runtime.session("nope", Spy(ENV), ssh_connector=FakeConnector())
    assert Spy.reads == 0


def test_a_missing_credential_is_reported_by_variable_name_only(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR))
    with pytest.raises(CredentialError) as info:
        runtime.session("rtr1", {}, ssh_connector=FakeConnector())
    assert str(info.value) == "missing environment variable TERMINUS_CRED_RTR1_USERNAME"


def test_a_second_session_for_one_device_is_refused(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR), clock=NO_WAIT)
    first = runtime.session("rtr1", ENV, ssh_connector=FakeConnector())
    second = runtime.session("rtr1", ENV, ssh_connector=FakeConnector())
    with first, pytest.raises(SessionBusy), second:
        pass
    with runtime.session("rtr1", ENV, ssh_connector=FakeConnector()):
        pass  # released after the first one closed


def test_a_device_that_is_not_in_this_inventory_gets_no_transport(tmp_path: Path) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR))
    other = start_gateway(settings_for(tmp_path, FW))
    stranger = next(iter(other.inventory))
    with pytest.raises(KeyError):
        runtime.transport(stranger, ENV, api_fetcher=FakeFetcher())


def test_a_device_whose_name_matches_but_whose_address_differs_gets_no_transport(
    tmp_path: Path,
) -> None:
    runtime = start_gateway(settings_for(tmp_path, RTR))
    forged = dataclasses.replace(runtime.inventory.get("rtr1"), host="198.51.100.9")
    with pytest.raises(StartupError, match="not a device of this inventory"):
        runtime.transport(forged, ENV, ssh_connector=FakeConnector())


def test_the_runtime_is_built_from_the_example_settings(tmp_path: Path) -> None:
    example = Path(__file__).parent.parent / "settings.example.toml"
    settings = load_settings(example)
    gateway = dataclasses.replace(settings.gateway, audit_log_path=str(tmp_path / "audit.jsonl"))
    runtime = start_gateway(dataclasses.replace(settings, gateway=gateway))
    assert len(runtime.inventory) == len(settings.devices)
