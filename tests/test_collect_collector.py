"""Collector tests: fake SSH shells and a fake API fetcher, synthetic configurations only.

Fake secrets carry the ``SYNTHETIC`` marker so the project secret check skips them.
"""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from terminus.collect.collector import (
    ARTEFACT,
    CollectionResult,
    Collector,
    CollectorError,
    EmptyConfiguration,
    config_command_problems,
)
from terminus.collect.snapshot import SnapshotStore
from terminus.gateway.credentials import Credential
from terminus.gateway.panos import ApiRequest, ApiResponse
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.startup import GatewayRuntime, start_gateway
from terminus.settings import (
    CollectionSettings,
    DeviceSettings,
    GatewaySettings,
    RedactionSettings,
    Settings,
)

SECRET = "FAKEcommunity01"  # SYNTHETIC  # noqa: S105
IOS_CONFIG = (
    "hostname rtr1\n"
    f"snmp-server community {SECRET} RO\n"  # SYNTHETIC
    "interface GigabitEthernet0/0\n"
    " ip address 192.0.2.1 255.255.255.0\n"
)
JUNOS_CONFIG = (
    "set system host-name jun1\n"
    'set snmp community "FAKEjunos02" authorization read-only\n'  # SYNTHETIC
    "set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24\n"
)
PANOS_CONFIG = (
    '<config version="10.2.0"><mgt-config><users><entry name="admin">'
    "<phash>$1$FAKEsalt$notarealhash03</phash></entry></users></mgt-config></config>"  # SYNTHETIC
)
ENV = {
    "TERMINUS_CRED_RTR1_USERNAME": "audit-user",
    "TERMINUS_CRED_RTR1_PASSWORD": "fake-password-not-real",
    "TERMINUS_CRED_JUN1_USERNAME": "audit-user",
    "TERMINUS_CRED_JUN1_PASSWORD": "fake-password-not-real",
    "TERMINUS_CRED_FW1_API_KEY": "fake-api-key-not-real",
}
WHEN = datetime(2026, 12, 21, 2, 0, 5, tzinfo=UTC)

RTR = DeviceSettings(name="rtr1", vendor="ios", address="192.0.2.10")
JUN = DeviceSettings(name="jun1", vendor="junos", address="192.0.2.11")
FW = DeviceSettings(name="fw1", vendor="panos", address="fw1.example.com")


class FakeShell:
    """An interactive shell that answers each line from a table, then shows a prompt."""

    def __init__(self, prompt: str, outputs: dict[str, str], written: list[str]) -> None:
        self.prompt = prompt
        self.outputs = outputs
        self.written = written
        self.pending = bytearray(prompt.encode())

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
        body = self.outputs.get(line, "").replace("\n", "\r\n")
        text = f"{line}\r\n{body}" + ("\r\n" if body else "")
        self.pending += (text + self.prompt).encode()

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
    """Builds one fake shell per host. A host in ``unreachable`` refuses the connection."""

    def __init__(self, outputs: dict[str, dict[str, str]], unreachable: set[str] = frozenset()):  # type: ignore[assignment]
        self.outputs = outputs
        self.unreachable = unreachable
        self.written: dict[str, list[str]] = {}

    def __call__(
        self, host: str, port: int, credential: Credential, known_hosts: Path, timeout: float
    ) -> FakeConnection:
        if host in self.unreachable:
            raise ConnectionRefusedError("fake: unreachable")
        prompt = "jun1> " if host == "192.0.2.11" else "rtr1# "
        written = self.written.setdefault(host, [])
        return FakeConnection(FakeShell(prompt, self.outputs.get(host, {}), written))


class FakeFetcher:
    def __init__(self, body: str = PANOS_CONFIG) -> None:
        self.body = body.encode()
        self.requests: list[ApiRequest] = []

    def __call__(self, request: ApiRequest, /) -> ApiResponse:
        self.requests.append(request)
        return ApiResponse(200, self.body)


def settings_for(
    tmp_path: Path, *devices: DeviceSettings, redaction: RedactionSettings | None = None
) -> Settings:
    return Settings(
        collection=CollectionSettings(min_seconds_between_commands=0.0),
        redaction=redaction or RedactionSettings(),
        gateway=GatewaySettings(audit_log_path=str(tmp_path / "audit.jsonl")),
        devices=devices,
    )


def build(
    tmp_path: Path,
    devices: tuple[DeviceSettings, ...],
    connector: FakeConnector | None = None,
    fetcher: FakeFetcher | None = None,
    redaction: RedactionSettings | None = None,
) -> tuple[Collector, SnapshotStore, GatewayRuntime]:
    runtime = start_gateway(settings_for(tmp_path, *devices, redaction=redaction))
    store = SnapshotStore(tmp_path / "snapshots")
    collector = Collector(runtime, store, ENV, ssh_connector=connector, api_fetcher=fetcher)
    return collector, store, runtime


def audit_records(runtime: GatewayRuntime) -> list[dict[str, object]]:
    text = runtime.audit.path.read_text(encoding="ascii")
    return [json.loads(line) for line in text.splitlines()]


def good_connector() -> FakeConnector:
    return FakeConnector(
        {
            "192.0.2.10": {"show running-config": IOS_CONFIG},
            "192.0.2.11": {"show configuration | display set": JUNOS_CONFIG},
        }
    )


# --- one device ------------------------------------------------------------------------


def test_one_device_is_collected_and_redacted(tmp_path: Path) -> None:
    connector = good_connector()
    collector, _store, runtime = build(tmp_path, (RTR,), connector)
    item = collector.collect_device(runtime.inventory.get("rtr1"))
    assert (item.device, item.vendor, item.artefact) == ("rtr1", Vendor.IOS, ARTEFACT)
    assert SECRET not in item.config.text
    assert "hostname rtr1" in item.config.text
    assert "192.0.2.1 255.255.255.0" in item.config.text
    assert "show running-config" in connector.written["192.0.2.10"]


def test_only_the_configured_command_and_session_setup_are_sent(tmp_path: Path) -> None:
    connector = good_connector()
    collector, _store, runtime = build(tmp_path, (RTR,), connector)
    collector.collect_device(runtime.inventory.get("rtr1"))
    setup = runtime.settings.gateway.session_setup["ios"]
    assert connector.written["192.0.2.10"] == [*setup, "show running-config"]


def test_a_configured_command_is_the_one_sent(tmp_path: Path) -> None:
    connector = FakeConnector({"192.0.2.10": {"show startup-config": IOS_CONFIG}})
    commands = {"ios": "show startup-config"}
    runtime_settings = Settings(
        collection=CollectionSettings(min_seconds_between_commands=0.0, config_commands=commands),
        gateway=GatewaySettings(
            audit_log_path=str(tmp_path / "audit.jsonl"),
            allowlists={"ios": ("show startup-config",)},
        ),
        devices=(RTR,),
    )
    runtime = start_gateway(runtime_settings)
    collector = Collector(runtime, SnapshotStore(tmp_path / "s"), ENV, ssh_connector=connector)
    item = collector.collect_device(runtime.inventory.get("rtr1"))
    assert SECRET not in item.config.text
    assert connector.written["192.0.2.10"][-1] == "show startup-config"


def test_an_empty_answer_is_a_failure_not_an_empty_snapshot(tmp_path: Path) -> None:
    connector = FakeConnector({"192.0.2.10": {"show running-config": ""}})
    collector, _store, runtime = build(tmp_path, (RTR,), connector)
    with pytest.raises(EmptyConfiguration):
        collector.collect_device(runtime.inventory.get("rtr1"))


def test_a_blank_answer_is_a_failure(tmp_path: Path) -> None:
    connector = FakeConnector({"192.0.2.10": {"show running-config": "\n  \n"}})
    collector, _store, runtime = build(tmp_path, (RTR,), connector)
    with pytest.raises(EmptyConfiguration):
        collector.collect_device(runtime.inventory.get("rtr1"))


# --- a whole run -----------------------------------------------------------------------


def test_a_run_stores_one_snapshot_with_every_device(tmp_path: Path) -> None:
    collector, store, _runtime = build(tmp_path, (RTR, JUN, FW), good_connector(), FakeFetcher())
    result = collector.run(WHEN)
    assert isinstance(result, CollectionResult)
    assert result.collected == ("fw1", "jun1", "rtr1")
    assert result.failures == ()
    assert result.snapshot is not None
    assert result.snapshot.id == "20261221T020005Z"
    assert store.latest() == result.snapshot
    assert result.snapshot.devices == ("fw1", "jun1", "rtr1")
    for device in result.snapshot.devices:
        text = store.read(result.snapshot.id, device, ARTEFACT)
        assert SECRET not in text
        assert "FAKEjunos02" not in text
        assert "FAKEsalt" not in text
        assert "redacted" in text


def test_the_api_device_is_asked_for_the_configuration_export(tmp_path: Path) -> None:
    fetcher = FakeFetcher()
    collector, _store, runtime = build(tmp_path, (FW,), fetcher=fetcher)
    collector.run(WHEN)
    assert [r.target for r in fetcher.requests] == ["/api/?type=export&category=configuration"]
    assert [r["command"] for r in audit_records(runtime)] == ["export configuration"]


def test_a_failed_device_is_recorded_and_the_others_are_kept(tmp_path: Path) -> None:
    connector = FakeConnector(
        {"192.0.2.11": {"show configuration | display set": JUNOS_CONFIG}},
        unreachable={"192.0.2.10"},
    )
    collector, store, _runtime = build(tmp_path, (RTR, JUN), connector)
    result = collector.run(WHEN)
    assert result.collected == ("jun1",)
    assert [(f.device, f.detail) for f in result.failures] == [("rtr1", "ConnectionFailed")]
    assert result.snapshot is not None
    assert [(f.device, f.detail) for f in result.snapshot.failures] == [
        ("rtr1", "ConnectionFailed")
    ]
    assert store.latest() == result.snapshot


def test_a_refused_redaction_is_recorded_as_a_failure_and_stores_nothing_for_it(
    tmp_path: Path,
) -> None:
    # A braces-format Junos answer holds a secret line that the set-format rules cannot read.
    braces = (
        "system {\n    root-authentication {\n"
        '        encrypted-password "FAKEhash04";\n}}\n'  # SYNTHETIC
    )
    connector = FakeConnector(
        {
            "192.0.2.10": {"show running-config": IOS_CONFIG},
            "192.0.2.11": {"show configuration | display set": braces},
        }
    )
    collector, store, _runtime = build(
        tmp_path, (RTR, JUN), connector, redaction=RedactionSettings(on_unparsable="refuse")
    )
    result = collector.run(WHEN)
    assert result.collected == ("rtr1",)
    assert [(f.device, f.detail) for f in result.failures] == [("jun1", "RedactionRefused")]
    assert result.snapshot is not None
    assert "FAKEhash04" not in str(result)
    for path in (tmp_path / "snapshots").rglob("*"):
        if path.is_file():
            assert "FAKEhash04" not in path.read_text()
    assert store.latest() == result.snapshot


def test_when_every_device_fails_no_snapshot_is_written(tmp_path: Path) -> None:
    connector = FakeConnector({}, unreachable={"192.0.2.10", "192.0.2.11"})
    collector, store, runtime = build(tmp_path, (RTR, JUN), connector)
    result = collector.run(WHEN)
    assert result.snapshot is None
    assert result.collected == ()
    assert [f.device for f in result.failures] == ["jun1", "rtr1"]
    assert store.snapshots() == []
    # The attempts are in the audit log all the same.
    assert [r["outcome"] for r in audit_records(runtime)] != []


def test_a_run_without_a_time_uses_now(tmp_path: Path) -> None:
    collector, _store, _runtime = build(tmp_path, (RTR,), good_connector())
    before = datetime.now(UTC).replace(microsecond=0)
    result = collector.run()
    assert result.snapshot is not None
    assert before <= result.snapshot.taken_at <= datetime.now(UTC)


def test_two_runs_in_one_second_do_not_replace_the_first_snapshot(tmp_path: Path) -> None:
    from terminus.collect.snapshot import SnapshotExists

    collector, store, _runtime = build(tmp_path, (RTR,), good_connector())
    first = collector.run(WHEN)
    with pytest.raises(SnapshotExists):
        collector.run(WHEN)
    assert store.latest() == first.snapshot


def test_every_command_sent_is_audited(tmp_path: Path) -> None:
    collector, _store, runtime = build(tmp_path, (RTR, JUN), good_connector())
    collector.run(WHEN)
    commands = [(r["device"], r["command"]) for r in audit_records(runtime)]
    assert ("rtr1", "show running-config") in commands
    assert ("jun1", "show configuration | display set") in commands
    assert SECRET not in runtime.audit.path.read_text(encoding="ascii")


def test_devices_are_visited_in_name_order(tmp_path: Path) -> None:
    collector, _store, runtime = build(tmp_path, (RTR, FW, JUN), good_connector(), FakeFetcher())
    collector.run(WHEN)
    reads = {"show running-config", "show configuration | display set", "export configuration"}
    order = [r["device"] for r in audit_records(runtime) if r["command"] in reads]
    assert order == ["fw1", "jun1", "rtr1"]


def test_no_text_reaches_the_failure_record(tmp_path: Path) -> None:
    class Exploding(FakeConnector):
        def __call__(self, *args: object, **kwargs: object) -> FakeConnection:
            raise RuntimeError(f"leaked {SECRET}")  # SYNTHETIC

    collector, _store, _runtime = build(tmp_path, (RTR,), Exploding({}))
    result = collector.run(WHEN)
    assert result.snapshot is None
    assert SECRET not in repr(result)


# --- settings that cannot work ---------------------------------------------------------


def test_a_platform_without_a_config_command_stops_the_collector(tmp_path: Path) -> None:
    runtime = start_gateway(
        Settings(
            collection=CollectionSettings(config_commands={"junos": "show version"}),
            gateway=GatewaySettings(audit_log_path=str(tmp_path / "audit.jsonl")),
            devices=(RTR,),
        )
    )
    with pytest.raises(CollectorError, match="no command for ios") as info:
        Collector(runtime, SnapshotStore(tmp_path / "s"), ENV)
    assert any("unknown" not in p for p in info.value.problems)


def test_a_command_the_gateway_would_refuse_stops_the_collector(tmp_path: Path) -> None:
    runtime = start_gateway(
        Settings(
            collection=CollectionSettings(config_commands={"ios": "show startup-config"}),
            gateway=GatewaySettings(audit_log_path=str(tmp_path / "audit.jsonl")),
            devices=(RTR,),
        )
    )
    with pytest.raises(CollectorError, match="would refuse"):
        Collector(runtime, SnapshotStore(tmp_path / "s"), ENV)


def test_a_command_that_is_not_a_read_is_never_accepted(tmp_path: Path) -> None:
    policy = CommandPolicy(GatewaySettings(allowlists={"ios": ("show running-config",)}))
    for command in ("configure terminal", "write memory", "copy running-config tftp:", "ping x"):
        problems = config_command_problems({"ios": command}, policy, {Vendor.IOS})
        assert problems and "would refuse" in problems[0]


def test_an_unknown_platform_name_is_reported(tmp_path: Path) -> None:
    policy = CommandPolicy(GatewaySettings())
    problems = config_command_problems(
        {"ios": "show running-config", "iosx": "show running-config"}, policy, {Vendor.IOS}
    )
    assert problems == ["[collection.config_commands] names an unknown platform 'iosx'"]


def test_every_default_command_is_one_the_default_gateway_sends() -> None:
    policy = CommandPolicy(GatewaySettings())
    commands = CollectionSettings().config_commands
    assert config_command_problems(commands, policy, set(Vendor)) == []


def test_every_problem_is_reported_together() -> None:
    policy = CommandPolicy(GatewaySettings())
    problems = config_command_problems(
        {"ios": "configure terminal", "nope": "show x"}, policy, {Vendor.IOS, Vendor.ASA}
    )
    assert len(problems) == 3
