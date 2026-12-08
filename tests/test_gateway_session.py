import json
from pathlib import Path

import pytest

from terminus.gateway.audit import AuditLog
from terminus.gateway.policy import CommandPolicy, Reason, Vendor
from terminus.gateway.session import (
    Clock,
    CommandFailed,
    CommandRefused,
    ConnectionFailed,
    Device,
    Gateway,
    Session,
    SessionBusy,
    SessionClosed,
)
from terminus.settings import CollectionSettings, GatewaySettings, Settings


class FakeTransport:
    def __init__(self, connect_failures: int = 0, fail_commands: bool = False) -> None:
        self.connect_failures = connect_failures
        self.fail_commands = fail_commands
        self.connects = 0
        self.sent: list[str] = []
        self.closed = 0

    def connect(self, timeout: float) -> None:
        self.connects += 1
        if self.connects <= self.connect_failures:
            raise OSError("login failed for admin password hunter2")

    def run(self, command: str, timeout: float) -> str:
        if self.fail_commands:
            raise TimeoutError("secret detail")
        self.sent.append(command)
        return f"output of {command}"

    def close(self) -> None:
        self.closed += 1


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def clock(self) -> Clock:
        return Clock(self.monotonic, self.sleep)


def _rows(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def _make(
    tmp_path: Path,
    transport: FakeTransport,
    vendor: Vendor = Vendor.IOS,
    gateway: GatewaySettings | None = None,
) -> tuple[Session, FakeClock, Path]:
    gateway = gateway or Settings().gateway
    clock = FakeClock()
    audit = AuditLog(tmp_path / "audit.jsonl")
    session = Session(
        Device("fw1.example.com", vendor),
        transport,
        CommandPolicy(gateway),
        audit,
        CollectionSettings(max_retries=2, min_seconds_between_commands=1.0),
        gateway.session_setup[vendor.value],
        clock.clock(),
    )
    return session, clock, audit.path


def test_setup_then_allowlisted_command(tmp_path: Path) -> None:
    transport = FakeTransport()
    session, _, log = _make(tmp_path, transport)
    with session:
        assert session.execute("show version") == "output of show version"
    assert transport.sent == ["terminal length 0", "show version"]
    assert [r["outcome"] for r in _rows(log)] == ["sent", "sent"]
    assert transport.closed == 1


@pytest.mark.parametrize(
    "vendor,command",
    [
        (Vendor.IOS, "configure terminal"),
        (Vendor.ASA, "write memory"),
        (Vendor.NXOS, "reload"),
        (Vendor.JUNOS, "commit"),
        (Vendor.PANOS, "config set"),
        (Vendor.IOS, "show tech-support"),
    ],
)
def test_refused_command_never_reaches_transport(
    tmp_path: Path, vendor: Vendor, command: str
) -> None:
    transport = FakeTransport()
    session, _, log = _make(tmp_path, transport, vendor)
    with session:
        before = list(transport.sent)
        with pytest.raises(CommandRefused):
            session.execute(command)
        assert transport.sent == before
    assert _rows(log)[-1]["outcome"] == "refused"
    assert _rows(log)[-1]["command"] == command


@pytest.mark.parametrize(
    ("vendor", "command", "reason"),
    [
        (Vendor.IOS, "ping 192.0.2.1", Reason.PROBING),
        (Vendor.ASA, "traceroute 192.0.2.1", Reason.PROBING),
        (Vendor.NXOS, "telnet 192.0.2.1", Reason.PROBING),
        (Vendor.JUNOS, "ssh admin@example.com", Reason.PROBING),
        (Vendor.JUNOS, "monitor traffic interface ge-0/0/0", Reason.PROBING),
        (Vendor.ASA, "packet-tracer input inside tcp 192.0.2.1 1 198.51.100.1 80", Reason.PROBING),
        (Vendor.PANOS, "op ping host 192.0.2.1", Reason.PROBING),
        (Vendor.IOS, "pi 192.0.2.1", Reason.NOT_A_READ_COMMAND),
        (Vendor.IOS, "192.0.2.1", Reason.NOT_A_READ_COMMAND),
        (Vendor.PANOS, "export certificate", Reason.NOT_A_READ_COMMAND),
    ],
)
def test_probing_is_refused_and_audited_even_when_an_operator_allowlists_it(
    tmp_path: Path, vendor: Vendor, command: str, reason: Reason
) -> None:
    gateway = GatewaySettings(allowlists={vendor.value: (command.split()[0], command)})
    transport = FakeTransport()
    session, _, log = _make(tmp_path, transport, vendor, gateway)
    with session:
        sent_before = list(transport.sent)
        with pytest.raises(CommandRefused) as refused:
            session.execute(command)
        assert refused.value.reason is reason
        assert transport.sent == sent_before
    row = _rows(log)[-1]
    assert row["outcome"] == "refused"
    assert row["detail"] == reason.value


def test_rate_limit_spaces_commands(tmp_path: Path) -> None:
    session, clock, _ = _make(tmp_path, FakeTransport())
    with session:
        session.execute("show version")
        session.execute("show ip route")
    assert clock.slept and all(s == pytest.approx(1.0) for s in clock.slept)


def test_connect_retries_then_succeeds(tmp_path: Path) -> None:
    transport = FakeTransport(connect_failures=2)
    session, _, log = _make(tmp_path, transport)
    with session:
        pass
    assert transport.connects == 3
    assert [r["outcome"] for r in _rows(log)].count("failed") == 2


def test_connect_failure_hides_error_text(tmp_path: Path) -> None:
    transport = FakeTransport(connect_failures=99)
    session, _, log = _make(tmp_path, transport)
    with pytest.raises(ConnectionFailed) as info:
        session.open()
    assert "hunter2" not in str(info.value)
    assert "hunter2" not in log.read_text()
    assert transport.connects == 3


def test_command_failure_is_audited_without_error_text(tmp_path: Path) -> None:
    transport = FakeTransport()
    session, _, log = _make(tmp_path, transport)
    session.open()
    transport.fail_commands = True
    with pytest.raises(CommandFailed) as info:
        session.execute("show version")
    assert "secret detail" not in str(info.value)
    row = _rows(log)[-1]
    assert row["outcome"] == "failed"
    assert row["detail"] == "TimeoutError"


def test_execute_requires_open_session(tmp_path: Path) -> None:
    session, _, _ = _make(tmp_path, FakeTransport())
    with pytest.raises(SessionClosed):
        session.execute("show version")


def test_gateway_allows_one_session_per_device(tmp_path: Path) -> None:
    settings = Settings()
    gateway = Gateway(
        CommandPolicy(settings.gateway),
        AuditLog(tmp_path / "audit.jsonl"),
        settings.collection,
        settings.gateway.session_setup,
        FakeClock().clock(),
    )
    device = Device("fw1.example.com", Vendor.ASA)
    with gateway.session(device, FakeTransport()) as session:
        assert session.execute("show nameif")
        with pytest.raises(SessionBusy), gateway.session(device, FakeTransport()):
            pass
        other = Device("fw2.example.com", Vendor.ASA)
        with gateway.session(other, FakeTransport()):
            pass
    with gateway.session(device, FakeTransport()):
        pass  # released after the first session closed
