import ast
import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from terminus.gateway import ssh
from terminus.gateway.audit import AuditLog
from terminus.gateway.credentials import Credential, load_credential
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.session import Clock, CommandFailed, CommandRefused, Device, Gateway
from terminus.gateway.ssh import (
    ChannelClosed,
    ConfigurationModePrompt,
    PagerDetected,
    PromptNotFound,
    SshTransport,
    clean_terminal_text,
    connect_with_paramiko,
    is_configuration_prompt,
)
from terminus.gateway.transport import (
    CommandNotApproved,
    CommandTimeout,
    DeviceRejectedCommand,
    NotConnected,
    OutputTooLarge,
    TransportConfigError,
    TransportError,
    UnsafeCommand,
)
from terminus.settings import CollectionSettings, GatewaySettings, Settings, SshSettings

# Obviously fake values for tests only.
CANARY = "fake-password-not-real"
ENV = {
    "TERMINUS_CRED_FW1_USERNAME": "audit-user",
    "TERMINUS_CRED_FW1_PASSWORD": CANARY,
    "TERMINUS_CRED_API1_API_KEY": "fake-api-key-not-real",
}
CRED = load_credential("fw1", ENV)
PROMPTS = {
    Vendor.IOS: "fw1.example.com#",
    Vendor.NXOS: "fw1.example.com#",
    Vendor.ASA: "fw1.example.com#",
    Vendor.JUNOS: "audit-user@fw1.example.com>",
}
SSH_VENDORS = list(PROMPTS)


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


class FakeShell:
    """A device's interactive shell. ``reply`` maps each line written to the bytes the
    device sends back; the fake clock jumps by the read timeout when nothing is pending."""

    def __init__(
        self,
        clock: FakeClock,
        banner: bytes,
        reply: Callable[[str], bytes] = lambda line: b"",
        chunk: int = 4096,
    ) -> None:
        self.clock = clock
        self.pending = bytearray(banner)
        self.reply = reply
        self.chunk = chunk
        self.written: list[bytes] = []
        self.timeout: float | None = None
        self.closed = 0
        self.eof = False
        self.bytes_read = 0

    def settimeout(self, timeout: float | None, /) -> None:
        self.timeout = timeout

    def recv(self, nbytes: int, /) -> bytes:
        if self.pending:
            size = min(nbytes, self.chunk)
            data = bytes(self.pending[:size])
            del self.pending[:size]
            self.bytes_read += len(data)
            return data
        if self.eof:
            return b""
        assert self.timeout is not None
        self.clock.now += self.timeout
        raise TimeoutError

    def sendall(self, data: bytes, /) -> None:
        self.written.append(data)
        self.pending += self.reply(data.decode("ascii").removesuffix("\n"))

    def close(self) -> None:
        self.closed += 1


class FakeConnection:
    def __init__(self, shell: FakeShell) -> None:
        self.shell = shell
        self.widths: list[int] = []
        self.closed = 0

    def open_shell(self, width: int, /) -> FakeShell:
        self.widths.append(width)
        return self.shell

    def close(self) -> None:
        self.closed += 1


class FakeConnector:
    def __init__(
        self,
        connection: FakeConnection | None,
        error: Exception | None = None,
        failures: int | None = None,
    ) -> None:
        self.connection = connection
        self.error = error
        self.failures = failures  # fail only the first N calls; None means every call
        self.calls: list[tuple[str, int, Credential, Path, float]] = []

    def __call__(
        self, host: str, port: int, credential: Credential, known_hosts: Path, timeout: float
    ) -> FakeConnection:
        self.calls.append((host, port, credential, known_hosts, timeout))
        if self.error is not None and (self.failures is None or len(self.calls) <= self.failures):
            raise self.error
        assert self.connection is not None
        return self.connection


def device_reply(prompt: str, outputs: dict[str, str] | None = None) -> Callable[[str], bytes]:
    """Echo the command, print its output (if any) with CRLF line ends, then the prompt."""
    table = outputs or {}

    def reply(line: str) -> bytes:
        body = table.get(line, "")
        text = f"{line}\r\n" + (body.replace("\n", "\r\n") + "\r\n" if body else "") + f"{prompt} "
        return text.encode()

    return reply


class Rig:
    """A transport wired to a fake shell, connection and connector."""

    def __init__(
        self,
        vendor: Vendor = Vendor.IOS,
        *,
        outputs: dict[str, str] | None = None,
        banner: bytes | None = None,
        gateway_settings: GatewaySettings | None = None,
        ssh_settings: SshSettings | None = None,
        chunk: int = 4096,
        connector_error: Exception | None = None,
    ) -> None:
        self.vendor = vendor
        self.clock = FakeClock()
        prompt = PROMPTS[vendor]
        self.shell = FakeShell(
            self.clock,
            b"Authorised use only.\r\n" + f"{prompt} ".encode() if banner is None else banner,
            device_reply(prompt, outputs),
            chunk,
        )
        self.connection = FakeConnection(self.shell)
        self.connector = FakeConnector(self.connection, connector_error)
        self.gateway_settings = gateway_settings or GatewaySettings()
        self.policy = CommandPolicy(self.gateway_settings)
        self.ssh_settings = ssh_settings or SshSettings()
        self.transport = SshTransport(
            "fw1.example.com",
            vendor,
            CRED,
            self.policy,
            self.ssh_settings,
            connector=self.connector,
            monotonic=self.clock.monotonic,
        )

    def connect(self) -> SshTransport:
        self.transport.connect(10.0)
        return self.transport


# --- construction ----------------------------------------------------------------------


def test_panos_is_not_an_ssh_device() -> None:
    rig = Rig()
    with pytest.raises(TransportConfigError, match="API"):
        SshTransport("fw1.example.com", Vendor.PANOS, CRED, rig.policy, rig.ssh_settings)


def test_api_key_credential_is_not_usable_for_ssh() -> None:
    rig = Rig()
    cred = load_credential("api1", ENV)
    with pytest.raises(TransportConfigError) as exc:
        SshTransport("fw1.example.com", Vendor.IOS, cred, rig.policy, rig.ssh_settings)
    assert "fake-api-key-not-real" not in str(exc.value)


@pytest.mark.parametrize("host", ["", "fw1 example.com", "fw1\nexample.com", "fwé1.example.com"])
def test_bad_host_rejected(host: str) -> None:
    rig = Rig()
    with pytest.raises(TransportConfigError):
        SshTransport(host, Vendor.IOS, CRED, rig.policy, rig.ssh_settings)


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_bad_port_rejected(port: int) -> None:
    rig = Rig()
    with pytest.raises(TransportConfigError):
        SshTransport("fw1.example.com", Vendor.IOS, CRED, rig.policy, rig.ssh_settings, port=port)


@pytest.mark.parametrize(
    "bad",
    [
        {"max_output_bytes": 0},
        {"terminal_width": 1},
        {"prompt_settle_seconds": 0.0},
    ],
)
def test_non_positive_settings_rejected(bad: dict[str, Any]) -> None:
    rig = Rig()
    settings = dataclasses.replace(SshSettings(), **bad)
    with pytest.raises(TransportConfigError):
        SshTransport("fw1.example.com", Vendor.IOS, CRED, rig.policy, settings)


def test_repr_does_not_reveal_credentials() -> None:
    text = repr(Rig().transport)
    assert CANARY not in text
    assert "audit-user" not in text
    assert text.startswith("SshTransport(host='fw1.example.com', port=")
    assert text.endswith(", vendor=ios)")


# --- connecting ------------------------------------------------------------------------


@pytest.mark.parametrize("vendor", SSH_VENDORS)
def test_connect_learns_the_prompt_and_writes_nothing(vendor: Vendor) -> None:
    rig = Rig(vendor)
    rig.connect()
    assert rig.shell.written == []
    host, port, credential, known_hosts, timeout = rig.connector.calls[0]
    assert (host, port, timeout) == ("fw1.example.com", 22, 10.0)
    assert credential is CRED
    assert known_hosts == Path("data/ssh/known_hosts")
    assert rig.connection.widths == [511]


def test_connect_uses_the_configured_known_hosts_file_and_port() -> None:
    rig = Rig(ssh_settings=SshSettings(known_hosts_path="data/my_hosts"))
    transport = SshTransport(
        "fw1.example.com",
        Vendor.IOS,
        CRED,
        rig.policy,
        rig.ssh_settings,
        port=2222,
        connector=rig.connector,
        monotonic=rig.clock.monotonic,
    )
    transport.connect(5.0)
    assert rig.connector.calls[0][1] == 2222
    assert rig.connector.calls[0][3] == Path("data/my_hosts")


def test_prompt_split_across_chunks_is_still_found() -> None:
    rig = Rig(chunk=3)
    rig.connect()
    assert rig.transport.run("show version", 5.0) == ""


def test_connect_twice_is_an_error() -> None:
    rig = Rig()
    rig.connect()
    with pytest.raises(TransportError):
        rig.transport.connect(10.0)


def test_connector_failure_propagates_without_opening_a_shell() -> None:
    rig = Rig(connector_error=OSError(f"host key rejected, password {CANARY}"))
    with pytest.raises(OSError):
        rig.connect()
    assert rig.connection.widths == []
    assert rig.shell.written == []


@pytest.mark.parametrize(
    "vendor,prompt",
    [
        (Vendor.IOS, "fw1.example.com(config)#"),
        (Vendor.IOS, "fw1.example.com(config-if)#"),
        (Vendor.NXOS, "fw1.example.com(config)#"),
        (Vendor.ASA, "fw1.example.com(config)#"),
        (Vendor.JUNOS, "audit-user@fw1.example.com#"),
    ],
)
def test_configuration_mode_prompt_at_login_closes_everything(vendor: Vendor, prompt: str) -> None:
    rig = Rig(vendor, banner=f"{prompt} ".encode())
    with pytest.raises(ConfigurationModePrompt):
        rig.connect()
    assert rig.shell.closed == 1
    assert rig.connection.closed == 1
    assert rig.shell.written == []
    with pytest.raises(NotConnected):
        rig.transport.run("show version", 5.0)


def test_no_prompt_means_prompt_not_found_and_everything_is_closed() -> None:
    rig = Rig(banner=b"Authorised use only.\r\nLast login: never\r\n")
    with pytest.raises(PromptNotFound):
        rig.connect()
    assert rig.clock.now >= 10.0
    assert rig.shell.closed == 1
    assert rig.connection.closed == 1


def test_connection_can_be_retried_after_a_failed_connect() -> None:
    rig = Rig(banner=b"nothing that looks like a prompt\r\n")
    with pytest.raises(PromptNotFound):
        rig.connect()
    rig.shell.pending += b"fw1.example.com# "
    rig.connect()
    assert rig.transport.run("show version", 5.0) == ""


@pytest.mark.parametrize("vendor", SSH_VENDORS)
def test_closed_during_banner(vendor: Vendor) -> None:
    rig = Rig(vendor, banner=b"")
    rig.shell.eof = True
    with pytest.raises(ChannelClosed):
        rig.connect()
    assert rig.connection.closed == 1


def test_banner_flood_is_capped() -> None:
    rig = Rig(
        banner=b"x" * 5000,
        ssh_settings=SshSettings(max_output_bytes=1000),
        chunk=100,
    )
    with pytest.raises(OutputTooLarge):
        rig.connect()
    assert rig.shell.bytes_read <= 1100


# --- running commands ------------------------------------------------------------------


@pytest.mark.parametrize("vendor", SSH_VENDORS)
def test_run_writes_only_the_command_and_one_newline(vendor: Vendor) -> None:
    rig = Rig(vendor, outputs={"show version": "Version 1.0\nUptime: 3 days"})
    rig.connect()
    assert rig.transport.run("show version", 5.0) == "Version 1.0\nUptime: 3 days"
    assert rig.shell.written == [b"show version\n"]


def test_setup_command_is_allowed_for_its_vendor() -> None:
    rig = Rig(Vendor.IOS)
    rig.connect()
    assert rig.transport.run("terminal length 0", 5.0) == ""
    assert rig.shell.written == [b"terminal length 0\n"]


def test_output_is_cleaned() -> None:
    raw = "\x1b[1mhostname fw1\x1b[0m\nline with\ttab\n!\nend\x07"
    rig = Rig(outputs={"show running-config": raw})
    rig.connect()
    assert rig.transport.run("show running-config", 5.0) == "hostname fw1\nline with\ttab\n!\nend"


def test_output_with_lone_carriage_returns_and_trailing_spaces() -> None:
    rig = Rig(outputs={"show version": "a  \r\nb"})
    rig.connect()
    assert rig.transport.run("show version", 5.0) == "a\nb"


def test_echo_that_repaints_the_prompt_is_removed() -> None:
    rig = Rig(Vendor.JUNOS)
    rig.connect()
    prompt = PROMPTS[Vendor.JUNOS]
    rig.shell.reply = lambda line: f"\r{prompt} {line}\r\nVersion 1.0\r\n{prompt} ".encode()
    assert rig.transport.run("show version", 5.0) == "Version 1.0"


def test_device_without_echo() -> None:
    rig = Rig()
    rig.connect()
    rig.shell.reply = lambda line: b"Version 1.0\r\nfw1.example.com# "
    assert rig.transport.run("show version", 5.0) == "Version 1.0"


def test_prompt_lookalike_inside_output_does_not_end_the_read_early() -> None:
    # A config line equal to the prompt lands exactly at the end of a chunk and more output
    # follows straight away: the read must wait out the settle time, not stop there.
    prompt = PROMPTS[Vendor.IOS]
    rig = Rig(outputs={"show running-config": f"a\n{prompt}\nb"})
    rig.connect()
    rig.shell.chunk = len(f"show running-config\r\na\r\n{prompt}")
    assert rig.transport.run("show running-config", 5.0) == f"a\n{prompt}\nb"


def test_stale_bytes_are_discarded_before_a_command() -> None:
    rig = Rig(outputs={"show version": "Version 1.0"})
    rig.connect()
    rig.shell.pending += b"\r\n%SYS-5-NOISE: console message\r\nfw1.example.com# "
    assert rig.transport.run("show version", 5.0) == "Version 1.0"


@pytest.mark.parametrize("vendor", SSH_VENDORS)
def test_run_before_connect_and_after_close(vendor: Vendor) -> None:
    rig = Rig(vendor)
    with pytest.raises(NotConnected):
        rig.transport.run("show version", 5.0)
    rig.connect()
    rig.transport.close()
    with pytest.raises(NotConnected):
        rig.transport.run("show version", 5.0)
    assert rig.shell.written == []


def test_close_is_idempotent_and_swallows_close_errors() -> None:
    rig = Rig()
    rig.connect()

    def boom() -> None:
        raise OSError("already closed")

    rig.shell.close = boom  # type: ignore[method-assign]
    rig.transport.close()
    rig.transport.close()
    assert rig.connection.closed == 1


# --- the independent last check --------------------------------------------------------

# Refused by the hard rules whatever an operator puts on an allowlist.
STATE_CHANGING_COMMANDS = [
    "configure terminal",
    "conf t",
    "configure",
    "configure exclusive",
    "edit",
    "enable",
    "enable secret x",
    "write memory",
    "write",
    "copy running-config startup-config",
    "commit",
    "commit confirmed",
    "reload",
    "reload in 5",
    "request system reboot",
    "clear arp",
    "clear configuration",
    "debug all",
    "undebug all",
    "delete flash:x",
    "set cli screen-length 10",
    "show version | save out.txt",
    "show running-config | redirect flash:out",
    "show version; reload",
    "show version && reload",
    "show version | reload",
]
# Harmless to the device, so an operator may list them, but not on the default allowlists.
UNLISTED_COMMANDS = ["show tech-support", "terminal length 24", "terminal pager 10"]


@pytest.mark.parametrize("vendor", SSH_VENDORS)
@pytest.mark.parametrize("command", STATE_CHANGING_COMMANDS + UNLISTED_COMMANDS)
def test_unapproved_commands_never_reach_the_wire(vendor: Vendor, command: str) -> None:
    rig = Rig(vendor)
    rig.connect()
    with pytest.raises(CommandNotApproved):
        rig.transport.run(command, 5.0)
    assert rig.shell.written == []
    # The shell is untouched, so the session stays usable.
    assert rig.transport.run("show version", 5.0) == ""


@pytest.mark.parametrize("vendor", SSH_VENDORS)
def test_a_permissive_allowlist_cannot_unlock_state_changing_commands(vendor: Vendor) -> None:
    listed = tuple(STATE_CHANGING_COMMANDS + UNLISTED_COMMANDS)
    permissive = GatewaySettings(
        allowlists={vendor.value: listed}, session_setup={vendor.value: listed}
    )
    rig = Rig(vendor, gateway_settings=permissive)
    rig.connect()
    for command in STATE_CHANGING_COMMANDS:
        with pytest.raises(CommandNotApproved):
            rig.transport.run(command, 5.0)
    assert rig.shell.written == []


# Commands that would send traffic, open a connection or capture packets from the device,
# plus abbreviations and a bare address that a CLI may treat as a connection.
PROBING_COMMANDS = [
    "ping 192.0.2.1",
    "ping vrf management 192.0.2.1",
    "traceroute 192.0.2.1",
    "telnet 192.0.2.1",
    "ssh -l admin 192.0.2.1",
    "tftp 192.0.2.1 x",
    "scp x admin@example.com:y",
    "nslookup example.com",
    "monitor traffic interface ge-0/0/0",
    "capture cap1 interface inside",
    "ethanalyzer local interface mgmt",
    "packet-tracer input inside tcp 192.0.2.1 1 198.51.100.1 80",
    "pi 192.0.2.1",
    "tel 192.0.2.1",
    "192.0.2.1",
    "example.com",
]


@pytest.mark.parametrize("vendor", SSH_VENDORS)
@pytest.mark.parametrize("command", PROBING_COMMANDS)
def test_probing_commands_never_reach_the_wire(vendor: Vendor, command: str) -> None:
    rig = Rig(vendor)
    rig.connect()
    with pytest.raises(CommandNotApproved):
        rig.transport.run(command, 5.0)
    assert rig.shell.written == []


@pytest.mark.parametrize("vendor", SSH_VENDORS)
def test_a_permissive_allowlist_cannot_make_the_shell_probe_the_network(vendor: Vendor) -> None:
    listed = tuple(PROBING_COMMANDS) + tuple(c.split()[0] for c in PROBING_COMMANDS)
    permissive = GatewaySettings(
        allowlists={vendor.value: listed}, session_setup={vendor.value: listed}
    )
    rig = Rig(vendor, gateway_settings=permissive)
    rig.connect()
    for command in PROBING_COMMANDS:
        with pytest.raises(CommandNotApproved):
            rig.transport.run(command, 5.0)
    assert rig.shell.written == []


def test_session_setup_commands_of_another_vendor_are_not_approved() -> None:
    rig = Rig(Vendor.JUNOS)
    rig.connect()
    with pytest.raises(CommandNotApproved):
        rig.transport.run("terminal length 0", 5.0)
    assert rig.shell.written == []


UNSAFE_CHARACTERS = (
    [chr(c) for c in range(0x00, 0x20)]
    + [chr(c) for c in range(0x7F, 0xA1)]
    + [" ", " ", "­", "​", "﻿", "İ", "é"]
)


@pytest.mark.parametrize(
    "char", UNSAFE_CHARACTERS, ids=[f"U+{ord(c):04X}" for c in UNSAFE_CHARACTERS]
)
def test_control_and_non_ascii_characters_never_reach_the_wire(char: str) -> None:
    rig = Rig(Vendor.IOS)
    rig.connect()
    for command in (f"show version{char}", f"{char}show version", f"show{char}version"):
        with pytest.raises((UnsafeCommand, CommandNotApproved)):
            rig.transport.run(command, 5.0)
    assert rig.shell.written == []


def test_a_second_command_cannot_be_smuggled_in_with_a_newline() -> None:
    rig = Rig(Vendor.IOS)
    rig.connect()
    for command in (
        "show version\nconfigure terminal",
        "show version\r\nreload",
        "show version\rwrite memory",
        "\nshow version",
    ):
        with pytest.raises(UnsafeCommand):
            rig.transport.run(command, 5.0)
    assert rig.shell.written == []


@pytest.mark.parametrize("command", ["", "   ", " \t "])
def test_empty_commands_are_not_sent(command: str) -> None:
    rig = Rig()
    rig.connect()
    with pytest.raises(UnsafeCommand):
        rig.transport.run(command, 5.0)
    assert rig.shell.written == []


def test_a_command_too_long_for_the_terminal_is_not_sent() -> None:
    rig = Rig(ssh_settings=SshSettings(terminal_width=30))
    rig.connect()
    long_command = "show running-config | include " + "a" * 30
    with pytest.raises(UnsafeCommand):
        rig.transport.run(long_command, 5.0)
    assert rig.shell.written == []


def test_wire_matches_the_policy_for_a_corpus_of_commands() -> None:
    corpus = (
        STATE_CHANGING_COMMANDS
        + UNLISTED_COMMANDS
        + [
            "show version",
            "SHOW  VERSION",
            "show running-config",
            "show running-config | include hostname",
            "show running-config | section interface",
            "show running-config interface",
            "show ip route 192.0.2.0",
            "show ip access-lists OUTSIDE_IN",
            "show version | grep x",
            "terminal length 0",
            "show version #",
            "show version !",
            "show version `id`",
            "show version $(id)",
            "show version > flash:x",
        ]
    )
    rig = Rig(Vendor.IOS)
    rig.connect()
    expected: list[bytes] = []
    for command in corpus:
        if rig.policy.is_sendable(Vendor.IOS, command):
            expected.append(command.encode() + b"\n")
            rig.transport.run(command, 5.0)
        else:
            with pytest.raises((CommandNotApproved, UnsafeCommand)):
                rig.transport.run(command, 5.0)
    assert expected  # the corpus does include sendable commands
    assert rig.shell.written == expected


# --- failure handling after a command is sent ------------------------------------------


def test_prompt_never_returning_times_out_and_closes_the_session() -> None:
    rig = Rig()
    rig.connect()
    rig.shell.reply = lambda line: f"{line}\r\npartial output".encode()
    start = rig.clock.now
    with pytest.raises(CommandTimeout):
        rig.transport.run("show version", 7.0)
    assert 7.0 <= rig.clock.now - start < 8.0
    assert rig.shell.closed == 1
    assert rig.connection.closed == 1
    with pytest.raises(NotConnected):
        rig.transport.run("show version", 5.0)
    assert rig.shell.written == [b"show version\n"]


def test_remote_close_during_a_command() -> None:
    rig = Rig()
    rig.connect()

    def reply(line: str) -> bytes:
        rig.shell.eof = True
        return f"{line}\r\nhalf".encode()

    rig.shell.reply = reply
    with pytest.raises(ChannelClosed):
        rig.transport.run("show version", 5.0)
    assert rig.shell.closed == 1


def test_oversized_output_aborts_without_reading_it_all() -> None:
    rig = Rig(
        outputs={"show running-config": "x" * 100_000},
        ssh_settings=SshSettings(max_output_bytes=10_000),
        chunk=1000,
    )
    rig.connect()
    before = rig.shell.bytes_read
    with pytest.raises(OutputTooLarge):
        rig.transport.run("show running-config", 5.0)
    assert rig.shell.bytes_read - before <= 10_000 + 1000
    assert rig.shell.closed == 1


@pytest.mark.parametrize(
    "marker", [" --More-- ", "--More--", "---(more)---", "---(more 12%)---", "<--- More --->"]
)
def test_pager_prompt_aborts_and_no_key_is_sent(marker: str) -> None:
    rig = Rig()
    rig.connect()
    rig.shell.reply = lambda line: f"{line}\r\nline 1\r\nline 2\r\n{marker}".encode()
    with pytest.raises(PagerDetected):
        rig.transport.run("show running-config", 5.0)
    assert rig.shell.written == [b"show running-config\n"]  # no space, no q, nothing else
    assert rig.shell.closed == 1


def test_more_text_inside_a_config_is_not_a_pager() -> None:
    rig = Rig(outputs={"show running-config": "banner motd ^C --More-- is just text ^C\nend"})
    rig.connect()
    assert "just text" in rig.transport.run("show running-config", 5.0)


@pytest.mark.parametrize(
    "error",
    [
        "% Invalid input detected at '^' marker.",
        "% Incomplete command.",
        '% Ambiguous command: "show x"',
        "ERROR: Command authorization failed",
        "error: syntax error, expecting <command>",
        "syntax error, expecting <command>.",
    ],
)
def test_device_error_is_raised_not_returned_as_output(error: str) -> None:
    rig = Rig(outputs={"show version": error})
    rig.connect()
    with pytest.raises(DeviceRejectedCommand):
        rig.transport.run("show version", 5.0)
    # The prompt came back cleanly, so the shell is still usable.
    assert rig.transport.run("terminal length 0", 5.0) == ""


def test_invalid_utf8_from_the_device_does_not_crash() -> None:
    rig = Rig()
    rig.connect()
    rig.shell.reply = lambda line: b"\xff\xfe odd bytes\r\nfw1.example.com# "
    assert "odd bytes" in rig.transport.run("show version", 5.0)


def test_exception_text_never_contains_credentials_or_output() -> None:
    rig = Rig(outputs={"show version": f"secret-output {CANARY}"})
    rig.connect()
    rig.shell.reply = lambda line: f"{line}\r\nsecret-output {CANARY}\r\n--More--".encode()
    with pytest.raises(PagerDetected) as exc:
        rig.transport.run("show version", 5.0)
    assert CANARY not in str(exc.value)
    assert "secret-output" not in str(exc.value)


# --- helpers ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "prompt,expected",
    [
        ("fw1#", False),
        ("fw1>", False),
        ("fw1/pri/act#", False),
        ("fw1.example.com# ", False),
        ("fw1(config)#", True),
        ("fw1(config-if)#", True),
        ("fw1(config-acl)# ", True),
        ("fw1(tcl)#", True),
    ],
)
def test_cisco_family_configuration_prompts(prompt: str, expected: bool) -> None:
    for vendor in (Vendor.IOS, Vendor.NXOS, Vendor.ASA):
        assert is_configuration_prompt(vendor, prompt) is expected


@pytest.mark.parametrize(
    "prompt,expected",
    [
        ("user@srx1>", False),
        ("user@srx1> ", False),
        ("user@srx1#", True),
        ("user@srx1# ", True),
    ],
)
def test_junos_configuration_prompts(prompt: str, expected: bool) -> None:
    assert is_configuration_prompt(Vendor.JUNOS, prompt) is expected


def test_clean_terminal_text() -> None:
    assert clean_terminal_text("a\r\nb\rc\x08d\x1b[2Ke\x1b]0;title\x07f\x1bMg\x00") == "a\nbcdefg"


# --- sessions over the SSH transport ---------------------------------------------------


def _session_rig(
    tmp_path: Path, vendor: Vendor = Vendor.IOS, transport_vendor: Vendor | None = None
) -> tuple[Gateway, Rig, Path]:
    rig = Rig(transport_vendor or vendor, outputs={"show version": "Version 1.0"})
    settings = Settings()
    audit = AuditLog(tmp_path / "audit.jsonl")
    gateway = Gateway(
        rig.policy,
        audit,
        CollectionSettings(max_retries=1, min_seconds_between_commands=1.0),
        settings.gateway.session_setup,
        rig.clock.clock(),
    )
    return gateway, rig, audit.path


def test_session_over_ssh_sends_setup_then_command_and_audits(tmp_path: Path) -> None:
    gateway, rig, log = _session_rig(tmp_path)
    with gateway.session(Device("fw1.example.com", Vendor.IOS), rig.transport) as session:
        assert session.execute("show version") == "Version 1.0"
        with pytest.raises(CommandRefused):
            session.execute("configure terminal")
    assert rig.shell.written == [b"terminal length 0\n", b"show version\n"]
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert [(r["command"], r["outcome"]) for r in rows] == [
        ("terminal length 0", "sent"),
        ("show version", "sent"),
        ("configure terminal", "refused"),
    ]
    assert rig.shell.closed == 1
    assert rig.connection.closed == 1
    assert CANARY not in log.read_text()
    assert "audit-user" not in log.read_text()


def test_session_connect_retry_reuses_the_transport(tmp_path: Path) -> None:
    gateway, rig, _ = _session_rig(tmp_path)
    rig.connector.error = OSError("connection refused")
    rig.connector.failures = 1
    with gateway.session(Device("fw1.example.com", Vendor.IOS), rig.transport) as session:
        assert session.execute("show version") == "Version 1.0"
    assert len(rig.connector.calls) == 2


def test_a_transport_bound_to_another_vendor_refuses_the_session_setup(tmp_path: Path) -> None:
    # The session thinks the device is IOS, the transport was built for Junos: the transport's
    # own check refuses the IOS pager command, so nothing is written.
    gateway, rig, log = _session_rig(tmp_path, Vendor.IOS, transport_vendor=Vendor.JUNOS)
    with (
        pytest.raises(CommandFailed),
        gateway.session(Device("fw1.example.com", Vendor.IOS), rig.transport),
    ):
        pass
    assert rig.shell.written == []
    assert json.loads(log.read_text().splitlines()[0])["outcome"] == "failed"


def test_session_after_a_timeout_reports_failed_not_sent(tmp_path: Path) -> None:
    gateway, rig, log = _session_rig(tmp_path)
    with gateway.session(Device("fw1.example.com", Vendor.IOS), rig.transport) as session:
        rig.shell.reply = lambda line: f"{line}\r\nhung".encode()
        with pytest.raises(CommandFailed):
            session.execute("show version")
        with pytest.raises(CommandFailed):
            session.execute("show version")
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    assert [r["outcome"] for r in rows] == ["sent", "failed", "failed"]
    assert rows[1]["detail"] == "CommandTimeout"
    assert rows[2]["detail"] == "NotConnected"
    assert rig.shell.written == [b"terminal length 0\n", b"show version\n"]


# --- the paramiko adapter --------------------------------------------------------------


class FakeSSHClient:
    instances: list["FakeSSHClient"] = []
    connect_error: Exception | None = None

    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.closed = 0
        FakeSSHClient.instances.append(self)

    def set_missing_host_key_policy(self, policy: object) -> None:
        self.calls.append(("policy", policy))

    def load_host_keys(self, filename: str) -> None:
        self.calls.append(("load_host_keys", filename))

    def connect(self, **kwargs: Any) -> None:
        self.calls.append(("connect", kwargs))
        if FakeSSHClient.connect_error is not None:
            raise FakeSSHClient.connect_error

    def invoke_shell(self, **kwargs: Any) -> str:
        self.calls.append(("invoke_shell", kwargs))
        return "channel"

    def close(self) -> None:
        self.closed += 1


class FakeParamiko:
    SSHClient = FakeSSHClient

    class RejectPolicy:
        pass


@pytest.fixture
def fake_paramiko(monkeypatch: pytest.MonkeyPatch) -> type[FakeParamiko]:
    FakeSSHClient.instances = []
    FakeSSHClient.connect_error = None
    monkeypatch.setattr(ssh, "paramiko", FakeParamiko)
    return FakeParamiko


def test_paramiko_client_is_locked_down(fake_paramiko: type[FakeParamiko]) -> None:
    connection = connect_with_paramiko("fw1.example.com", 2222, CRED, Path("hosts"), 12.0)
    (client,) = FakeSSHClient.instances
    names = [name for name, _ in client.calls]
    # Host keys are configured before any connection is attempted.
    assert names == ["policy", "load_host_keys", "connect"]
    assert isinstance(client.calls[0][1], FakeParamiko.RejectPolicy)
    assert client.calls[1][1] == "hosts"
    kwargs = client.calls[2][1]
    assert kwargs == {
        "hostname": "fw1.example.com",
        "port": 2222,
        "username": "audit-user",
        "password": CANARY,
        "allow_agent": False,
        "look_for_keys": False,
        "compress": False,
        "timeout": 12.0,
        "banner_timeout": 12.0,
        "auth_timeout": 12.0,
    }
    assert connection.open_shell(511) == "channel"  # type: ignore[comparison-overlap]
    assert client.calls[3] == ("invoke_shell", {"term": "vt100", "width": 511, "height": 24})
    connection.close()
    assert client.closed == 1


def test_paramiko_client_is_closed_when_connecting_fails(
    fake_paramiko: type[FakeParamiko],
) -> None:
    FakeSSHClient.connect_error = OSError("unreachable")
    with pytest.raises(OSError):
        connect_with_paramiko("fw1.example.com", 22, CRED, Path("hosts"), 5.0)
    assert FakeSSHClient.instances[0].closed == 1


def test_a_missing_known_hosts_file_stops_before_any_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[str] = []

    class Client(FakeSSHClient):
        def load_host_keys(self, filename: str) -> None:
            raise FileNotFoundError(filename)

        def connect(self, **kwargs: Any) -> None:
            attempts.append("connect")

    class Module(FakeParamiko):
        SSHClient = Client

    monkeypatch.setattr(ssh, "paramiko", Module)
    with pytest.raises(FileNotFoundError):
        connect_with_paramiko("fw1.example.com", 22, CRED, tmp_path / "missing", 5.0)
    assert attempts == []


def test_the_real_library_has_what_the_adapter_relies_on() -> None:
    # Guard against a library change that would make the adapter fail at run time only.
    library = vars(ssh)["paramiko"]
    assert hasattr(library, "RejectPolicy")
    assert hasattr(library.SSHClient, "load_host_keys")
    assert hasattr(library.SSHClient, "invoke_shell")


def test_ssh_module_uses_no_unsafe_client_features() -> None:
    tree = ast.parse(Path(ssh.__file__).read_text(encoding="utf-8"))
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    used |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    banned = {
        "AutoAddPolicy",
        "WarningPolicy",
        "load_system_host_keys",
        "exec_command",
        "open_sftp",
        "open_sftp_client",
        "open_session",
        "open_channel",
        "open_forward_agent_channel",
        "request_port_forward",
        "get_transport",
        "send_command",
        "send_config_set",
        "enable",
    }
    assert not used & banned
