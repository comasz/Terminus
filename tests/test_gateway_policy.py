import random

import pytest

from terminus.gateway.policy import (
    _PROBING_VERBS,
    CommandPolicy,
    Reason,
    Vendor,
    allowlist_problems,
)
from terminus.settings import GatewaySettings, Settings

POLICY = CommandPolicy(Settings().gateway)

ALLOWED = [
    (Vendor.PANOS, "config show"),
    (Vendor.PANOS, "config get"),
    (Vendor.PANOS, "export configuration"),
    (Vendor.PANOS, "op show system info"),
    (Vendor.ASA, "show running-config"),
    (Vendor.ASA, "SHOW   access-list   outside_in"),
    (Vendor.IOS, "show ip access-lists"),
    (Vendor.IOS, "show running-config | include access-list"),
    (Vendor.NXOS, "show ip route vrf all"),
    (Vendor.JUNOS, "show configuration | display set"),
    (Vendor.JUNOS, "show security zones"),
    ("junos", "show route"),
]


@pytest.mark.parametrize(("vendor", "command"), ALLOWED)
def test_allowlisted_commands_pass(vendor: Vendor | str, command: str) -> None:
    assert POLICY.check(vendor, command).allowed


MODE_AND_WRITE = [
    "configure terminal", "conf t", "config t", "enable", "edit security", "request system reboot",
    "set security zones", "delete interfaces", "commit", "commit confirmed", "write memory",
    "wr mem", "copy running-config startup-config", "reload", "clear access-list counters",
    "debug all", "undebug all", "test aaa", "save config", "erase startup-config",
    "show running-config configure", "show version reload",
]  # fmt: skip


@pytest.mark.parametrize("vendor", [v for v in Vendor if v is not Vendor.PANOS])
@pytest.mark.parametrize("command", MODE_AND_WRITE)
def test_mode_and_write_commands_refused_for_every_cli_vendor(vendor: Vendor, command: str) -> None:
    assert not POLICY.check(vendor, command).allowed


@pytest.mark.parametrize("vendor", [v for v in Vendor if v is not Vendor.PANOS])
@pytest.mark.parametrize("command", MODE_AND_WRITE)
def test_hard_rules_beat_a_permissive_allowlist(vendor: Vendor, command: str) -> None:
    permissive = CommandPolicy(GatewaySettings(allowlists={vendor.value: (command,)}))
    decision = permissive.check(vendor, command)
    assert not decision.allowed
    assert decision.reason is Reason.HARD_RULE


@pytest.mark.parametrize(
    "command",
    [
        "config set", "config edit", "config delete", "config move", "config rename",
        "config commit", "commit", "op request restart system", "op debug", "set x",
        "export certificate", "import configuration", "config show | match x", "show",
    ],
)  # fmt: skip
def test_panos_api_write_actions_refused(command: str) -> None:
    assert not POLICY.check(Vendor.PANOS, command).allowed


def test_panos_write_actions_refused_even_if_allowlisted() -> None:
    for command in ("config set", "config edit", "config delete", "config commit", "op request"):
        p = CommandPolicy(GatewaySettings(allowlists={"panos": (command,)}))
        assert not p.check(Vendor.PANOS, command).allowed


@pytest.mark.parametrize(
    "command",
    [
        "show version; reload",
        "show version && reload",
        "show version\nreload",
        "show version & reload",
        "show version `reload`",
        "show version $(reload)",
        "show version > flash:x",
        "show version | redirect flash:x",
        "show version | tee x",
        "show running-config | append disk0:x",
        "show version | include a | reload",
        "show version || reload",
    ],
)
def test_chaining_and_bad_pipes_refused(command: str) -> None:
    assert not POLICY.check(Vendor.IOS, command).allowed


def test_unlisted_read_command_refused_with_reason() -> None:
    d = POLICY.check(Vendor.IOS, "show users")
    assert not d.allowed
    assert d.reason is Reason.NOT_ALLOWLISTED


def test_allowlist_is_per_vendor() -> None:
    assert not POLICY.check(Vendor.IOS, "show security zones").allowed
    assert not POLICY.check(Vendor.JUNOS, "show ip access-lists").allowed


def test_prefix_must_end_on_a_word_boundary() -> None:
    assert not POLICY.check(Vendor.IOS, "show running-configuration").allowed
    assert not POLICY.check(Vendor.IOS, "show versions").allowed


def test_empty_and_unknown_vendor() -> None:
    assert POLICY.check(Vendor.IOS, "   ").reason is Reason.EMPTY
    assert POLICY.check("unknown", "show version").reason is Reason.UNKNOWN_VENDOR


@pytest.mark.parametrize(
    ("vendor", "command"),
    [
        (Vendor.ASA, "terminal pager 0"),
        (Vendor.IOS, "terminal length 0"),
        (Vendor.NXOS, "terminal length 0"),
        (Vendor.JUNOS, "set cli screen-length 0"),
    ],
)
def test_session_setup_pager_commands(vendor: Vendor, command: str) -> None:
    assert POLICY.check_session_setup(vendor, command).allowed
    # Not usable as a regular command: "set" and "terminal" are never allowlisted reads.
    assert not POLICY.check(vendor, command).allowed


@pytest.mark.parametrize("command", ["configure terminal", "terminal length 0; reload", "reload"])
def test_session_setup_rejects_anything_but_pager_forms(command: str) -> None:
    permissive = CommandPolicy(GatewaySettings(session_setup={"ios": (command,)}))
    assert not permissive.check_session_setup(Vendor.IOS, command).allowed


def test_session_setup_must_be_listed_for_the_vendor() -> None:
    assert not POLICY.check_session_setup(Vendor.IOS, "set cli screen-length 0").allowed


def test_default_allowlists_have_no_problems() -> None:
    assert allowlist_problems(Settings().gateway) == {}


def test_allowlist_problems_reports_dead_entries() -> None:
    gw = GatewaySettings(allowlists={"ios": ("show version", "reload")})
    assert allowlist_problems(gw) == {"ios": ["reload"]}


@pytest.mark.parametrize(
    ("vendor", "command", "expected"),
    [
        (Vendor.IOS, "show version", True),
        (Vendor.IOS, "terminal length 0", True),
        (Vendor.JUNOS, "set cli screen-length 0", True),
        (Vendor.JUNOS, "terminal length 0", False),
        (Vendor.IOS, "configure terminal", False),
        (Vendor.IOS, "show tech-support", False),
        (Vendor.IOS, "show version\nreload", False),
        ("nonsense", "show version", False),
    ],
)
def test_is_sendable_covers_read_commands_and_pager_setup(
    vendor: Vendor | str, command: str, expected: bool
) -> None:
    assert POLICY.is_sendable(vendor, command) is expected


def test_is_sendable_agrees_with_the_two_checks() -> None:
    for vendor, command in ALLOWED + [(Vendor.IOS, "terminal length 0")]:
        assert POLICY.is_sendable(vendor, command)
    for command in MODE_AND_WRITE:
        assert not POLICY.is_sendable(Vendor.IOS, command)


# --- no probing -------------------------------------------------------------------------

CLI_VENDORS = [v for v in Vendor if v is not Vendor.PANOS]

# Commands that send traffic, open a connection to another host or capture packets. Written
# the way each platform's CLI takes them, with documentation addresses only.
PROBING_COMMANDS = [
    "ping 192.0.2.1", "ping ip 192.0.2.1", "ping ipv6 2001:db8::1",
    "ping vrf management 192.0.2.1", "ping inside 192.0.2.1", "ping 192.0.2.1 count 1 rapid",
    "ping6 2001:db8::1", "mping 233.252.0.1", "arping 192.0.2.1", "fping 192.0.2.1",
    "hping 192.0.2.1", "hping3 192.0.2.1",
    "traceroute 192.0.2.1", "traceroute6 2001:db8::1", "traceroute no-resolve 192.0.2.1",
    "tracert 192.0.2.1", "tracepath 192.0.2.1", "trace 192.0.2.1", "mtrace 192.0.2.1",
    "mstat 192.0.2.1",
    "telnet 192.0.2.1", "telnet 192.0.2.1 80", "ssh admin@example.com",
    "ssh -l admin 192.0.2.1", "slogin admin@example.com", "rlogin 192.0.2.1",
    "rsh 192.0.2.1", "rcp x 192.0.2.1:y", "rexec 192.0.2.1", "connect 192.0.2.1",
    "ftp 192.0.2.1", "tftp 192.0.2.1 x", "sftp admin@example.com",
    "scp x admin@example.com:y", "curl http://example.com", "wget http://example.com",
    "nc 192.0.2.1 22", "ncat 192.0.2.1 22", "netcat 192.0.2.1 22",
    "nslookup example.com", "dig example.com", "whois example.com", "nmap 192.0.2.1",
    "snmpget 192.0.2.1", "snmpwalk 192.0.2.1", "snmpbulkwalk 192.0.2.1",
    "capture cap1 interface inside", "tcpdump x", "ethanalyzer local interface mgmt",
    "monitor traffic interface ge-0/0/0", "monitor start messages",
    "packet-tracer input inside tcp 192.0.2.1 1234 198.51.100.1 80",
]  # fmt: skip


def test_every_probing_verb_is_exercised_by_a_command() -> None:
    assert {command.split()[0] for command in PROBING_COMMANDS} >= _PROBING_VERBS


@pytest.mark.parametrize("vendor", CLI_VENDORS)
@pytest.mark.parametrize("command", PROBING_COMMANDS)
def test_probing_commands_are_refused_for_every_cli_vendor(vendor: Vendor, command: str) -> None:
    decision = POLICY.check(vendor, command)
    assert not decision.allowed
    assert decision.reason is Reason.PROBING


@pytest.mark.parametrize("vendor", CLI_VENDORS)
@pytest.mark.parametrize("command", PROBING_COMMANDS)
def test_a_permissive_allowlist_cannot_unlock_probing(vendor: Vendor, command: str) -> None:
    verb = command.split()[0]
    entries = (verb, command)
    permissive = CommandPolicy(
        GatewaySettings(allowlists={vendor.value: entries}, session_setup={vendor.value: entries})
    )
    variants = [
        command,
        command.upper(),
        command.title(),
        f"   {command}   ",
        command.replace(" ", "   "),
        f"{command} | include x",
        f"{command} | no-more",
    ]
    for variant in variants:
        decision = permissive.check(vendor, variant)
        assert not decision.allowed, variant
        assert decision.reason is Reason.PROBING, variant
        assert not permissive.is_sendable(vendor, variant), variant


# Not probing verbs and not state-changing words, but not reads either: abbreviations a CLI
# would expand, a bare address or name (some CLIs open a connection to it), shells, file
# viewers and navigation. The "show" shape rule refuses all of them.
NOT_SHOW_COMMANDS = [
    "pi 192.0.2.1", "pin 192.0.2.1", "tr 192.0.2.1", "tel 192.0.2.1", "t 192.0.2.1",
    "192.0.2.1", "198.51.100.7 80", "2001:db8::1", "example.com", "router1.example.com",
    "bash", "python", "guestshell", "perl", "dir", "dir flash:", "more flash:x",
    "more system:running-config", "ls", "echo hi", "who", "whoami", "exit", "quit", "logout",
    "sh version", "sho version", "do show version", "shows version", "show-version",
    "terminal length 0", "terminal pager 0", "send hello", "op myscript", "file list /var/tmp",
    "file show /var/log/messages", "help", "?", "history", "traceroute-ish", "pingx 192.0.2.1",
]  # fmt: skip


@pytest.mark.parametrize("vendor", CLI_VENDORS)
@pytest.mark.parametrize("command", NOT_SHOW_COMMANDS)
def test_a_cli_command_that_does_not_start_with_show_is_refused(
    vendor: Vendor, command: str
) -> None:
    decision = POLICY.check(vendor, command)
    assert not decision.allowed
    assert decision.reason is Reason.NOT_A_READ_COMMAND


@pytest.mark.parametrize("vendor", CLI_VENDORS)
@pytest.mark.parametrize("command", NOT_SHOW_COMMANDS)
def test_a_permissive_allowlist_cannot_unlock_a_command_that_is_not_show(
    vendor: Vendor, command: str
) -> None:
    first = command.split()[0]
    # No session-setup commands, so this checks the allowlist path only: the pager forms
    # ("terminal length 0") are sendable as setup commands, never as reads.
    permissive = CommandPolicy(
        GatewaySettings(allowlists={vendor.value: (first, command)}, session_setup={})
    )
    for variant in (command, command.upper(), f"  {command}  ", f"{command} | include x"):
        decision = permissive.check(vendor, variant)
        assert not decision.allowed, variant
        assert decision.reason is Reason.NOT_A_READ_COMMAND, variant
    assert not permissive.is_sendable(vendor, command)


@pytest.mark.parametrize("command", ["show", "show version", "SHOW   VERSION", "  show version"])
def test_show_commands_still_pass_the_shape_rule(command: str) -> None:
    permissive = CommandPolicy(GatewaySettings(allowlists={"ios": ("show",)}))
    assert permissive.check(Vendor.IOS, command).allowed


@pytest.mark.parametrize(
    ("vendor", "command"),
    [
        (Vendor.ASA, "show running-config ssh"),
        (Vendor.ASA, "show running-config telnet"),
        (Vendor.ASA, "show access-list ping"),
        (Vendor.IOS, "show running-config | include telnet"),
        (Vendor.IOS, "show running-config | section ssh"),
        (Vendor.JUNOS, "show configuration | display set | match ssh"),
    ],
)
def test_a_probing_word_that_is_only_an_argument_is_not_refused(
    vendor: Vendor, command: str
) -> None:
    # Only the verb is matched, so reading how ssh or telnet is configured stays possible.
    assert POLICY.check(vendor, command).allowed


@pytest.mark.parametrize(
    "command",
    [
        "show version\u2028ping 192.0.2.1",
        "show version\u2029ping 192.0.2.1",
        "show version\x85ping 192.0.2.1",
        "show version\x0bping 192.0.2.1",
        "show version\x0cping 192.0.2.1",
        "show\u00a0version",
        "show\u2003version",
        "show\u200bversion",
        "show version\u3000",
        "show version\ufeff",
        "ｐing 192.0.2.1",
        "show version\x1cping 192.0.2.1",
        "show version\x00",
        "show version\x7f",
    ],
)
@pytest.mark.parametrize("vendor", CLI_VENDORS)
def test_only_printable_ascii_is_ever_approved(vendor: Vendor, command: str) -> None:
    # str.split() would fold these into plain spaces and the policy would judge one harmless
    # line while the transport was handed text a device could read as two commands.
    decision = POLICY.check(vendor, command)
    assert not decision.allowed
    assert decision.reason is Reason.UNSAFE_CHARACTERS
    assert not POLICY.is_sendable(vendor, command)


# Every control character and every character from DEL to the end of Latin-1, including the
# ones str.split() treats as whitespace (\x1c-\x1f, \x85, \xa0).
NON_PRINTABLE = [chr(c) for c in [*range(0x00, 0x20), *range(0x7F, 0xA1)]]


@pytest.mark.parametrize("char", NON_PRINTABLE, ids=[f"U+{ord(c):04X}" for c in NON_PRINTABLE])
def test_no_control_or_latin1_character_is_approved_anywhere_in_a_command(char: str) -> None:
    for vendor in CLI_VENDORS:
        for command in (
            f"show version{char}",
            f"{char}show version",
            f"show{char}version",
            f"show version{char}ping 192.0.2.1",
        ):
            decision = POLICY.check(vendor, command)
            assert not decision.allowed, (vendor, command)
            assert decision.reason is Reason.UNSAFE_CHARACTERS, (vendor, command)
    assert (
        POLICY.check(Vendor.PANOS, f"config show{char}/config").reason is Reason.UNSAFE_CHARACTERS
    )


def test_session_setup_is_ascii_only_too() -> None:
    assert not POLICY.check_session_setup(Vendor.IOS, "terminal\u00a0length 0").allowed
    assert not POLICY.check_session_setup(Vendor.IOS, "terminal length 0\u2028reload").allowed


PANOS_PROBING = [
    "op ping host 192.0.2.1", "op ping source 192.0.2.2 host 192.0.2.1",
    "op traceroute host 192.0.2.1", "op ssh host", "op telnet host", "op tftp export x",
    "op scp export x", "op nslookup example.com", "op monitor", "ping host 192.0.2.1",
    "traceroute 192.0.2.1",
]  # fmt: skip

# Not probes, but not the three read shapes either. The PAN-OS transport has no request for
# any of them, and the policy now says so too instead of leaving it to the transport.
PANOS_NOT_READ = [
    "op", "op grep pattern", "op less mp-log", "op tail follow yes mp-log", "op find command",
    "op scp-export configuration", "op check pending-changes", "op show-not", "op live-mode",
    "op schedule x", "export", "export certificate", "export device-state", "export tech-support",
    "export log", "export configuration include-key yes", "export configuration to x",
    "export configuration configuration",
]  # fmt: skip


@pytest.mark.parametrize("command", PANOS_PROBING)
def test_panos_probing_is_refused(command: str) -> None:
    for variant in (command, command.upper(), f"  {command}  "):
        decision = POLICY.check(Vendor.PANOS, variant)
        assert not decision.allowed, variant
        assert decision.reason is Reason.PROBING, variant


@pytest.mark.parametrize("command", PANOS_NOT_READ)
def test_panos_commands_without_a_read_shape_are_refused(command: str) -> None:
    for variant in (command, command.upper()):
        decision = POLICY.check(Vendor.PANOS, variant)
        assert not decision.allowed, variant
        assert decision.reason is Reason.NOT_A_READ_COMMAND, variant


@pytest.mark.parametrize("command", PANOS_PROBING + PANOS_NOT_READ)
def test_a_permissive_allowlist_cannot_unlock_panos_probes_or_other_requests(
    command: str,
) -> None:
    permissive = CommandPolicy(
        GatewaySettings(allowlists={"panos": ("op", "export", "config", "ping", command)})
    )
    assert not permissive.check(Vendor.PANOS, command).allowed
    assert not permissive.is_sendable(Vendor.PANOS, command)


@pytest.mark.parametrize(
    "command",
    [
        "config show",
        "config get",
        "config show /config/devices",
        "export configuration",
        "op show interface all",
        "op show routing route",
        "op show system info",
        "OP SHOW SYSTEM INFO",
    ],
)
def test_panos_read_shapes_still_pass_with_a_permissive_allowlist(command: str) -> None:
    permissive = CommandPolicy(GatewaySettings(allowlists={"panos": ("op", "export", "config")}))
    assert permissive.check(Vendor.PANOS, command).allowed


def test_allowlist_problems_reports_probing_and_non_show_entries() -> None:
    gw = GatewaySettings(
        allowlists={
            "ios": ("show version", "ping", "telnet", "pi", "192.0.2.1"),
            "junos": ("show route", "monitor traffic", "op myscript"),
            "panos": ("op show system info", "op ping", "export certificate"),
        }
    )
    assert allowlist_problems(gw) == {
        "ios": ["ping", "telnet", "pi", "192.0.2.1"],
        "junos": ["monitor traffic", "op myscript"],
        "panos": ["op ping", "export certificate"],
    }


def test_no_command_that_is_not_a_read_shape_is_ever_approved() -> None:
    """Whatever mix of words, case and spacing, only a show command (or PAN-OS read) passes.

    A seeded random walk over verbs, abbreviations, arguments and separators, each tried
    against a permissive allowlist that lists the command itself.
    """
    rng = random.Random(20261208)  # noqa: S311 - a fixed seed for a reproducible test
    verbs = sorted(_PROBING_VERBS) + [
        "pi", "tel", "t", "sh", "sho", "do", "dir", "more", "bash", "python", "192.0.2.1",
        "example.com", "show", "SHOW", "Show", "shows", "show-x", "op", "export", "config",
    ]  # fmt: skip
    args = [
        "version", "running-config", "192.0.2.1", "2001:db8::1", "all", "ssh", "ping", "x",
        "interface", "brief", "vrf", "management", "-l", "admin@example.com",
    ]  # fmt: skip
    separators = [" ", "  ", " | include x", " | no-more", " | display set", " |"]
    approved = 0
    for _ in range(3000):
        words = [rng.choice(verbs)] + [rng.choice(args) for _ in range(rng.randint(0, 4))]
        command = "".join(
            word + (rng.choice(separators) if rng.random() < 0.9 else "") for word in words
        )
        command = command.strip()
        for vendor in Vendor:
            permissive = CommandPolicy(
                GatewaySettings(allowlists={vendor.value: (command, command.split()[0])})
            )
            if not permissive.check(vendor, command).allowed:
                continue
            first, *rest = command.lower().split("|")[0].split()
            if vendor is Vendor.PANOS:
                ok = (
                    (first == "config" and rest[:1] in (["show"], ["get"]))
                    or (first == "export" and rest == ["configuration"])
                    or (first == "op" and rest[:1] == ["show"])
                )
            else:
                ok = first == "show"
            assert ok, (vendor, command)
            approved += 1
    assert approved > 100  # the walk does reach commands the policy approves
