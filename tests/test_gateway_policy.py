import pytest

from terminus.gateway.policy import CommandPolicy, Reason, Vendor, allowlist_problems
from terminus.settings import GatewaySettings, Settings

POLICY = CommandPolicy(Settings().gateway)

ALLOWED = [
    (Vendor.PANOS, "config show"),
    (Vendor.PANOS, "config get"),
    (Vendor.PANOS, "export configuration"),
    (Vendor.PANOS, "op show zone"),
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
