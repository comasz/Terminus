"""Command policy: the allowlist check and the hard refusal rules.

Every command is judged here before anything is sent. The hard rules run first and
cannot be overridden by settings: a configuration-mode, commit, write, copy, delete,
reload, clear, debug or test command is refused even if an operator adds it to an
allowlist, and so is anything that sends traffic or opens a connection (ping, traceroute,
telnet, ssh, file transfers, lookups, packet captures). Two shape rules back the word lists
up, because a list of bad words can always miss one: a command for a CLI platform must
start with ``show``, and a PAN-OS operational command must be ``op show ...``. That also
refuses abbreviations such as ``pi`` or ``tel`` and a bare address, which some CLIs treat
as an implicit telnet. A command is sent only if it passes the hard rules and matches an
allowlist entry. This module is pure: it never opens a connection.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from terminus.settings import GatewaySettings


class Vendor(StrEnum):
    """Supported platforms. Values are the keys used in settings."""

    PANOS = "panos"
    ASA = "asa"
    IOS = "ios"
    NXOS = "nxos"
    JUNOS = "junos"


class Reason(StrEnum):
    """Why a command was refused."""

    EMPTY = "empty command"
    UNKNOWN_VENDOR = "unknown vendor"
    UNSAFE_CHARACTERS = "control characters, chaining or shell syntax"
    PIPE_NOT_ALLOWED = "pipe to something other than a display filter"
    HARD_RULE = "configuration, write or other state-changing command"
    PROBING = "command that sends traffic, opens a connection or captures packets"
    NOT_A_READ_COMMAND = "not a show command or a read-only API request"
    NOT_ALLOWLISTED = "not on the allowlist"


@dataclass(frozen=True)
class Decision:
    """Outcome of a policy check. ``detail`` never contains more than the command itself."""

    allowed: bool
    reason: Reason | None = None
    detail: str = ""


# Words that enter configuration/edit/exec-escalation mode or change, save, copy, delete,
# reload, clear, debug or test anything. Matched against every word before any pipe.
_FORBIDDEN_WORDS = frozenset(
    {
        "configure", "conf", "edit", "enable", "request", "set", "delete", "move", "rename",
        "commit", "write", "wr", "copy", "cp", "save", "reload", "reboot", "restart", "clear",
        "debug", "undebug", "test", "erase", "format", "load", "rollback", "override", "clone",
        "import", "shell", "start", "run", "exec", "tclsh", "no", "default", "replace",
        "upgrade", "install", "delete-config", "multi-move", "multi-clone",
    }
)  # fmt: skip

# Verbs that send traffic into the network, open a connection to another host, move files,
# resolve names or capture packets. Terminus never probes (SAFETY.md), so a command whose
# verb is one of these is refused whatever an allowlist says. Only the verb is matched, not
# every word, so a read such as "show running-config ssh" is not caught by accident.
# The "show" shape rule below refuses everything else that is not a read command; this set
# exists so an attempted probe is recorded as one.
_PROBING_VERBS = frozenset(
    {
        # reachability and path tests
        "ping", "ping6", "mping", "arping", "fping", "hping", "hping3", "traceroute",
        "traceroute6", "tracert", "tracepath", "trace", "mtrace", "mstat",
        # remote login and file transfer
        "telnet", "ssh", "slogin", "rlogin", "rsh", "rcp", "rexec", "connect", "ftp", "tftp",
        "sftp", "scp", "curl", "wget", "nc", "ncat", "netcat",
        # name lookups, scanners and polling tools
        "nslookup", "dig", "whois", "nmap", "snmpget", "snmpwalk", "snmpbulkwalk",
        # packet captures and simulated packets
        "capture", "tcpdump", "ethanalyzer", "monitor", "packet-tracer",
    }
)  # fmt: skip

# "config" is the XML API request type for PAN-OS but enters configuration mode elsewhere.
_CLI_ONLY_FORBIDDEN = frozenset({"config", "cfg"})

# Banned anywhere in a command: anything but printable ASCII, command chaining, redirection,
# substitution, backgrounding and escapes. The ASCII rule matters beyond control characters:
# ``str.split`` folds Unicode line breaks and spaces into plain spaces, so without it the
# policy would judge one harmless line while a transport was handed text that a device might
# read as two commands.
_UNSAFE = re.compile(r"[^\x20-\x7e]|[;&<>`$\\!{}]|\|\|")

_PANOS_TYPES = frozenset({"config", "export", "op"})
_PANOS_CONFIG_ACTIONS = frozenset({"show", "get"})

# The only pipe stages allowed: Cisco and Junos display filters, plus Junos "display set".
_FILTER = re.compile(r"(include|exclude|begin|section|match|except|count|no-more)(\s+[\w.:/\-]+)?")
_DISPLAY = re.compile(r"display set")

# Read-only pager forms; the only session-setup commands the gateway will ever send.
_PAGER = re.compile(r"terminal (pager|length) 0|set cli screen-length 0")


def normalise(command: str) -> str:
    """Collapse whitespace and lower-case; policy compares normalised commands."""
    return " ".join(command.split()).lower()


def _split_pipes(command: str) -> tuple[str, list[str]]:
    base, *stages = (part.strip() for part in command.split("|"))
    return base, stages


def _verb(vendor: Vendor, words: list[str]) -> str:
    """The word that names the action: the first word, or for a PAN-OS ``op`` the one after."""
    if vendor is Vendor.PANOS and words[0] == "op":
        return words[1] if len(words) > 1 else ""
    return words[0]


def _has_read_shape(vendor: Vendor, words: list[str]) -> bool:
    """True for the only shapes a read command can have.

    CLI platforms: ``show ...``. PAN-OS: ``config show|get ...`` (checked by the caller),
    ``export configuration`` and ``op show ...``. These are the same three request shapes the
    PAN-OS transport builds, so the policy never approves one the transport cannot send.
    """
    if vendor is not Vendor.PANOS:
        return words[0] == "show"
    if words[0] == "op":
        return _verb(vendor, words) == "show"
    if words[0] == "export":
        return words == ["export", "configuration"]
    return True


class CommandPolicy:
    """Decides whether a command may be sent to a device of a given vendor."""

    def __init__(self, settings: GatewaySettings) -> None:
        self._allow = {
            vendor: tuple(normalise(c) for c in commands)
            for vendor, commands in settings.allowlists.items()
        }
        self._setup = {
            vendor: tuple(normalise(c) for c in commands)
            for vendor, commands in settings.session_setup.items()
        }

    @staticmethod
    def _vendor(vendor: Vendor | str) -> Vendor | None:
        try:
            return Vendor(vendor)
        except ValueError:
            return None

    def check(self, vendor: Vendor | str, command: str) -> Decision:
        """Judge a read command."""
        v = self._vendor(vendor)
        if v is None:
            return Decision(False, Reason.UNKNOWN_VENDOR, str(vendor))
        norm = normalise(command)
        if not norm:
            return Decision(False, Reason.EMPTY)
        if _UNSAFE.search(command):
            return Decision(False, Reason.UNSAFE_CHARACTERS, norm)
        base, stages = _split_pipes(norm)
        if not base:
            return Decision(False, Reason.EMPTY)
        refused = self._hard_rules(v, base, stages)
        if refused is not None:
            return Decision(False, refused, norm)
        if self._matches(v, norm):
            return Decision(True)
        return Decision(False, Reason.NOT_ALLOWLISTED, norm)

    def check_session_setup(self, vendor: Vendor | str, command: str) -> Decision:
        """Judge a pager-disabling session-setup command."""
        v = self._vendor(vendor)
        if v is None:
            return Decision(False, Reason.UNKNOWN_VENDOR, str(vendor))
        norm = normalise(command)
        if _UNSAFE.search(command) or "|" in norm:
            return Decision(False, Reason.UNSAFE_CHARACTERS, norm)
        if not _PAGER.fullmatch(norm):
            return Decision(False, Reason.HARD_RULE, norm)
        if norm not in self._setup.get(v.value, ()):
            return Decision(False, Reason.NOT_ALLOWLISTED, norm)
        return Decision(True)

    def is_sendable(self, vendor: Vendor | str, command: str) -> bool:
        """True for an allowlisted read command or an allowlisted pager-setup command.

        Transports call this as an independent last check, so a command can never reach a
        device by calling a transport directly instead of going through a session.
        """
        return (
            self.check(vendor, command).allowed or self.check_session_setup(vendor, command).allowed
        )

    def _hard_rules(self, vendor: Vendor, base: str, stages: list[str]) -> Reason | None:
        words = base.split()
        if _verb(vendor, words) in _PROBING_VERBS:
            return Reason.PROBING
        if vendor is Vendor.PANOS:
            if stages:
                return Reason.PIPE_NOT_ALLOWED
            if words[0] not in _PANOS_TYPES:
                return Reason.HARD_RULE
            if words[0] == "config" and (len(words) < 2 or words[1] not in _PANOS_CONFIG_ACTIONS):
                return Reason.HARD_RULE
            checked = words[1:] if words[0] == "config" else words
        else:
            checked = words
            if _CLI_ONLY_FORBIDDEN.intersection(words):
                return Reason.HARD_RULE
        if _FORBIDDEN_WORDS.intersection(checked):
            return Reason.HARD_RULE
        if not _has_read_shape(vendor, words):
            return Reason.NOT_A_READ_COMMAND
        for stage in stages:
            if not (_FILTER.fullmatch(stage) or _DISPLAY.fullmatch(stage)):
                return Reason.PIPE_NOT_ALLOWED
        return None

    def _matches(self, vendor: Vendor, norm: str) -> bool:
        for entry in self._allow.get(vendor.value, ()):
            if norm == entry or norm.startswith((entry + " ", entry + " |")):
                return True
        return False


def allowlist_problems(settings: GatewaySettings) -> Mapping[str, list[str]]:
    """List allowlist entries the hard rules would always refuse.

    The inventory check reports these at start-up, so a dead or dangerous entry is noticed
    instead of being refused silently at run time.
    """
    policy = CommandPolicy(settings)
    problems: dict[str, list[str]] = {}
    for vendor, commands in settings.allowlists.items():
        bad = [c for c in commands if not policy.check(vendor, c).allowed]
        if bad:
            problems[vendor] = bad
    return problems


def session_setup_problems(settings: GatewaySettings) -> Mapping[str, list[str]]:
    """List session-setup entries the gateway would never send.

    Only the read-only pager forms are accepted, and only for the vendor they are listed
    under; anything else is refused when a session opens, so it is better reported early.
    """
    policy = CommandPolicy(settings)
    problems: dict[str, list[str]] = {}
    for vendor, commands in settings.session_setup.items():
        bad = [c for c in commands if not policy.check_session_setup(vendor, c).allowed]
        if bad:
            problems[vendor] = bad
    return problems
