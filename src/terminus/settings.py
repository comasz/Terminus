"""Settings loader.

Every threshold, port list, schedule and retention period lives in a TOML
settings file. Each value has a documented default in the dataclass definitions and in
``settings.example.toml``. Unknown keys and wrongly typed values are rejected so
a typo can never silently fall back to a default. Credentials are never read
from settings: they come from the environment, by name, at connection time.
"""

from __future__ import annotations

import tomllib
from dataclasses import MISSING, dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, get_type_hints


class SettingsError(ValueError):
    """Raised when a settings file is malformed or holds an invalid value."""


def _default_config_commands() -> dict[str, str]:
    return {
        "panos": "export configuration",
        "asa": "show running-config",
        "ios": "show running-config",
        "nxos": "show running-config",
        "junos": "show configuration | display set",
    }


@dataclass(frozen=True)
class CollectionSettings:
    """Read-only collection behaviour (docs/01-collection-spec.md)."""

    # When scheduled pulls run: a five-field cron expression, read in UTC.
    schedule_cron: str = "0 2 * * *"
    # The scheduler never starts a run sooner than this many minutes after the previous run
    # started, whatever the schedule says, so a mistyped schedule cannot hammer the devices.
    min_minutes_between_runs: int = 15
    connect_timeout_seconds: int = 15
    command_timeout_seconds: int = 60
    max_retries: int = 2
    min_seconds_between_commands: float = 1.0  # per-device rate limit
    keep_raw_configs: bool = False  # raw configs are kept only if the operator enables it
    # Where redacted snapshots are written, one directory per collection. Git-ignored.
    snapshot_dir: str = "data/snapshots"
    # Comparing two snapshots: lines of context around each change, and the most diff lines
    # kept for one configuration (the line counts stay exact when the text is cut).
    diff_context_lines: int = 3
    diff_max_lines: int = 2000
    # The one read command, per platform, whose output is the device configuration that is
    # redacted and stored. It must also be on that platform's allowlist, or collection
    # refuses to start.
    config_commands: dict[str, str] = field(default_factory=_default_config_commands)


def _default_allowlists() -> dict[str, tuple[str, ...]]:
    # Starting allowlist from docs/01-collection-spec.md. PAN-OS entries name XML API
    # requests as "<type> <action or operational command>".
    return {
        "panos": (
            "config show",
            "config get",
            "export configuration",
            "op show interface all",
            "op show routing route",
            "op show system info",
        ),
        "asa": (
            "show running-config",
            "show access-list",
            "show nameif",
            "show route",
            "show version",
        ),
        "ios": (
            "show running-config",
            "show ip access-lists",
            "show ip interface brief",
            "show ip route",
            "show version",
        ),
        "nxos": (
            "show running-config",
            "show ip access-lists",
            "show interface brief",
            "show ip route vrf all",
            "show version",
        ),
        "junos": (
            "show configuration | display set",
            "show security zones",
            "show route",
            "show version",
        ),
    }


def _default_session_setup() -> dict[str, tuple[str, ...]]:
    return {
        "panos": (),  # the XML API does not page
        "asa": ("terminal pager 0",),
        "ios": ("terminal length 0",),
        "nxos": ("terminal length 0",),
        "junos": ("set cli screen-length 0",),
    }


@dataclass(frozen=True)
class SshSettings:
    """How the gateway's SSH transport behaves (docs/01-collection-spec.md)."""

    # OpenSSH-format file of the device host keys the operator has verified. Devices whose
    # key is missing from it, or differs, are never connected to. No system file is read.
    known_hosts_path: str = "data/ssh/known_hosts"
    max_output_bytes: int = 33_554_432  # a command whose output grows past this is aborted
    terminal_width: int = 511  # pseudo-terminal width; commands must be shorter than this
    prompt_settle_seconds: float = 0.3  # quiet time after a prompt before output counts as done


@dataclass(frozen=True)
class PanosApiSettings:
    """How the gateway's PAN-OS XML API transport behaves (docs/01-collection-spec.md).

    The connection is always HTTPS with the certificate chain and host name verified; no
    setting turns that off.
    """

    # PEM file holding the CA certificate (or the firewall's own certificate) that the
    # operator trusts for the management interface. Empty means the operating system's
    # trust store. When set, only this file is trusted.
    ca_file_path: str = ""
    max_output_bytes: int = 33_554_432  # a response that grows past this is aborted


@dataclass(frozen=True)
class DeviceSettings:
    """One device in the inventory (docs/01-collection-spec.md).

    Only the shape is checked here; ``terminus.gateway.inventory`` validates the values and
    refuses an inventory it cannot trust. A credential is named, never written down: the
    secret itself comes from the environment when the connection is made.
    """

    name: str  # unique label used in audit records and snapshots
    vendor: str  # panos, asa, ios, nxos or junos
    address: str  # management host name or IP address
    # How to reach the device: "ssh" or "api". Empty means the platform's usual method
    # (the XML API for PAN-OS, SSH for the rest).
    method: str = ""
    port: int = 0  # 0 means the method's usual port (22 for SSH, 443 for the API)
    credential: str = ""  # credential name; empty means the device name


@dataclass(frozen=True)
class GatewaySettings:
    """Per-vendor read allowlists (docs/01-collection-spec.md).

    The gateway also applies hard refusal rules that these lists can never override:
    adding a configuration-mode, write or reload command here does not make it sendable.
    """

    allowlists: dict[str, tuple[str, ...]] = field(default_factory=_default_allowlists)
    session_setup: dict[str, tuple[str, ...]] = field(default_factory=_default_session_setup)
    audit_log_path: str = "data/audit/gateway-audit.jsonl"  # append-only, one JSON record per line
    audit_command_max_length: int = 256  # longer commands are truncated in the audit record
    ssh: SshSettings = field(default_factory=SshSettings)
    panos_api: PanosApiSettings = field(default_factory=PanosApiSettings)


@dataclass(frozen=True)
class RedactionSettings:
    """How configurations are redacted before storage (docs/01-collection-spec.md).

    Redaction fails closed: a configuration that cannot be redacted completely is refused,
    and no setting lets unredacted text through.
    """

    max_config_bytes: int = 33_554_432  # a larger configuration is refused, never truncated
    max_line_length: int = 8192  # a longer line cannot be parsed safely (see on_unparsable)
    # What to do with a line that looks like it carries a secret but cannot be parsed:
    # "drop" removes the line and records it in the report, "refuse" rejects the whole
    # configuration. The line is never kept.
    on_unparsable: str = "drop"
    # Once a secret has been replaced, the output is checked for any remaining copy of it.
    # Secrets shorter than this are looked for as whole words only, so a short value such as
    # "ro" does not match inside unrelated words; longer ones are looked for anywhere.
    leftover_check_whole_word_below: int = 4


@dataclass(frozen=True)
class AnalysisSettings:
    """Thresholds for the finding families (docs/02-analysis-spec.md)."""

    high_risk_ports: tuple[int, ...] = (21, 23, 69, 135, 139, 445, 3389)
    management_ports: tuple[int, ...] = (22, 23, 161, 443, 8443)
    # A rule's source or destination network with a prefix shorter than this is wide.
    wide_ipv4_prefix_length: int = 16
    wide_ipv6_prefix_length: int = 48
    # A rule whose TCP or UDP service covers more ports than this is wide.
    wide_port_count: int = 1000
    unused_rule_days: int = 90
    severity_weights: dict[str, int] = field(
        default_factory=lambda: {"low": 1, "medium": 3, "high": 7, "critical": 10}
    )


@dataclass(frozen=True)
class BatfishSettings:
    """The Batfish service that analyses redacted snapshots (docs/02-analysis-spec.md).

    Batfish runs as its own service and only ever receives redacted configuration text from
    the snapshot store. Terminus never starts it and never sends it anything but snapshots
    and questions.
    """

    host: str = "localhost"  # a host name or an IP address; plain text, no scheme or port
    port: int = 9996  # the coordinator's v2 port
    ssl: bool = False  # talk to the service over HTTPS
    verify_ssl_certs: bool = True  # with ssl, check the certificate; turning it off is refused
    timeout_seconds: float = 120.0  # one request to the service; uploads and parsing are exempt
    network: str = "terminus"  # the Batfish network the snapshots are loaded under
    max_upload_bytes: int = 268_435_456  # a snapshot with more text than this is not uploaded


@dataclass(frozen=True)
class SubnetMapping:
    """One subnet assigned to an environment (docs/02-analysis-spec.md)."""

    prefix: str  # network in CIDR form with no host bits set, IPv4 or IPv6
    environment: str


@dataclass(frozen=True)
class VlanMapping:
    """One VLAN assigned to an environment. VLAN numbers are local to a device or site."""

    vlan: int  # 1 to 4094
    environment: str
    device: str = ""  # an inventory device name; empty means the number holds on every device


@dataclass(frozen=True)
class ZoneMapping:
    """One firewall zone assigned to an environment, by its exact name (case is ignored)."""

    zone: str
    environment: str
    device: str = ""  # an inventory device name; empty means the name holds on every device


@dataclass(frozen=True)
class ZonePatterns:
    """Words in a firewall zone's name that place the zone in one environment.

    A zone name is read as words (``PROD-DMZ`` is ``prod`` and ``dmz``; ``dev2`` is ``dev`` and
    ``2``); a pattern matches when its words appear in the zone's words, in order and next to
    each other, with case ignored. Zone-name inference is the third and weakest source.
    """

    environment: str
    patterns: tuple[str, ...]  # for example ("PROD", "PRD", "pre-prod")


@dataclass(frozen=True)
class DeviceMapping:
    """A whole device assigned to an environment."""

    device: str  # an inventory device name
    environment: str


@dataclass(frozen=True)
class PairRule:
    """Whether traffic from one environment to another is allowed.

    ``source`` and ``destination`` are environment names or ``*`` for any environment.
    """

    source: str
    destination: str
    allowed: bool = True


@dataclass(frozen=True)
class NetBoxRule:
    """Turns one NetBox tag or tenant into an environment.

    A prefix or VLAN that carries the tag (or belongs to the tenant) is placed in the
    environment. One that matches rules for two different environments is not placed at all.
    """

    kind: str  # "tag" or "tenant"
    slug: str  # the NetBox slug of the tag or tenant
    environment: str


@dataclass(frozen=True)
class NetBoxSettings:
    """The NetBox source of the environment model (docs/02-analysis-spec.md).

    Terminus only ever sends GET requests for prefixes and VLANs, over HTTPS with the
    certificate chain and host name verified; no setting turns that off. The API token is
    never written here: ``token_env`` names the environment variable that holds it.
    """

    enabled: bool = False
    url: str = ""  # the NetBox base address, for example "https://netbox.example.com"
    token_env: str = "TERMINUS_NETBOX_TOKEN"  # noqa: S105 (the variable's name, not a token)
    # PEM file holding the CA certificate the operator trusts for NetBox. Empty means the
    # operating system's trust store. When set, only this file is trusted.
    ca_file_path: str = ""
    timeout_seconds: float = 20.0
    page_size: int = 200  # objects asked for per request (NetBox allows at most 1000 by default)
    max_objects: int = 100_000  # prefixes, and separately VLANs; more than this is an error
    max_response_bytes: int = 16_777_216  # one response that grows past this is aborted
    rules: tuple[NetBoxRule, ...] = ()


def _default_pair_rules() -> tuple[PairRule, ...]:
    # Shared services (name service, time, monitoring) talk to everything and are reached
    # from everywhere; every other pair is not allowed unless it is the same environment.
    return (PairRule("shared", "*"), PairRule("*", "shared"))


@dataclass(frozen=True)
class EnvironmentSettings:
    """The settings-file map of subnets, VLANs, zones and devices to environments.

    This source always wins over NetBox and zone-name inference. Anything that matches no
    mapping is the reserved environment ``unknown``, which is reported, never guessed.
    """

    # The environments in use. "unknown" is reserved and must not be listed.
    names: tuple[str, ...] = ("prod", "staging", "dev", "shared", "external")
    subnets: tuple[SubnetMapping, ...] = ()
    vlans: tuple[VlanMapping, ...] = ()
    zones: tuple[ZoneMapping, ...] = ()
    devices: tuple[DeviceMapping, ...] = ()
    # The third source: patterns that place a zone by its name. None by default, so no zone
    # is placed by its name until the operator says which words mean which environment.
    zone_patterns: tuple[ZonePatterns, ...] = ()
    # Which environment pairs may talk. A pair no rule names is allowed only inside one
    # environment. The most specific rule wins; at equal specificity "not allowed" wins.
    pairs: tuple[PairRule, ...] = field(default_factory=_default_pair_rules)
    # The second source: prefixes and VLANs read from NetBox. Off unless enabled.
    netbox: NetBoxSettings = field(default_factory=NetBoxSettings)


@dataclass(frozen=True)
class RetentionSettings:
    """How long stored data is kept."""

    snapshot_days: int = 365  # older snapshots are pruned; the newest readable one is kept
    # A snapshot being written lives under a temporary name. One older than this was left by
    # a run that was killed, and pruning removes it.
    stale_staging_hours: int = 24
    flow_days: int = 30


@dataclass(frozen=True)
class RegisterSettings:
    """When a register entry needs a second look (see docs/02-analysis-spec.md).

    None of these turns an entry off: an entry that is too long-lived or too wide still holds
    until its expiry date, and is reported so that the owner can review it.
    """

    warn_days: int = 30  # an entry with this many days or fewer left is "expiring soon"
    max_lifetime_days: int = 366  # approved to expires, in days; a longer entry is reported
    # A network endpoint with a prefix shorter than this is reported as wide.
    wide_ipv4_prefix_length: int = 16
    wide_ipv6_prefix_length: int = 48
    # A single service that covers more ports than this is reported as wide.
    wide_port_count: int = 1000


@dataclass(frozen=True)
class Settings:
    """Top-level settings."""

    collection: CollectionSettings = field(default_factory=CollectionSettings)
    gateway: GatewaySettings = field(default_factory=GatewaySettings)
    devices: tuple[DeviceSettings, ...] = ()  # the device inventory: [[devices]] tables
    redaction: RedactionSettings = field(default_factory=RedactionSettings)
    analysis: AnalysisSettings = field(default_factory=AnalysisSettings)
    batfish: BatfishSettings = field(default_factory=BatfishSettings)
    environments: EnvironmentSettings = field(default_factory=EnvironmentSettings)
    retention: RetentionSettings = field(default_factory=RetentionSettings)
    register_path: str = "register.local.toml"  # the approved-flow register, a TOML file
    register: RegisterSettings = field(default_factory=RegisterSettings)


def _build[T](cls: type[T], data: dict[str, Any], where: str) -> T:
    hints = get_type_hints(cls)
    known = {f.name for f in fields(cls)}  # type: ignore[arg-type]
    unknown = sorted(set(data) - known)
    if unknown:
        raise SettingsError(f"unknown setting(s) in [{where}]: {', '.join(unknown)}")
    missing = sorted(
        f.name
        for f in fields(cls)  # type: ignore[arg-type]
        if f.default is MISSING and f.default_factory is MISSING and f.name not in data
    )
    if missing:
        raise SettingsError(f"missing setting(s) in [{where}]: {', '.join(missing)}")
    kwargs: dict[str, Any] = {}
    for name, value in data.items():
        kwargs[name] = _coerce(hints[name], value, f"{where}.{name}")
    return cls(**kwargs)


def _coerce(hint: Any, value: Any, path: str) -> Any:
    if isinstance(hint, type) and is_dataclass(hint):
        if not isinstance(value, dict):
            raise SettingsError(f"{path} must be a table")
        return _build(hint, value, path)
    origin = getattr(hint, "__origin__", None)
    if origin is tuple:
        if not isinstance(value, list):
            raise SettingsError(f"{path} must be a list")
        item = hint.__args__[0]
        return tuple(_coerce(item, v, f"{path}[{i}]") for i, v in enumerate(value))
    if origin is dict:
        if not isinstance(value, dict):
            raise SettingsError(f"{path} must be a table")
        vtype = hint.__args__[1]
        return {str(k): _coerce(vtype, v, f"{path}.{k}") for k, v in value.items()}
    if hint is float and isinstance(value, int) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, hint) or (hint is int and isinstance(value, bool)):
        raise SettingsError(f"{path} must be {hint.__name__}, got {type(value).__name__}")
    return value


def load_settings(path: Path | None = None) -> Settings:
    """Load settings from ``path``; with no path, return the documented defaults."""
    if path is None:
        return Settings()
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError as exc:
        raise SettingsError(f"settings file not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise SettingsError(f"settings file is not valid TOML: {exc}") from exc
    return _build(Settings, data, "settings")
