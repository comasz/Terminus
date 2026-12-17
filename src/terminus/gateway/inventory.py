"""The device inventory: which devices the gateway may be asked to read, and how.

The inventory comes from the ``[[devices]]`` settings tables and is validated as a whole
before anything connects: a device that cannot be described exactly is a start-up error, not
a surprise at connection time. Validation never touches the network and never reads a
credential; it only checks that the names are well formed. It also reports gateway settings
that can never work (allowlist or session-setup entries the hard rules would always refuse,
unknown platforms, a platform in use that has no allowlist), so a dead or dangerous entry is
noticed by the operator instead of being refused silently on every run.

Problems are collected and reported together, and they name the device and the setting, never
a credential value.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum

from terminus.gateway.credentials import CredentialError, env_var_prefix
from terminus.gateway.policy import Vendor, allowlist_problems, session_setup_problems
from terminus.gateway.session import Device
from terminus.gateway.transport import TransportConfigError, validate_host, validate_port
from terminus.settings import DeviceSettings, GatewaySettings, Settings

# Names end up in audit records and, later, in snapshot paths: keep them plain.
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DEFAULT_PORTS = {"ssh": 22, "api": 443}


def is_valid_device_name(name: str) -> bool:
    """True if ``name`` is a device name the inventory accepts (also safe as a path part)."""
    return _NAME.fullmatch(name) is not None


class Method(StrEnum):
    """How a device is reached. Values are the strings used in settings."""

    SSH = "ssh"
    API = "api"


# The one method each platform is read with today. Settings may repeat it but not change it.
_METHOD_FOR = {
    Vendor.PANOS: Method.API,
    Vendor.ASA: Method.SSH,
    Vendor.IOS: Method.SSH,
    Vendor.NXOS: Method.SSH,
    Vendor.JUNOS: Method.SSH,
}


class InventoryError(ValueError):
    """The inventory or the gateway settings are not usable. ``problems`` lists every one."""

    def __init__(self, problems: tuple[str, ...]) -> None:
        super().__init__("invalid device inventory: " + "; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class InventoryDevice:
    """A validated device: everything needed to build its transport, but no secret."""

    name: str
    vendor: Vendor
    method: Method
    host: str
    port: int
    credential: str  # the credential's name; its value is read from the environment later

    def gateway_device(self) -> Device:
        """The view of this device that gateway sessions use."""
        return Device(self.name, self.vendor)


@dataclass(frozen=True)
class Inventory:
    """The validated devices, in settings order, with unique names."""

    devices: tuple[InventoryDevice, ...] = ()

    def __iter__(self) -> Iterator[InventoryDevice]:
        return iter(self.devices)

    def __len__(self) -> int:
        return len(self.devices)

    def get(self, name: str) -> InventoryDevice:
        """The device called ``name``; raises ``KeyError`` if there is none."""
        for device in self.devices:
            if device.name == name:
                return device
        raise KeyError(name)


def gateway_settings_problems(gateway: GatewaySettings) -> list[str]:
    """Describe allowlist and session-setup settings that can never work."""
    problems: list[str] = []
    known = {vendor.value for vendor in Vendor}
    for table, entries in (
        ("allowlists", gateway.allowlists),
        ("session_setup", gateway.session_setup),
    ):
        for vendor in entries:
            if vendor not in known:
                problems.append(f"[gateway.{table}] names an unknown platform {vendor!r}")
    for vendor, commands in allowlist_problems(gateway).items():
        if vendor in known:
            problems.append(
                f"[gateway.allowlists] {vendor}: the gateway would always refuse "
                + ", ".join(repr(c) for c in commands)
            )
    for vendor, commands in session_setup_problems(gateway).items():
        if vendor in known:
            problems.append(
                f"[gateway.session_setup] {vendor}: only the read-only pager forms are sent, "
                "not " + ", ".join(repr(c) for c in commands)
            )
    return problems


def load_inventory(settings: Settings) -> Inventory:
    """Validate the settings' device list and gateway tables; raise :class:`InventoryError`.

    Every problem found is reported, not only the first.
    """
    problems = gateway_settings_problems(settings.gateway)
    devices: list[InventoryDevice] = []
    names: dict[str, str] = {}  # lower-cased name -> label of the first device using it
    endpoints: dict[tuple[str, int], str] = {}
    env_names: dict[str, str] = {}  # environment prefix -> credential name
    for index, entry in enumerate(settings.devices):
        label = f"devices[{index}] {entry.name[:64]!r}"
        found: list[str] = []
        device = _check_device(entry, settings.gateway, found)
        if device is not None:
            found.extend(_check_unique(device, label, names, endpoints, env_names))
        problems.extend(f"{label}: {p}" for p in found)
        if device is not None:
            devices.append(device)
    if problems:
        raise InventoryError(tuple(problems))
    return Inventory(tuple(devices))


def _check_device(
    entry: DeviceSettings, gateway: GatewaySettings, problems: list[str]
) -> InventoryDevice | None:
    start = len(problems)
    if not is_valid_device_name(entry.name):
        problems.append(
            "name must be 1-64 letters, digits, '.', '_' or '-', starting with a letter or digit"
        )
    vendor = _vendor(entry.vendor)
    if vendor is None:
        problems.append("vendor must be one of " + ", ".join(v.value for v in Vendor))
    method = _method(entry.method, vendor, problems)
    try:
        validate_host(entry.address)
    except TransportConfigError:
        problems.append("address must be a host name or IP address")
    port = _port(entry.port, method, problems)
    credential = entry.credential or entry.name
    try:
        env_var_prefix(credential)
    except CredentialError:
        hint = "" if entry.credential else " (set 'credential' explicitly)"
        problems.append(f"credential name must be 1-64 letters, digits, '-' or '_'{hint}")
    if vendor is not None and not gateway.allowlists.get(vendor.value):
        problems.append(f"the allowlist for {vendor.value} is empty, so nothing could be read")
    if len(problems) > start or vendor is None or method is None or port is None:
        return None
    return InventoryDevice(entry.name, vendor, method, entry.address, port, credential)


def _vendor(value: str) -> Vendor | None:
    try:
        return Vendor(value)
    except ValueError:
        return None


def _method(value: str, vendor: Vendor | None, problems: list[str]) -> Method | None:
    if vendor is None:
        return None
    usual = _METHOD_FOR[vendor]
    if value in ("", usual.value):
        return usual
    if value in {m.value for m in Method}:
        problems.append(f"{vendor.value} devices are read over {usual.value}, not {value}")
    else:
        problems.append("method must be 'ssh' or 'api' (or empty for the usual one)")
    return None


def _port(value: int, method: Method | None, problems: list[str]) -> int | None:
    if method is None:
        return None
    if value == 0:
        return _DEFAULT_PORTS[method.value]
    try:
        validate_port(value)
    except TransportConfigError:
        problems.append("port must be 0 (the usual port) or between 1 and 65535")
        return None
    return value


def _check_unique(
    device: InventoryDevice,
    label: str,
    names: dict[str, str],
    endpoints: dict[tuple[str, int], str],
    env_names: dict[str, str],
) -> list[str]:
    problems: list[str] = []
    key = device.name.lower()
    if key in names:
        problems.append(f"name is already used by {names[key]}")
    else:
        names[key] = label
    endpoint = (device.host.lower(), device.port)
    if endpoint in endpoints:
        # One session per device is enforced by name, so two names for one management
        # endpoint would let two sessions run against it at once.
        problems.append(f"address and port are already used by {endpoints[endpoint]}")
    else:
        endpoints[endpoint] = label
    prefix = env_var_prefix(device.credential)
    first = env_names.setdefault(prefix, device.credential)
    if first != device.credential:
        problems.append(
            f"credential {device.credential!r} reads the same environment variables as {first!r}"
        )
    return problems
