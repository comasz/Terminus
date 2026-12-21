"""Collectors: pull each device's configuration through the gateway, redact it, store it.

``Collector.run`` visits every device of the inventory in name order. For each one it opens
an audited gateway session, sends the one configured read command for the platform, hands
the answer to the redaction engine and keeps only the ``RedactedConfig``. The finished
configurations are written as one snapshot. Raw text never leaves this function's local
variables: it is not stored, logged or put in an error.

A device that fails (it cannot be reached, a command is refused or fails, the answer is
empty, or redaction refuses it) is recorded in the snapshot as a failed collection with an
error class name only, and the run goes on with the next device. If no device succeeded
there is nothing to store and no snapshot is written; the audit log still holds every
action.

This module sends nothing itself and imports no device client: everything goes through
``terminus.gateway``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime

from terminus.collect.snapshot import (
    CollectionFailure,
    SnapshotInfo,
    SnapshotItem,
    SnapshotStore,
)
from terminus.gateway.inventory import InventoryDevice
from terminus.gateway.panos import ApiFetcher
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.ssh import SshConnector
from terminus.gateway.startup import GatewayRuntime
from terminus.redact.engine import ConfigRedactor

ARTEFACT = "running-config"  # the artefact name the configuration is stored under


class CollectorError(ValueError):
    """The collection settings cannot work. ``problems`` lists every one."""

    def __init__(self, problems: tuple[str, ...]) -> None:
        super().__init__("invalid collection settings: " + "; ".join(problems))
        self.problems = problems


class EmptyConfiguration(Exception):  # noqa: N818 - names the failure recorded for the device
    """A device answered the configuration command with no text."""


@dataclass(frozen=True)
class CollectionResult:
    """What one collection run did. Names and error classes only, never text."""

    snapshot: SnapshotInfo | None  # None when no device could be collected
    collected: tuple[str, ...]  # devices stored in the snapshot
    failures: tuple[CollectionFailure, ...]


def config_command_problems(
    commands: Mapping[str, str], policy: CommandPolicy, vendors: set[Vendor]
) -> list[str]:
    """Describe config-command settings that cannot work for the platforms in use.

    Each platform in use needs a command that the gateway would send. A name that is not a
    platform is reported too, so a typo is not silently ignored.
    """
    known = {vendor.value for vendor in Vendor}
    problems = [
        f"[collection.config_commands] names an unknown platform {name!r}"
        for name in sorted(commands)
        if name not in known
    ]
    for vendor in sorted(vendors, key=lambda v: v.value):
        command = commands.get(vendor.value)
        if not command:
            problems.append(f"[collection.config_commands] has no command for {vendor.value}")
        elif not policy.check(vendor, command).allowed:
            problems.append(
                f"[collection.config_commands] {vendor.value}: the gateway would refuse {command!r}"
            )
    return problems


class Collector:
    """Collects the configuration of every inventory device into one snapshot."""

    def __init__(
        self,
        runtime: GatewayRuntime,
        store: SnapshotStore,
        environ: Mapping[str, str],
        *,
        redactor: ConfigRedactor | None = None,
        ssh_connector: SshConnector | None = None,
        api_fetcher: ApiFetcher | None = None,
    ) -> None:
        """Raises :class:`CollectorError` if a platform in use has no usable command."""
        commands = dict(runtime.settings.collection.config_commands)
        problems = config_command_problems(
            commands, runtime.policy, {device.vendor for device in runtime.inventory}
        )
        if problems:
            raise CollectorError(tuple(problems))
        self._runtime = runtime
        self._store = store
        self._environ = environ
        self._commands = commands
        self._redactor = redactor or ConfigRedactor(runtime.settings.redaction)
        self._ssh_connector = ssh_connector
        self._api_fetcher = api_fetcher

    def collect_device(self, device: InventoryDevice) -> SnapshotItem:
        """Collect and redact one device. Any failure propagates, carrying no text."""
        command = self._commands[device.vendor.value]
        with self._runtime.session(
            device.name,
            self._environ,
            ssh_connector=self._ssh_connector,
            api_fetcher=self._api_fetcher,
        ) as session:
            raw = session.execute(command)
        if not raw.strip():
            raise EmptyConfiguration(device.name)
        config = self._redactor.redact(device.vendor, raw)
        return SnapshotItem(device.name, device.vendor, ARTEFACT, config)

    def run(self, taken_at: datetime | None = None) -> CollectionResult:
        """Collect every device and store the snapshot.

        ``taken_at`` (timezone-aware) defaults to now. Failures of single devices are
        recorded, not raised; a snapshot that cannot be written is raised.
        """
        when = taken_at or datetime.now(UTC)
        items: list[SnapshotItem] = []
        failures: list[CollectionFailure] = []
        for device in sorted(self._runtime.inventory, key=lambda d: d.name.lower()):
            try:
                items.append(self.collect_device(device))
            except Exception as exc:  # noqa: BLE001 - one device must not stop the others
                failures.append(CollectionFailure(device.name, type(exc).__name__))
        if not items:
            return CollectionResult(None, (), tuple(failures))
        info = self._store.save(when, items, failures)
        return CollectionResult(info, tuple(item.device for item in items), tuple(failures))
