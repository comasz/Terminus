"""Start-up wiring: from settings to a gateway that is ready to open audited sessions.

Collection starts here. ``start_gateway`` validates the device inventory and the gateway
tables, builds the command policy from the allowlists, opens the audit log, and returns the
pieces a collector needs. Nothing is sent to a device and no credential is read: a
credential is looked up only when a transport is built for one device, and a transport sends
nothing until a session connects.

Everything fails closed and early. An invalid inventory, an allowlist entry that could never
be sent, or an audit log that cannot be written stops start-up with an error that names the
problem, because a command must never be sent that cannot be recorded.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from terminus.gateway.audit import AuditLog
from terminus.gateway.factory import build_transport
from terminus.gateway.inventory import Inventory, InventoryDevice, load_inventory
from terminus.gateway.panos import ApiFetcher
from terminus.gateway.policy import CommandPolicy
from terminus.gateway.session import Clock, Gateway, GatewaySession, Transport
from terminus.gateway.ssh import SshConnector
from terminus.settings import Settings


class StartupError(RuntimeError):
    """The gateway cannot be started. The message never holds a credential."""


@dataclass(frozen=True)
class GatewayRuntime:
    """A started gateway and what was built to run it."""

    settings: Settings
    inventory: Inventory
    policy: CommandPolicy
    audit: AuditLog
    gateway: Gateway

    def transport(
        self,
        device: InventoryDevice,
        environ: Mapping[str, str],
        *,
        ssh_connector: SshConnector | None = None,
        api_fetcher: ApiFetcher | None = None,
    ) -> Transport:
        """An unconnected transport for ``device``; reads its credential from ``environ``.

        ``device`` must come from this runtime's inventory. ``ssh_connector`` and
        ``api_fetcher`` replace the real network clients, for tests.
        """
        if self.inventory.get(device.name) != device:
            raise StartupError(f"{device.name!r} is not a device of this inventory")
        return build_transport(
            device,
            self.settings.gateway,
            self.policy,
            environ,
            ssh_connector=ssh_connector,
            api_fetcher=api_fetcher,
        )

    def session(
        self,
        name: str,
        environ: Mapping[str, str],
        *,
        ssh_connector: SshConnector | None = None,
        api_fetcher: ApiFetcher | None = None,
    ) -> GatewaySession:
        """A context manager that opens an audited session to the inventory device ``name``.

        Raises ``KeyError`` for a name that is not in the inventory, before any credential
        is read.
        """
        device = self.inventory.get(name)
        transport = self.transport(
            device, environ, ssh_connector=ssh_connector, api_fetcher=api_fetcher
        )
        return self.gateway.session(device.gateway_device(), transport)


def start_gateway(settings: Settings, *, clock: Clock | None = None) -> GatewayRuntime:
    """Validate ``settings`` and build the gateway.

    Raises ``InventoryError`` if the inventory or the gateway tables are not usable and
    :class:`StartupError` if the audit log cannot be written.
    """
    inventory = load_inventory(settings)
    audit = AuditLog(
        Path(settings.gateway.audit_log_path),
        max_command_length=settings.gateway.audit_command_max_length,
    )
    try:
        audit.ensure_writable()
    except OSError as exc:
        raise StartupError(
            f"the audit log {audit.path} cannot be written ({type(exc).__name__}); "
            "no command is sent when it cannot be recorded"
        ) from None
    policy = CommandPolicy(settings.gateway)
    gateway = Gateway(
        policy, audit, settings.collection, dict(settings.gateway.session_setup), clock
    )
    return GatewayRuntime(settings, inventory, policy, audit, gateway)
