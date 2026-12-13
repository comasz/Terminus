"""Builds the transport for an inventory device.

This is the one place that turns an inventory entry into something that can reach a device:
it reads the device's credential from the environment by name, picks the SSH or the PAN-OS
API transport from the device's method, and hands that transport the command policy, so even
a transport used directly cannot send a command the policy refuses. Nothing is opened here:
a transport sends nothing until a gateway session connects it.

Errors name the credential and the missing variable, never a value.
"""

from __future__ import annotations

from collections.abc import Mapping

from terminus.gateway.credentials import load_credential
from terminus.gateway.inventory import InventoryDevice, Method
from terminus.gateway.panos import ApiFetcher, PanosApiTransport
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.session import Transport
from terminus.gateway.ssh import SshConnector, SshTransport
from terminus.gateway.transport import TransportConfigError
from terminus.settings import GatewaySettings


def build_transport(
    device: InventoryDevice,
    gateway: GatewaySettings,
    policy: CommandPolicy,
    environ: Mapping[str, str],
    *,
    ssh_connector: SshConnector | None = None,
    api_fetcher: ApiFetcher | None = None,
) -> Transport:
    """Return an unconnected transport for ``device``.

    ``environ`` is where credentials are looked up (pass ``os.environ`` in production).
    ``ssh_connector`` and ``api_fetcher`` replace the real network clients, for tests.
    Raises ``CredentialError`` if the device's credential is missing and
    ``TransportConfigError`` if the device and its method do not fit together.
    """
    # Refuse a method that does not fit the platform before any credential is read.
    if (device.vendor is Vendor.PANOS) != (device.method is Method.API):
        raise TransportConfigError("PAN-OS is read through its API and the other platforms by SSH")
    if device.method is Method.API:
        return PanosApiTransport(
            device.host,
            load_credential(device.credential, environ, kind="api_key"),
            policy,
            gateway.panos_api,
            port=device.port,
            fetcher=api_fetcher,
        )
    credential = load_credential(device.credential, environ, kind="password")
    if ssh_connector is None:
        return SshTransport(
            device.host, device.vendor, credential, policy, gateway.ssh, port=device.port
        )
    return SshTransport(
        device.host,
        device.vendor,
        credential,
        policy,
        gateway.ssh,
        port=device.port,
        connector=ssh_connector,
    )
