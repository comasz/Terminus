"""Tests that need a real Batfish service (``task batfish-up``). Skipped when none is running."""

import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from terminus.analysis import GapKind, PyBatfishService, load_batfish_options, load_snapshot
from terminus.collect.snapshot import SnapshotItem, SnapshotStore
from terminus.gateway.policy import Vendor
from terminus.redact import redact_config
from terminus.settings import Settings

pytestmark = pytest.mark.integration

# Small synthetic configurations (reserved example addresses; the secret is obviously fake).
IOS = (
    "hostname rtr1\nsnmp-server community SYNTHETIC-fake-community RO\n"
    "interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n"
    " ip access-group EDGE in\nip access-list extended EDGE\n"
    " permit tcp 10.0.0.0 0.255.255.255 host 192.0.2.5 eq 443\n deny ip any any\n"
)
_POLICY = "set security policies from-zone trust to-zone untrust policy p1 "
JUNOS = (
    "set system host-name srx1\n"
    "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24\n"
    "set security zones security-zone trust interfaces ge-0/0/0.0\n"
    f"{_POLICY}match source-address any\n"
    f"{_POLICY}match destination-address any\n"
    f"{_POLICY}match application any\n"
    f"{_POLICY}then permit\n"
)
ASA = (
    "ASA Version 9.16(1)\n!\nhostname asa1\ninterface GigabitEthernet0/0\n nameif outside\n"
    " security-level 0\n ip address 192.0.2.3 255.255.255.0\n!\n"
    "access-list OUT extended permit tcp any host 192.0.2.9 eq 443\n"
    "access-group OUT in interface outside\n"
)
NXOS = (
    "version 9.3(5)\nhostname nx1\nfeature interface-vlan\ninterface Ethernet1/1\n"
    "  no switchport\n  ip address 192.0.2.4/24\n"
)
PANOS_XML = (
    '<config version="10.1.0"><devices><entry name="localhost.localdomain"><deviceconfig>'
    "<system><hostname>pa1</hostname></system></deviceconfig></entry></devices></config>"
)


def _service_is_running() -> bool:
    settings = Settings()
    try:
        with socket.create_connection((settings.batfish.host, settings.batfish.port), timeout=1):
            return True
    except OSError:
        return False


@pytest.fixture(scope="module")
def running() -> None:
    if not _service_is_running():
        pytest.skip("no Batfish service is running (start one with: task batfish-up)")


def test_a_redacted_snapshot_is_parsed_by_the_real_service(running: None, tmp_path: Path) -> None:
    options = load_batfish_options(Settings())
    service = PyBatfishService(options)
    store = SnapshotStore(tmp_path / "snapshots")
    taken = datetime.now(UTC).replace(microsecond=0)
    devices = [
        ("rtr1", Vendor.IOS, IOS),
        ("srx1", Vendor.JUNOS, JUNOS),
        ("asa1", Vendor.ASA, ASA),
        ("nx1", Vendor.NXOS, NXOS),
        ("pa1", Vendor.PANOS, PANOS_XML),
    ]
    items = [
        SnapshotItem(name, vendor, "running-config", redact_config(vendor, text))
        for name, vendor, text in devices
    ]
    sid = store.save(taken, items).id
    try:
        loaded = load_snapshot(service, store, sid, options)
        assert loaded.reused is False
        assert {f.name for f in loaded.files} == {f"configs/{n}.cfg" for n, _, _ in devices}
        # Four platforms parse cleanly. PAN-OS XML is only partly understood by Batfish, and
        # Terminus must say so instead of treating the device as covered.
        assert [(g.device, g.kind) for g in loaded.gaps] == [("pa1", GapKind.PARTLY_PARSED)]
        assert load_snapshot(service, store, sid, options).reused is True
    finally:
        service.delete_snapshot(options.network, sid)
    assert sid not in service.snapshot_names(options.network)
