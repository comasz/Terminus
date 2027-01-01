"""Tests that need a real Batfish service (``task batfish-up``). Skipped when none is running."""

import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest

from terminus.analysis import (
    GapKind,
    NoteKind,
    PyBatfishService,
    extract_snapshot,
    load_batfish_options,
    load_snapshot,
)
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


# Synthetic configurations with a few rules each, for checking extraction against the real service.
RULES_IOS = (
    "hostname rtr1\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n"
    " ip access-group EDGE in\n"
    "ip access-list extended EDGE\n"
    " permit tcp 10.0.0.0 0.255.255.255 host 192.0.2.5 eq 443\n"
    " permit udp any 198.51.100.0 0.0.0.255 range 5000 5010\n"
    " permit icmp any any\n deny ip any any\n"
    "ip access-list extended SPARE\n permit ip any any\n"
)
RULES_NXOS = (
    "version 9.3(5)\nhostname nx1\nfeature interface-vlan\n"
    "ip access-list NX-IN\n  10 permit tcp 198.51.100.0/24 192.0.2.0/24 eq 22\n"
    "  20 deny ip any any\n"
    "interface Ethernet1/1\n  no switchport\n  ip address 192.0.2.4/24\n"
    "  ip access-group NX-IN in\n"
)
RULES_ASA = (
    "ASA Version 9.16(1)\n!\nhostname asa1\ninterface GigabitEthernet0/0\n nameif outside\n"
    " security-level 0\n ip address 192.0.2.3 255.255.255.0\n!\n"
    "object-group network WEB\n network-object host 192.0.2.10\n"
    " network-object 192.0.2.32 255.255.255.224\n"
    "access-list OUT extended permit tcp any object-group WEB eq 8443\n"
    "access-list OUT extended permit tcp any host 192.0.2.9 eq 443\n"
    "access-group OUT in interface outside\n"
)
_TO_DMZ = "set security policies from-zone trust to-zone dmz policy "
RULES_JUNOS = (
    "set system host-name srx2\n"
    "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24\n"
    "set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.2/24\n"
    "set security zones security-zone trust interfaces ge-0/0/0.0\n"
    "set security zones security-zone dmz interfaces ge-0/0/1.0\n"
    "set security address-book global address web-servers 203.0.113.0/28\n"
    "set security address-book global address web2 203.0.113.64/28\n"
    "set security address-book global address-set web-all address web-servers\n"
    "set security address-book global address-set web-all address web2\n"
    "set security address-book global address host-x dns-name www.example.com\n"
    "set applications application web-app protocol tcp destination-port 8080-8090\n"
    "set applications application-set web-apps application web-app\n"
    "set applications application-set web-apps application junos-https\n"
    f"{_TO_DMZ}allow-web match source-address any\n"
    f"{_TO_DMZ}allow-web match destination-address web-all\n"
    f"{_TO_DMZ}allow-web match application web-apps\n"
    f"{_TO_DMZ}allow-web then permit\n"
    f"{_TO_DMZ}fqdn match source-address any\n"
    f"{_TO_DMZ}fqdn match destination-address host-x\n"
    f"{_TO_DMZ}fqdn match application junos-ssh\n"
    f"{_TO_DMZ}fqdn then permit\n"
    f"{_TO_DMZ}block match source-address any\n"
    f"{_TO_DMZ}block match destination-address any\n"
    f"{_TO_DMZ}block match application any\n"
    f"{_TO_DMZ}block then deny\n"
)


def test_rules_are_extracted_from_the_real_service(running: None, tmp_path: Path) -> None:
    options = load_batfish_options(Settings())
    service = PyBatfishService(options)
    store = SnapshotStore(tmp_path / "snapshots")
    taken = datetime.now(UTC).replace(microsecond=0)
    devices = [
        ("rtr1", Vendor.IOS, RULES_IOS),
        ("nx1", Vendor.NXOS, RULES_NXOS),
        ("asa1", Vendor.ASA, RULES_ASA),
        ("srx2", Vendor.JUNOS, RULES_JUNOS),
    ]
    items = [
        SnapshotItem(name, vendor, "running-config", redact_config(vendor, text))
        for name, vendor, text in devices
    ]
    sid = store.save(taken, items).id
    try:
        loaded = load_snapshot(service, store, sid, options)
        names = [h for f in loaded.files for h in f.hostnames]
        assert sorted(names) == ["asa1", "nx1", "rtr1", "srx2"]
        result = extract_snapshot(service, options.network, sid, names)
    finally:
        service.delete_snapshot(options.network, sid)

    def view(device: str) -> list[tuple[str, str, str, str, str]]:
        return [
            (
                r.action.value,
                r.sources.describe(),
                r.destinations.describe(),
                r.services.describe(),
                ",".join(r.unmodelled),
            )
            for r in result.rules.for_device(device)
        ]

    assert view("rtr1")[:4] == [
        ("permit", "10.0.0.0/8", "192.0.2.5/32", "tcp/443", ""),
        ("permit", "any", "198.51.100.0/24", "udp/5000-5010", ""),
        ("permit", "any", "any", "icmp", ""),
        ("deny", "any", "any", "any", ""),
    ]
    assert view("nx1") == [
        ("permit", "198.51.100.0/24", "192.0.2.0/24", "tcp/22", ""),
        ("deny", "any", "any", "any", ""),
    ]
    assert view("asa1") == [
        ("permit", "any", "192.0.2.10/32, 192.0.2.32/27", "tcp/8443", ""),
        ("permit", "any", "192.0.2.9/32", "tcp/443", ""),
    ]
    assert view("srx2")[0] == (
        "permit",
        "any",
        "203.0.113.0/28, 203.0.113.64/28",
        "tcp/443,8080-8090",
        "",
    )
    assert view("srx2")[1][:4] == ("permit", "any", "any", "tcp/22")
    assert "never matching" in view("srx2")[1][4]  # the FQDN Batfish could not model
    assert view("srx2")[2] == ("deny", "any", "any", "any", "")
    zone_rule = result.rules.get("srx2", "zone~trust~to~zone~dmz", "allow-web")
    assert zone_rule is not None
    assert zone_rule.source_zones.names == ("trust",) and zone_rule.destination_zones.names == (
        "dmz",
    )
    # The spare ACL is in the rules but is named as applied nowhere.
    assert result.unbound == (("rtr1", "SPARE"),)
    assert {n.kind for n in result.notes} == {NoteKind.UNBOUND_POLICY}
    assert result.gaps == ()
    assert ("asa1", "in", "OUT") in {(d, f.direction, f.access_list) for d, f in result.filters}
