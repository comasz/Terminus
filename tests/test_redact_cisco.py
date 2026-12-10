"""Tests for the Cisco ASA / IOS / NX-OS redaction rules.

Every secret below is an obviously fake value (``FAKE...``) written by hand. Lines that the
project secret check would otherwise flag carry the ``SYNTHETIC`` marker.
"""

import contextlib
import random
import re
import time
from collections.abc import Iterator

import pytest

from terminus.gateway.policy import Vendor
from terminus.redact import (
    ConfigRedactor,
    RedactedConfig,
    RedactionRefused,
    RefusalReason,
    redact_config,
)
from terminus.redact.cisco import _RULES, CiscoRedactor
from terminus.settings import RedactionSettings

ASA, IOS, NXOS = Vendor.ASA, Vendor.IOS, Vendor.NXOS
CISCO = (ASA, IOS, NXOS)
PLACEHOLDER = re.compile(r"<redacted:[a-z0-9-]+:[0-9]+>")
KIND = re.compile(r"<redacted:([a-z0-9-]+):[0-9]+>")


def engine(**overrides: object) -> ConfigRedactor:
    settings = RedactionSettings(**overrides)  # type: ignore[arg-type]
    return ConfigRedactor(settings, {v: CiscoRedactor(v) for v in CISCO})


def redact(vendor: Vendor, text: str, **overrides: object) -> RedactedConfig:
    return engine(**overrides).redact(vendor, text)


def skeleton(line: str, secrets: tuple[str, ...] = ()) -> str:
    """The line with every secret and every placeholder replaced by the same marker."""
    for secret in secrets:
        line = line.replace(secret, "§")
    return PLACEHOLDER.sub("§", line)


# --- single lines: (line, ((secret, kind), ...)) ---------------------------------------------

ENABLE_AND_USERS: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    (
        "enable secret 5 $1$FAKE$notarealhash01",  # SYNTHETIC
        (("$1$FAKE$notarealhash01", "enable-secret"),),
    ),  # SYNTHETIC
    ("enable secret FAKEenable02", (("FAKEenable02", "enable-secret"),)),
    ("enable secret 0 FAKEenable03", (("FAKEenable03", "enable-secret"),)),
    (
        "enable secret 8 $8$FAKE$notarealhash04",  # SYNTHETIC
        (("$8$FAKE$notarealhash04", "enable-secret"),),
    ),  # SYNTHETIC
    ("enable password 7 00FAKE0A1B2C", (("00FAKE0A1B2C", "enable-secret"),)),  # SYNTHETIC
    ("enable password level 5 7 00FAKE0A1B2D", (("00FAKE0A1B2D", "enable-secret"),)),
    ("enable secret level 7 5 $1$FAKE$notreal05", (("$1$FAKE$notreal05", "enable-secret"),)),
    ("enable password 1234 FAKEx12", (("1234 FAKEx12", "enable-secret"),)),
    (" password 12 FAKEw13 words", (("12 FAKEw13 words", "user-password"),)),
    ("enable password FAKE words with spaces", (("FAKE words with spaces", "enable-secret"),)),
    (
        "no enable secret 5 $1$FAKE$notarealhash06",  # SYNTHETIC
        (("$1$FAKE$notarealhash06", "enable-secret"),),
    ),  # SYNTHETIC
    ("ENABLE SECRET 5 $1$FAKE$notarealhash07", (("$1$FAKE$notarealhash07", "enable-secret"),)),
    ("enable\tsecret\t5\t$1$FAKE$notarealhash08", (("$1$FAKE$notarealhash08", "enable-secret"),)),
    (
        "username admin privilege 15 secret 9 $9$FAKE$notrealscrypt",  # SYNTHETIC
        (("$9$FAKE$notrealscrypt", "user-password"),),
    ),
    ("username audit password 0 FAKEuserpw09", (("FAKEuserpw09", "user-password"),)),
    ("username ops password 7 01FAKE04050A", (("01FAKE04050A", "user-password"),)),  # SYNTHETIC
    ("username bob password FAKEplain10 privilege 15", (("FAKEplain10", "user-password"),)),
    (
        "username x privilege 15 view root secret 5 $1$FAKE$hash11",  # SYNTHETIC
        (("$1$FAKE$hash11", "user-password"),),
    ),
    ("username x common-criteria-policy cc password FAKEcc12", (("FAKEcc12", "user-password"),)),
    ("username a password 0 FAKE spaced 13", (("FAKE spaced 13", "user-password"),)),
    (
        "username a password FAKEx14 unknown-option 3",
        (("FAKEx14 unknown-option 3", "user-password"),),
    ),
    ("username a password FAKE15 autocommand show clock", (("FAKE15", "user-password"),)),
    (
        "username a secret 5 $1$FAKE$notarealhash16 role network-admin",  # SYNTHETIC
        (("$1$FAKE$notarealhash16", "user-password"),),
    ),
    (
        "no username a secret 5 $1$FAKE$notarealhash17",  # SYNTHETIC
        (("$1$FAKE$notarealhash17", "user-password"),),
    ),
    ("passwd FAKEpasswd18 encrypted", (("FAKEpasswd18", "user-password"),)),
    ("passwd FAKEpasswd19", (("FAKEpasswd19", "user-password"),)),
    (" password 7 FAKEline20", (("FAKEline20", "user-password"),)),  # SYNTHETIC
    (" password FAKE line 21", (("FAKE line 21", "user-password"),)),
    ("  password 0 FAKEline22", (("FAKEline22", "user-password"),)),
    (
        " secret 5 $1$FAKE$notarealhash23",  # SYNTHETIC
        (("$1$FAKE$notarealhash23", "user-password"),),
    ),  # SYNTHETIC
    ("vtp password FAKEvtp24 hidden", (("FAKEvtp24", "user-password"),)),
    ("ip ftp password 7 FAKEftp25", (("FAKEftp25", "user-password"),)),  # SYNTHETIC
    ("ppp chap password 7 FAKEchap26", (("FAKEchap26", "user-password"),)),  # SYNTHETIC
    ("ppp pap sent-username u1 password 0 FAKEpap27", (("FAKEpap27", "user-password"),)),
    ("ip wccp web-cache password 7 FAKEwccp28", (("FAKEwccp28", "user-password"),)),  # SYNTHETIC
    ("mpls ldp neighbor 192.0.2.5 password FAKEldp29", (("FAKEldp29", "user-password"),)),
    (
        "foo secret 5 $1$FAKE$notarealhash32",  # SYNTHETIC
        (("$1$FAKE$notarealhash32", "user-password"),),
    ),  # SYNTHETIC
    ("ldap-login-password FAKEldap30", (("FAKEldap30", "user-password"),)),
    (" ldap-login-password FAKEldap31", (("FAKEldap31", "user-password"),)),
]


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize(("line", "secrets"), ENABLE_AND_USERS)
def test_credentials_are_replaced_and_the_rest_of_the_line_kept(
    vendor: Vendor, line: str, secrets: tuple[tuple[str, str], ...]
) -> None:
    result = redact(vendor, line + "\n")
    assert result.report.dropped_lines == ()
    out = result.text
    for secret, _ in secrets:
        assert secret not in out
    assert KIND.findall(out) == [kind for _, kind in secrets]
    assert skeleton(out.rstrip("\n")) == skeleton(line, tuple(s for s, _ in secrets))
    assert out.endswith("\n")


SNMP: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    ("snmp-server community FAKEcomm01 RO", (("FAKEcomm01", "snmp-community"),)),  # SYNTHETIC
    ("snmp-server community FAKEcomm02 RW 10", (("FAKEcomm02", "snmp-community"),)),  # SYNTHETIC
    (
        "snmp-server community FAKEcomm03 view v1 RO ipv6 acl6",  # SYNTHETIC
        (("FAKEcomm03", "snmp-community"),),
    ),  # SYNTHETIC
    ("snmp-server community 7 FAKEcomm04 RO", (("FAKEcomm04", "snmp-community"),)),  # SYNTHETIC
    ("snmp-server community FAKEcomm05", (("FAKEcomm05", "snmp-community"),)),  # SYNTHETIC
    (
        "snmp-server community FAKEcomm06 group network-operator",  # SYNTHETIC
        (("FAKEcomm06", "snmp-community"),),
    ),
    (
        "snmp-server community FAKEcomm07 use-acl NMS",  # SYNTHETIC
        (("FAKEcomm07", "snmp-community"),),
    ),  # SYNTHETIC
    ("no snmp-server community FAKEcomm08 RO", (("FAKEcomm08", "snmp-community"),)),  # SYNTHETIC
    ("snmp-server community ***** ", (("*****", "snmp-community"),)),  # SYNTHETIC
    ("snmp-server mib community-map FAKEcomm09 context ctx1", (("FAKEcomm09", "snmp-community"),)),
]
SNMP_USERS: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    (
        "snmp-server user svc grp v3 auth sha FAKEauth01 priv aes 128 FAKEpriv02",
        (("FAKEauth01", "snmp-v3-key"), ("FAKEpriv02", "snmp-v3-key")),
    ),
    (
        "snmp-server user svc grp v3 encrypted auth md5 FAKEauth03 priv des FAKEpriv04 access 10",
        (("FAKEauth03", "snmp-v3-key"), ("FAKEpriv04", "snmp-v3-key")),
    ),
    ("snmp-server user svc grp v3 auth sha FAKEauth05", (("FAKEauth05", "snmp-v3-key"),)),
    (
        "snmp-server user admin network-admin auth md5 0xFAKEa06 priv 0xFAKEp07 localizedkey",
        (("0xFAKEa06", "snmp-v3-key"), ("0xFAKEp07", "snmp-v3-key")),
    ),
    (
        "snmp-server user admin auth sha FAKEauth08 priv aes-128 FAKEpriv09 localizedV2key",
        (("FAKEauth08", "snmp-v3-key"), ("FAKEpriv09", "snmp-v3-key")),
    ),
    (
        "snmp-server user svc grp 3 encrypted auth sha256 FAKEauth10 priv aes 256 F11",
        (("FAKEauth10", "snmp-v3-key"), ("F11", "snmp-v3-key")),
    ),
]
SNMP_HOSTS_IOS_NXOS: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    ("snmp-server host 192.0.2.50 FAKEtrap01", (("FAKEtrap01", "snmp-community"),)),
    ("snmp-server host 192.0.2.50 version 2c FAKEtrap02", (("FAKEtrap02", "snmp-community"),)),
    (
        "snmp-server host 192.0.2.50 traps version 2c FAKEtrap03",
        (("FAKEtrap03", "snmp-community"),),
    ),
    (
        "snmp-server host 192.0.2.50 informs version 3 priv FAKEuser04",
        (("FAKEuser04", "snmp-community"),),
    ),
    (
        "snmp-server host 192.0.2.50 vrf mgmt version 2c FAKEtrap05 udp-port 162",
        (("FAKEtrap05", "snmp-community"),),
    ),
    (
        "snmp-server host 192.0.2.50 use-vrf management FAKEtrap06",
        (("FAKEtrap06", "snmp-community"),),
    ),
    (
        "snmp-server host 192.0.2.50 traps version 2c FAKEtrap07 config",
        (("FAKEtrap07", "snmp-community"),),
    ),
]
SNMP_HOSTS_ASA: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    (
        "snmp-server host inside 10.1.0.50 community FAKEasa01 poll",
        (("FAKEasa01", "snmp-community"),),
    ),
    (
        "snmp-server host inside 10.1.0.50 trap community FAKEasa02 version 2c",
        (("FAKEasa02", "snmp-community"),),
    ),
    ("snmp-server host inside 10.1.0.50 community FAKEasa03", (("FAKEasa03", "snmp-community"),)),
]


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize(("line", "secrets"), SNMP + SNMP_USERS)
def test_snmp_secrets(vendor: Vendor, line: str, secrets: tuple[tuple[str, str], ...]) -> None:
    check_line(vendor, line, secrets)


@pytest.mark.parametrize("vendor", [IOS, NXOS])
@pytest.mark.parametrize(("line", "secrets"), SNMP_HOSTS_IOS_NXOS)
def test_snmp_host_secrets_ios_and_nxos(
    vendor: Vendor, line: str, secrets: tuple[tuple[str, str], ...]
) -> None:
    check_line(vendor, line, secrets)


@pytest.mark.parametrize(("line", "secrets"), SNMP_HOSTS_ASA)
def test_snmp_host_secrets_asa(line: str, secrets: tuple[tuple[str, str], ...]) -> None:
    check_line(ASA, line, secrets)


def check_line(vendor: Vendor, line: str, secrets: tuple[tuple[str, str], ...]) -> None:
    result = redact(vendor, line + "\n")
    assert result.report.dropped_lines == ()
    for secret, _ in secrets:
        assert secret not in result.text
    assert KIND.findall(result.text) == [kind for _, kind in secrets]
    assert skeleton(result.text.rstrip("\n")) == skeleton(line, tuple(s for s, _ in secrets))


AAA_AND_KEYS: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    ("radius-server key 7 FAKErad01", (("FAKErad01", "radius-key"),)),
    ("radius-server key FAKE rad 02", (("FAKE rad 02", "radius-key"),)),
    ('radius-server key 7 "FAKErad03"', (('"FAKErad03"', "radius-key"),)),
    ("tacacs-server key 7 FAKEtac04", (("FAKEtac04", "tacacs-key"),)),
    ('tacacs-server key 7 "FAKE tac 05"', (('"FAKE tac 05"', "tacacs-key"),)),
    ("radius-server host 192.0.2.62 key 7 FAKErad06", (("FAKErad06", "radius-key"),)),
    (
        "radius-server host 192.0.2.62 auth-port 1812 acct-port 1813 key FAKErad07",
        (("FAKErad07", "radius-key"),),
    ),
    (
        'radius-server host 192.0.2.62 key 7 "FAKErad08" authentication accounting',
        (('"FAKErad08"', "radius-key"),),
    ),
    ("tacacs-server host 192.0.2.63 key 7 FAKEtac09", (("FAKEtac09", "tacacs-key"),)),
    ('tacacs-server host 192.0.2.63 key 7 "FAKEtac10" timeout 5', (('"FAKEtac10"', "tacacs-key"),)),
    (
        "radius-server host 192.0.2.62 test username u1 password FAKEtest11",
        (("FAKEtest11", "user-password"),),
    ),
    (" server-private 192.0.2.64 key 7 FAKEpriv12", (("FAKEpriv12", "pre-shared-key"),)),
    (
        " server-private 192.0.2.64 auth-port 1812 key FAKEpriv13",
        (("FAKEpriv13", "pre-shared-key"),),
    ),
    (" client 192.0.2.65 server-key 7 FAKEdyn14", (("FAKEdyn14", "radius-key"),)),
    (" radius-common-pw FAKEcommon15", (("FAKEcommon15", "radius-key"),)),
    ("ntp authentication-key 1 md5 FAKEntp16", (("FAKEntp16", "pre-shared-key"),)),
    ("ntp authentication-key 2 md5 FAKEntp17 7", (("FAKEntp17", "pre-shared-key"),)),
    ("crypto isakmp key FAKEpsk18 address 198.51.100.7", (("FAKEpsk18", "pre-shared-key"),)),
    (
        "crypto isakmp key 6 FAKEpsk19 address 198.51.100.7 255.255.255.255",
        (("FAKEpsk19", "pre-shared-key"),),
    ),
    ("crypto isakmp key FAKEpsk20 hostname peer.example.com", (("FAKEpsk20", "pre-shared-key"),)),
    (
        "crypto isakmp key FAKEpsk21 address 198.51.100.7 no-xauth",
        (("FAKEpsk21", "pre-shared-key"),),
    ),
    (
        " pre-shared-key address 198.51.100.8 key FAKEpsk22",
        (("FAKEpsk22", "pre-shared-key"),),
    ),  # SYNTHETIC
    (
        " pre-shared-key address 198.51.100.8 255.255.255.0 key 6 FAKEpsk23",
        (("FAKEpsk23", "pre-shared-key"),),
    ),  # SYNTHETIC
    ("  pre-shared-key local FAKEpsk24", (("FAKEpsk24", "pre-shared-key"),)),  # SYNTHETIC
    ("  pre-shared-key remote 0 FAKEpsk25", (("FAKEpsk25", "pre-shared-key"),)),  # SYNTHETIC
    (" pre-shared-key FAKEpsk26", (("FAKEpsk26", "pre-shared-key"),)),  # SYNTHETIC
    (" ikev1 pre-shared-key FAKEpsk27", (("FAKEpsk27", "pre-shared-key"),)),  # SYNTHETIC
    (
        " ikev2 remote-authentication pre-shared-key FAKEpsk28",  # SYNTHETIC
        (("FAKEpsk28", "pre-shared-key"),),
    ),  # SYNTHETIC
    (
        " ikev2 local-authentication pre-shared-key 8 FAKEpsk29",
        (("FAKEpsk29", "pre-shared-key"),),
    ),  # SYNTHETIC
    (" authentication local pre-share key FAKEpsk30", (("FAKEpsk30", "pre-shared-key"),)),
    (" authentication remote pre-share key 0 FAKEpsk31", (("FAKEpsk31", "pre-shared-key"),)),
    (" key 7 FAKEblock32", (("FAKEblock32", "pre-shared-key"),)),
    (" key FAKEblock33", (("FAKEblock33", "pre-shared-key"),)),
    (' key 7 "FAKEblock34"', (('"FAKEblock34"', "pre-shared-key"),)),
    (" pac key 7 FAKEpac35", (("FAKEpac35", "pre-shared-key"),)),
    (" nhrp authentication FAKEnhrp36", (("FAKEnhrp36", "pre-shared-key"),)),
    ("ip nhrp authentication FAKEnhrp37", (("FAKEnhrp37", "pre-shared-key"),)),
    (" wpa-psk ascii 0 FAKEwpa38", (("FAKEwpa38", "pre-shared-key"),)),
    (" wpa-psk hex FAKEwpa39", (("FAKEwpa39", "pre-shared-key"),)),
]


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize(("line", "secrets"), AAA_AND_KEYS)
def test_service_and_peer_keys(
    vendor: Vendor, line: str, secrets: tuple[tuple[str, str], ...]
) -> None:
    check_line(vendor, line, secrets)


ROUTING: list[tuple[str, tuple[tuple[str, str], ...]]] = [
    ("neighbor 192.0.2.70 password 7 FAKEbgp01", (("FAKEbgp01", "routing-auth-key"),)),  # SYNTHETIC
    (" neighbor 192.0.2.70 password FAKEbgp02", (("FAKEbgp02", "routing-auth-key"),)),
    ("  neighbor 192.0.2.70 password 0 FAKEbgp03", (("FAKEbgp03", "routing-auth-key"),)),
    (" ip ospf authentication-key FAKEospf04", (("FAKEospf04", "routing-auth-key"),)),
    (" ip ospf authentication-key 7 FAKEospf05", (("FAKEospf05", "routing-auth-key"),)),
    (" ospf authentication-key FAKEospf06", (("FAKEospf06", "routing-auth-key"),)),
    (" ip ospf message-digest-key 1 md5 7 FAKEospf07", (("FAKEospf07", "routing-auth-key"),)),
    (" ip ospf message-digest-key 10 md5 FAKEospf08", (("FAKEospf08", "routing-auth-key"),)),
    (" ospf message-digest-key 1 md5 FAKEospf09", (("FAKEospf09", "routing-auth-key"),)),
    (
        " area 0 virtual-link 192.0.2.9 message-digest-key 1 md5 FAKEospf10",
        (("FAKEospf10", "routing-auth-key"),),
    ),
    (" ip ospf message-digest-key 1 md5 3 FAKEospf11", (("FAKEospf11", "routing-auth-key"),)),
    (
        " ipv6 ospf authentication ipsec spi 500 md5 0 FAKEospf12",
        (("FAKEospf12", "routing-auth-key"),),
    ),
    (" isis password FAKEisis13 level-1", (("FAKEisis13", "routing-auth-key"),)),
    (" isis authentication-key FAKEisis14", (("FAKEisis14", "routing-auth-key"),)),
    (
        " domain-password FAKEisis15 authenticate snp validate",
        (("FAKEisis15", "routing-auth-key"),),
    ),
    (" area-password FAKEisis16", (("FAKEisis16", "routing-auth-key"),)),
    (" ip rsvp authentication key FAKErsvp19", (("FAKErsvp19", "routing-auth-key"),)),
    ("  key-string 7 FAKEkc20", (("FAKEkc20", "routing-auth-key"),)),
    ("  key-string FAKEkc21", (("FAKEkc21", "routing-auth-key"),)),
    (" standby 1 authentication md5 key-string FAKEhsrp22", (("FAKEhsrp22", "routing-auth-key"),)),
    (
        " standby 1 authentication md5 key-string 7 FAKEhsrp23 timeout 30",
        (("FAKEhsrp23", "routing-auth-key"),),
    ),
    (" standby 1 authentication text FAKEhsrp24", (("FAKEhsrp24", "routing-auth-key"),)),
    (" standby 2 authentication FAKEhsrp25", (("FAKEhsrp25", "routing-auth-key"),)),
    (" vrrp 1 authentication text FAKEvrrp26", (("FAKEvrrp26", "routing-auth-key"),)),
    (" glbp 1 authentication md5 key-string FAKEglbp27", (("FAKEglbp27", "routing-auth-key"),)),
    ("    authentication text FAKEnxhsrp28", (("FAKEnxhsrp28", "routing-auth-key"),)),
    ("    authentication md5 key-string 7 FAKEnxhsrp29", (("FAKEnxhsrp29", "routing-auth-key"),)),
]


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize(("line", "secrets"), ROUTING)
def test_routing_and_first_hop_keys(
    vendor: Vendor, line: str, secrets: tuple[tuple[str, str], ...]
) -> None:
    check_line(vendor, line, secrets)


@pytest.mark.parametrize(
    ("line", "secrets"),
    [
        ("failover key FAKEfo01", (("FAKEfo01", "pre-shared-key"),)),
        ("failover key 8 FAKEfo02", (("FAKEfo02", "pre-shared-key"),)),
        ("failover key hex 0123FAKE", (("0123FAKE", "pre-shared-key"),)),
        ("failover ipsec pre-shared-key FAKEfo03", (("FAKEfo03", "pre-shared-key"),)),  # SYNTHETIC
        (
            " authentication key eigrp 100 FAKEeigrp04 key-id 1",
            (("FAKEeigrp04", "routing-auth-key"),),
        ),
        (" rip authentication key FAKErip05 key_id 1", (("FAKErip05", "routing-auth-key"),)),
    ],
)
def test_asa_only_rules(line: str, secrets: tuple[tuple[str, str], ...]) -> None:
    check_line(ASA, line, secrets)


# --- the kind depends on the block for a few lines ----------------------------------------------


@pytest.mark.parametrize(
    ("block", "kind"),
    [
        ("radius server RAD1", "radius-key"),
        ("aaa-server RADGRP (inside) host 10.1.0.60", "radius-key"),
        ("tacacs server TAC1", "tacacs-key"),
        ("aaa group server tacacs+ TACGRP", "tacacs-key"),
        ("crypto isakmp client configuration group VPN", "pre-shared-key"),
        ("cluster group CL1", "pre-shared-key"),
    ],
)
def test_a_key_line_takes_its_kind_from_the_block(block: str, kind: str) -> None:
    out = redact(IOS, f"{block}\n key FAKEblock\n").text
    assert out == f"{block}\n key <redacted:{kind}:1>\n"


@pytest.mark.parametrize(
    ("block", "kind"),
    [
        ("router bgp 65001", "routing-auth-key"),
        ("router bgp 65001\n neighbor 192.0.2.1", "routing-auth-key"),
        ("line vty 0 4", "user-password"),
        ("crypto pki trustpoint TP", "user-password"),
    ],
)
def test_a_password_line_takes_its_kind_from_the_block(block: str, kind: str) -> None:
    lines = block.split("\n")
    out = redact(IOS, "\n".join([*lines[:1], " password 7 FAKEpw"]) + "\n").text  # SYNTHETIC
    assert out.splitlines()[-1] == f" password 7 <redacted:{kind}:1>"  # SYNTHETIC


# --- lines that carry the secret words but no secret ---------------------------------

NOT_SECRET = [
    "hostname edge1.example.com",
    "service password-encryption",
    "no service password-recovery",
    "password strength-check",
    "no password strength-check",
    "password encryption aes",
    "username guest nopassword",
    "username admin privilege 15",
    "no enable password",
    "enable secret",
    "DESCRIPTION password FAKEfree text",
    "Key Chain KC",
    "TUNNEL KEY 100",
    "Access-List secret extended permit ip any any",
    "mpls ldp password required",
    "cts sxp connection peer 192.0.2.9 password default",
    "cts sxp connection peer 192.0.2.9 password none",
    "snmp-server community",
    "ip ospf authentication-key",
    "foo server-key",
    "enable password",
    " password",
    " login",
    "key chain KC",
    "tunnel key 100",
    " tunnel key 100",
    "ssh key rsa 2048",
    "ssh key rsa 2048 force",
    "ssh key-exchange group dh-group14-sha1",
    "ip ssh version 2",
    "ip ssh pubkey-chain",
    "crypto key pubkey-chain rsa",
    " key-hash ssh-rsa 0123456789ABCDEF user1",
    " key-string",
    "ntp server 192.0.2.1 key 1",
    "ntp server 192.0.2.1 key 1 prefer",
    "ntp server 192.0.2.1 key 1 source inside",
    "ntp peer 192.0.2.2 version 4 key 7",
    "ntp trusted-key 1",
    "ntp authenticate",
    "snmp-server contact noc@example.com secret desk",
    "snmp-server location Rack 4 password closet",
    "snmp-server enable traps snmp authentication linkdown",
    "snmp-server host 192.0.2.91 use-vrf management",
    "snmp-server user svc grp v3",
    "interface Gi0/1",
    " description link to password vault",
    " description key server",
    "description secret community key password",
    "access-list OUT remark password reset portal",
    "access-list OUT extended permit tcp any host 192.0.2.10 eq 443",
    "access-list secret extended permit ip any any",
    "ip access-list extended secret",
    "ip access-list extended key",
    " permit tcp 10.0.0.0 0.0.0.255 host 192.0.2.100 eq 443",
    "object-group network key",
    "route-map RM permit 10",
    " set community 65001:100 additive",
    " match community CL1",
    "ip community-list standard CL1 permit 65001:100",
    "ip community-list expanded CL2 permit 65001:.*",
    " neighbor 192.0.2.1 send-community both",
    " neighbor 192.0.2.1 remote-as 65002",
    "aaa authentication login default group tacacs+ local",
    "aaa authentication password-prompt Password:",
    "radius-server host 192.0.2.62",
    "radius-server timeout 5",
    "tacacs-server directed-request",
    "radius server RAD1",
    " address ipv4 192.0.2.61 auth-port 1812 acct-port 1813",
    "crypto isakmp policy 10",
    " authentication pre-share",
    " authentication local pre-share",
    " authentication remote pre-share",
    " authentication local rsa-sig",
    "crypto keyring KR1",
    " ip ospf authentication message-digest",
    " ip authentication key-chain eigrp 1 KC",
    " ip rip authentication key-chain KC",
    " standby 1 authentication md5 key-chain KC",
    " vrrp 1 authentication md5 key-chain KC",
    "  accept-lifetime 00:00:00 Jan 1 2030 infinite",
    "  cryptographic-algorithm hmac-sha-256",
    "line vty 0 4",
    " transport input ssh",
    "banner motd ^C Authorised use only; do not share your password ^C",
    "!",
    "! ordinary comment",
    "",
    "   ",
    "end",
]


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize("line", NOT_SECRET)
def test_lines_without_a_secret_are_kept_exactly(vendor: Vendor, line: str) -> None:
    result = redact(vendor, line + "\n")
    assert result.text == line + "\n"
    assert result.report.total_replacements == 0
    assert result.report.dropped_lines == ()


# --- key chains need context --------------------------------------------------------------------


def test_key_identifiers_in_a_key_chain_are_kept_and_key_strings_replaced() -> None:
    text = (
        "key chain KC\n"
        " key 1\n"
        "  key-string 7 FAKEkc01\n"
        " key 2\n"
        "  key-string FAKEkc02\n"
        "!\n"
        "key chain KC2\n"
        "  key 10\n"
        "    key-string 7 FAKEkc03\n"
    )
    out = redact(IOS, text).text
    assert out == (
        "key chain KC\n"
        " key 1\n"
        "  key-string 7 <redacted:routing-auth-key:1>\n"
        " key 2\n"
        "  key-string <redacted:routing-auth-key:2>\n"
        "!\n"
        "key chain KC2\n"
        "  key 10\n"
        "    key-string 7 <redacted:routing-auth-key:3>\n"
    )


def test_key_n_outside_a_key_chain_is_a_secret() -> None:
    out = redact(IOS, "radius server R1\n key 1234\n").text
    assert out == "radius server R1\n key <redacted:radius-key:1>\n"


def test_a_key_chain_ends_at_the_next_top_level_line() -> None:
    out = redact(IOS, "key chain KC\n key 1\n!\nradius server R1\n key 77\n").text
    assert out == "key chain KC\n key 1\n!\nradius server R1\n key <redacted:radius-key:1>\n"


def test_key_chain_context_is_forgotten_when_its_opening_line_is_not_parsed() -> None:
    # The opening line is too long to parse. The next lines are then treated as keys.
    long_name = "K" * 60
    text = f"key chain {long_name}\n key 4321\n"
    result = redact(IOS, text, max_line_length=40)
    assert result.report.dropped_lines == (1,)
    assert result.text == " key <redacted:pre-shared-key:1>\n"


def test_key_chain_context_is_forgotten_when_a_later_top_level_line_is_not_parsed() -> None:
    # The chain was open. The next top-level line cannot be parsed, so what follows it may
    # belong to any block: its key is a secret, not a key identifier.
    text = f"key chain KC\n key 1\nradius server {'R' * 60}\n key 4321\n"
    result = redact(IOS, text, max_line_length=40)
    assert result.report.dropped_lines == (3,)
    assert result.text == "key chain KC\n key 1\n key <redacted:pre-shared-key:1>\n"


def test_a_comment_line_ends_the_block() -> None:
    out = redact(IOS, "key chain KC\n key 1\n!\n key 9999\n").text
    assert out == "key chain KC\n key 1\n!\n key <redacted:pre-shared-key:1>\n"


def test_an_indented_skipped_line_keeps_the_context() -> None:
    text = "key chain KC\n key 1\n  \x0bkey-string 7 FAKEx\n key 2\n"
    result = redact(IOS, text)
    assert result.report.dropped_lines == (3,)
    assert result.text == "key chain KC\n key 1\n key 2\n"


# --- fail closed: shapes the rules do not know -------------------------------------------------

DROPPED = [
    "mystery key stuff",
    "access-list-ish key FAKEstuff",
    "radius-server host 192.0.2.1 key 7 FAKEk1 test username u password FAKEp1 idle-time 5",
    "pre-shared-key hostname peer.example.com",  # SYNTHETIC
    "crypto ikev2 profile P key FAKEx",
    " ipv6 ospf encryption ipsec spi 500 esp aes-cbc 128 0 FAKEenc sha1 0 FAKEauth",
    ' key 7 "FAKE open quote',
    'radius-server host 192.0.2.1 key 7 "FAKE open quote',
    'radius-server host 192.0.2.1 key 7 "FAKE" extra "quote',
    "snmp-server host 192.0.2.5 community FAKEx community FAKEy",
    "ip ssh key FAKEx",
    "foo psk FAKEcanary",  # SYNTHETIC
    "foo preshared-key FAKEcanary",
    "foo shared-secret FAKEcanary",
    "foo key none",
    "foo key default",
    "radius-server host 192.0.2.1 key 7 FAKEk1 test username u password none FAKEcanary",
    "radius-server host 192.0.2.1 key 7 FAKEk1 secret FAKEcanary",
    "domain-password FAKEcanary unknown-option",
    "area-password FAKEcanary unknown-option",
    "foo server-key x y",
]


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize("line", DROPPED)
def test_secret_bearing_lines_that_no_rule_can_isolate_are_dropped(
    vendor: Vendor, line: str
) -> None:
    result = redact(vendor, f"hostname a\n{line}\nhostname b\n")
    assert result.report.dropped_lines == (2,)
    assert result.text == "hostname a\nhostname b\n"


def test_the_same_lines_refuse_the_configuration_when_configured_to() -> None:
    with pytest.raises(RedactionRefused) as caught:
        redact(IOS, "hostname a\nmystery key stuff\n", on_unparsable="refuse")
    assert caught.value.reason is RefusalReason.UNPARSABLE_LINE
    assert caught.value.detail == "line 2"


def test_a_second_secret_word_on_a_replaced_line_is_not_overlooked() -> None:
    line = "radius-server host 192.0.2.1 key 7 FAKEk1 test username u password FAKEp1"
    result = redact(IOS, line + "\n")
    assert "FAKEk1" not in result.text
    assert "FAKEp1" not in result.text
    assert result.report.dropped_lines == (1,)


def test_unterminated_quote_never_leaks_the_tail() -> None:
    result = redact(NXOS, 'radius-server host 192.0.2.1 key 7 "FAKE one two\n')
    assert "FAKE" not in result.text
    assert "two" not in result.text


def test_quoted_value_with_spaces_is_replaced_whole() -> None:
    result = redact(NXOS, 'radius-server host 192.0.2.1 key 7 "FAKE one two" authentication\n')
    assert result.text == (
        "radius-server host 192.0.2.1 key 7 <redacted:radius-key:1> authentication\n"
    )


def test_a_password_with_spaces_is_taken_to_the_end_of_the_line() -> None:
    result = redact(IOS, "enable password FAKE one two three\n")
    assert result.text == "enable password <redacted:enable-secret:1>\n"


# --- stability ---------------------------------------------------------------------


def test_same_secret_same_placeholder_across_kinds_of_line() -> None:
    text = (
        "snmp-server community FAKEsame RO\n"  # SYNTHETIC
        "snmp-server host 192.0.2.1 version 2c FAKEsame\n"
        "snmp-server community FAKEother RW\n"  # SYNTHETIC
    )
    out = redact(IOS, text).text.splitlines()
    assert out[0] == "snmp-server community <redacted:snmp-community:1> RO"
    assert out[1] == "snmp-server host 192.0.2.1 version 2c <redacted:snmp-community:1>"
    assert out[2] == "snmp-server community <redacted:snmp-community:2> RW"


def test_line_endings_are_kept() -> None:
    out = redact(IOS, "enable secret FAKEa\r\nusername a password FAKEb\rhostname x\n").text
    assert out == (
        "enable secret <redacted:enable-secret:1>\r\n"
        "username a password <redacted:user-password:1>\r"
        "hostname x\n"
    )


def test_spacing_and_tabs_do_not_hide_a_secret() -> None:
    out = redact(IOS, "snmp-server   community\tFAKEcomm \t RO\n").text
    assert "FAKEcomm" not in out
    assert out == "snmp-server   community\t<redacted:snmp-community:1> \t RO\n"


# --- complete synthetic configurations -----------------------------------------------------------

IOS_CONFIG = [
    "version 15.2",
    "service password-encryption",
    "no service password-recovery",
    "hostname edge-ios.example.com",
    "enable secret 5 $1$FAKE$notarealhash0001",  # SYNTHETIC
    "enable password 7 00FAKE0A1B2C",  # SYNTHETIC
    "username admin privilege 15 secret 9 $9$FAKE$notrealscrypt02",  # SYNTHETIC
    "username audit password 0 FAKEuserpw03",
    "username ops password 7 01FAKE04050A",  # SYNTHETIC
    "username guest nopassword",
    "aaa new-model",
    "aaa authentication login default group tacacs+ local",
    "ip domain-name example.com",
    "snmp-server community FAKEro04 RO 10",  # SYNTHETIC
    "snmp-server community FAKErw05 RW",  # SYNTHETIC
    "snmp-server host 192.0.2.50 version 2c FAKEtrap06",
    "snmp-server host 192.0.2.51 informs version 3 priv FAKEv3user07",
    "snmp-server user svc grp v3 auth sha FAKEauth08 priv aes 128 FAKEpriv09",
    "snmp-server contact noc@example.com",
    "snmp-server location Rack 4",
    "tacacs server TAC1",
    " address ipv4 192.0.2.60",
    " key 7 FAKEtac10",
    "radius server RAD1",
    " address ipv4 192.0.2.61 auth-port 1812 acct-port 1813",
    " key FAKErad11",
    "radius-server host 192.0.2.62 key 7 FAKErad12",
    "tacacs-server key 7 FAKEtac13",
    "crypto isakmp policy 10",
    " authentication pre-share",
    "crypto isakmp key FAKEpsk14 address 198.51.100.7",
    "crypto keyring KR1",
    " pre-shared-key address 198.51.100.8 key FAKEpsk15",  # SYNTHETIC
    "crypto ikev2 keyring KR2",
    " peer P1",
    "  address 198.51.100.9",
    "  pre-shared-key local FAKEpsk16",  # SYNTHETIC
    "  pre-shared-key remote FAKEpsk17",  # SYNTHETIC
    "crypto ikev2 profile PROF",
    " authentication local pre-share key FAKEpsk18",
    "key chain KC",
    " key 1",
    "  key-string 7 FAKEkc19",
    "router bgp 65001",
    " neighbor 192.0.2.70 remote-as 65002",
    " neighbor 192.0.2.70 password 7 FAKEbgp20",  # SYNTHETIC
    " neighbor 192.0.2.70 send-community",
    "router ospf 1",
    " area 0 authentication message-digest",
    "interface GigabitEthernet0/1",
    " description uplink password rotation",
    " ip address 10.0.0.1 255.255.255.0",
    " ip ospf message-digest-key 1 md5 7 FAKEospf21",
    " standby 1 authentication md5 key-string FAKEhsrp22",
    " standby 2 authentication FAKEhsrp23",
    "interface Tunnel0",
    " tunnel key 100",
    " ip nhrp authentication FAKEnhrp24",
    "ntp authentication-key 1 md5 FAKEntp25 7",
    "ntp server 192.0.2.80 key 1",
    "ip access-list extended OUT",
    " permit tcp 10.0.0.0 0.0.0.255 host 192.0.2.100 eq 443",
    " deny ip any any log",
    "route-map RM permit 10",
    " set community 65001:100 additive",
    "banner motd ^C Authorised use only ^C",
    "line con 0",
    " password 7 FAKEline26",  # SYNTHETIC
    " login",
    "line vty 0 4",
    " password FAKEline27",
    " login",
    " transport input ssh",
    "end",
]
IOS_SECRETS = (
    "$1$FAKE$notarealhash0001",
    "00FAKE0A1B2C",
    "$9$FAKE$notrealscrypt02",
    "FAKEuserpw03",
    "01FAKE04050A",
    "FAKEro04",
    "FAKErw05",
    "FAKEtrap06",
    "FAKEv3user07",
    "FAKEauth08",
    "FAKEpriv09",
    "FAKEtac10",
    "FAKErad11",
    "FAKErad12",
    "FAKEtac13",
    "FAKEpsk14",
    "FAKEpsk15",
    "FAKEpsk16",
    "FAKEpsk17",
    "FAKEpsk18",
    "FAKEkc19",
    "FAKEbgp20",
    "FAKEospf21",
    "FAKEhsrp22",
    "FAKEhsrp23",
    "FAKEnhrp24",
    "FAKEntp25",
    "FAKEline26",
    "FAKEline27",
)

ASA_CONFIG = [
    "ASA Version 9.16(4)",
    "hostname fw-asa.example.com",
    "enable password FAKEasa01 encrypted",
    "passwd FAKEasa02 encrypted",
    "username admin password FAKEasa03 pbkdf2 privilege 15",
    "username ops password FAKEasa04 encrypted privilege 5",
    "username guest attributes",
    "interface GigabitEthernet0/0",
    " nameif outside",
    " security-level 0",
    " ip address 203.0.113.2 255.255.255.0",
    "interface GigabitEthernet0/1",
    " nameif inside",
    " security-level 100",
    " ip address 10.1.0.1 255.255.255.0",
    " ospf message-digest-key 1 md5 FAKEasa05",
    "access-list OUTSIDE_IN extended permit tcp any host 10.1.0.10 eq 443",
    "access-list OUTSIDE_IN remark password reset portal",
    "snmp-server host inside 10.1.0.50 community FAKEasa06 poll",
    "snmp-server host inside 10.1.0.51 version 3 svc",
    "snmp-server community FAKEasa07",  # SYNTHETIC
    "snmp-server user svc grp 3 auth sha FAKEasa08 priv aes 128 FAKEasa09",
    "aaa-server RADGRP protocol radius",
    "aaa-server RADGRP (inside) host 10.1.0.60",
    " key FAKEasa10",
    " radius-common-pw FAKEasa11",
    "aaa-server LDAPGRP protocol ldap",
    "aaa-server LDAPGRP (inside) host 10.1.0.61",
    " ldap-login-password FAKEasa12",
    " ldap-login-dn cn=svc,dc=example,dc=com",
    "tunnel-group 198.51.100.20 type ipsec-l2l",
    "tunnel-group 198.51.100.20 ipsec-attributes",
    " ikev1 pre-shared-key FAKEasa13",  # SYNTHETIC
    " ikev2 remote-authentication pre-shared-key FAKEasa14",  # SYNTHETIC
    " ikev2 local-authentication pre-shared-key FAKEasa15",  # SYNTHETIC
    "failover key FAKEasa16",
    "failover ipsec pre-shared-key FAKEasa17",  # SYNTHETIC
    "ntp authentication-key 1 md5 FAKEasa18",
    "ntp server 10.1.0.70 key 1 source inside",
    "router eigrp 100",
    " authentication key eigrp 100 FAKEasa19 key-id 1",
    "router bgp 65001",
    " address-family ipv4 unicast",
    "  neighbor 10.1.0.80 remote-as 65002",
    "  neighbor 10.1.0.80 password FAKEasa20",
    "route-map RM permit 10",
    " set community 65001:100",
    "ssh key-exchange group dh-group14-sha1",
]
ASA_SECRETS = tuple(f"FAKEasa{n:02d}" for n in range(1, 21))

NXOS_CONFIG = [
    "version 9.3(5)",
    "hostname nx.example.com",
    "feature tacacs+",
    "feature bgp",
    "username admin password 5 $5$FAKE$notarealhash01 role network-admin",  # SYNTHETIC
    "username ops password 5 $5$FAKE$notarealhash02 role network-operator",  # SYNTHETIC
    "password strength-check",
    "snmp-server user admin network-admin auth md5 0xFAKEnx03 priv 0xFAKEnx04 localizedkey",
    "snmp-server community FAKEnx05 group network-operator",  # SYNTHETIC
    "snmp-server host 192.0.2.90 traps version 2c FAKEnx06 udp-port 162",
    "snmp-server host 192.0.2.91 use-vrf management",
    'radius-server key 7 "FAKEnx07"',
    'radius-server host 192.0.2.92 key 7 "FAKEnx08" authentication accounting',
    'tacacs-server key 7 "FAKEnx09"',
    'tacacs-server host 192.0.2.93 key 7 "FAKEnx10"',
    "key chain KC1",
    "  key 1",
    "    key-string 7 FAKEnx11",
    "router bgp 65001",
    "  neighbor 192.0.2.94",
    "    remote-as 65002",
    "    password 3 FAKEnx12",
    "interface Ethernet1/1",
    "  ip address 10.2.0.1/24",
    "  ip ospf authentication-key 3 FAKEnx13",
    "  ip ospf message-digest-key 1 md5 3 FAKEnx14",
    "  hsrp 1",
    "    authentication md5 key-string 7 FAKEnx15",
    "    ip 10.2.0.254",
    "ntp authentication-key 1 md5 FAKEnx16 7",
    "ntp server 192.0.2.95 key 1 use-vrf management",
    "ssh key rsa 2048",
    "line vty",
    "  session-limit 5",
]
NXOS_SECRETS = tuple(
    [
        "$5$FAKE$notarealhash01",
        "$5$FAKE$notarealhash02",
        "0xFAKEnx03",
        "0xFAKEnx04",
    ]
    + [f'"FAKEnx{n:02d}"' if 7 <= n <= 10 else f"FAKEnx{n:02d}" for n in range(5, 17)]
)

CONFIGS = [
    (IOS, IOS_CONFIG, IOS_SECRETS),
    (ASA, ASA_CONFIG, ASA_SECRETS),
    (NXOS, NXOS_CONFIG, NXOS_SECRETS),
]


@pytest.mark.parametrize(("vendor", "lines", "secrets"), CONFIGS)
def test_full_configuration_loses_every_secret_and_nothing_else(
    vendor: Vendor, lines: list[str], secrets: tuple[str, ...]
) -> None:
    text = "\n".join(lines) + "\n"
    result = redact(vendor, text)
    assert result.report.dropped_lines == ()
    for secret in secrets:
        assert secret not in result.text
    out_lines = result.text.splitlines()
    assert len(out_lines) == len(lines)
    for original, redacted in zip(lines, out_lines, strict=True):
        assert skeleton(redacted) == skeleton(original, secrets)
        if not any(secret in original for secret in secrets):
            assert redacted == original


@pytest.mark.parametrize(("vendor", "lines", "secrets"), CONFIGS)
def test_every_secret_in_the_configuration_is_counted(
    vendor: Vendor, lines: list[str], secrets: tuple[str, ...]
) -> None:
    result = redact(vendor, "\n".join(lines) + "\n")
    assert sum(result.report.distinct_secrets.values()) == len(secrets)
    assert result.report.total_replacements == len(secrets)


@pytest.mark.parametrize(("vendor", "lines", "secrets"), CONFIGS)
def test_redacting_the_redacted_configuration_changes_nothing(
    vendor: Vendor, lines: list[str], secrets: tuple[str, ...]
) -> None:
    first = redact(vendor, "\n".join(lines) + "\n")
    second = redact(vendor, first.text)
    assert second.text == first.text
    assert second.report.dropped_lines == ()


@pytest.mark.parametrize(("vendor", "lines", "secrets"), CONFIGS)
def test_redaction_is_deterministic_and_survives_crlf(
    vendor: Vendor, lines: list[str], secrets: tuple[str, ...]
) -> None:
    text = "\n".join(lines) + "\n"
    first = redact(vendor, text)
    assert redact(vendor, text) == first
    crlf = redact(vendor, text.replace("\n", "\r\n"))
    assert crlf.text == first.text.replace("\n", "\r\n")


@pytest.mark.parametrize(("vendor", "lines", "secrets"), CONFIGS)
def test_report_names_kinds_and_never_a_value(
    vendor: Vendor, lines: list[str], secrets: tuple[str, ...]
) -> None:
    report = redact(vendor, "\n".join(lines) + "\n").report
    rendered = repr(report.to_dict())
    for secret in secrets:
        assert secret not in rendered
    assert report.vendor is vendor


# --- the rule table itself ---------------------------------------------------------------------


def test_every_rule_has_a_unique_name_and_real_groups() -> None:
    names = [rule.name for rule in _RULES]
    assert len(names) == len(set(names))
    for rule in _RULES:
        assert rule.kinds, rule.name
        for group in rule.kinds:
            assert group in rule.pattern.groupindex, (rule.name, group)


def test_vendor_limited_rules_stay_with_their_vendor() -> None:
    limited = {rule.name: rule.vendors for rule in _RULES if len(rule.vendors) < 3}
    assert limited["snmp-host-asa"] == {ASA}
    assert limited["snmp-host"] == {IOS, NXOS}
    assert limited["failover-key"] == {ASA}


@pytest.mark.parametrize("vendor", [Vendor.PANOS, Vendor.JUNOS])
def test_only_cisco_platforms_get_this_redactor(vendor: Vendor) -> None:
    with pytest.raises(ValueError):
        CiscoRedactor(vendor)


def test_redactor_is_stateless_between_configurations() -> None:
    eng = engine()
    eng.redact(IOS, "key chain KC\n")  # leaves a key chain open at the end of the text
    out = eng.redact(IOS, " key 1234\n").text
    assert out == " key <redacted:pre-shared-key:1>\n"


# --- randomised: whatever surrounds it, a secret after a secret word never survives ---------------

_PREFIXES = [
    "",
    "foo",
    "foo bar",
    "ip",
    "crypto isakmp",
    "something else here",
    "neighbor 192.0.2.1",
]
_WORDS = [
    "password",
    "secret",
    "key",
    "key-string",
    "authentication-key",
    "server-key",
    "pre-shared-key",
    "passwd",
]
_TYPES = ["", "0 ", "5 ", "7 ", "8 ", "9 ", "3 ", "6 "]
_AFTER = ["", " extra", " RO", " key-id 1", " encrypted", " a b c"]


def _random_lines(rng: random.Random, count: int) -> Iterator[tuple[str, str]]:
    for number in range(count):
        canary = f"FAKEcanary{number}x"
        prefix = rng.choice(_PREFIXES)
        word = rng.choice(_WORDS)
        line = f"{prefix} {word} {rng.choice(_TYPES)}{canary}{rng.choice(_AFTER)}".strip()
        yield line, canary


@pytest.mark.parametrize("vendor", CISCO)
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_a_value_after_a_secret_word_is_replaced_or_the_line_dropped(
    vendor: Vendor, seed: int
) -> None:
    rng = random.Random(seed)  # noqa: S311 - test data, not security
    cases = list(_random_lines(rng, 400))
    text = "\n".join(line for line, _ in cases) + "\n"
    for mode in ("drop", "refuse"):
        try:
            result = redact(vendor, text, on_unparsable=mode)
        except RedactionRefused as refusal:
            assert mode == "refuse"
            assert refusal.reason is RefusalReason.UNPARSABLE_LINE
            continue
        assert mode == "drop"
        for _, canary in cases:
            assert canary not in result.text
        assert "FAKEcanary" not in result.text


def test_a_type_digit_is_never_taken_for_the_secret_when_the_tail_does_not_fit() -> None:
    # "0" could be the type or the value. With no address after it the rule must not match
    # at all; it may not settle on the digit as the secret and leave the real value in place.
    result = redact(IOS, "crypto isakmp key 0 FAKEcanary\n")
    assert "FAKEcanary" not in result.text
    assert result.report.dropped_lines == (1,)


def test_a_safe_shape_cannot_be_used_to_smuggle_another_secret_word() -> None:
    for line in (
        "access-list-ish key FAKEcanary",
        "foo password FAKEcanary remark",
        "remarkable key FAKEcanary",
        "key chain KC password FAKEcanary",
        "tunnel key 100 key FAKEcanary",
        "ssh key rsa 2048 password FAKEcanary",
        "ntp server 192.0.2.1 key 1 password FAKEcanary",
        "password strength-check key FAKEcanary",
    ):
        out = redact(IOS, line + "\n").text
        assert "FAKEcanary" not in out, line


def test_community_follows_snmp_lines_only() -> None:
    # The word is also used in BGP policy, where its value is not a secret.
    assert redact(IOS, "set community 65001:100\n").text == "set community 65001:100\n"
    out = redact(IOS, "snmp-server community FAKEcomm RO\n").text  # SYNTHETIC
    assert "FAKEcomm" not in out


# --- hostile lines must not make a rule slow ----------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "username a " + "password 7 " * 700,
        "snmp-server user x " + "auth md5 " * 900,
        "radius-server host 1 " + "key 7 " * 1300,
        "enable password " + "7 " * 3900,
        "enable password x" + " " * 8000 + "y",
        "snmp-server host 1 " + "traps version 2c " * 450,
        "pre-shared-key " + "address 1 key " * 500,
        " " * 8000 + "password x",
        "a " * 4000,
        "enable password x" + " encrypted" * 800,
    ],
)
def test_long_hostile_lines_are_handled_quickly(line: str) -> None:
    started = time.perf_counter()
    with contextlib.suppress(RedactionRefused):
        redact(IOS, line[:8192] + "\n")
    assert time.perf_counter() - started < 2.0


# --- certificates -------------------------------------------------------------------------------

# Hand-written hex, not a certificate.
CERT_IOS = (
    "crypto pki certificate chain TP-SELF\n"
    " certificate self-signed 01\n"
    "  30820122 300D0609 2A864886 F70D0101 01050003 82010F00\n"
    "  DEADBEEF 0102030405\n"
    "  0A0B\n"
    "        quit\n"
    "hostname after.example.com\n"
)
CERT_ASA = (
    "crypto ca certificate chain TP1\n"
    " certificate ca 00ab12cd\n"
    "    3082030A 30820272 A0030201 02020900\n"
    "    FFEE0011\n"
    "  quit\n"
    " certificate 02\n"
    "    CAFEBABE 0000\n"
    "  quit\n"
)


def test_ios_certificate_data_becomes_one_placeholder() -> None:
    result = redact(IOS, CERT_IOS)
    assert result.text == (
        "crypto pki certificate chain TP-SELF\n"
        " certificate self-signed 01\n"
        "  <redacted:certificate:1>\n"
        "        quit\n"
        "hostname after.example.com\n"
    )
    assert result.report.replacements == {"certificate": 1}
    for fragment in ("30820122", "DEADBEEF", "0A0B"):
        assert fragment not in result.text


def test_asa_certificates_each_get_a_placeholder() -> None:
    result = redact(ASA, CERT_ASA)
    assert result.text == (
        "crypto ca certificate chain TP1\n"
        " certificate ca 00ab12cd\n"
        "    <redacted:certificate:1>\n"
        "  quit\n"
        " certificate 02\n"
        "    <redacted:certificate:2>\n"
        "  quit\n"
    )


def test_a_certificate_seen_twice_has_one_placeholder() -> None:
    text = CERT_IOS + CERT_IOS.replace("TP-SELF", "TP-COPY")
    out = redact(IOS, text).text
    assert out.count("<redacted:certificate:1>") == 2
    assert "<redacted:certificate:2>" not in out


@pytest.mark.parametrize("vendor", [ASA, IOS])
@pytest.mark.parametrize("text", [CERT_IOS, CERT_ASA])
def test_redacted_certificates_are_stable(vendor: Vendor, text: str) -> None:
    first = redact(vendor, text)
    assert redact(vendor, first.text).text == first.text


def test_certificate_with_crlf_and_tabs() -> None:
    text = (
        "crypto pki certificate chain TP\r\n certificate 05\r\n\t3082 0102\r\n\t0304\r\n quit\r\n"
    )
    assert redact(IOS, text).text == (
        "crypto pki certificate chain TP\r\n"
        " certificate 05\r\n"
        "\t<redacted:certificate:1>\r\n"
        " quit\r\n"
    )


@pytest.mark.parametrize(
    "text",
    [
        # no quit
        "crypto pki certificate chain TP\n certificate 01\n  3082 0102\nhostname x\n",
        # quit missing at the end of the text
        "crypto pki certificate chain TP\n certificate 01\n  3082 0102\n",
        # no data
        "crypto pki certificate chain TP\n certificate 01\n quit\n",
        # a line that is not hex inside the block
        "crypto pki certificate chain TP\n certificate 01\n  3082 0102\n  not hex here\n quit\n",
        # data that is not indented
        "crypto pki certificate chain TP\n certificate 01\n3082 0102\n quit\n",
        # a header of another shape, then data
        "crypto pki certificate chain TP\n certificate ca 01 extra\n  3082 0102\n quit\n",
        "crypto pki certificate chain TP\n certificate\n  3082 0102\n quit\n",
        "crypto pki certificate chain TP\n certificate ca nothex\n  3082 0102\n quit\n",
        # hex data with no header
        "crypto pki certificate chain TP\n  3082 0102\n quit\n",
        "crypto pki certificate chain TP\n certificate 01\n  3082\n quit\n  4455\n quit\n",
        # something after quit that is not a quit line
        "crypto pki certificate chain TP\n certificate 01\n  3082 0102\n quitter\n",
        "crypto pki certificate chain TP\n certificate 01\n  3082 0102\n quit now\n",
        # a control character inside the block
        "crypto pki certificate chain TP\n certificate 01\n  3082\x0b0102\n quit\n",
    ],
)
def test_a_certificate_block_of_unknown_shape_refuses_the_configuration(text: str) -> None:
    for vendor in (ASA, IOS):
        with pytest.raises(RedactionRefused) as caught:
            redact(vendor, text)
        assert caught.value.reason is RefusalReason.BAD_ARMOUR
        assert "3082" not in str(caught.value)


def test_certificate_lines_outside_a_chain_are_not_touched() -> None:
    text = "crypto pki trustpoint TP\n certificate 01\n 3082\nfoo\n"
    assert redact(IOS, text).text == text


def test_a_chain_ends_at_the_next_top_level_line() -> None:
    text = (
        "crypto pki certificate chain TP\n"
        " certificate 01\n"
        "  3082\n"
        " quit\n"
        "crypto pki trustpoint TP2\n"
        " certificate 02\n"
    )
    assert redact(IOS, text).text == (
        "crypto pki certificate chain TP\n"
        " certificate 01\n"
        "  <redacted:certificate:1>\n"
        " quit\n"
        "crypto pki trustpoint TP2\n"
        " certificate 02\n"
    )


def test_certificates_and_other_secrets_in_one_configuration() -> None:
    text = (
        "enable secret FAKEenable\n" + CERT_IOS + "snmp-server community FAKEcomm RO\n"  # SYNTHETIC
    )  # SYNTHETIC
    result = redact(IOS, text)
    assert result.report.replacements == {
        "enable-secret": 1,
        "certificate": 1,
        "snmp-community": 1,
    }
    assert "FAKE" not in result.text


def test_pem_blocks_in_a_cisco_configuration_are_replaced_too() -> None:
    text = (
        "crypto ca trustpoint TP\n"
        "-----BEGIN CERTIFICATE-----\n"
        "AAAAFAKEAAAA\n"
        "-----END CERTIFICATE-----\n"
        "hostname x\n"
    )
    out = redact(NXOS, text).text
    assert "AAAAFAKE" not in out
    assert "<redacted:certificate:1>" in out


def test_upper_case_headers_and_serials_are_recognised() -> None:
    text = "crypto ca certificate chain TP\n CERTIFICATE CA 00AB12CD\n  3082 0A0B\n QUIT\n"
    assert redact(ASA, text).text == (
        "crypto ca certificate chain TP\n CERTIFICATE CA 00AB12CD\n"
        "  <redacted:certificate:1>\n QUIT\n"
    )


def test_a_chain_name_that_only_starts_like_a_chain_is_not_one() -> None:
    text = "crypto pki certificate chainfoo\n certificate 01\n  3082\n quit\n"
    assert redact(IOS, text).text == text


def test_several_certificates_in_a_chain_with_other_lines_between() -> None:
    text = (
        "crypto pki certificate chain TP\n"
        " certificate ca 01\n"
        "  3082\n"
        " quit\n"
        "!\n"
        " certificate 02\n"
        "  4455\n"
        " quit\n"
    )
    out = redact(IOS, text).text
    assert "3082" not in out
    assert "4455" not in out
    assert out.count("<redacted:certificate:") == 2


# --- the shipped entry point ---------------------------------------------------------------------


@pytest.mark.parametrize("vendor", CISCO)
def test_redact_config_uses_the_cisco_rules_for_all_three_platforms(vendor: Vendor) -> None:
    result = redact_config(vendor, "enable secret FAKEshipped\nhostname a.example.com\n")
    assert result.text == "enable secret <redacted:enable-secret:1>\nhostname a.example.com\n"
    assert result.report.vendor is vendor


@pytest.mark.parametrize("vendor", [Vendor.PANOS, Vendor.JUNOS])
def test_vendors_without_rules_are_still_refused(vendor: Vendor) -> None:
    with pytest.raises(RedactionRefused) as caught:
        redact_config(vendor, "enable secret FAKEshipped\n")
    assert caught.value.reason is RefusalReason.NO_REDACTOR
