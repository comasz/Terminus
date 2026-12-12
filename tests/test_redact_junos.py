"""Tests for the Junos set-format redaction rules.

Every secret below is an obviously fake value (``FAKE...``) written by hand. Lines that the
project secret check would otherwise flag carry the ``SYNTHETIC`` marker.
"""

# ruff: noqa: E501  (configuration lines are data and are not wrapped)

import contextlib
import random
import re
import time

import pytest

from terminus.gateway.policy import Vendor
from terminus.redact import (
    ConfigRedactor,
    RedactedConfig,
    RedactionRefused,
    RefusalReason,
    redact_config,
)
from terminus.redact.junos import JunosRedactor
from terminus.settings import RedactionSettings

PLACEHOLDER = re.compile(r"<redacted:[a-z0-9-]+:[0-9]+>")
KIND = re.compile(r"<redacted:([a-z0-9-]+):[0-9]+>")


def engine(**overrides: object) -> ConfigRedactor:
    settings = RedactionSettings(**overrides)  # type: ignore[arg-type]
    return ConfigRedactor(settings, {Vendor.JUNOS: JunosRedactor()})


def redact(text: str, **overrides: object) -> RedactedConfig:
    return engine(**overrides).redact(Vendor.JUNOS, text)


def skeleton(line: str, secrets: tuple[str, ...] = ()) -> str:
    """The line with every secret and every placeholder replaced by the same marker."""
    for secret in secrets:
        line = line.replace(secret, "§")
    return PLACEHOLDER.sub("§", line)


# --- single lines: (line, ((secret, kind), ...)) ---------------------------------------------

Secrets = tuple[tuple[str, str], ...]
Case = tuple[str, Secrets]

LOGIN: list[Case] = [
    (
        'set system root-authentication encrypted-password "$6$FAKEsalt$notarealhashvalue0001"',  # SYNTHETIC
        (("$6$FAKEsalt$notarealhashvalue0001", "user-password"),),
    ),
    (
        'set system root-authentication ssh-rsa "ssh-rsa AAAAFAKEKEYDATA0002 admin@example.com"',
        (("ssh-rsa AAAAFAKEKEYDATA0002 admin@example.com", "ssh-public-key"),),
    ),
    (
        'set system login user alice authentication encrypted-password "$1$FAKE$notrealhash03"',  # SYNTHETIC
        (("$1$FAKE$notrealhash03", "user-password"),),
    ),
    (
        'set system login user alice authentication plain-text-password-value "FAKEplain04"',
        (("FAKEplain04", "user-password"),),
    ),
    (
        'set system login user bob authentication ssh-ed25519 "ssh-ed25519 AAAAFAKE05 bob"',
        (("ssh-ed25519 AAAAFAKE05 bob", "ssh-public-key"),),
    ),
    (
        'set system login user bob authentication ssh-ecdsa "ecdsa-sha2-nistp256 AAAAFAKE06"',
        (("ecdsa-sha2-nistp256 AAAAFAKE06", "ssh-public-key"),),
    ),
    (
        'set system login user carol authentication encrypted-password "FAKE with space"',
        (("FAKE with space", "user-password"),),
    ),
    (
        r'set system login user dave authentication encrypted-password "FAKE\"quote\\07"',
        ((r"FAKE\"quote\\07", "user-password"),),
    ),
    (
        "set system login user erin authentication encrypted-password FAKEbare08",
        (("FAKEbare08", "user-password"),),
    ),
    (
        "set system login user erin authentication encrypted-password\tFAKEtab09",
        (("FAKEtab09", "user-password"),),
    ),
    (
        'set system services dhcp-local-server group G1 authentication password "FAKEdhcp10"',
        (("FAKEdhcp10", "user-password"),),
    ),
    (
        'set access profile AP1 client C1 firewall-user password "$9$FAKEfw11"',
        (("$9$FAKEfw11", "user-password"),),
    ),
    (
        'set interfaces ge-0/0/6 unit 0 ppp-options chap default-chap-secret "$9$FAKEchap12"',
        (("$9$FAKEchap12", "pre-shared-key"),),
    ),
    (
        'set interfaces ge-0/0/6 unit 0 ppp-options pap local-password "$9$FAKEpap13"',
        (("$9$FAKEpap13", "user-password"),),
    ),
    (
        'set security pki ca-profile CA1 administrator passphrase "FAKEphrase63"',
        (("FAKEphrase63", "user-password"),),
    ),
]

AAA_AND_SNMP: list[Case] = [
    (
        'set system radius-server 192.0.2.10 secret "$9$FAKEradius14"',
        (("$9$FAKEradius14", "radius-key"),),
    ),
    ("set system radius-server 192.0.2.10 secret FAKEradius15", (("FAKEradius15", "radius-key"),)),
    (
        'set system tacplus-server 192.0.2.11 secret "$9$FAKEtacacs16"',
        (("$9$FAKEtacacs16", "tacacs-key"),),
    ),
    (
        'set access radius-server 192.0.2.12 secret "$9$FAKEradius17"',
        (("$9$FAKEradius17", "radius-key"),),
    ),
    (
        'set system accounting destination tacplus server 192.0.2.13 secret "$9$FAKEtac18"',
        (("$9$FAKEtac18", "tacacs-key"),),
    ),
    (
        'set system services outbound-ssh client c1 secret "$9$FAKEout19"',
        (("$9$FAKEout19", "pre-shared-key"),),
    ),
    ("set snmp community FAKEcomm20 authorization read-only", (("FAKEcomm20", "snmp-community"),)),
    (
        "set snmp community FAKEcomm21 clients 192.0.2.0/24",
        (("FAKEcomm21", "snmp-community"),),
    ),
    ("set snmp community FAKEcomm22", (("FAKEcomm22", "snmp-community"),)),
    ('set snmp community "FAKE comm 23"', (("FAKE comm 23", "snmp-community"),)),
    (
        "set snmp community FAKEcomm24 routing-instance MGMT",
        (("FAKEcomm24", "snmp-community"),),
    ),
    ("set snmp trap-group FAKEtrap25 targets 192.0.2.20", (("FAKEtrap25", "snmp-community"),)),
    (
        'set snmp v3 usm local-engine user mon authentication-sha authentication-key "$9$FAKEauth26"',
        (("$9$FAKEauth26", "snmp-v3-key"),),
    ),
    (
        'set snmp v3 usm local-engine user mon privacy-aes128 privacy-key "$9$FAKEpriv27"',
        (("$9$FAKEpriv27", "snmp-v3-key"),),
    ),
    (
        'set snmp v3 usm local-engine user mon authentication-sha authentication-password "FAKEpw28"',
        (("FAKEpw28", "snmp-v3-key"),),
    ),
    (
        'set snmp v3 snmp-community 1 community-name "$9$FAKEv3comm29"',
        (("$9$FAKEv3comm29", "snmp-community"),),
    ),
    (
        "deactivate snmp community FAKEcomm30",
        (("FAKEcomm30", "snmp-community"),),
    ),
]

VPN_AND_ROUTING: list[Case] = [
    (
        'set security ike policy P1 pre-shared-key ascii-text "$9$FAKEpsk31"',  # SYNTHETIC
        (("$9$FAKEpsk31", "pre-shared-key"),),
    ),
    (
        'set security ike policy P2 pre-shared-key hexadecimal "FAKE32"',  # SYNTHETIC
        (("FAKE32", "pre-shared-key"),),
    ),
    (
        'set security ipsec vpn V1 manual authentication key ascii-text "$9$FAKEipsec33"',
        (("$9$FAKEipsec33", "pre-shared-key"),),
    ),
    (
        "set security ipsec vpn V1 manual encryption key hexadecimal FAKE34",
        (("FAKE34", "pre-shared-key"),),
    ),
    (
        'set security macsec connectivity-association CA1 pre-shared-key cak "FAKEcak35"',  # SYNTHETIC
        (("FAKEcak35", "pre-shared-key"),),
    ),
    (
        'set security macsec connectivity-association CA1 pre-shared-key ckn "FAKEckn36"',  # SYNTHETIC
        (("FAKEckn36", "pre-shared-key"),),
    ),
    (
        'set protocols bgp group EXT neighbor 192.0.2.30 authentication-key "$9$FAKEbgp37"',
        (("$9$FAKEbgp37", "routing-auth-key"),),
    ),
    (
        'set protocols bgp group EXT authentication-key "$9$FAKEbgp38"',
        (("$9$FAKEbgp38", "routing-auth-key"),),
    ),
    (
        'set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "$9$FAKEospf39"',
        (("$9$FAKEospf39", "routing-auth-key"),),
    ),
    (
        'set protocols ospf area 0.0.0.0 interface ge-0/0/1.0 authentication simple-password "$9$FAKEospf40"',
        (("$9$FAKEospf40", "routing-auth-key"),),
    ),
    (
        'set protocols isis interface ge-0/0/2.0 level 2 hello-authentication-key "$9$FAKEisis41"',
        (("$9$FAKEisis41", "routing-auth-key"),),
    ),
    (
        'set protocols isis authentication-key "$9$FAKEisis42"',
        (("$9$FAKEisis42", "routing-auth-key"),),
    ),
    (
        'set protocols rip group R neighbor ge-0/0/3.0 authentication-key "$9$FAKErip43"',
        (("$9$FAKErip43", "routing-auth-key"),),
    ),
    (
        'set protocols ldp session 192.0.2.40 authentication-key "$9$FAKEldp44"',
        (("$9$FAKEldp44", "routing-auth-key"),),
    ),
    (
        'set protocols rsvp interface ge-0/0/4.0 authentication-key "$9$FAKErsvp45"',
        (("$9$FAKErsvp45", "routing-auth-key"),),
    ),
    (
        "set interfaces ge-0/0/5 unit 0 family inet address 192.0.2.50/24 vrrp-group 1 "
        'authentication-key "$9$FAKEvrrp46"',
        (("$9$FAKEvrrp46", "routing-auth-key"),),
    ),
    (
        'set security authentication-key-chains key-chain KC key 1 secret "$9$FAKEkc47"',
        (("$9$FAKEkc47", "routing-auth-key"),),
    ),
    (
        'set system ntp authentication-key 1 value "$9$FAKEntp48"',
        (("$9$FAKEntp48", "pre-shared-key"),),
    ),
    ('set system license keys key "FAKElicense49"', (("FAKElicense49", "api-key"),)),
    ('set security certificates local LC1 "FAKEcertdata50"', (("FAKEcertdata50", "private-key"),)),
    (
        'set system archival configuration archive-sites "scp://backup:FAKEurl51@198.51.100.7/cfg"',
        (("FAKEurl51", "user-password"),),
    ),
    (
        "set system archival configuration archive-sites scp://backup:FAKEurl52@198.51.100.7/cfg "
        'password "$9$FAKEarch53"',
        (("FAKEurl52", "user-password"), ("$9$FAKEarch53", "user-password")),
    ),
    (
        "set system login user frank authentication load-key-file "
        "https://frank:FAKE@54@example.com/keys",
        (("FAKE@54", "user-password"),),
    ),
]

# Statements inside groups, logical systems and routing instances, and the other verbs.
NESTED: list[Case] = [
    (
        'set groups G1 system root-authentication encrypted-password "$6$FAKE$grouphash55"',  # SYNTHETIC
        (("$6$FAKE$grouphash55", "user-password"),),
    ),
    (
        'set logical-systems LS1 protocols bgp group X authentication-key "$9$FAKEls56"',
        (("$9$FAKEls56", "routing-auth-key"),),
    ),
    (
        "set routing-instances VR1 protocols bgp group X neighbor 192.0.2.60 "
        'authentication-key "$9$FAKEvr57"',
        (("$9$FAKEvr57", "routing-auth-key"),),
    ),
    (
        "set logical-systems LS1 routing-instances VR1 snmp community FAKEcomm58",
        (("FAKEcomm58", "snmp-community"),),
    ),
    (
        'protect system root-authentication encrypted-password "$6$FAKE$protect59"',  # SYNTHETIC
        (("$6$FAKE$protect59", "user-password"),),
    ),
    (
        'activate system tacplus-server 192.0.2.11 secret "$9$FAKEact60"',
        (("$9$FAKEact60", "tacacs-key"),),
    ),
    (
        'SET SYSTEM RADIUS-SERVER 192.0.2.10 SECRET "$9$FAKEcase61"',
        (("$9$FAKEcase61", "radius-key"),),
    ),
    (
        '  set system radius-server 192.0.2.10 secret   "$9$FAKEspace62"  ',
        (("$9$FAKEspace62", "radius-key"),),
    ),
]

ALL_CASES = LOGIN + AAA_AND_SNMP + VPN_AND_ROUTING + NESTED


@pytest.mark.parametrize(("line", "secrets"), ALL_CASES)
def test_secret_is_replaced_and_the_rest_of_the_line_is_kept(line: str, secrets: Secrets) -> None:
    values = tuple(value for value, _ in secrets)
    result = redact(line + "\n")
    assert result.report.dropped_lines == ()
    for value in values:
        assert value not in result.text
    assert [m.group(1) for m in KIND.finditer(result.text)] == [kind for _, kind in secrets]
    assert skeleton(result.text, ()) == skeleton(line + "\n", values)


@pytest.mark.parametrize(("line", "secrets"), ALL_CASES)
def test_redacting_twice_changes_nothing(line: str, secrets: Secrets) -> None:
    once = redact(line + "\n").text
    again = redact(once)
    assert again.text == once
    assert again.report.dropped_lines == ()


@pytest.mark.parametrize(("line", "secrets"), ALL_CASES)
def test_secret_values_are_kept_out_of_the_report(line: str, secrets: Secrets) -> None:
    report = redact(line + "\n").report
    blob = repr(report.to_dict())
    for value, _ in secrets:
        assert value not in blob
    assert report.total_replacements == len(secrets)


def test_quotes_stay_around_a_replaced_value() -> None:
    out = redact('set snmp community "FAKE comm" authorization read-only\n').text
    assert out == 'set snmp community "<redacted:snmp-community:1>" authorization read-only\n'
    out = redact("set snmp community FAKEbare authorization read-only\n").text
    assert out == "set snmp community <redacted:snmp-community:1> authorization read-only\n"


def test_same_secret_gets_the_same_placeholder_and_others_are_numbered() -> None:
    text = (
        "set snmp community FAKEone authorization read-only\n"
        "set snmp community FAKEtwo authorization read-write\n"
        "set snmp trap-group FAKEone targets 192.0.2.1\n"
        "set snmp trap-group FAKEtwo targets 192.0.2.2\n"
    )
    out = redact(text).text.splitlines()
    assert out[0].split()[3] == out[2].split()[3] == "<redacted:snmp-community:1>"
    assert out[1].split()[3] == out[3].split()[3] == "<redacted:snmp-community:2>"


def test_report_counts_by_kind() -> None:
    text = (
        'set system radius-server 192.0.2.10 secret "$9$FAKEa"\n'
        'set system radius-server 192.0.2.11 secret "$9$FAKEa"\n'
        'set system radius-server 192.0.2.12 secret "$9$FAKEb"\n'
        "set snmp community FAKEcomm authorization read-only\n"
    )
    report = redact(text).report.to_dict()
    assert report["replacements"] == {"radius-key": 3, "snmp-community": 1}
    assert report["distinct_secrets"] == {"radius-key": 2, "snmp-community": 1}
    assert report["vendor"] == "junos"


# --- lines that must pass untouched ---------------------------------------------------------

KEPT = [
    "set version 20.4R3.8",
    "set system host-name fw1.example.com",
    "set system domain-name example.com",
    "set system login user alice class super-user",
    "set system login user alice uid 2001",
    "set system login user alice full-name Alice",
    "set system login password minimum-length 12",
    "set system login password format sha512",
    "set system login password minimum-changes 3",
    "set system login password change-type character-sets",
    "set system login retry-options tries-before-disconnect 3",
    "set system authentication-order password",
    "set system authentication-order radius",
    "set system services ssh root-login deny",
    "set system services ssh hostkey-algorithm ssh-rsa",
    "set system services ssh hostkey-algorithm ssh-ed25519",
    "set system services netconf ssh",
    "set system radius-server 192.0.2.10 port 1812",
    "set system radius-server 192.0.2.10 timeout 5",
    "set system tacplus-server 192.0.2.11 single-connection",
    "set system ntp server 192.0.2.5 key 1",
    "set system ntp authentication-key 1 type md5",
    "set system ntp trusted-key 1",
    "set system syslog host 192.0.2.8 any notice",
    "set policy-options community BLUE members 65000:100",
    "set policy-options policy-statement P term t1 from community BLUE",
    "set policy-options policy-statement P term t1 then community add BLUE",
    "set protocols bgp group EXT type external",
    "set protocols bgp group EXT peer-as 64500",
    "set protocols bgp group EXT import P",
    "set protocols bgp group EXT authentication-key-chain KC",
    "set protocols bgp group EXT authentication-algorithm hmac-sha-1-96",
    "set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 start-authentication 2026-1-1.00:00:00",
    "set security authentication-key-chains key-chain KC key 1 start-time 2026-1-1.00:00:00",
    "set security authentication-key-chains key-chain KC key 1 algorithm hmac-sha-1",
    "set security ike proposal P1 authentication-method pre-shared-keys",
    "set security ike proposal P1 dh-group group14",
    "set security ike policy P1 mode main",
    "set security ike policy P1 proposals P1",
    "set security ike gateway GW1 address 203.0.113.9",
    "set security ipsec vpn V1 ike gateway GW1",
    "set security zones security-zone trust interfaces ge-0/0/1.0",
    "set security zones security-zone trust host-inbound-traffic system-services ssh",
    "set security policies from-zone trust to-zone untrust policy allow-web match source-address any",
    "set security policies from-zone trust to-zone untrust policy allow-web then permit",
    "set security address-book global address web1 192.0.2.80/32",
    "set interfaces ge-0/0/1 description uplink",
    'set interfaces ge-0/0/1 description "uplink password rotation due"',
    'set interfaces ge-0/0/1 description "secret community key"',
    "set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.1/24",
    'set system login message "Authorised use only"',
    'set snmp contact "ops@example.com"',
    'set snmp location "Rack 1"',
    "set snmp v3 vacm security-to-group security-model v2c security-name SN group G",
    "set snmp client-list L 192.0.2.0/24",
    "set routing-options static route 198.51.100.0/24 next-hop 192.0.2.254",
    "deactivate system ntp",
    "",
    "## Last commit by an operator",
    "{master:0}",
    "{primary:node0}",
]


@pytest.mark.parametrize("line", KEPT)
def test_lines_without_secrets_pass_unchanged(line: str) -> None:
    result = redact(line + "\n")
    assert result.text == line + "\n"
    assert result.report.dropped_lines == ()
    assert result.report.total_replacements == 0


# --- lines that cannot be parsed safely are dropped, listed and never kept ----------------------

UNPARSABLE = [
    "set system foo password FAKEdrop01 extra",
    "set system foo secret FAKEdrop02 bar",
    "set system foo password <FAKEdrop29> extra",  # looks like a placeholder, is not one
    "set system foo password <redacted:x> extra",
    "set protocols bgp group G authentication-key 98765432 type md5",  # a key id shape, but not NTP
    "set protocols x key 12345678",  # a bare key outside NTP and key chains
    "set snmp community FAKEdrop30 clients secret FAKEdrop31",  # two rules fit this line
    "set protocols bgp group G authentication-key FAKEdrop03 extra",
    'set protocols bgp group G authentication-key "FAKEdrop04" extra',
    "set system login user x authentication ssh-rsa FAKEdrop05 extra",
    "set snmp v3 usm local-engine user u authentication-key FAKEdrop06 extra",
    "set system master-password iterations 100 FAKEdrop07",
    "set system ntp authentication-key 1 foo FAKEdrop08",
    "set system ntp authentication-key 1 type md5 FAKEdrop09",
    "set security authentication-key-chains key-chain KC key 1 FAKEdrop10",
    "set security authentication-key-chains key-chain KC key FAKEdrop11 extra",
    "set protocols x key FAKEdrop12",
    "set protocols x key 5 FAKEdrop13",
    "set system ntp server 192.0.2.5 key 1 FAKEdrop14",
    "set system login password foo FAKEdrop15 extra",
    # braces format, or text that is not a statement
    'encrypted-password "FAKEdrop17";',
    "community FAKEdrop18 {",
    "authentication-key FAKEdrop19;",
    "secret FAKEdrop20;",
    "user@host> show configuration",
    "version 20.4R3.8;",
    "system {",
    "}",
    "ssh-rsa FAKEdrop21",
    "### secret FAKEdrop22",
    "# community FAKEdrop23",
    # quoted and bare text mixed, a backslash that escapes the end of the line
    'set system radius-server 192.0.2.10 secret abc"FAKEdrop25 x"',
    'set system radius-server 192.0.2.10 secret "FAKEdrop26""FAKEdrop27"',
    "set system radius-server 192.0.2.10 secret FAKEdrop28\\",
]


@pytest.mark.parametrize("line", UNPARSABLE)
def test_unparsable_line_is_dropped_and_listed(line: str) -> None:
    text = f"set system host-name a.example.com\n{line}\nset system domain-name example.com\n"
    result = redact(text)
    assert result.text == "set system host-name a.example.com\nset system domain-name example.com\n"
    assert result.report.dropped_lines == (2,)


@pytest.mark.parametrize("line", UNPARSABLE)
def test_unparsable_line_refuses_the_configuration_when_asked(line: str) -> None:
    with pytest.raises(RedactionRefused) as exc:
        redact(f"set system host-name a.example.com\n{line}\n", on_unparsable="refuse")
    assert exc.value.reason is RefusalReason.UNPARSABLE_LINE
    assert exc.value.detail == "line 2"
    assert "FAKEdrop" not in str(exc.value)


def test_a_quote_left_open_drops_the_rest_of_the_configuration() -> None:
    text = (
        'set system host-name a\nset system login message "FAKEdrop24\nset system domain-name b\n'
    )
    result = redact(text)
    assert result.text == "set system host-name a\n"
    assert result.report.dropped_lines == (2, 3)


def test_a_user_named_like_a_secret_word_costs_the_line_not_the_config() -> None:
    result = redact("set system login user secret class super-user\nset system host-name a\n")
    assert result.text == "set system host-name a\n"
    assert result.report.dropped_lines == (1,)


# --- quoted values that run over several lines ------------------------------------------------


def test_quoted_value_over_several_lines_is_dropped_entirely() -> None:
    text = (
        "set system host-name a.example.com\n"
        'set system license keys key "JUNOS000001 FAKEmulti01\n'
        "FAKEmulti02 FAKEmulti03\n"
        'FAKEmulti04"\n'
        "set system domain-name example.com\n"
    )
    result = redact(text)
    assert result.text == "set system host-name a.example.com\nset system domain-name example.com\n"
    assert result.report.dropped_lines == (2, 3, 4)


def test_text_after_the_closing_quote_of_a_multi_line_value_is_dropped_too() -> None:
    text = (
        'set system login message "line one\nline two" FAKEmulti05 more\nset system host-name a\n'
    )
    result = redact(text)
    assert result.text == "set system host-name a\n"
    assert result.report.dropped_lines == (1, 2)


def test_escaped_quotes_do_not_end_a_string() -> None:
    text = 'set system login message "say \\"hi\\n\nFAKEmulti06"\nset system host-name a\n'
    result = redact(text)
    assert "FAKEmulti06" not in result.text
    assert result.text == "set system host-name a\n"


def test_multi_line_value_refuses_when_asked() -> None:
    with pytest.raises(RedactionRefused):
        redact('set system login message "one\ntwo"\n', on_unparsable="refuse")


def test_a_line_too_long_to_parse_still_counts_for_the_open_quote() -> None:
    long = 'set system login message "' + "x" * 50
    text = (
        f"{long}\nFAKEmulti07 set system radius-server 192.0.2.1\n"
        + 'close"\nset system host-name a\n'
    )
    result = redact(text, max_line_length=40)
    assert "FAKEmulti07" not in result.text
    assert result.text == "set system host-name a\n"


def test_control_character_line_still_counts_for_the_open_quote() -> None:
    text = 'set system login message "one\x0b\nFAKEmulti08\n"\nset system host-name a\n'
    result = redact(text)
    assert "FAKEmulti08" not in result.text
    assert result.text == "set system host-name a\n"


def test_redactor_is_stateless_between_configurations() -> None:
    eng = engine()
    eng.redact(Vendor.JUNOS, 'set system login message "left open\n')
    out = eng.redact(Vendor.JUNOS, "set system host-name a\n").text
    assert out == "set system host-name a\n"


# --- URLs --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        ('set system archival configuration archive-sites "ftp://u:FAKEu1@192.0.2.9/x"', "FAKEu1"),
        ("set system archival configuration archive-sites sftp://u:FAKEu2@192.0.2.9", "FAKEu2"),
        (
            "set system archival configuration archive-sites https://u:FAKE:u3@192.0.2.9/x",
            "FAKE:u3",
        ),
        ("set system scripts op file x url https://u:FAKEu4@example.com:8443/x?a=b", "FAKEu4"),
        (
            "set event-options destinations d archive-sites scp://u:p%40FAKEu5@example.com/x",
            "p%40FAKEu5",
        ),
    ],
)
def test_password_in_a_url_is_replaced(line: str, secret: str) -> None:
    out = redact(line + "\n").text
    assert secret not in out
    assert "<redacted:user-password:1>" in out
    assert out.startswith(line.split(secret)[0])
    assert out.endswith(line.split(secret)[1] + "\n")


def test_several_urls_on_one_line_are_all_replaced() -> None:
    line = (
        "set system archival configuration archive-sites scp://u:FAKEa1@192.0.2.9/x "
        "scp://v:FAKEbb22@192.0.2.10/y ftp://w:FAKEccc333@192.0.2.11/z\n"
    )
    out = redact(line).text
    assert not re.search(r"FAKE(a1|bb22|ccc333)", out)
    assert out.count("<redacted:user-password:") == 3
    assert skeleton(out) == skeleton(line, ("FAKEa1", "FAKEbb22", "FAKEccc333"))


@pytest.mark.parametrize(
    "line",
    [
        "set system archival configuration archive-sites scp://backup@192.0.2.9/cfg",
        "set system archival configuration archive-sites scp://192.0.2.9:22/cfg",
        "set system archival configuration archive-sites scp://backup@192.0.2.9:22/cfg",
        "set system archival configuration archive-sites https://example.com/a:b@c",
        "set system archival configuration archive-sites scp://u:@192.0.2.9/cfg",
        'set system scripts op file x url "http://[2001:db8::1]:8080/x"',
    ],
)
def test_urls_without_a_password_pass_unchanged(line: str) -> None:
    assert redact(line + "\n").text == line + "\n"


# --- other shapes ----------------------------------------------------------------------------


def test_an_empty_value_hides_nothing_and_is_kept() -> None:
    line = 'set system radius-server 192.0.2.10 secret ""\n'
    assert redact(line).text == line


def test_a_value_that_is_already_a_placeholder_is_kept() -> None:
    line = 'set system radius-server 192.0.2.10 secret "<redacted:radius-key:7>"\n'
    assert redact(line).text == line


def test_line_endings_are_kept() -> None:
    text = "set snmp community FAKEa\r\nset snmp community FAKEb\rset snmp community FAKEc\n"
    out = redact(text).text
    assert [PLACEHOLDER.sub("§", part) for part in re.split(r"(\r\n|\r|\n)", out)] == [
        "set snmp community §",
        "\r\n",
        "set snmp community §",
        "\r",
        "set snmp community §",
        "\n",
        "",
    ]


def test_a_secret_word_in_a_leftover_check_refuses_instead_of_leaving_a_copy() -> None:
    text = "set snmp community FAKEcomm authorization read-only\nset system host-name FAKEcomm\n"
    with pytest.raises(RedactionRefused) as exc:
        redact(text)
    assert exc.value.reason is RefusalReason.LEFTOVER_SECRET


def test_pem_blocks_are_replaced_before_the_rules_run() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\\nFAKEKEYLINE\\n-----END RSA PRIVATE KEY-----"  # SYNTHETIC
    )
    out = redact(f'set security certificates local LC1 "{pem}"\n').text
    assert "FAKEKEYLINE" not in out
    assert out == 'set security certificates local LC1 "<redacted:private-key:1>"\n'


def test_a_hierarchical_configuration_is_not_stored() -> None:
    text = (
        "system {\n"
        "    root-authentication {\n"
        '        encrypted-password "FAKEtree01"; ## SECRET-DATA\n'
        "    }\n"
        "}\n"
    )
    result = redact(text)
    assert "FAKEtree01" not in result.text
    assert result.text == ""
    assert result.report.dropped_lines == (1, 2, 3, 4, 5)


def test_secret_data_marker_from_a_limited_account_is_replaced_like_any_value() -> None:
    out = redact('set system root-authentication encrypted-password "## SECRET-DATA"\n').text
    assert out == 'set system root-authentication encrypted-password "<redacted:user-password:1>"\n'


# --- a whole synthetic configuration -----------------------------------------------------------

SYNTHETIC_CONFIG = (
    """\
set version 20.4R3.8
set system host-name fw1.example.com
set system domain-name example.com
set system root-authentication encrypted-password "$6$FAKEsalt$rootFAKEhash0001"
set system root-authentication ssh-rsa "ssh-rsa AAAAFAKEROOTKEY0002 root@example.com"
set system login class ops permissions view
set system login user alice uid 2001
set system login user alice class super-user
set system login user alice authentication encrypted-password "$6$FAKEsalt$aliceFAKEhash0003"
set system login user bob class read-only
set system login user bob authentication plain-text-password-value "FAKEbobpw0004"
set system login password minimum-length 12
set system authentication-order radius
set system authentication-order password
set system radius-server 192.0.2.10 secret "$9$FAKERADIUS0005"
set system radius-server 192.0.2.10 timeout 5
set system tacplus-server 192.0.2.11 secret "$9$FAKETACPLUS0006"
set system ntp authentication-key 1 type md5
set system ntp authentication-key 1 value "$9$FAKENTPKEY0007"
set system ntp server 192.0.2.5 key 1
set system archival configuration archive-sites "scp://backup:FAKEARCHIVE0008@198.51.100.7/cfg"
set system archival configuration transfer-interval 1440
set system syslog host 192.0.2.8 any notice
set snmp community FAKEROCOMM0009 authorization read-only
set snmp community FAKEROCOMM0009 clients 192.0.2.0/24
set snmp community FAKERWCOMM0010 authorization read-write
set snmp trap-group FAKETRAPGROUP0011 targets 192.0.2.20
set snmp v3 usm local-engine user mon authentication-sha authentication-key "$9$FAKEV3AUTH0012"
set snmp v3 usm local-engine user mon privacy-aes128 privacy-key "$9$FAKEV3PRIV0013"
set interfaces ge-0/0/0 description "uplink to core"
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24 vrrp-group 1 authentication-key "$9$FAKEVRRP0014"
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24
set routing-options autonomous-system 64500
set protocols bgp group EXT type external
set protocols bgp group EXT peer-as 64501
set protocols bgp group EXT neighbor 192.0.2.30 authentication-key "$9$FAKEBGP0015"
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 key "$9$FAKEOSPF0016"
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 authentication md5 1 start-authentication 2026-1-1.00:00:00
set security authentication-key-chains key-chain KC key 1 secret "$9$FAKEKEYCHAIN0017"
set security authentication-key-chains key-chain KC key 1 start-time 2026-1-1.00:00:00
set security ike proposal P1 authentication-method pre-shared-keys
set security ike policy P1 proposals P1
"""
    + 'set security ike policy P1 pre-shared-key ascii-text "$9$FAKEIKEPSK0018"\n'  # SYNTHETIC
    + """\
set security ike gateway GW1 ike-policy P1
set security ike gateway GW1 address 203.0.113.9
set security ipsec vpn V1 ike gateway GW1
set security certificates local LC1 "-----BEGIN CERTIFICATE-----\\nFAKECERTBODY0019\\n-----END CERTIFICATE-----"
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies from-zone trust to-zone untrust policy allow-web match source-address any
set security policies from-zone trust to-zone untrust policy allow-web match destination-address any
set security policies from-zone trust to-zone untrust policy allow-web match application junos-https
set security policies from-zone trust to-zone untrust policy allow-web then permit
set policy-options community BLUE members 65000:100
"""
)
FAKE_IN_CONFIG = re.compile(r"FAKE[A-Za-z]*[0-9]{4}|\$9\$FAKE[A-Z0-9]+")


def test_synthetic_configuration_loses_every_secret_and_keeps_the_rest() -> None:
    secrets = {m.group() for m in FAKE_IN_CONFIG.finditer(SYNTHETIC_CONFIG)}
    assert len(secrets) >= 19
    result = redact(SYNTHETIC_CONFIG)
    for secret in secrets:
        assert secret not in result.text, secret
    assert result.report.dropped_lines == ()
    source = SYNTHETIC_CONFIG.splitlines()
    out = result.text.splitlines()
    assert len(out) == len(source)
    changed = [(a, b) for a, b in zip(source, out, strict=True) if a != b]
    assert len(changed) == 20
    for original, replaced in zip(source, out, strict=True):
        if original == replaced:
            assert not PLACEHOLDER.search(replaced)
        else:
            assert PLACEHOLDER.search(replaced)
    # What analysis needs is still there.
    for kept in (
        "set security policies from-zone trust to-zone untrust policy allow-web then permit",
        "set protocols bgp group EXT peer-as 64501",
        "set security zones security-zone untrust interfaces ge-0/0/1.0",
        "set policy-options community BLUE members 65000:100",
    ):
        assert kept in out


def test_synthetic_configuration_redacts_the_same_in_refuse_mode_and_twice() -> None:
    drop = redact(SYNTHETIC_CONFIG)
    refuse = redact(SYNTHETIC_CONFIG, on_unparsable="refuse")
    assert drop.text == refuse.text
    assert redact(drop.text).text == drop.text


def test_synthetic_configuration_report() -> None:
    report = redact(SYNTHETIC_CONFIG).report.to_dict()
    assert report["replacements"] == {
        "certificate": 1,
        "pre-shared-key": 2,
        "radius-key": 1,
        "routing-auth-key": 4,
        "snmp-community": 4,
        "snmp-v3-key": 2,
        "ssh-public-key": 1,
        "tacacs-key": 1,
        "user-password": 4,
    }
    assert report["dropped_lines"] == []


# --- fail closed under attack ------------------------------------------------------------------

WORDS = [
    "set",
    "system",
    "login",
    "user",
    "alice",
    "protocols",
    "bgp",
    "group",
    "EXT",
    "neighbor",
    "192.0.2.30",
    "snmp",
    "v3",
    "usm",
    "security",
    "ike",
    "policy",
    "key-chain",
    "KC",
    "ntp",
    "radius-server",
    "tacplus-server",
    "authentication",
    "md5",
    "1",
    "type",
    "value",
    "class",
    "description",
    "interface",
    "ge-0/0/0.0",
]
KEYWORDS = [
    "password",
    "secret",
    "encrypted-password",
    "plain-text-password-value",
    "authentication-key",
    "hello-authentication-key",
    "simple-password",
    "pre-shared-key",
    "ascii-text",
    "hexadecimal",
    "community",
    "community-name",
    "privacy-key",
    "key",
    "ssh-rsa",
    "cak",
    "default-chap-secret",
    "chap-secret",
    "local-password",
]
FILLER = ["extra", "7", "prefer", "read-only", "clients", "192.0.2.0/24", "x"]


def generated_line(rng: random.Random, secret: str) -> str:
    path = [rng.choice(WORDS) for _ in range(rng.randint(0, 6))]
    keyword = rng.choice(KEYWORDS)
    if keyword == "community" and "snmp" not in path:
        path.insert(rng.randint(0, len(path)), "snmp")  # elsewhere it is a BGP community
    if rng.random() < 0.3:
        keyword = keyword.upper()
    value = rng.choice(
        [secret, f'"{secret}"', f'"{secret} tail"', f"{secret}\\", f'"a\\"{secret}"']
    )
    middle = [keyword, value]
    if rng.random() < 0.5:
        middle.insert(1, rng.choice(KEYWORDS + FILLER))
    tail = [rng.choice(FILLER) for _ in range(rng.choice([0, 0, 1, 2]))]
    verb = rng.choice(["set", "set", "set", "deactivate", "protect", ""])
    return " ".join([verb, *path, *middle, *tail]).strip()


def test_seeded_fuzz_no_secret_survives_after_a_secret_word() -> None:
    rng = random.Random(20261211)  # noqa: S311 - test data, not security
    survived: list[str] = []
    for n in range(4000):
        secret = f"FAKEfuzz{n:05d}x"
        lines = [generated_line(rng, secret) for _ in range(rng.randint(1, 3))]
        text = "\n".join(lines) + "\n"
        for mode in ("drop", "refuse"):
            with contextlib.suppress(RedactionRefused):
                if secret in redact(text, on_unparsable=mode).text:
                    survived.append(text)
    assert not survived, survived[:3]


def test_a_secret_word_followed_by_anything_else_never_keeps_the_value() -> None:
    # Every secret word, followed by a value and then more words, so no rule may rely on
    # the value being last.
    for keyword in KEYWORDS:
        for tail in ("", " extra", ' "x y"', " 1"):
            line = f"set snmp b {keyword} FAKEtail01{tail}\n"
            for mode in ("drop", "refuse"):
                with contextlib.suppress(RedactionRefused):
                    assert "FAKEtail01" not in redact(line, on_unparsable=mode).text


def test_random_garbage_only_ever_refuses_or_redacts() -> None:
    rng = random.Random(7)  # noqa: S311 - test data, not security
    alphabet = [
        '"',
        "\\",
        " ",
        "\t",
        "set",
        "secret",
        "password",
        "\n",
        "\r",
        "x",
        "<",
        ">",
        ":",
        "-",
    ]
    for _ in range(1500):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
        with contextlib.suppress(RedactionRefused):
            out = redact(text).text
            assert "\x00" not in out


def test_hostile_long_lines_finish_quickly() -> None:
    cases = [
        "set " + "password " * 800,
        "set " + 'x "' * 2000 + "\n",
        "set " + "a-" * 2500 + "password FAKEslow01",
        "set " + "snmp community " * 500,
        "set " + "\\" * 4000,
        "set " + "authentication-key 1 " * 400,
    ]
    start = time.monotonic()
    for case in cases:
        with contextlib.suppress(RedactionRefused):
            redact(case + "\n")
    assert time.monotonic() - start < 5


def test_a_rule_that_cannot_isolate_the_value_never_half_redacts() -> None:
    # Quoted and bare text mixed in the value position: dropped, not partly replaced.
    result = redact('set system radius-server 192.0.2.10 secret FAKE"mixed 01"\nset a b\n')
    assert "FAKE" not in result.text
    assert result.text == "set a b\n"


@pytest.mark.parametrize(
    "line",
    [
        "set snmp community hello-authentication-key FAKEname01",
        "set snmp community password FAKEname02 extra",
        'set snmp community simple-password "FAKEname03 x"',
        "set snmp trap-group secret FAKEname04",
        "deactivate snmp community authentication-key FAKEname05 prefer",
    ],
)
def test_a_community_name_that_is_a_secret_word_does_not_hide_the_value_after_it(line: str) -> None:
    for mode in ("drop", "refuse"):
        with contextlib.suppress(RedactionRefused):
            assert "FAKEname0" not in redact(line + "\n", on_unparsable=mode).text


def test_only_known_words_may_follow_a_community_name() -> None:
    text = (
        "set snmp community FAKEcomm authorization read-only\n"
        "set snmp community FAKEcomm clients 192.0.2.0/24\n"
        "set snmp community FAKEcomm view v1\n"
        "set snmp community FAKEcomm unheard-of thing\n"
    )
    result = redact(text)
    assert result.report.dropped_lines == (4,)
    assert "FAKEcomm" not in result.text


# --- the shipped engine ------------------------------------------------------------------------


def test_the_shipped_engine_redacts_junos() -> None:
    result = redact_config(Vendor.JUNOS, "set snmp community FAKEshipped authorization read-only\n")
    assert result.text == "set snmp community <redacted:snmp-community:1> authorization read-only\n"
    assert result.report.vendor is Vendor.JUNOS


def test_the_shipped_engine_refuses_set_text_for_panos() -> None:
    # PAN-OS is read as XML; text in another format is refused, never passed through.
    with pytest.raises(RedactionRefused) as caught:
        redact_config(Vendor.PANOS, "set snmp community FAKEshipped\n")
    assert caught.value.reason is RefusalReason.BAD_XML


def test_the_junos_redactor_refuses_to_serve_another_vendor() -> None:
    with pytest.raises(ValueError, match="another vendor"):
        ConfigRedactor(RedactionSettings(), {Vendor.IOS: JunosRedactor()})
