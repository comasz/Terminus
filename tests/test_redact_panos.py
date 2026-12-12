"""Tests for the PAN-OS XML redaction rules.

Every secret below is an obviously fake value (``FAKE...``) written by hand. Lines that the
project secret check would otherwise flag carry the ``SYNTHETIC`` marker.
"""

# ruff: noqa: E501  (XML documents are data and are not wrapped)
# ruff: noqa: S314  (the parser below reads the tests' own synthetic documents)
# ruff: noqa: S311  (seeded generators for repeatable fuzzing, not for security)

import contextlib
import random
import re
import time
from xml.etree import ElementTree

import pytest

from terminus.gateway.policy import Vendor
from terminus.redact import (
    ConfigRedactor,
    RedactedConfig,
    RedactionRefused,
    RefusalReason,
    SecretKind,
    redact_config,
)
from terminus.redact.panos import PanosRedactor
from terminus.settings import RedactionSettings

PLACEHOLDER = re.compile(r"\[redacted:[a-z0-9-]+:[0-9]+\]")
KIND = re.compile(r"\[redacted:([a-z0-9-]+):[0-9]+\]")
HEAD = '<response status="success"><result total-count="1" count="1"><config version="10.1.0" urldb="paloaltonetworks">'
TAIL = "</config></result></response>"


def engine(**overrides: object) -> ConfigRedactor:
    settings = RedactionSettings(**overrides)  # type: ignore[arg-type]
    return ConfigRedactor(settings, {Vendor.PANOS: PanosRedactor()})


def redact(text: str, **overrides: object) -> RedactedConfig:
    return engine(**overrides).redact(Vendor.PANOS, text)


def doc(inner: str) -> str:
    return HEAD + inner + TAIL


def refused(
    text: str, reason: RefusalReason = RefusalReason.BAD_XML, **overrides: object
) -> RedactionRefused:
    with pytest.raises(RedactionRefused) as caught:
        redact(text, **overrides)
    assert caught.value.reason is reason
    return caught.value


def structure(text: str) -> list[tuple[str, dict[str, str]]]:
    """Element names and attributes in document order."""
    return [(e.tag, dict(e.attrib)) for e in ElementTree.fromstring(text).iter()]


def check_one(snippet: str, secrets: tuple[tuple[str, str], ...]) -> RedactedConfig:
    """Redact ``doc(snippet)``; no secret may remain, each must become a placeholder of its kind."""
    source = doc(snippet)
    result = redact(source)
    for secret, _ in secrets:
        assert secret not in result.text, secret
    assert [m for m in KIND.findall(result.text)] == [kind for _, kind in secrets]
    ElementTree.fromstring(result.text)  # still well-formed
    assert structure(result.text) == structure(source)  # same elements, same attributes
    return result


# --- leaves that are replaced: (snippet, ((secret, kind), ...)) -------------------------------

Secrets = tuple[tuple[str, str], ...]
Case = tuple[str, Secrets]

REPLACED: list[Case] = [
    (
        '<mgt-config><users><entry name="admin"><phash>$1$FAKEsalt$notarealhash01</phash></entry></users></mgt-config>',  # SYNTHETIC
        (("$1$FAKEsalt$notarealhash01", "password-hash"),),
    ),
    (
        '<mgt-config><users><entry name="admin"><public-key>c3NoLXJzYSBGQUtFS0VZMDI=</public-key></entry></users></mgt-config>',
        (("c3NoLXJzYSBGQUtFS0VZMDI=", "ssh-public-key"),),
    ),
    (
        '<shared><local-user-database><user><entry name="bob"><phash>FAKEphash03</phash></entry></user></local-user-database></shared>',  # SYNTHETIC
        (("FAKEphash03", "password-hash"),),
    ),
    (
        "<ldap><server><entry><bind-dn>cn=svc,dc=example,dc=com</bind-dn><bind-password>-FAKEldap04</bind-password></entry></server></ldap>",
        (("-FAKEldap04", "user-password"),),
    ),
    (
        '<radius><server><entry name="r1"><ip-address>192.0.2.10</ip-address><secret>-FAKEradius05</secret></entry></server></radius>',  # SYNTHETIC
        (("-FAKEradius05", "radius-key"),),
    ),
    (
        '<tacplus><server><entry name="t1"><address>192.0.2.11</address><secret>-FAKEtacacs06</secret></entry></server></tacplus>',  # SYNTHETIC
        (("-FAKEtacacs06", "tacacs-key"),),
    ),
    (
        '<system><snmp-setting><access-setting><version><v3><views><entry name="v"/></views><users><entry name="u"><authpwd>-FAKEauth07</authpwd><privpwd>-FAKEpriv08</privpwd></entry></users></v3></version></access-setting></snmp-setting></system>',
        (("-FAKEauth07", "snmp-v3-key"), ("-FAKEpriv08", "snmp-v3-key")),
    ),
    (
        "<system><snmp-setting><access-setting><version><v2c><snmp-community-string>FAKEcomm09</snmp-community-string></v2c></version></access-setting></snmp-setting></system>",
        (("FAKEcomm09", "snmp-community"),),
    ),
    (
        '<snmp-setting><trap-server-profile><entry name="p"><v2c><entry name="s"><manager>192.0.2.12</manager><community>FAKEtrap10</community></entry></v2c></entry></trap-server-profile></snmp-setting>',
        (("FAKEtrap10", "snmp-community"),),
    ),
    (
        '<ike><gateway><entry name="gw1"><authentication><pre-shared-key><key>-FAKEpsk11data</key></pre-shared-key></authentication></entry></gateway></ike>',  # SYNTHETIC
        (("-FAKEpsk11data", "pre-shared-key"),),
    ),
    (
        '<ike><gateway><entry name="gw2"><authentication><pre-shared-key>-FAKEpsk12leaf</pre-shared-key></authentication></entry></gateway></ike>',  # SYNTHETIC
        (("-FAKEpsk12leaf", "pre-shared-key"),),
    ),
    (
        '<ike><gateway><entry name="gw3"><authentication><pre-shared-key><key>-FAKEpskA13</key><confirm>-FAKEpskB13</confirm></pre-shared-key></authentication></entry></gateway></ike>',  # SYNTHETIC
        (("-FAKEpskA13", "pre-shared-key"), ("-FAKEpskB13", "pre-shared-key")),
    ),
    (
        '<routing-profile><bgp><auth-profile><entry name="a"><secret>-FAKEbgp14</secret></entry></auth-profile></bgp></routing-profile>',  # SYNTHETIC
        (("-FAKEbgp14", "generic-secret"),),
    ),
    (
        '<ospf><area><entry name="0.0.0.0"><interface><entry name="e1"><authentication><md5><entry name="1"><key>FAKEospf15</key></entry></md5></authentication></entry></interface></entry></area></ospf>',
        (("FAKEospf15", "routing-auth-key"),),
    ),
    (
        '<certificate><entry name="c1"><common-name>fw.example.com</common-name><private-key>-FAKEprivkey16data</private-key></entry></certificate>',
        (("-FAKEprivkey16data", "private-key"),),
    ),
    (
        '<certificate><entry name="c2"><passphrase>FAKEpass17</passphrase></entry></certificate>',
        (("FAKEpass17", "user-password"),),
    ),
    (
        "<deviceconfig><system><secure-proxy-password>-FAKEproxy18</secure-proxy-password></system></deviceconfig>",
        (("-FAKEproxy18", "user-password"),),
    ),
    (
        '<log-settings><email><server-profile><entry name="m"><entry name="srv"><password>FAKEmail19</password></entry></entry></server-profile></email></log-settings>',
        (("FAKEmail19", "user-password"),),
    ),
    (
        "<deviceconfig><system><ntp-servers><primary-ntp-server><authentication-type><symmetric-key><algorithm><md5><authentication-key>FAKEntp20</authentication-key></md5></algorithm><key-id>1</key-id></symmetric-key></authentication-type></primary-ntp-server></ntp-servers></system></deviceconfig>",
        (("FAKEntp20", "generic-secret"),),
    ),
    (
        "<setting><api><api-key>FAKEapi21</api-key></api></setting>",
        (("FAKEapi21", "api-key"),),
    ),
    (
        '<saml-idp><entry name="i"><client-secret>FAKEsaml22</client-secret><access-token>FAKEtok22</access-token></entry></saml-idp>',
        (("FAKEsaml22", "generic-secret"), ("FAKEtok22", "api-key")),
    ),
    (
        '<vpn><ipsec><entry name="t"><manual-key><esp><authentication><md5><key>FAKEmanual23</key></md5></authentication></esp></manual-key></entry></ipsec></vpn>',
        (("FAKEmanual23", "pre-shared-key"),),
    ),
    (
        '<users><entry name="u"><passwd>FAKEpasswd24</passwd><pwd>FAKEpwd24</pwd></entry></users>',
        (("FAKEpasswd24", "user-password"), ("FAKEpwd24", "user-password")),
    ),
    (
        '<ike><gateway><entry name="g"><authentication><psk>FAKEpsk25</psk></authentication></entry></gateway></ike>',
        (("FAKEpsk25", "pre-shared-key"),),
    ),
]


@pytest.mark.parametrize(("snippet", "secrets"), REPLACED)
def test_secret_values_are_replaced_and_the_structure_is_kept(
    snippet: str, secrets: Secrets
) -> None:
    check_one(snippet, secrets)


def test_the_text_around_a_secret_is_untouched() -> None:
    source = doc('<a><phash>FAKEhash01x</phash>\n  <b name="n">keep me</b>\n</a>')  # SYNTHETIC
    result = redact(source)
    assert result.text == source.replace("FAKEhash01x", "[redacted:password-hash:1]")


def test_names_are_matched_without_regard_to_case_or_namespace_prefix() -> None:
    result = redact(doc("<x><PHash>FAKEupper02</PHash><p:Secret>FAKEprefix02</p:Secret></x>"))
    assert "FAKEupper02" not in result.text
    assert "FAKEprefix02" not in result.text


# --- things that must be kept ---------------------------------------------------------------

KEPT = [
    "<ntp><symmetric-key><key-id>1</key-id></symmetric-key></ntp>",
    "<mgt-config><password-complexity><enabled>yes</enabled><minimum-length>12</minimum-length></password-complexity></mgt-config>",
    '<mgt-config><users><entry name="admin"><password-profile>pp-standard</password-profile><permissions><role-based><superuser>yes</superuser></role-based></permissions></entry></users></mgt-config>',
    '<mgt-config><password-profiles><entry name="pp"><password-change><expire-after-days>90</expire-after-days></password-change></entry></password-profiles></mgt-config>',
    '<tunnel><ipsec><entry name="t1"><auto-key><ike-gateway><entry name="gw1"/></ike-gateway><ipsec-crypto-profile>default</ipsec-crypto-profile></auto-key><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec></tunnel>',
    '<ike><crypto-profiles><ike-crypto-profiles><entry name="p"><hash><member>sha256</member></hash><dh-group><member>group14</member></dh-group><encryption><member>aes-256-cbc</member></encryption><lifetime><hours>8</hours></lifetime></entry></ike-crypto-profiles></crypto-profiles></ike>',
    '<rulebase><security><rules><entry name="allow-web"><from><member>trust</member></from><to><member>untrust</member></to><source><member>10.1.0.0/24</member></source><destination><member>any</member></destination><application><member>web-browsing</member></application><action>allow</action><description>rotate the password every 90 days</description></entry></rules></security></rulebase>',
    '<address><entry name="password"><ip-netmask>192.0.2.5</ip-netmask></entry><entry name="secret-net"><ip-netmask>198.51.100.0/24</ip-netmask></entry></address>',
    "<x><password></password><secret/><phash>  </phash><key></key></x>",
    '<entry name="community"><note>community</note></entry>',
    '<network><interface><ethernet><entry name="ethernet1/1"><layer3><ip><entry name="192.0.2.1/24"/></ip></layer3></entry></ethernet></interface></network>',
    "<routing><bgp><policy><import><match><community><regex>65000:100</regex></community></match></import></policy></bgp></routing>",
    "<description><![CDATA[contains a key and a secret word, free text]]></description>",
]


@pytest.mark.parametrize("snippet", KEPT)
def test_non_secret_content_is_kept_byte_for_byte(snippet: str) -> None:
    source = doc(snippet)
    result = redact(source)
    assert result.text == source
    assert result.report.total_replacements == 0
    assert result.report.dropped_lines == ()


# --- names that look secret but are not known: dropped and listed ------------------------------

DROPPED: list[tuple[str, str]] = [
    ("<ntp><key-index>7</key-index></ntp>", "<ntp></ntp>"),
    ("<a><credentials><member>FAKEcred01</member></credentials></a>", "<a></a>"),
    ("<a><password-reset-token-x>FAKEtok02</password-reset-token-x></a>", "<a></a>"),
    ("<a><my-keys>FAKEkeys03</my-keys></a>", "<a></a>"),
    ("<a><pre-shared-thing>FAKEthing04</pre-shared-thing></a>", "<a></a>"),
    ("<a><password-hint>FAKEhint05</password-hint></a>", "<a></a>"),
    (
        '<a><secret-store><entry name="x"><value>FAKEstore06</value></entry></secret-store></a>',
        "<a></a>",
    ),
    ("<a><community>FAKEbgp07</community></a>", "<a></a>"),
    ("<a><key-lifetime>FAKElife08</key-lifetime></a>", "<a></a>"),
]


@pytest.mark.parametrize(("snippet", "expected"), DROPPED)
def test_unrecognised_secret_looking_elements_are_dropped_and_listed(
    snippet: str, expected: str
) -> None:
    result = redact(doc(snippet))
    assert result.text == doc(expected)
    assert result.report.dropped_lines == (1,)
    assert "FAKE" not in result.text


def test_dropped_lines_are_the_input_line_numbers() -> None:
    source = doc(
        "<a>\n<b>1</b>\n<key-index>2</key-index>\n<c>3</c>\n<token-x>FAKEt</token-x>\n</a>"
    )
    result = redact(source)
    assert result.report.dropped_lines == (3, 5)
    assert "key-index" not in result.text
    assert "<b>1</b>" in result.text
    assert "<c>3</c>" in result.text


def test_refuse_mode_refuses_instead_of_dropping() -> None:
    exc = refused(
        doc("<a>\n<key-index>2</key-index></a>"),
        RefusalReason.UNPARSABLE_LINE,
        on_unparsable="refuse",
    )
    assert exc.detail == "2"


def test_a_secret_inside_a_dropped_subtree_is_not_counted_as_replaced() -> None:
    result = redact(doc("<a><credentials><phash>FAKEinner</phash></credentials></a>"))
    assert result.report.dropped_lines == (1,)
    assert result.report.total_replacements == 0
    assert "FAKEinner" not in result.text


# --- numbering, reuse and the report -------------------------------------------------------


def test_the_same_secret_gets_the_same_placeholder_and_numbers_are_per_kind() -> None:
    result = redact(
        doc(
            "<a><phash>FAKEone</phash><phash>FAKEtwo</phash><phash>FAKEone</phash>"
            "<password>FAKEone</password></a>"
        )
    )
    assert result.text == doc(
        "<a><phash>[redacted:password-hash:1]</phash><phash>[redacted:password-hash:2]</phash>"
        "<phash>[redacted:password-hash:1]</phash><password>[redacted:user-password:1]</password></a>"
    )
    assert result.report.replacements == {"password-hash": 3, "user-password": 1}
    assert result.report.distinct_secrets == {"password-hash": 2, "user-password": 1}


def test_the_report_never_holds_a_value() -> None:
    result = redact(doc("<a><phash>FAKEreport</phash></a>"))
    assert "FAKEreport" not in repr(result) + str(result.report.to_dict())


# --- encodings, entities, CDATA, positions -------------------------------------------------


def test_a_value_with_entities_is_replaced_whole() -> None:
    result = redact(doc("<a><password>FAKE&amp;pw&lt;1&gt;&quot;&apos;</password></a>"))
    assert result.text == doc("<a><password>[redacted:user-password:1]</password></a>")


def test_a_cdata_secret_is_replaced_whole_and_matches_the_plain_spelling() -> None:
    result = redact(
        doc(
            "<a><password><![CDATA[FAKE<cdata>]]></password><password>FAKE&lt;cdata&gt;</password></a>"
        )
    )
    assert result.text == doc(
        "<a><password>[redacted:user-password:1]</password><password>[redacted:user-password:1]</password></a>"
    )


def test_a_comment_or_empty_cdata_inside_a_secret_is_replaced_with_it() -> None:
    result = redact(
        doc("<a><password>FAKE<!-- c -->tail</password><secret><![CDATA[]]>FAKEx</secret></a>")
    )
    assert result.text == doc(
        "<a><password>[redacted:user-password:1]</password><secret>[redacted:generic-secret:1]</secret></a>"
    )


def test_positions_are_correct_after_multibyte_characters() -> None:
    source = doc(
        '<a><description>héllo wörld ✓ 日本語 😀</description><phash>FAKEmb</phash><b name="é">x</b></a>'
    )
    result = redact(source)
    assert result.text == source.replace("FAKEmb", "[redacted:password-hash:1]")


def test_attribute_values_with_angle_brackets_do_not_confuse_the_positions() -> None:
    source = doc(
        '<a><b note=">" other="/>"><phash>FAKEgt</phash></b><c x="&gt;"/><d x=">"/><phash>FAKEgt2</phash></a>'
    )
    result = redact(source)
    assert result.text == source.replace("FAKEgt2", "[redacted:password-hash:2]").replace(
        "FAKEgt<", "[redacted:password-hash:1]<"
    )


def test_self_closing_and_nested_same_name_elements() -> None:
    source = doc(
        "<x><x/></x><y><x></x><x/><password/></y><x><x><password>FAKEnest</password></x></x>"
    )
    result = redact(source)
    assert result.text == source.replace("FAKEnest", "[redacted:user-password:1]")


def test_end_tag_with_trailing_space_and_whitespace_around_values() -> None:
    result = redact(doc("<a><key-index >1</key-index ><b>x</b ></a>"))
    assert result.text == doc("<a><b>x</b ></a>")


def test_the_xml_declaration_is_kept() -> None:
    source = '<?xml version="1.0" encoding="UTF-8"?>\n' + doc("<a><phash>FAKEdecl</phash></a>")
    result = redact(source)
    assert result.text.startswith('<?xml version="1.0" encoding="UTF-8"?>\n')
    assert "FAKEdecl" not in result.text


def test_a_byte_order_mark_is_tolerated() -> None:
    result = redact("﻿" + doc("<a><phash>FAKEbom</phash></a>"))
    assert "FAKEbom" not in result.text


def test_a_declared_foreign_encoding_cannot_shift_the_offsets() -> None:
    source = '<?xml version="1.0" encoding="ISO-8859-1"?>' + doc(
        "<a><d>é</d><phash>FAKEenc</phash></a>"
    )
    result = redact(source)
    assert "FAKEenc" not in result.text
    assert "é" in result.text


def test_crlf_and_tabs_are_kept() -> None:
    source = doc("<a>\r\n\t<phash>FAKEcrlf</phash>\r\n</a>")
    assert redact(source).text == source.replace("FAKEcrlf", "[redacted:password-hash:1]")


# --- comments, PEM, idempotence ------------------------------------------------------------


def test_comments_are_dropped_and_listed_because_they_could_hold_anything() -> None:
    result = redact(
        doc(
            "<a><!-- the admin password is FAKEcomment --><b>1</b></a><!-- tail FAKEtail -->".replace(
                "</a><!-- tail FAKEtail -->", "</a>"
            )
        )
    )
    assert "FAKEcomment" not in result.text
    assert result.text == doc("<a><b>1</b></a>")
    assert result.report.dropped_lines == (1,)


def test_a_comment_after_the_root_is_dropped_too() -> None:
    result = redact(doc("<a/>") + "<!-- FAKEafter -->")
    assert result.text == doc("<a/>")


def test_comments_are_refused_in_refuse_mode() -> None:
    refused(doc("<a><!-- x --></a>"), RefusalReason.UNPARSABLE_LINE, on_unparsable="refuse")


def test_pem_blocks_in_any_element_are_replaced_and_the_xml_stays_valid() -> None:
    pem = "-----BEGIN CERTIFICATE-----\nMIIFAKEFAKEFAKE\n-----END CERTIFICATE-----"
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEYFAKE\n-----END RSA PRIVATE KEY-----"  # SYNTHETIC
    source = doc(
        f'<certificate><entry name="c"><public-key>{pem}</public-key><private-key>{key}</private-key><description>{pem}</description></entry></certificate>'
    )
    result = redact(source)
    assert "MIIFAKE" not in result.text
    assert "BEGIN" not in result.text
    ElementTree.fromstring(result.text)
    assert result.text.count("[redacted:") == 3
    assert result.report.replacements == {"certificate": 2, "private-key": 1}


def test_redacting_twice_changes_nothing() -> None:
    source = doc(
        "<a><phash>FAKEidem</phash><b><key-index>1</key-index></b><c>x</c><pre-shared-key><key>FAKEidem2</key></pre-shared-key></a>"
    )
    once = redact(source)
    twice = redact(once.text)
    assert twice.text == once.text
    assert twice.report.dropped_lines == ()


def test_output_is_deterministic() -> None:
    source = doc("<a><phash>FAKEdet</phash><secret>FAKEdet2</secret></a>")
    assert redact(source).text == redact(source).text


# --- refusals ------------------------------------------------------------------------------

NOT_XML = [
    "",
    "   \n",
    "set deviceconfig system hostname fw1\n",
    "hostname fw1\n",
    "<response><result>",
    "<a><b></a></b>",
    "<a></a><b></b>",
    "<a>&undefined;</a>",
    "<a>\x01</a>",
    "<a>text",
    "plain text <a/>",
    '<a b="1" b="2"/>',
    "<a b=1/>",
]


@pytest.mark.parametrize("text", NOT_XML)
def test_text_that_is_not_one_xml_document_is_refused(text: str) -> None:
    refused(text)


def test_a_lone_surrogate_is_refused() -> None:
    refused("<a>\ud800</a>")


def test_non_text_and_binary_are_refused_by_the_engine() -> None:
    with pytest.raises(RedactionRefused) as caught:
        engine().redact(Vendor.PANOS, b"<a/>")  # type: ignore[arg-type]
    assert caught.value.reason is RefusalReason.NOT_TEXT
    with pytest.raises(RedactionRefused) as caught:
        engine().redact(Vendor.PANOS, "<a>\x00</a>")
    assert caught.value.reason is RefusalReason.BINARY


DTD_ATTACKS = [
    '<!DOCTYPE a [<!ENTITY x "FAKEent">]><a>&x;</a>',
    '<!DOCTYPE a SYSTEM "http://example.com/a.dtd"><a/>',
    '<!DOCTYPE a [<!ENTITY % p "x">]><a/>',
    '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><lolz>&lol2;</lolz>',
    '<!DOCTYPE a [<!ENTITY ext SYSTEM "file:///etc/passwd">]><a>&ext;</a>',
    "<!DOCTYPE a><a/>",
]


@pytest.mark.parametrize("text", DTD_ATTACKS)
def test_a_document_type_declaration_is_refused_before_any_entity_is_defined(text: str) -> None:
    refused(text)


def test_processing_instructions_are_refused() -> None:
    refused(doc("<a><?php secret ?></a>"))
    refused('<?xml-stylesheet href="x"?>' + doc("<a/>"))


def test_text_between_elements_is_refused() -> None:
    exc = refused(doc("<a>\n<b>1</b> stray FAKEtext\n<c/></a>"))
    assert exc.detail == "line 1"
    refused(doc("<a>lead<b/></a>"))
    refused(doc("<a><b/><![CDATA[FAKEcdata]]></a>"))


def test_whitespace_between_elements_is_fine() -> None:
    redact(doc("<a>\n  <b/>\n\t<c/>\r\n</a>"))


@pytest.mark.parametrize(
    "attribute",
    [
        "password",
        "secret",
        "key",
        "api-key",
        "pre-shared-key",
        "community",
        "token",
        "phash",
        "psk",
        "my-secret",
        "Password",
    ],
)
def test_an_attribute_named_like_a_secret_refuses_the_configuration(attribute: str) -> None:
    exc = refused(doc(f'<a><entry name="n" {attribute}="FAKEattr"/></a>'))
    assert "FAKEattr" not in str(exc)


def test_an_attribute_named_like_a_secret_but_empty_or_redacted_is_fine() -> None:
    redact(doc('<a><entry password="" key="[redacted:generic-secret:1]"/></a>'))


def test_nesting_deeper_than_any_real_configuration_is_refused() -> None:
    ok = "<a>" * 200 + "</a>" * 200
    redact(ok)
    refused("<a>" * 300 + "</a>" * 300)


def test_refusals_carry_no_configuration_text() -> None:
    for text in (
        doc("<a>FAKEsecretword stray<b/></a>"),
        "FAKEsecretword",
        doc('<a password="FAKEsecretword"/>'),
    ):
        exc = refused(text)
        assert "FAKEsecretword" not in str(exc)
        assert exc.__cause__ is None
        assert exc.__context__ is None or "FAKEsecretword" not in str(exc.__context__)


# --- the engine's independent checks still apply -------------------------------------------


def test_a_secret_copied_into_free_text_refuses_the_configuration() -> None:
    exc = refused(
        doc(
            "<a><phash>FAKEcopied-hash-value</phash><description>old value FAKEcopied-hash-value</description></a>"
        ),
        RefusalReason.LEFTOVER_SECRET,
    )
    assert exc.detail == "password-hash"


def test_an_escaped_copy_of_a_secret_refuses_the_configuration() -> None:
    exc = refused(
        doc(
            "<a><password>FAKE&amp;pw&lt;x</password><description>FAKE&amp;pw&lt;x</description></a>"
        ),
        RefusalReason.LEFTOVER_SECRET,
    )
    assert exc.detail == "user-password"


def test_an_escaped_copy_in_an_attribute_refuses_the_configuration() -> None:
    refused(
        doc('<a><password>FAKE"pw&amp;1</password><d note="FAKE&quot;pw&amp;1"/></a>'),
        RefusalReason.LEFTOVER_SECRET,
    )


def test_a_short_secret_that_is_an_ordinary_word_refuses_the_configuration() -> None:
    refused(doc("<a><secret>yes</secret><enabled>yes</enabled></a>"), RefusalReason.LEFTOVER_SECRET)


# --- a rule that fails is never silent -----------------------------------------------------


def test_a_broken_scan_refuses_rather_than_passing_text(monkeypatch: pytest.MonkeyPatch) -> None:
    import terminus.redact.panos as module

    def boom(*_: object) -> None:
        raise RuntimeError("FAKEleak in message")

    monkeypatch.setattr(module, "_scan", boom)
    exc = refused(doc("<a/>"), RefusalReason.REDACTOR_FAILED)
    assert exc.detail == "RuntimeError"
    assert "FAKEleak" not in str(exc)


def test_the_output_is_audited_by_a_second_parse(monkeypatch: pytest.MonkeyPatch) -> None:
    import terminus.redact.panos as module

    real = module._scan  # noqa: SLF001
    calls: list[int] = []

    def sabotaged(text: str, session: object) -> object:
        calls.append(1)
        data, findings = real(text, session)  # type: ignore[arg-type]
        if len(calls) == 1:
            return data, []  # the first scan "finds nothing", so a secret would be left
        return data, findings

    monkeypatch.setattr(module, "_scan", sabotaged)
    exc = refused(doc("<a><phash>FAKEaudit</phash></a>"), RefusalReason.REDACTOR_FAILED)
    assert exc.detail == "audit"
    assert len(calls) == 2


# --- a complete synthetic configuration ----------------------------------------------------

FULL = """<response status="success" code="19"><result total-count="1" count="1">
<config version="10.1.0" urldb="paloaltonetworks" detail-version="10.1.0">
  <mgt-config>
    <users>
      <entry name="admin">
        <phash>$5$FAKEsalt$notarealhashvalue0001</phash>
        <permissions><role-based><superuser>yes</superuser></role-based></permissions>
        <public-key>c3NoLXJzYSBGQUtFRlVMTDAx</public-key>
      </entry>
      <entry name="auditor">
        <phash>$5$FAKEsalt$notarealhashvalue0002</phash>
        <password-profile>strict</password-profile>
      </entry>
    </users>
    <password-complexity><enabled>yes</enabled><minimum-length>14</minimum-length></password-complexity>
  </mgt-config>
  <shared>
    <authentication-profile>
      <entry name="radius-auth"><method><radius><server-profile>corp-radius</server-profile></radius></method></entry>
    </authentication-profile>
    <server-profile>
      <radius><entry name="corp-radius"><server><entry name="r1"><ip-address>192.0.2.10</ip-address><port>1812</port><secret>-FAKEradiussecret01</secret></entry></server></entry></radius>
      <tacplus><entry name="corp-tac"><server><entry name="t1"><address>192.0.2.11</address><secret>-FAKEtacsecret0001</secret></entry></server></entry></tacplus>
      <ldap><entry name="corp-ldap"><server><entry name="l1"><address>192.0.2.12</address></entry></server><bind-dn>cn=svc,dc=example,dc=com</bind-dn><bind-password>-FAKEldappassword01</bind-password></entry></ldap>
    </server-profile>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <deviceconfig>
        <system>
          <hostname>fw1.example.com</hostname>
          <snmp-setting><access-setting><version><v2c><snmp-community-string>FAKEcommunity01</snmp-community-string></v2c></version></access-setting></snmp-setting>
          <ntp-servers><primary-ntp-server><ntp-server-address>192.0.2.123</ntp-server-address></primary-ntp-server></ntp-servers>
        </system>
      </deviceconfig>
      <network>
        <ike>
          <gateway>
            <entry name="to-branch">
              <authentication><pre-shared-key><key>-FAKEpresharedkey001</key></pre-shared-key></authentication>
              <peer-address><ip>203.0.113.5</ip></peer-address>
            </entry>
          </gateway>
        </ike>
        <tunnel><ipsec><entry name="to-branch"><auto-key><ike-gateway><entry name="to-branch"/></ike-gateway></auto-key><tunnel-interface>tunnel.1</tunnel-interface></entry></ipsec></tunnel>
        <virtual-router>
          <entry name="default">
            <protocol><bgp><enable>yes</enable><auth-profile><entry name="peer-auth"><secret>-FAKEbgpsecret00001</secret></entry></auth-profile></bgp></protocol>
          </entry>
        </virtual-router>
      </network>
      <vsys>
        <entry name="vsys1">
          <zone><entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry></zone>
          <certificate><entry name="web"><common-name>fw1.example.com</common-name><private-key>-FAKEcertprivatekey1</private-key></entry></certificate>
          <rulebase><security><rules>
            <entry name="web-out"><from><member>trust</member></from><to><member>untrust</member></to><source><member>10.1.0.0/24</member></source><destination><member>any</member></destination><application><member>ssl</member></application><action>allow</action></entry>
          </rules></security></rulebase>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
</result></response>
"""  # SYNTHETIC

FULL_SECRETS = (
    "$5$FAKEsalt$notarealhashvalue0001",
    "$5$FAKEsalt$notarealhashvalue0002",
    "c3NoLXJzYSBGQUtFRlVMTDAx",
    "-FAKEradiussecret01",
    "-FAKEtacsecret0001",
    "-FAKEldappassword01",
    "FAKEcommunity01",
    "-FAKEpresharedkey001",
    "-FAKEbgpsecret00001",
    "-FAKEcertprivatekey1",
)


def test_a_full_synthetic_configuration() -> None:
    result = redact(FULL)
    for secret in FULL_SECRETS:
        assert secret not in result.text
    assert result.report.dropped_lines == ()
    assert result.report.replacements == {
        "password-hash": 2,
        "ssh-public-key": 1,
        "radius-key": 1,
        "tacacs-key": 1,
        "user-password": 1,
        "snmp-community": 1,
        "pre-shared-key": 1,
        "generic-secret": 1,
        "private-key": 1,
    }
    # Everything that is not a secret is exactly as collected.
    expected = FULL
    for secret in FULL_SECRETS:
        expected = expected.replace(secret, "§")
    assert PLACEHOLDER.sub("§", result.text) == expected
    assert structure(result.text) == structure(FULL)
    for kept in (
        "fw1.example.com",
        "192.0.2.10",
        "203.0.113.5",
        "strict",
        "ethernet1/1",
        "web-out",
        "10.1.0.0/24",
        "<minimum-length>14</minimum-length>",
    ):
        assert kept in result.text


def test_the_shipped_engine_redacts_panos() -> None:
    result = redact_config(Vendor.PANOS, doc("<a><phash>FAKEshipped</phash></a>"))
    assert result.text == doc("<a><phash>[redacted:password-hash:1]</phash></a>")
    assert result.report.vendor is Vendor.PANOS


def test_the_panos_redactor_refuses_to_serve_another_vendor() -> None:
    with pytest.raises(ValueError, match="another vendor"):
        ConfigRedactor(RedactionSettings(), {Vendor.IOS: PanosRedactor()})


def test_the_placeholder_form_has_no_angle_brackets_and_is_stable_text() -> None:
    redactor = PanosRedactor()
    assert redactor.vendor is Vendor.PANOS
    assert "<" not in redactor.placeholder_template
    assert ">" not in redactor.placeholder_template


def test_every_secret_kind_used_exists() -> None:
    for kind in KIND.findall(redact(FULL).text):
        assert SecretKind(kind)


# --- hostile input ---------------------------------------------------------------------------


def test_a_large_flat_configuration_is_handled_quickly() -> None:
    entries = "".join(
        f'<entry name="e{i}"><phash>FAKEhash{i:06d}</phash><d>v{i}</d></entry>' for i in range(3000)
    )
    started = time.monotonic()
    result = redact(doc(f"<users>{entries}</users>"))
    assert time.monotonic() - started < 20
    assert "FAKEhash" not in result.text
    assert result.report.distinct_secrets == {"password-hash": 3000}


def test_a_value_made_to_look_like_markup_stays_inside_its_element() -> None:
    result = redact(
        doc("<a><password>&lt;/password&gt;&lt;phash&gt;FAKEinj&lt;/phash&gt;</password></a>")
    )
    assert result.text == doc("<a><password>[redacted:user-password:1]</password></a>")


def test_a_cdata_end_marker_lookalike_cannot_split_a_value() -> None:
    result = redact(doc("<a><password><![CDATA[FAKE]]]]><![CDATA[>tail]]></password></a>"))
    assert result.text == doc("<a><password>[redacted:user-password:1]</password></a>")


# --- seeded fuzz -----------------------------------------------------------------------------

SECRET_NAMES = [
    "phash",
    "password",
    "bind-password",
    "secret",
    "authpwd",
    "privpwd",
    "snmp-community-string",
    "pre-shared-key",
    "key",
    "private-key",
    "public-key",
    "api-key",
    "passphrase",
    "psk",
]
NEUTRAL_NAMES = [
    "entry",
    "member",
    "hostname",
    "action",
    "from",
    "to",
    "source",
    "application",
    "zone",
    "ip-netmask",
    "port",
    "enable",
    "description",
    "name",
    "tag",
]
DROP_NAMES = ["key-index", "credentials", "password-reset", "token-ttl", "my-keys"]
ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$-_./=+é✓ "
ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}


def _value(rng: random.Random, tag: str) -> tuple[str, str]:
    """(decoded value, XML spelling)."""
    core = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(8, 20))).strip() or "FAKEvalue1"
    value = f"FZ{tag}{core}"
    pieces = []
    for ch in value:
        if rng.random() < 0.08:
            ch2 = rng.choice("&<>")
            value = value.replace(ch, ch, 1)
            pieces.append(ESCAPES[ch2])
            value += ch2
            continue
        pieces.append(ch)
    spelled = "".join(pieces)
    if rng.random() < 0.15:
        spelled = f"<![CDATA[{spelled}]]>"
        spelled = spelled.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
    return value, spelled


def _build(
    rng: random.Random, depth: int, secrets: list[str], neutral: list[str], counter: list[int]
) -> str:
    kids = []
    for _ in range(rng.randint(1, 4)):
        counter[0] += 1
        tag = f"{counter[0]:04d}"
        roll = rng.random()
        if roll < 0.3:
            name = rng.choice(SECRET_NAMES)
            value, spelled = _value(rng, tag)
            secrets.append(value)
            kids.append(f"<{name}>{spelled}</{name}>")
        elif roll < 0.4:
            name = rng.choice(DROP_NAMES)
            value, spelled = _value(rng, tag)
            secrets.append(value)
            kids.append(f"<{name}>{spelled}</{name}>")
        elif roll < 0.7 or depth >= 4:
            name = rng.choice(NEUTRAL_NAMES)
            text = f"n{tag}"
            neutral.append(text)
            sep = rng.choice(["", "\n", " "])
            kids.append(f'<{name} id="{tag}">{text}</{name}>{sep}')
        else:
            name = rng.choice(["entry", "zone", "network", "rules"])
            kids.append(
                f'<{name} name="c{tag}">{_build(rng, depth + 1, secrets, neutral, counter)}</{name}>'
            )
        if rng.random() < 0.2:
            kids.append(rng.choice(["<empty/>", "<password/>", "<secret></secret>", "\n  "]))
    return "".join(kids)


@pytest.mark.parametrize("seed", range(150))
def test_fuzz_random_documents(seed: int) -> None:
    rng = random.Random(seed)
    secrets: list[str] = []
    neutral: list[str] = []
    source = doc(_build(rng, 0, secrets, neutral, [0]))
    try:
        result = redact(source)
    except RedactionRefused as exc:
        # The only legitimate refusal for these documents is a short value that is also an
        # ordinary word elsewhere; the generated values are long and unique.
        raise AssertionError(f"refused: {exc}") from exc
    for secret in secrets:
        assert secret not in result.text
        assert secret.replace("&", "&amp;") not in result.text
    for text in neutral:
        assert f">{text}<" in result.text
    ElementTree.fromstring(result.text)
    again = redact(result.text)
    assert again.text == result.text
    assert (
        again.report.total_replacements == 0
        or again.report.total_replacements == result.report.total_replacements
    )


def test_fuzz_random_damage_never_leaks_or_crashes() -> None:
    """Cut, duplicate and corrupt a real-shaped document: refuse or redact, never leak."""
    rng = random.Random(2024)
    base = FULL
    survived = 0
    for _ in range(600):
        text = base
        for _ in range(rng.randint(1, 4)):
            op = rng.choice(["cut", "dup", "junk", "swap"])
            i = rng.randrange(len(text))
            j = min(len(text), i + rng.randint(1, 80))
            if op == "cut":
                text = text[:i] + text[j:]
            elif op == "dup":
                text = text[:j] + text[i:j] + text[j:]
            elif op == "junk":
                text = (
                    text[:i]
                    + rng.choice(
                        [
                            "<",
                            ">",
                            "&",
                            "<!--",
                            "]]>",
                            "<![CDATA[",
                            "\x01",
                            '"',
                            "/>",
                            "<?",
                            "<!DOCTYPE",
                        ]
                    )
                    + text[i:]
                )
            else:
                text = text[:i] + text[j:] + text[i:j]
        with contextlib.suppress(RedactionRefused):
            result = redact(text)
            survived += 1
            for secret in FULL_SECRETS:
                assert secret not in result.text
            ElementTree.fromstring(result.text)
    assert survived > 0


# --- gaps found by mutating the rules ------------------------------------------------------


def test_a_comment_at_the_start_of_a_secret_does_not_hide_it() -> None:
    result = redact(
        doc(
            "<a><password><!-- c -->FAKEafter</password><phash><!-- c --><![CDATA[FAKEcd]]></phash></a>"
        )
    )
    assert result.text == doc(
        "<a><password>[redacted:user-password:1]</password><phash>[redacted:password-hash:1]</phash></a>"
    )


def test_the_declared_encoding_cannot_make_a_copy_of_a_secret_invisible() -> None:
    # Read as Latin-1, the two bytes of "é" would be two other characters and the copy in
    # the description would not be recognised as the secret.
    source = '<?xml version="1.0" encoding="ISO-8859-1"?>' + doc(
        "<a><password>FAKEé-secret</password><description>FAKEé-secret</description></a>"
    )
    refused(source, RefusalReason.LEFTOVER_SECRET)


def test_an_ampersand_copy_is_found_when_a_quote_is_left_unescaped() -> None:
    refused(
        doc("<a><password>FAKE&amp;pw'x</password><description>FAKE&amp;pw'x</description></a>"),
        RefusalReason.LEFTOVER_SECRET,
    )


def test_a_numeric_reference_copy_of_a_quote_is_found() -> None:
    refused(
        doc(
            "<a><password>FAKE'pw&amp;y</password><description>FAKE&#39;pw&amp;y</description></a>"
        ),
        RefusalReason.LEFTOVER_SECRET,
    )
    refused(
        doc(
            "<a><password>FAKE'pw&amp;y</password><description>FAKE&apos;pw&amp;y</description></a>"
        ),
        RefusalReason.LEFTOVER_SECRET,
    )


@pytest.mark.parametrize(
    ("element", "kind"),
    [
        ("admin-phash", "password-hash"),
        ("ike-psk", "pre-shared-key"),
        ("local-passwd", "user-password"),
        ("snmp-community-string", "snmp-community"),
    ],
)
def test_names_that_end_like_a_secret_are_replaced_wherever_they_stand(
    element: str, kind: str
) -> None:
    result = redact(doc(f"<a><{element}>FAKEvalue-1</{element}></a>"))
    assert result.text == doc(f"<a><{element}>[redacted:{kind}:1]</{element}></a>")


@pytest.mark.parametrize(
    "element",
    [
        "passphrase-hint",
        "passwd-hint",
        "pwd-hint",
        "preshared-thing",
        "psk-hint",
        "phash-info",
        "secret-hint",
        "credential-ref",
        "token-ttl",
        "pre-shared-hint",
    ],
)
def test_names_that_merely_contain_a_secret_word_are_dropped(element: str) -> None:
    result = redact(doc(f"<a><{element}>FAKEvalue-2</{element}></a>"))
    assert result.text == doc("<a></a>")
    assert result.report.dropped_lines == (1,)


def test_a_namespace_prefix_does_not_change_which_names_are_kept() -> None:
    source = doc("<a><p:key-id>3</p:key-id><p:password-profile>pp</p:password-profile></a>")
    assert redact(source).text == source


def test_a_community_leaf_inside_snmp_is_redacted_and_outside_it_is_dropped() -> None:
    assert redact(
        doc("<snmp-trap><community>FAKEc-1</community></snmp-trap>")
    ).report.replacements == {"snmp-community": 1}
    result = redact(doc("<routing><community>FAKEc-2</community></routing>"))
    assert result.report.replacements == {}
    assert result.report.dropped_lines == (1,)
