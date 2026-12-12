"""Tests for the redaction framework: engine, PEM pass, line base class and session.

The toy redactor below is a stand-in for a vendor's rules. Its secrets are obviously fake.
"""

import pickle
import random
import re
from collections.abc import Callable
from typing import cast

import pytest

from terminus.gateway.policy import Vendor
from terminus.redact import (
    CiscoRedactor,
    ConfigRedactor,
    LineRedactor,
    RedactedConfig,
    RedactionRefused,
    RedactionReport,
    RedactionSession,
    RefusalReason,
    SecretKind,
    UnparsableLine,
)
from terminus.settings import RedactionSettings

COMMUNITY = "FAKE-cstring-not-real"
ENABLE = "FAKE-enable-not-real"
USERPW = "FAKE-userpass-not-real"
PSK = "FAKE-psk-not-real"

_COMMUNITY_LINE = re.compile(r"^snmp-server community (?P<secret>\S+)( .*)?$")  # SYNTHETIC
_HOST_LINE = re.compile(r"^snmp-server host \S+ version \S+ (?P<secret>\S+)$")
_ENABLE_LINE = re.compile(r"^enable secret (?P<secret>\S+)$")
_USER_LINE = re.compile(r"^username \S+ password (?P<secret>\S+)$")
_BARE_KEY_LINE = re.compile(r"^radius-server key\s*$")


class ToyRedactor(LineRedactor):
    """Redacts four kinds of line the way a vendor redactor would."""

    vendor = Vendor.IOS
    sensitive_pattern = re.compile(r"\b(password|secret|community|key)\b")

    def redact_line(self, line: str, session: RedactionSession) -> str:
        rules = (
            (_COMMUNITY_LINE, SecretKind.SNMP_COMMUNITY),
            (_HOST_LINE, SecretKind.SNMP_COMMUNITY),
            (_ENABLE_LINE, SecretKind.ENABLE_SECRET),
            (_USER_LINE, SecretKind.USER_PASSWORD),
        )
        for pattern, kind in rules:
            match = pattern.match(line)
            if match:
                return session.redact_group(line, match, "secret", kind)
        if _BARE_KEY_LINE.match(line):
            raise UnparsableLine
        return line


class WholeTextRedactor:
    """A non-line redactor built from a function, to exercise the Protocol path."""

    vendor = Vendor.PANOS
    placeholder_template = "[redacted:{kind}:{n}]"

    def __init__(self, fn: Callable[[str, RedactionSession], str]) -> None:
        self.fn = fn

    def redact(self, text: str, session: RedactionSession) -> str:
        return self.fn(text, session)


def engine(**overrides: object) -> ConfigRedactor:
    settings = RedactionSettings(**overrides)  # type: ignore[arg-type]
    return ConfigRedactor(settings, {Vendor.IOS: ToyRedactor()})


def run(text: str, **overrides: object) -> RedactedConfig:
    return engine(**overrides).redact(Vendor.IOS, text)


BASIC = (
    "hostname edge1.example.com\n"
    f"enable secret {ENABLE}\n"
    f"username audit password {USERPW}\n"
    f"snmp-server community {COMMUNITY} RO\n"  # SYNTHETIC
    f"snmp-server host 192.0.2.10 version 2c {COMMUNITY}\n"
    "interface Gi0/1\n"
    " ip address 10.0.0.1 255.255.255.0\n"
)


# --- the happy path ----------------------------------------------------------------------


def test_secrets_are_replaced_and_everything_else_kept() -> None:
    result = run(BASIC)
    assert result.text == (
        "hostname edge1.example.com\n"
        "enable secret <redacted:enable-secret:1>\n"
        "username audit password <redacted:user-password:1>\n"
        "snmp-server community <redacted:snmp-community:1> RO\n"
        "snmp-server host 192.0.2.10 version 2c <redacted:snmp-community:1>\n"
        "interface Gi0/1\n"
        " ip address 10.0.0.1 255.255.255.0\n"
    )
    for secret in (COMMUNITY, ENABLE, USERPW):
        assert secret not in result.text


def test_same_secret_same_placeholder_different_secrets_different_numbers() -> None:
    text = "snmp-server community AAAA-fake RO\nsnmp-server community BBBB-fake RW\n"  # SYNTHETIC
    text += "snmp-server community AAAA-fake RO\n"  # SYNTHETIC
    out = run(text).text.splitlines()
    assert out[0] == out[2] == "snmp-server community <redacted:snmp-community:1> RO"
    assert out[1] == "snmp-server community <redacted:snmp-community:2> RW"


def test_numbering_is_per_kind() -> None:
    out = run("enable secret AAAA-fake\nusername a password AAAA-fake\n").text
    assert "<redacted:enable-secret:1>" in out
    assert "<redacted:user-password:1>" in out


def test_output_is_deterministic() -> None:
    assert run(BASIC) == run(BASIC)


def test_report_counts_per_kind_without_values() -> None:
    report = run(BASIC).report
    assert report.vendor is Vendor.IOS
    assert report.replacements == {
        "enable-secret": 1,
        "user-password": 1,
        "snmp-community": 2,
    }
    assert report.distinct_secrets == {
        "enable-secret": 1,
        "user-password": 1,
        "snmp-community": 1,
    }
    assert report.total_replacements == 4
    assert report.dropped_lines == ()
    blob = repr(report) + str(report.to_dict())
    for secret in (COMMUNITY, ENABLE, USERPW):
        assert secret not in blob


def test_report_dict_is_stable_and_json_ready() -> None:
    assert list(run(BASIC).report.to_dict()["replacements"]) == [  # type: ignore[call-overload]
        "enable-secret",
        "snmp-community",
        "user-password",
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", ""),
        ("hostname a", "hostname a"),
        ("hostname a\n", "hostname a\n"),
        ("hostname a\r\nhostname b\r\n", "hostname a\r\nhostname b\r\n"),
        ("hostname a\rhostname b", "hostname a\rhostname b"),
        ("\n\nhostname a\n\n", "\n\nhostname a\n\n"),
        (" tab\tinside\n", " tab\tinside\n"),
        ("description café uplink\n", "description café uplink\n"),
    ],
)
def test_line_endings_and_plain_text_are_preserved(text: str, expected: str) -> None:
    assert run(text).text == expected


def test_secret_on_crlf_and_cr_lines() -> None:
    out = run(f"enable secret {ENABLE}\r\nenable secret {ENABLE}\r").text
    assert out == "enable secret <redacted:enable-secret:1>\r\n" * 1 + (
        "enable secret <redacted:enable-secret:1>\r"
    )


def test_redacting_redacted_text_changes_nothing() -> None:
    once = run(BASIC).text
    again = run(once)
    assert again.text == once
    assert again.report.total_replacements == 0
    assert again.report.distinct_secrets == {}
    assert again.report.dropped_lines == ()


# --- the RedactedConfig guard ------------------------------------------------------------


def test_redacted_config_cannot_be_built_by_hand() -> None:
    report = RedactionReport(Vendor.IOS, {}, {})
    with pytest.raises(TypeError):
        RedactedConfig("enable secret FAKE-raw-not-real\n", report)
    with pytest.raises(TypeError):
        RedactedConfig("x", report, object())


def test_redacted_config_is_immutable() -> None:
    result = run("hostname a\n")
    with pytest.raises(AttributeError):
        result.text = "other"  # type: ignore[misc]


# --- refusals before any rule runs -------------------------------------------------------


@pytest.mark.parametrize("bad", [b"enable secret x", None, 12, ["a"]])
def test_non_text_is_refused(bad: object) -> None:
    with pytest.raises(RedactionRefused) as exc:
        engine().redact(Vendor.IOS, bad)  # type: ignore[arg-type]
    assert exc.value.reason is RefusalReason.NOT_TEXT


def test_nul_is_refused() -> None:
    with pytest.raises(RedactionRefused) as exc:
        run("hostname a\x00\nenable secret x\n")
    assert exc.value.reason is RefusalReason.BINARY


def test_oversize_is_refused_not_truncated() -> None:
    with pytest.raises(RedactionRefused) as exc:
        run("hostname a\n" * 10, max_config_bytes=50)
    assert exc.value.reason is RefusalReason.TOO_LARGE


def test_size_limit_counts_bytes_not_characters() -> None:
    text = "é" * 30  # 30 characters, 60 bytes
    with pytest.raises(RedactionRefused):
        run(text, max_config_bytes=40)
    assert run(text, max_config_bytes=60).text == text


def test_vendor_without_redactor_is_refused() -> None:
    with pytest.raises(RedactionRefused) as exc:
        engine().redact(Vendor.PANOS, "<config/>")
    assert exc.value.reason is RefusalReason.NO_REDACTOR


def test_every_vendor_has_shipped_rules() -> None:
    assert set(ConfigRedactor()._redactors) == set(Vendor)  # noqa: SLF001


def test_a_vendor_without_rules_is_refused_not_passed_through() -> None:
    # Fail closed: a vendor that is not registered is never passed through unredacted.
    engine = ConfigRedactor(RedactionSettings(), {Vendor.ASA: CiscoRedactor(Vendor.ASA)})
    for vendor in Vendor:
        if vendor is Vendor.ASA:
            continue
        with pytest.raises(RedactionRefused) as exc:
            engine.redact(vendor, "hostname a\n")
        assert exc.value.reason is RefusalReason.NO_REDACTOR


# --- engine wiring is validated ------------------------------------------------------------


def test_redactor_under_wrong_vendor_is_rejected() -> None:
    with pytest.raises(ValueError, match="another vendor"):
        ConfigRedactor(RedactionSettings(), {Vendor.ASA: ToyRedactor()})


@pytest.mark.parametrize(
    "bad",
    [
        {"on_unparsable": "keep"},
        {"on_unparsable": ""},
        {"max_config_bytes": 0},
        {"max_line_length": 0},
        {"leftover_check_whole_word_below": -1},
    ],
)
def test_bad_settings_are_rejected(bad: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r"on_unparsable|limits|negative"):
        engine(**bad)


@pytest.mark.parametrize(
    "template",
    [
        "",
        "redacted",
        "<redacted:{kind}>",
        "<redacted:{n}>",
        "<{kind}:{kind}:{n}>",
        "<redacted: {kind}:{n}>",
        "<{kind}:{n}:{other}>",
        "<redacted:{kind}:{n}:{{>",
        "<rédacted:{kind}:{n}>",
        "<r\nedacted:{kind}:{n}>",
    ],
)
def test_bad_placeholder_templates_are_rejected(template: str) -> None:
    redactor = WholeTextRedactor(lambda text, session: text)
    redactor.placeholder_template = template
    with pytest.raises(ValueError, match="template"):
        ConfigRedactor(RedactionSettings(), {Vendor.PANOS: redactor})


# --- a failing or lying redactor never lets text through -------------------------------------


def test_rule_exception_refuses_without_leaking_its_message() -> None:
    leaked = "FAKE-leaky-not-real"

    def boom(text: str, session: RedactionSession) -> str:
        raise ValueError(f"cannot parse {leaked}")

    redactor = ConfigRedactor(RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(boom)})
    with pytest.raises(RedactionRefused) as exc:
        redactor.redact(Vendor.PANOS, f"password {leaked}\n")
    assert exc.value.reason is RefusalReason.REDACTOR_FAILED
    assert exc.value.detail == "ValueError"
    assert leaked not in str(exc.value)
    assert exc.value.__context__ is None
    assert exc.value.__cause__ is None


@pytest.mark.parametrize("bad", [None, b"bytes", 3, ["a"]])
def test_rule_returning_non_text_is_refused(bad: object) -> None:
    redactor = ConfigRedactor(
        RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(lambda t, s: cast(str, bad))}
    )
    with pytest.raises(RedactionRefused) as exc:
        redactor.redact(Vendor.PANOS, "x\n")
    assert exc.value.reason is RefusalReason.REDACTOR_FAILED


def test_empty_secret_from_a_rule_is_a_rule_failure() -> None:
    def rule(text: str, session: RedactionSession) -> str:
        session.replace(SecretKind.API_KEY, "")
        return text

    redactor = ConfigRedactor(RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(rule)})
    with pytest.raises(RedactionRefused) as exc:
        redactor.redact(Vendor.PANOS, "x\n")
    assert exc.value.reason is RefusalReason.REDACTOR_FAILED


def test_rule_that_misses_a_second_occurrence_is_caught_by_the_engine() -> None:
    # Replaces the first copy of the secret and forgets the second.
    def partial(text: str, session: RedactionSession) -> str:
        placeholder = session.replace(SecretKind.API_KEY, "FAKE-twice-not-real")
        return text.replace("FAKE-twice-not-real", placeholder, 1)

    redactor = ConfigRedactor(RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(partial)})
    with pytest.raises(RedactionRefused) as exc:
        redactor.redact(Vendor.PANOS, "a FAKE-twice-not-real\nb FAKE-twice-not-real\n")
    assert exc.value.reason is RefusalReason.LEFTOVER_SECRET
    assert exc.value.detail == "api-key"
    assert "FAKE-twice" not in str(exc.value)


def test_toy_rules_that_forget_a_place_are_refused() -> None:
    # The community also appears on a line shape the toy rules do not know.
    text = f"snmp-server community {COMMUNITY} RO\nsnmp-server contact {COMMUNITY}\n"  # SYNTHETIC
    with pytest.raises(RedactionRefused) as exc:
        run(text)
    assert exc.value.reason is RefusalReason.LEFTOVER_SECRET


def test_leftover_in_a_different_case_is_not_claimed_found() -> None:
    # Documented limit: the check is exact. Rules must cover other spellings themselves.
    text = f"snmp-server community {COMMUNITY} RO\nremark {COMMUNITY.upper()}\n"  # SYNTHETIC
    assert COMMUNITY.upper() in run(text).text


def test_rule_that_reintroduces_armour_is_refused() -> None:
    redactor = ConfigRedactor(
        RedactionSettings(),
        {Vendor.PANOS: WholeTextRedactor(lambda t, s: t + "\n---- BEGIN SSH2 PUBLIC KEY ----\n")},
    )
    with pytest.raises(RedactionRefused) as exc:
        redactor.redact(Vendor.PANOS, "x\n")
    assert exc.value.reason is RefusalReason.LEFTOVER_ARMOUR


def test_refusals_from_rules_pass_through_unchanged() -> None:
    def rule(text: str, session: RedactionSession) -> str:
        raise RedactionRefused(RefusalReason.UNPARSABLE_LINE, "line 4")

    redactor = ConfigRedactor(RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(rule)})
    with pytest.raises(RedactionRefused) as exc:
        redactor.redact(Vendor.PANOS, "x\n")
    assert exc.value.detail == "line 4"


def test_secret_equal_to_placeholder_text_does_not_cause_false_refusal() -> None:
    # A secret that is the word "redacted", a kind name or a bare digit must still work.
    for value in ("redacted", "snmp-community", "1"):
        text = f"snmp-server community {value} RO\nenable secret {value}\n"  # SYNTHETIC
        out = run(text).text
        assert "<redacted:snmp-community:1>" in out
        assert "<redacted:enable-secret:1>" in out


# --- short secrets are checked as whole words --------------------------------------------


def test_text_either_side_of_a_placeholder_is_not_joined_into_a_false_leftover() -> None:
    def rule(text: str, session: RedactionSession) -> str:
        first = session.replace(SecretKind.API_KEY, "abcdefgh")
        second = session.replace(SecretKind.PASSWORD_HASH, "zzzzzzzz")
        return f"{first} abcd{second}efgh"

    redactor = ConfigRedactor(RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(rule)})
    assert redactor.redact(Vendor.PANOS, "x").text.startswith("[redacted:api-key:1]")


def test_secret_equal_to_a_config_keyword_is_refused_not_mangled() -> None:
    # Fail closed: the word "community" still appears in the text, so it cannot be told
    # apart from a leftover copy of the secret.
    with pytest.raises(RedactionRefused) as exc:
        run("snmp-server community community RO\n")  # SYNTHETIC
    assert exc.value.reason is RefusalReason.LEFTOVER_SECRET


def test_short_secret_elsewhere_as_a_word_is_refused() -> None:
    with pytest.raises(RedactionRefused) as exc:
        run("snmp-server community ro RO\nsnmp-server contact ro\n")  # SYNTHETIC
    assert exc.value.reason is RefusalReason.LEFTOVER_SECRET


def test_short_secret_inside_other_words_is_not_a_leftover() -> None:
    text = "snmp-server community ro RO\nrouter ospf 1\n description protocol\n"  # SYNTHETIC
    out = run(text).text
    assert "router ospf 1" in out
    assert "description protocol" in out


def test_long_secret_is_found_inside_a_longer_token() -> None:
    text = f"snmp-server community {COMMUNITY} RO\nremark x{COMMUNITY}y\n"  # SYNTHETIC
    with pytest.raises(RedactionRefused):
        run(text)


def test_whole_word_threshold_is_a_setting() -> None:
    text = "snmp-server community ro RO\nsnmp-server contact xroy\n"  # SYNTHETIC
    assert run(text).text.count("xroy") == 1  # short: whole words only
    with pytest.raises(RedactionRefused):
        run(text, leftover_check_whole_word_below=0)  # everything checked as a substring


# --- PEM blocks --------------------------------------------------------------------------

BODY = "MIIFAKEFAKEFAKEnotARealKeyAAAA\nbbbbFAKEFAKEFAKEnotARealKeyCCCC=="


def pem(label: str, body: str = BODY) -> str:
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----"


def test_private_key_block_becomes_one_placeholder() -> None:
    out = run(f"hostname a\n{pem('RSA PRIVATE KEY')}\nhostname b\n").text
    assert out == "hostname a\n<redacted:private-key:1>\nhostname b\n"


def test_certificate_block_becomes_a_certificate_placeholder() -> None:
    out = run(f"{pem('CERTIFICATE')}\n").text
    assert out == "<redacted:certificate:1>\n"


@pytest.mark.parametrize(
    "label",
    ["PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"],
)
def test_all_private_key_labels(label: str) -> None:
    assert run(pem(label)).text == "<redacted:private-key:1>"


@pytest.mark.parametrize("label", ["CERTIFICATE REQUEST", "PUBLIC KEY", "X509 CRL", "PGP MESSAGE"])
def test_other_blocks_are_redacted_as_certificates(label: str) -> None:
    assert run(pem(label)).text == "<redacted:certificate:1>"


def test_two_blocks_and_inline_block() -> None:
    text = f"a {pem('CERTIFICATE')} b {pem('RSA PRIVATE KEY')} c\n"
    assert run(text).text == "a <redacted:certificate:1> b <redacted:private-key:1> c\n"


def test_same_block_twice_gets_the_same_placeholder() -> None:
    out = run(f"{pem('CERTIFICATE')}\n{pem('CERTIFICATE')}\n").text
    assert out == "<redacted:certificate:1>\n<redacted:certificate:1>\n"


def test_pem_block_with_crlf_and_indentation() -> None:
    text = "  -----BEGIN CERTIFICATE-----\r\n  AAAAFAKEFAKE\r\n  -----END CERTIFICATE-----\r\nx\r\n"
    assert run(text).text == "  <redacted:certificate:1>\r\nx\r\n"


# In order: never closed; END with another label; header not closed; empty label; lower-case
# label; absurd label; second block never closed; nested with the outer one never closed; END
# before BEGIN.
@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN RSA PRIVATE KEY-----\nAAAAFAKE\n",  # never closed SYNTHETIC
        "-----BEGIN RSA PRIVATE KEY-----\nAAAAFAKE\n-----END CERTIFICATE-----\n",  # SYNTHETIC
        "-----BEGIN RSA PRIVATE KEY\nAAAAFAKE\n-----END RSA PRIVATE KEY-----\n",  # unclosed header
        "-----BEGIN -----\nAAAAFAKE\n-----END -----\n",  # empty label
        "-----BEGIN rsa private key-----\nA\n-----END rsa private key-----\n",  # lower case label
        "-----BEGIN " + "A" * 80 + "-----\nA\n-----END " + "A" * 80 + "-----\n",  # absurd label
        f"{pem('CERTIFICATE')}\n-----BEGIN RSA PRIVATE KEY-----\nAAAAFAKE\n",  # SYNTHETIC
        "-----BEGIN A-----\nx\n-----BEGIN B-----\ny\n-----END B-----\n",  # nested, outer unclosed
        "-----END RSA PRIVATE KEY-----\n-----BEGIN RSA PRIVATE KEY-----\nAAAAFAKE\n",  # SYNTHETIC
    ],
)
def test_unparsable_armour_refuses_the_whole_config(text: str) -> None:
    with pytest.raises(RedactionRefused) as exc:
        run(text)
    assert exc.value.reason is RefusalReason.BAD_ARMOUR
    assert "AAAAFAKE" not in str(exc.value)


@pytest.mark.parametrize(
    "text",
    [
        "---- BEGIN SSH2 PUBLIC KEY ----\nAAAAFAKE\n---- END SSH2 PUBLIC KEY ----\n",
        "-----begin certificate-----\nAAAAFAKE\n-----end certificate-----\n",
        "----BEGIN CERTIFICATE----\nAAAAFAKE\n----END CERTIFICATE----\n",
    ],
)
def test_other_armour_spellings_refuse_rather_than_pass(text: str) -> None:
    with pytest.raises(RedactionRefused) as exc:
        run(text)
    assert exc.value.reason is RefusalReason.LEFTOVER_ARMOUR


def test_pem_pass_runs_before_vendor_rules_and_for_every_vendor() -> None:
    redactor = ConfigRedactor(
        RedactionSettings(), {Vendor.PANOS: WholeTextRedactor(lambda t, s: t)}
    )
    out = redactor.redact(Vendor.PANOS, f"<key>{pem('RSA PRIVATE KEY')}</key>").text
    assert out == "<key>[redacted:private-key:1]</key>"


def test_pem_pass_is_linear_on_many_unterminated_headers() -> None:
    # Refuses at the first unclosed header instead of rescanning for each one.
    text = "-----BEGIN A-----\n" * 20000
    with pytest.raises(RedactionRefused):
        run(text)


def test_long_pem_block_with_many_lines() -> None:
    body = "\n".join("QUJDRkFLRUZBS0VGQUtFbm90YXJlYWxrZXk=" for _ in range(500))
    assert run(f"{pem('CERTIFICATE', body)}\n").text == "<redacted:certificate:1>\n"


# --- unparsable lines: drop or refuse, never keep ------------------------------------------


def test_unparsable_line_is_dropped_and_reported() -> None:
    result = run("hostname a\nradius-server key\nhostname b\n")
    assert result.text == "hostname a\nhostname b\n"
    assert result.report.dropped_lines == (2,)


def test_unparsable_line_refuses_when_configured() -> None:
    with pytest.raises(RedactionRefused) as exc:
        run("hostname a\nradius-server key\n", on_unparsable="refuse")
    assert exc.value.reason is RefusalReason.UNPARSABLE_LINE
    assert exc.value.detail == "line 2"


def test_dropped_line_numbers_follow_the_input() -> None:
    result = run("a\nradius-server key\nb\nradius-server key\n\nradius-server key")
    assert result.report.dropped_lines == (2, 4, 6)
    assert result.text == "a\nb\n\n"


def test_tab_is_an_ordinary_character() -> None:
    assert run("hostname\ta\n").text == "hostname\ta\n"


def test_overlong_line_is_dropped_even_if_the_rules_could_handle_it() -> None:
    long_line = f"snmp-server community {COMMUNITY} RO" + " x" * 100  # SYNTHETIC
    assert "<redacted:snmp-community:1>" in run(f"{long_line}\n").text  # fine under the limit
    result = run(f"hostname a\n{long_line}\n", max_line_length=50)
    assert result.text == "hostname a\n"
    assert result.report.dropped_lines == (2,)


class Probe(LineRedactor):
    """Records every line the rules are asked to parse."""

    vendor = Vendor.IOS

    def __init__(self) -> None:
        self.seen: list[str] = []

    def redact_line(self, line: str, session: RedactionSession) -> str:
        self.seen.append(line)
        return line


@pytest.mark.parametrize(
    "char",
    ["\x01", "\x08", "\x0b", "\x0c", "\x0e", "\x1b", "\x1f", "\x7f", "\x80", "\x85", "\x9f"]
    + ["\u2028", "\u2029"],
)
def test_control_characters_keep_a_line_away_from_the_rules(char: str) -> None:
    probe = Probe()
    text = f"before\nsnmp-server community{char}FAKE-cstring-not-real RO\nafter\n"
    result = ConfigRedactor(RedactionSettings(), {Vendor.IOS: probe}).redact(Vendor.IOS, text)
    assert probe.seen == ["before", "after"]
    assert result.text == "before\nafter\n"
    assert result.report.dropped_lines == (2,)


@pytest.mark.parametrize("char", ["\t", " ", "\xa0", "\u00e9", "\u20ac", "\U0001f600"])
def test_ordinary_characters_reach_the_rules(char: str) -> None:
    probe = Probe()
    line = f"description a{char}b"
    ConfigRedactor(RedactionSettings(), {Vendor.IOS: probe}).redact(Vendor.IOS, line + "\n")
    assert probe.seen == [line]


def test_lines_are_split_only_at_cr_lf_and_crlf() -> None:
    probe = Probe()
    text = "a\nb\r\nc\rd"
    ConfigRedactor(RedactionSettings(), {Vendor.IOS: probe}).redact(Vendor.IOS, text)
    assert probe.seen == ["a", "b", "c", "d"]


def test_line_at_the_limit_is_kept() -> None:
    line = "x" * 50
    assert run(line + "\n", max_line_length=50).text == line + "\n"


def test_sensitive_line_without_a_replacement_is_dropped() -> None:
    # The toy rules know nothing about this syntax, but the word "secret" gives it away.
    result = run(f"hostname a\ncrypto isakmp secret {PSK}\nhostname b\n")
    assert PSK not in result.text
    assert result.report.dropped_lines == (2,)


def test_sensitive_word_on_a_line_the_rules_replaced_is_kept() -> None:
    result = run(f"snmp-server community {COMMUNITY} RO\n")  # SYNTHETIC
    assert result.report.dropped_lines == ()
    assert "snmp-server community <redacted" in result.text


def test_sensitive_net_matches_whole_words_only() -> None:
    assert run("description monkey keyboard\n").text == "description monkey keyboard\n"


class NoNetRedactor(LineRedactor):
    vendor = Vendor.IOS

    def redact_line(self, line: str, session: RedactionSession) -> str:
        return line


def test_no_sensitive_pattern_means_no_net() -> None:
    result = ConfigRedactor(RedactionSettings(), {Vendor.IOS: NoNetRedactor()}).redact(
        Vendor.IOS, "enable secret hello-not-real\n"
    )
    assert result.text == "enable secret hello-not-real\n"


@pytest.mark.parametrize("bad", ["two\nlines", "cr\rhere", "esc\x1b", "sep\u2028x", None, b"x"])
def test_line_rule_returning_more_than_a_line_is_a_rule_failure(bad: object) -> None:
    class Bad(LineRedactor):
        vendor = Vendor.IOS

        def redact_line(self, line: str, session: RedactionSession) -> str:
            return bad  # type: ignore[return-value]

    with pytest.raises(RedactionRefused) as exc:
        ConfigRedactor(RedactionSettings(), {Vendor.IOS: Bad()}).redact(Vendor.IOS, "x\n")
    assert exc.value.reason is RefusalReason.REDACTOR_FAILED


def test_line_rule_crash_refuses_whole_config() -> None:
    class Crash(LineRedactor):
        vendor = Vendor.IOS

        def redact_line(self, line: str, session: RedactionSession) -> str:
            raise KeyError(line)

    with pytest.raises(RedactionRefused) as exc:
        ConfigRedactor(RedactionSettings(), {Vendor.IOS: Crash()}).redact(
            Vendor.IOS, "enable secret FAKE-crash-not-real\n"
        )
    assert exc.value.detail == "KeyError"
    assert "FAKE-crash" not in repr(exc.value) + str(exc.value.args)


def test_redact_group_with_a_group_that_did_not_match_is_unparsable() -> None:
    session = RedactionSession(RedactionSettings())
    match = re.match(r"a(?P<x>b)?", "a")
    assert match is not None
    with pytest.raises(UnparsableLine):
        session.redact_group("a", match, "x", SecretKind.API_KEY)


# --- the session -----------------------------------------------------------------------------


def test_session_does_not_show_or_pickle_secrets() -> None:
    session = RedactionSession(RedactionSettings())
    session.replace(SecretKind.API_KEY, "FAKE-session-not-real")
    assert "FAKE-session" not in repr(session)
    assert "FAKE-session" not in str(session)
    with pytest.raises(TypeError):
        pickle.dumps(session)


def test_session_placeholder_shape() -> None:
    session = RedactionSession(RedactionSettings())
    assert session.replace(SecretKind.TACACS_KEY, "FAKE-a") == "<redacted:tacacs-key:1>"
    assert session.replace(SecretKind.TACACS_KEY, "FAKE-b") == "<redacted:tacacs-key:2>"
    assert session.replace(SecretKind.TACACS_KEY, "FAKE-a") == "<redacted:tacacs-key:1>"
    assert session.rule_hits == 3


def test_same_value_of_a_different_kind_is_a_different_secret() -> None:
    session = RedactionSession(RedactionSettings())
    assert session.replace(SecretKind.RADIUS_KEY, "FAKE-shared") == "<redacted:radius-key:1>"
    assert session.replace(SecretKind.TACACS_KEY, "FAKE-shared") == "<redacted:tacacs-key:1>"


def test_every_kind_has_a_placeholder_safe_name() -> None:
    for kind in SecretKind:
        assert re.fullmatch(r"[a-z0-9-]+", kind.value)


def test_each_run_numbers_from_one_again() -> None:
    first = run("enable secret AAAA-fake\n").text
    second = run("enable secret BBBB-fake\n").text
    assert first == second == "enable secret <redacted:enable-secret:1>\n"


# --- randomised: no secret survives, whatever the surrounding text -------------------------------


def test_seeded_random_configs_never_leak() -> None:
    rng = random.Random(20261209)  # noqa: S311 - test data, not security
    words = ["interface", "Gi0/1", "permit", "ip", "10.1.2.3", "!", "description", "uplink"]
    for round_number in range(200):
        secrets = [f"FAKE-r{round_number}-s{i}-not-real" for i in range(3)]
        lines = []
        for _ in range(rng.randint(1, 30)):
            kind = rng.randint(0, 4)
            if kind == 0:
                lines.append(f"snmp-server community {rng.choice(secrets)} RO")  # SYNTHETIC
            elif kind == 1:
                lines.append(f"enable secret {rng.choice(secrets)}")
            elif kind == 2:
                lines.append(f"username u{rng.randint(0, 3)} password {rng.choice(secrets)}")
            elif kind == 3:
                lines.append(" ".join(rng.choices(words, k=rng.randint(1, 6))))
            else:
                lines.append(f"snmp-server host 192.0.2.1 version 2c {rng.choice(secrets)}")
        ending = rng.choice(["\n", "\r\n"])
        out = run(ending.join(lines) + ending).text
        for secret in secrets:
            assert secret not in out


# --- helpers for rules that track context ------------------------------------------------------


def test_strip_placeholders_can_leave_a_marker() -> None:
    session = RedactionSession(RedactionSettings())
    line = f"key 7 {session.replace(SecretKind.RADIUS_KEY, 'AAAA-fake')} accounting"
    assert session.strip_placeholders(line) == "key 7   accounting"
    assert session.strip_placeholders(line, "@PH@") == "key 7 @PH@ accounting"


def test_is_placeholder_means_exactly_one_placeholder() -> None:
    session = RedactionSession(RedactionSettings())
    placeholder = session.replace(SecretKind.RADIUS_KEY, "AAAA-fake")
    assert session.is_placeholder(placeholder)
    assert not session.is_placeholder(f"{placeholder} ")
    assert not session.is_placeholder(f'"{placeholder}"')
    assert not session.is_placeholder("<redacted:radius-key>")
    assert not session.is_placeholder("")


class RecordingRedactor(LineRedactor):
    vendor = Vendor.IOS

    def __init__(self) -> None:
        self.skipped: list[str] = []

    def redact_line(self, line: str, session: RedactionSession) -> str:
        if line.startswith("bad"):
            raise UnparsableLine
        return line

    def on_skipped_line(self, body: str) -> None:
        self.skipped.append(body)


@pytest.mark.parametrize("on_unparsable", ["drop", "refuse"])
def test_rules_are_told_about_lines_that_were_not_parsed(on_unparsable: str) -> None:
    redactor = RecordingRedactor()
    settings = RedactionSettings(on_unparsable=on_unparsable, max_line_length=20)
    text = "ok\nbad one\nx" + "y" * 30 + "\nbad\x0bchar\nfine\n"
    session = RedactionSession(settings)
    if on_unparsable == "refuse":
        with pytest.raises(RedactionRefused):
            redactor.redact(text, session)
        assert redactor.skipped == ["bad one"]
    else:
        out = redactor.redact(text, session)
        assert out == "ok\nfine\n"
        assert redactor.skipped == ["bad one", "x" + "y" * 30, "bad\x0bchar"]


class AnnouncingRedactor(LineRedactor):
    vendor = Vendor.IOS

    def __init__(self) -> None:
        self.events: list[str] = []

    def begin_line(self, body: str) -> None:
        self.events.append(f"begin:{body[:6]}")

    def redact_line(self, line: str, session: RedactionSession) -> str:
        self.events.append(f"parse:{line[:6]}")
        if line.startswith("bad"):
            raise UnparsableLine
        return line

    def on_skipped_line(self, body: str) -> None:
        self.events.append(f"skip:{body[:6]}")


def test_every_line_is_announced_before_it_is_checked_or_parsed() -> None:
    redactor = AnnouncingRedactor()
    session = RedactionSession(RedactionSettings(max_line_length=10))
    text = "ok\nbad one\n" + "y" * 20 + "\nbad\x0bchar\nfine\n"
    assert redactor.redact(text, session) == "ok\nfine\n"
    assert redactor.events == [
        "begin:ok",
        "parse:ok",
        "begin:bad on",
        "parse:bad on",
        "skip:bad on",
        "begin:yyyyyy",  # too long: announced, never parsed
        "skip:yyyyyy",
        "begin:bad\x0bch",  # control character: announced, never parsed
        "skip:bad\x0bch",
        "begin:fine",
        "parse:fine",
    ]
