"""Redaction rules for Cisco ASA, IOS (and IOS XE) and NX-OS configurations.

The three platforms share most of their syntax, so one rule table serves all of them
(``CiscoRedactor`` is registered once per platform; a few rules are limited to the
platforms that use them). The rules work line by line on the output of ``show
running-config`` and are deliberately strict:

* A rule is a regular expression that must match the **whole line**. A secret-bearing line
  with an option the rule does not know therefore does not match, instead of being
  half-redacted.
* After the rules ran, every word that introduces a secret (``password``, ``secret``,
  ``key``, ``community``, ...) left on the line must be followed by a placeholder, by
  nothing, or by a few known filler words (an encryption type, an algorithm). Anything else
  is an unrecognised secret-bearing line and is unparsable: dropped, or the configuration is
  refused, according to settings. This check runs on every line, with or without a match.
* Free text (``description``, ``remark``, banners, SNMP contact and location) and a short
  list of exact non-secret shapes that use the same words (``key chain NAME``, ``tunnel key
  7``, ``ntp server ... key 1``) are passed through. Nothing else is.
* Certificates are stored as indented hex under ``crypto pki certificate chain`` (IOS) or
  ``crypto ca certificate chain`` (ASA), ending in ``quit``. They are not PEM, so a pass of
  their own replaces the hex of each one with a single placeholder before the line rules
  run. A certificate that does not have exactly that shape refuses the configuration.
* Key chains are the one place that needs context: ``key 1`` is an identifier inside a
  ``key chain`` and a RADIUS key anywhere else, so the redactor remembers the last
  unindented line. It forgets it when that line was not parsed.

The type code in front of a value (``0`` clear text, ``5``/``8``/``9`` hashes, ``7`` Vigenere
obfuscation, ``6`` AES, ``3`` on NX-OS) is kept; only the value is replaced.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from terminus.gateway.policy import Vendor
from terminus.redact.errors import RedactionRefused, RefusalReason, UnparsableLine
from terminus.redact.line import LineRedactor, split_lines
from terminus.redact.session import DEFAULT_TEMPLATE, RedactionSession, SecretKind

_ALL = frozenset({Vendor.ASA, Vendor.IOS, Vendor.NXOS})
_ASA = frozenset({Vendor.ASA})
_NOT_ASA = frozenset({Vendor.IOS, Vendor.NXOS})

# A kind that depends on the block the line is in; resolved while redacting.
_BLOCK_KEY = "block-key"
_BLOCK_PASSWORD = "block-password"  # noqa: S105 - a label, not a password
_Kind = SecretKind | str

# --- building blocks -----------------------------------------------------------------------

_PREFIX = r"^\s*(?:no\s+)?"
_TYPE = r"(?:[0-9]\s+)?"  # an encryption type code in front of a value
_QUOTED = r'(?:"[^"\r\n]*"|[^\s"]\S*)'  # NX-OS quotes some keys; an open quote matches nothing
_TOKENS = r"\S+(?:\s+\S+)*?"  # one or more words, lazily (a tail may follow)
_REST = r"\S(?:.*\S)?"  # the rest of the line
_TAIL = r"(?:\s+\S+)*"  # any further words (they are checked afterwards)
_SKIP = r"(?:\S+\s+)*?"  # leading words, lazily
_USER_TAIL = (
    r"(?:\s+(?:encrypted|nt-encrypted|pbkdf2|mschap|nocallback-verify|noescape|nohangup|one-time"
    r"|(?:privilege|user-maxlinks)\s+\d+"
    r"|(?:role|view|access-class|common-criteria-policy|callback-dialstring|callback-line"
    r"|callback-rotary)\s+\S+"
    r"|autocommand\s+\S.*))*"
)
_ENABLE_TAIL = r"(?:\s+(?:encrypted|pbkdf2|level\s+\d+))*"


@dataclass(frozen=True)
class _Rule:
    """A whole-line pattern. ``kinds`` maps each group holding a secret to its kind.

    The optional group ``w`` is the word that introduces the secret; the leftover check
    does not hold that one occurrence against the line.
    """

    name: str
    pattern: re.Pattern[str]
    kinds: Mapping[str, _Kind]
    vendors: frozenset[Vendor] = _ALL


def _rule(
    name: str,
    body: str,
    kinds: Mapping[str, _Kind],
    vendors: frozenset[Vendor] = _ALL,
) -> _Rule:
    pattern = re.compile(_PREFIX + body + r"\s*$", re.IGNORECASE)
    return _Rule(name, pattern, kinds, vendors)


def _build_rules() -> tuple[_Rule, ...]:
    rules: list[_Rule] = []
    add = rules.append

    # --- local credentials ---------------------------------------------------------------
    add(
        _rule(
            "enable",
            rf"enable\s+(?P<w>password|secret)(?:\s+level\s+\d+)?\s+{_TYPE}(?P<v>{_TOKENS})"
            rf"{_ENABLE_TAIL}",
            {"v": SecretKind.ENABLE_SECRET},
        )
    )
    add(
        _rule(
            "username",
            rf"username\s+\S+(?:\s+\S+)*?\s+(?P<w>password|secret)\s+{_TYPE}(?P<v>\S+){_USER_TAIL}",
            {"v": SecretKind.USER_PASSWORD},
        )
    )
    add(
        _rule(
            "passwd",
            r"(?P<w>passwd)\s+(?P<v>\S+)(?:\s+(?:encrypted|pbkdf2))?",
            {"v": SecretKind.USER_PASSWORD},
        )
    )
    add(
        _rule(
            "neighbor-password",
            rf"neighbor\s+\S+\s+(?P<w>password)\s+{_TYPE}(?P<v>{_REST})",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "vtp-password",
            r"vtp\s+(?P<w>password)\s+(?P<v>\S+)(?:\s+(?:hidden|secret))?",
            {"v": SecretKind.USER_PASSWORD},
        )
    )
    add(
        _rule(
            "isis-password",
            rf"isis\s+(?P<w>password)\s+{_TYPE}(?P<v>\S+)(?:\s+level-[12])?",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "isis-domain-password",
            r"(?P<w>domain-password|area-password)\s+(?P<v>\S+)"
            r"(?:\s+(?:authenticate\s+snp\s+(?:send-only|validate)|level-[12]|encrypted))*",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )

    # --- SNMP ----------------------------------------------------------------------------
    add(
        _rule(
            "snmp-community",
            rf"snmp-server\s+(?P<w>community)\s+{_TYPE}(?P<v>\S+){_TAIL}",
            {"v": SecretKind.SNMP_COMMUNITY},
        )
    )
    add(
        _rule(
            "snmp-host-asa",
            rf"snmp-server\s+host\s+\S+\s+\S+(?:\s+\S+)*?\s+(?P<w>community)\s+(?P<v>\S+){_TAIL}",
            {"v": SecretKind.SNMP_COMMUNITY},
            _ASA,
        )
    )
    add(
        _rule(
            "snmp-host",
            r"snmp-server\s+host\s+\S+"
            r"(?:\s+(?:(?:vrf|use-vrf|source-interface|filter-vrf)\s+\S+|traps?|informs?"
            r"|version\s+(?:1|2c|3)(?:\s+(?:auth|noauth|priv))?))*"
            r"\s+(?!(?:vrf|use-vrf|source-interface|filter-vrf|traps?|informs?|version|udp-port)"
            rf"(?:\s|$))(?P<v>\S+){_TAIL}",
            {"v": SecretKind.SNMP_COMMUNITY},
            _NOT_ASA,
        )
    )
    add(
        _rule(
            "snmp-community-map",
            rf"snmp-server\s+mib\s+community-map\s+(?P<v>\S+){_TAIL}",
            {"v": SecretKind.SNMP_COMMUNITY},
        )
    )
    add(
        _rule(
            "snmp-user",
            r"snmp-server\s+user\s+\S+(?:\s+\S+)*?\s+auth\s+(?:md5|sha[0-9a-z-]*)\s+(?P<a>\S+)"
            r"(?:\s+priv\s+(?:(?:aes|des|3des|aes-\d+)(?:\s+(?:128|192|256))?\s+)?(?P<p>\S+))?"
            r"(?:\s+(?:localizedkey|localizedV2key|(?:access|engineID|ipv6|IPv4|use-ipv[46]acl)"
            r"\s+\S+))*",
            {"a": SecretKind.SNMP_V3_KEY, "p": SecretKind.SNMP_V3_KEY},
        )
    )

    # --- RADIUS, TACACS+ and LDAP ----------------------------------------------------------
    for proto, key_kind in (("radius", SecretKind.RADIUS_KEY), ("tacacs", SecretKind.TACACS_KEY)):
        add(
            _rule(
                f"{proto}-server-key",
                rf"{proto}-server\s+(?P<w>key)\s+{_TYPE}(?P<v>{_REST})",
                {"v": key_kind},
            )
        )
        add(
            _rule(
                f"{proto}-server-host-key",
                rf"{proto}-server\s+host\s+\S+(?:\s+\S+)*?\s+(?P<w>key)\s+{_TYPE}"
                rf"(?P<v>{_QUOTED}){_TAIL}",
                {"v": key_kind},
            )
        )
    add(
        _rule(
            "server-private-key",
            rf"server-private\s+\S+(?:\s+\S+)*?\s+(?P<w>key)\s+{_TYPE}(?P<v>{_QUOTED}){_TAIL}",
            {"v": _BLOCK_KEY},
        )
    )
    add(
        _rule(
            "server-key",
            rf"{_SKIP}(?P<w>server-key)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.RADIUS_KEY},
        )
    )
    add(
        _rule(
            "ldap-login-password",
            r"(?P<w>ldap-login-password)\s+(?P<v>\S+)",
            {"v": SecretKind.USER_PASSWORD},
        )
    )
    add(
        _rule(
            "radius-common-pw",
            r"(?P<w>radius-common-pw)\s+(?P<v>\S+)",
            {"v": SecretKind.RADIUS_KEY},
        )
    )

    # --- shared keys for peers and services --------------------------------------------------
    add(
        _rule(
            "ntp-authentication-key",
            r"ntp\s+(?P<w>authentication-key)\s+\d+\s+\S+\s+(?P<v>\S+)(?:\s+[0-9])?",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )
    add(
        _rule(
            "isakmp-key",
            rf"crypto\s+isakmp\s+(?P<w>key)\s+{_TYPE}(?P<v>\S+)\s+(?:address|hostname)\s+\S+{_TAIL}",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )
    add(
        _rule(
            "pre-shared-key-with-key-word",
            rf"{_SKIP}(?P<w>pre-shared-key)\s+(?:\S+\s+)*?key\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )
    add(
        _rule(
            "pre-shared-key",
            rf"{_SKIP}(?P<w>pre-shared-key)\s+(?:(?:local|remote)\s+)?{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )
    add(
        _rule(
            "ikev2-profile-key",
            rf"authentication\s+(?:local|remote)\s+pre-share\s+(?P<w>key)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )
    add(
        _rule(
            "failover-key",
            r"failover\s+(?P<w>key)\s+(?:(?:[0-9]|hex)\s+)?(?P<v>\S+)",
            {"v": SecretKind.PRE_SHARED_KEY},
            _ASA,
        )
    )
    add(
        _rule(
            "nhrp-authentication",
            r"(?:ip\s+)?nhrp\s+authentication\s+(?P<v>\S+)",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )
    add(
        _rule(
            "wpa-psk",
            rf"(?P<w>wpa-psk)\s+(?:ascii|hex)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.PRE_SHARED_KEY},
        )
    )

    # --- routing and first-hop authentication ----------------------------------------------------
    add(
        _rule(
            "key-string",
            rf"(?P<w>key-string)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "authentication-key",
            rf"{_SKIP}(?P<w>authentication-key)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "message-digest-key",
            rf"{_SKIP}(?P<w>message-digest-key)\s+\d+\s+\S+\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "eigrp-authentication-key",
            r"authentication\s+(?P<w>key)\s+eigrp\s+\d+\s+(?P<v>\S+)\s+key-id\s+\d+",
            {"v": SecretKind.ROUTING_AUTH_KEY},
            _ASA,
        )
    )
    add(
        _rule(
            "rip-authentication-key",
            r"rip\s+authentication\s+(?P<w>key)\s+(?P<v>\S+)\s+key_id\s+\d+",
            {"v": SecretKind.ROUTING_AUTH_KEY},
            _ASA,
        )
    )
    add(
        _rule(
            "authentication-key-word",
            rf"{_SKIP}authentication\s+(?P<w>key)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "ospfv3-ipsec-authentication",
            rf"{_SKIP}authentication\s+ipsec\s+spi\s+\d+\s+(?:md5|sha1)\s+{_TYPE}(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    fhrp = r"(?:(?:standby|vrrp|glbp)\s+\S+\s+(?:ipv6\s+\S+\s+)?)?"
    add(
        _rule(
            "fhrp-text-authentication",
            rf"{fhrp}authentication\s+text\s+(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "fhrp-md5-authentication",
            rf"{fhrp}authentication\s+md5\s+(?P<w>key-string)\s+{_TYPE}(?P<v>\S+)"
            r"(?:\s+timeout\s+\d+)?",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )
    add(
        _rule(
            "standby-plain-authentication",
            r"standby\s+\S+\s+authentication\s+(?!(?:md5|text)(?:\s|$))(?P<v>\S+)",
            {"v": SecretKind.ROUTING_AUTH_KEY},
        )
    )

    # --- keys and passwords in a block (a line that starts with the word) ------------------------
    add(
        _rule(
            "block-key",
            rf"(?:pac\s+)?(?P<w>key)\s+{_TYPE}(?P<v>{_QUOTED})",
            {"v": _BLOCK_KEY},
        )
    )
    add(
        _rule(
            "block-password",
            rf"(?P<w>password|secret)\s+{_TYPE}(?P<v>{_REST})",
            {"v": _BLOCK_PASSWORD},
        )
    )
    # Last resort for ``... password <value>``: ppp, wccp, ftp, trustpoint and similar. The
    # value is taken to the end of the line.
    add(
        _rule(
            "password-anywhere",
            rf"(?:\S+\s+)+?(?P<w>password|secret)\s+(?!(?:default|none|required)\s*$){_TYPE}"
            rf"(?P<v>{_REST})",
            {"v": SecretKind.USER_PASSWORD},
        )
    )
    return tuple(rules)


_RULES = _build_rules()

# --- lines that use the secret words without carrying a secret --------------------------------

_SAFE_PATTERNS = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        # free text, and definitions that carry names (a policy may be called "secret")
        r"\s*(?:no\s+)?(?:description|remark|banner)(?!\S).*",
        r"\s*(?:no\s+)?(?:(?:ip|ipv6|mac)\s+)?(?:access-list|prefix-list|community-list"
        r"|extcommunity-list|object-group|object|class-map|policy-map|route-map)(?!\S).*",
        r"\s*(?:no\s+)?snmp-server\s+(?:contact|location)(?!\S).*",
        # exact shapes
        r"\s*(?:no\s+)?key\s+chain\s+\S+",
        r"\s*(?:no\s+)?tunnel\s+key\s+\d+",
        r"\s*(?:no\s+)?ssh\s+key\s+(?:rsa|dsa|ecdsa|ed25519)(?:\s+\d+)?(?:\s+force)?",
        r"\s*(?:no\s+)?crypto\s+key\s+pubkey-chain\s+\S+",
        r"\s*(?:no\s+)?password\s+(?:strength-check|encryption\s+aes)",
        r"\s*(?:no\s+)?ntp\s+(?:server|peer)\s+\S+(?:\s+(?:prefer|burst|iburst|true|version\s+\d"
        r"|(?:maxpoll|minpoll)\s+\d+|(?:source|source-interface|use-vrf|vrf)\s+\S+|key\s+\d+))+",
    )
)
_KEY_CHAIN = re.compile(r"(?:no\s+)?key\s+chain\s+\S+", re.IGNORECASE)
_KEY_ID = re.compile(r"\s+key\s+\d+\s*", re.IGNORECASE)

# --- the check that runs on every line -----------------------------------------------------------

_MARK = "\x01"  # lines holding control characters never reach a rule, so text cannot forge it
_SECRET_WORDS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "key",
        "key-string",
        "community",
        "pre-shared-key",
        "authentication-key",
        "message-digest-key",
        "server-key",
        "domain-password",
        "area-password",
        "radius-common-pw",
        "ldap-login-password",
        "wpa-psk",
        "psk",
        "preshared-key",
        "shared-secret",
    }
)
_FILLER = (
    r"(?:\s+(?:\d+|md5|sha[0-9a-z-]*|hmac-[0-9a-z-]+|ascii|hex|encrypted|level))*"
    rf"\s+{_MARK}(?!\S)"
)
_FOLLOWED_BY_PLACEHOLDER = re.compile(_FILLER, re.IGNORECASE)
_FOLLOWED_BY_KEYWORD = re.compile(r"\s+(?:default|none|required)\s*$", re.IGNORECASE)
_WORD = re.compile(r"\S+")
_SNMP = re.compile(r"(?<!\S)snmp(?:-server)?(?!\S)", re.IGNORECASE)
_SPI = re.compile(r"(?<!\S)spi(?!\S)", re.IGNORECASE)


def _unresolved(masked: str, skip: int | None, *, handled: bool) -> bool:
    """True if ``masked`` still has a secret-introducing word whose value is not a placeholder.

    ``masked`` is the finished line with each placeholder replaced by ``_MARK``; ``skip`` is
    the index of the one word a rule has just dealt with.
    """
    if not handled and _SPI.search(masked):
        return True  # IPsec security-association keys of unknown shape
    snmp = _SNMP.search(masked) is not None
    for index, token in enumerate(_WORD.finditer(masked)):
        if index == skip:
            continue
        word = token.group().lower()
        if word not in _SECRET_WORDS or (word == "community" and not snmp):
            continue
        rest = masked[token.end() :]
        if not rest.strip():
            continue
        if _FOLLOWED_BY_PLACEHOLDER.match(rest):
            continue
        if word in ("password", "secret") and _FOLLOWED_BY_KEYWORD.match(rest):
            continue
        return True
    return False


# --- the redactor --------------------------------------------------------------------------------

_BLOCK_KINDS = (
    (re.compile(r"tacacs|aaa\s+group\s+server\s+tacacs", re.IGNORECASE), SecretKind.TACACS_KEY),
    (re.compile(r"radius|aaa-server", re.IGNORECASE), SecretKind.RADIUS_KEY),
)
_ROUTING_BLOCK = re.compile(r"router\s|neighbor\s|key\s+chain\b|address-family\b", re.IGNORECASE)


class _CiscoRun(LineRedactor):
    """One redaction run. Holds the block context, so a new one is made per configuration."""

    placeholder_template = DEFAULT_TEMPLATE

    def __init__(self, vendor: Vendor) -> None:
        self.vendor = vendor
        self._rules = tuple(rule for rule in _RULES if vendor in rule.vendors)
        self._block = ""
        self._in_key_chain = False

    def on_skipped_line(self, body: str) -> None:
        if body and not body[0].isspace():
            self._set_block("")

    def _set_block(self, line: str) -> None:
        self._block = line.strip()
        self._in_key_chain = _KEY_CHAIN.fullmatch(self._block) is not None

    def redact_line(self, line: str, session: RedactionSession) -> str:
        if not line.strip():
            return line
        if not line[0].isspace():
            self._set_block(line)
        if self._is_safe(line):
            return line
        result = line
        skip: int | None = None
        handled = False
        for rule in self._rules:
            match = rule.pattern.match(line)
            if match is None:
                continue
            handled = True
            if "w" in rule.pattern.groupindex and match.group("w") is not None:
                skip = len(line[: match.start("w")].split())
            result = self._replace(rule, match, line, session)
            break
        masked = session.strip_placeholders(result, _MARK)
        if _unresolved(masked, skip, handled=handled):
            raise UnparsableLine
        if handled and masked.count('"') % 2:
            raise UnparsableLine  # an open quote: the value may run on past what a rule saw
        return result

    def _is_safe(self, line: str) -> bool:
        if self._in_key_chain and _KEY_ID.fullmatch(line):
            return True
        return any(pattern.fullmatch(line) for pattern in _SAFE_PATTERNS)

    def _replace(
        self, rule: _Rule, match: re.Match[str], line: str, session: RedactionSession
    ) -> str:
        found = [
            (match.start(group), group, kind)
            for group, kind in rule.kinds.items()
            if match.group(group) is not None
        ]
        # Right to left, so the positions of the groups still to do stay valid.
        for _, group, kind in sorted(found, key=lambda item: item[0], reverse=True):
            line = session.redact_group(line, match, group, self._kind(kind))
        return line

    def _kind(self, kind: _Kind) -> SecretKind:
        if isinstance(kind, SecretKind):
            return kind
        if kind == _BLOCK_PASSWORD:
            if _ROUTING_BLOCK.match(self._block):
                return SecretKind.ROUTING_AUTH_KEY
            return SecretKind.USER_PASSWORD
        for pattern, key_kind in _BLOCK_KINDS:
            if pattern.search(self._block):
                return key_kind
        return SecretKind.PRE_SHARED_KEY


# --- certificates ------------------------------------------------------------------------------

_CERT_CHAIN = re.compile(r"crypto\s+(?:pki|ca)\s+certificate\s+chain(?!\S)", re.IGNORECASE)
_CERT_HEAD = re.compile(r"[ \t]+certificate\s+(?:\S+\s+)*?[0-9a-f]+[ \t]*", re.IGNORECASE)
_CERT_DATA = re.compile(r"[ \t]+[0-9a-f]+(?:[ \t]+[0-9a-f]+)*[ \t]*", re.IGNORECASE)
_CERT_END = re.compile(r"[ \t]*quit[ \t]*", re.IGNORECASE)


def _redact_certificates(text: str, session: RedactionSession) -> str:
    """Replace the hex data of every certificate under a certificate chain with a placeholder.

    ``certificate [ca|self-signed] SERIAL``, then indented hex lines, then ``quit``. The
    header and ``quit`` stay; the data becomes one placeholder line. A header without data,
    with a line that is not hex, or without ``quit`` refuses the configuration, and so does
    hex data that no header introduces (a header of an unknown shape leaves its data like
    that): what follows is exactly the text that must not be kept.
    """
    lines = list(split_lines(text))
    out: list[str] = []
    in_chain = False
    i = 0
    while i < len(lines):
        body, ending = lines[i]
        if body and not body[0].isspace() and not body.startswith("!"):
            # A comment line does not end the chain: the safe reading is that more of it follows.
            in_chain = _CERT_CHAIN.match(body) is not None
        if not in_chain:
            out.append(body + ending)
            i += 1
            continue
        if _CERT_DATA.fullmatch(body):
            # Hex data with no header before it, or after a header of a shape this pass does
            # not know: it would be kept.
            raise RedactionRefused(RefusalReason.BAD_ARMOUR)
        if not _CERT_HEAD.fullmatch(body):
            out.append(body + ending)
            i += 1
            continue
        end = i + 1
        data: list[str] = []
        while end < len(lines) and (
            _CERT_DATA.fullmatch(lines[end][0]) or session.is_placeholder(lines[end][0].strip())
        ):
            data.append(lines[end][0].strip())
            end += 1
        if not data or end >= len(lines) or not _CERT_END.fullmatch(lines[end][0]):
            raise RedactionRefused(RefusalReason.BAD_ARMOUR)
        first = lines[i + 1][0]
        indent = first[: len(first) - len(first.lstrip())]
        out.append(body + ending)
        out.append(
            indent + session.replace(SecretKind.CERTIFICATE, "\n".join(data)) + lines[i + 1][1]
        )
        out.append(lines[end][0] + lines[end][1])
        i = end + 1
    return "".join(out)


class CiscoRedactor:
    """Redacts one Cisco platform's configuration. Create one per vendor."""

    placeholder_template = DEFAULT_TEMPLATE

    def __init__(self, vendor: Vendor) -> None:
        if vendor not in _ALL:
            raise ValueError(f"{vendor.value} is not a Cisco platform")
        self.vendor = vendor

    def redact(self, text: str, session: RedactionSession) -> str:
        return _CiscoRun(self.vendor).redact(_redact_certificates(text, session), session)
