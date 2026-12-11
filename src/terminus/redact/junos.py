"""Redaction rules for Junos configurations in set format (``show configuration | display set``).

A set-format line is ``set`` (or ``deactivate``, ``protect``, ...) followed by a path of
words, ending in a leaf value: ``set system root-authentication encrypted-password "$6$..."``.
That regular shape lets the rules work on words instead of text patterns:

* A line is split into words the way Junos does it: whitespace separates words, a double
  quoted string is one word, a backslash escapes the next character. A value is replaced
  inside its quotes, so the line keeps its shape.
* A rule is a short sequence of words that must match the **end** of the line (a leaf, such
  as ``<keyword> <value>``) or a place inside it (the name that follows ``snmp community``).
  Statements inside ``groups``, ``logical-systems`` and ``routing-instances`` are found
  because the rules do not care what comes before. A line that does not fit any rule is not
  half-redacted; the check below catches it.
* After the rules ran, every word that introduces a secret (``password``, ``secret``,
  ``authentication-key``, ``pre-shared-key``, ``ascii-text``, ``community`` on SNMP lines,
  and similar) still on the line must be followed by a placeholder, by nothing, or by
  another such word. Anything else is an unrecognised secret-bearing line and is unparsable:
  dropped, or the configuration is refused, according to settings. This check runs on every
  line, with or without a match, and a few exact shapes that use the same words without a
  secret (``password minimum-length 12``, ``ntp ... key 1``) are passed.
* A quoted value that runs over more than one line cannot be followed safely. Every line of
  it, the first and the last included, is unparsable.
* Passwords inside URLs (``scp://user:password@host/path``) are replaced wherever they stand.
* Only set-format statements are accepted. A line in the braces format (``encrypted-password
  "..."; ``) does not start with a statement word and is unparsable, so a configuration
  collected in the wrong format is dropped or refused instead of stored. Blank lines,
  ``#`` comments without secret words and the ``{master:0}`` state line pass.

Free text (``description``, login ``message``, ``full-name``, ``annotate`` comments) is not
inspected: a secret typed there is kept.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from terminus.gateway.policy import Vendor
from terminus.redact.errors import UnparsableLine
from terminus.redact.line import LineRedactor
from terminus.redact.session import DEFAULT_TEMPLATE, RedactionSession, SecretKind

_VERBS = frozenset({"set", "deactivate", "activate", "protect", "unprotect", "annotate"})
_STATE_LINE = re.compile(r"\{[A-Za-z0-9:_-]{1,64}\}")
_SPACE = " \t"

# --- words ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class _Word:
    """One word of a line: where it stands and its text, quotes included."""

    start: int
    end: int
    raw: str

    @property
    def inner(self) -> str | None:
        """The text without its quotes, or None for a word that mixes quoted and bare text."""
        return _inner(self.raw)

    @property
    def text(self) -> str:
        inner = self.inner
        return self.raw if inner is None else inner


def _inner(raw: str) -> str | None:
    if '"' not in raw:
        return raw
    if len(raw) < 2 or raw[0] != '"' or raw[-1] != '"':
        return None
    body = raw[1:-1]
    i = 0
    while i < len(body):
        if body[i] == "\\":
            i += 2
            continue
        if body[i] == '"':
            return None
        i += 1
    if i != len(body):  # the last backslash would have escaped the closing quote
        return None
    return body


def _scan(body: str, in_string: bool) -> bool:
    """Whether a quoted string is still open at the end of ``body``."""
    i = 0
    while i < len(body):
        char = body[i]
        if char == "\\":
            i += 2
            continue
        if char == '"':
            in_string = not in_string
        i += 1
    return in_string


def _words(line: str) -> list[_Word] | None:
    """Split ``line`` into words, or return None if a quote is left open."""
    words: list[_Word] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] in _SPACE:
            i += 1
            continue
        start = i
        in_string = False
        while i < n and (in_string or line[i] not in _SPACE):
            if line[i] == "\\":
                i += 2
                continue
            if line[i] == '"':
                in_string = not in_string
            i += 1
        if in_string or i > n:
            return None
        words.append(_Word(start, i, line[start:i]))
    return words


# --- what introduces a secret ----------------------------------------------------------------

_SSH_KEY = re.compile(r"ssh-(?:rsa|dsa|ecdsa|ed25519)(?:-sk)?|ecdsa-sha2-nistp(?:256|384|521)")
# A word after which the value is a secret: ``encrypted-password``, ``secret``,
# ``authentication-key``, ``simple-password``, ``hello-authentication-key``, ``ascii-text``.
_LEAF_WORD = re.compile(
    r"(?:[a-z0-9]+-)*(?:password|passwd|passphrase|secret|password-value|authentication-key"
    r"|privacy-key)"
    r"|pre-shared-key|ascii-text|hexadecimal|cak|ckn|community-name"
    r"|ssh-(?:rsa|dsa|ecdsa|ed25519)(?:-sk)?|ecdsa-sha2-nistp(?:256|384|521)"
)
# Keywords that follow ``password`` in the login password rules; no value is a secret there.
_PASSWORD_OPTIONS = frozenset(
    {
        "format",
        "minimum-length",
        "maximum-length",
        "minimum-changes",
        "minimum-numerics",
        "minimum-lower-cases",
        "minimum-upper-cases",
        "minimum-punctuations",
        "minimum-reuse",
        "minimum-character-changes",
        "change-type",
    }
)
_KEY_CHAIN_OPTIONS = frozenset({"secret", "start-time", "algorithm", "options"})


def _is_secret_word(word: str, *, snmp: bool) -> bool:
    if word == "key" or (word == "community" and snmp):
        return True
    return _LEAF_WORD.fullmatch(word) is not None


# --- rules ---------------------------------------------------------------------------------

KindFor = Callable[[list[str], str], SecretKind]
_ANY = None


@dataclass(frozen=True)
class _Secret:
    """The word that holds the secret. ``kind`` may depend on the words of the line."""

    kind: SecretKind | KindFor


# An element is a set of literal words, a regular expression, ``_ANY`` or a ``_Secret``.
_Element = frozenset[str] | re.Pattern[str] | None | _Secret


@dataclass(frozen=True)
class _Rule:
    name: str
    elements: tuple[_Element, ...]
    anchored_end: bool  # the elements are the last words of the line, else they may stand anywhere
    # For a rule with words after its elements: the only words that may come first. Anything
    # else after the name (a stray value) is a line the rule does not understand.
    next_words: frozenset[str] | None = None


def _lit(*words: str) -> frozenset[str]:
    return frozenset(words)


def _leaf_kind(words: list[str], keyword: str) -> SecretKind:
    """What a leaf value is, from the keyword before it and the path it stands on."""
    if _SSH_KEY.fullmatch(keyword):
        return SecretKind.SSH_PUBLIC_KEY
    if keyword == "community-name":
        return SecretKind.SNMP_COMMUNITY
    if keyword in ("pre-shared-key", "ascii-text", "hexadecimal", "cak", "ckn"):
        return SecretKind.PRE_SHARED_KEY
    snmp = "snmp" in words
    if snmp and (keyword.endswith(("authentication-key", "privacy-key", "-password"))):
        return SecretKind.SNMP_V3_KEY
    if keyword.endswith("authentication-key"):
        return SecretKind.PRE_SHARED_KEY if "ntp" in words else SecretKind.ROUTING_AUTH_KEY
    if keyword.endswith("secret"):
        if any(word.startswith("radius") for word in words):
            return SecretKind.RADIUS_KEY
        if any(word.startswith("tacplus") for word in words):
            return SecretKind.TACACS_KEY
        if "key-chain" in words:
            return SecretKind.ROUTING_AUTH_KEY
        return SecretKind.PRE_SHARED_KEY
    if "protocols" in words or "vrrp-group" in words:
        return SecretKind.ROUTING_AUTH_KEY
    return SecretKind.USER_PASSWORD


def _build_rules() -> tuple[_Rule, ...]:
    def rule(
        name: str,
        *elements: _Element,
        anchored_end: bool = True,
        next_words: frozenset[str] | None = None,
    ) -> _Rule:
        return _Rule(name, elements, anchored_end, next_words)

    return (
        rule(
            "certificate",
            _lit("security"),
            _lit("certificates"),
            _lit("local"),
            _ANY,
            _Secret(SecretKind.PRIVATE_KEY),
        ),
        rule(
            "ntp-key",
            _lit("authentication-key"),
            _ANY,
            _lit("value"),
            _Secret(SecretKind.PRE_SHARED_KEY),
        ),
        rule(
            "md5-key",
            _lit("authentication"),
            _ANY,
            _ANY,
            _lit("key"),
            _Secret(SecretKind.ROUTING_AUTH_KEY),
        ),
        rule(
            "license-key",
            _lit("license"),
            _lit("keys"),
            _lit("key"),
            _Secret(SecretKind.API_KEY),
        ),
        rule(
            "snmp-community",
            _lit("snmp"),
            _lit("community"),
            _Secret(SecretKind.SNMP_COMMUNITY),
            anchored_end=False,
            next_words=_lit(
                "authorization",
                "clients",
                "client-list-name",
                "routing-instance",
                "logical-system",
                "view",
            ),
        ),
        rule(
            "snmp-trap-group",  # the group name is sent as the community of the traps
            _lit("snmp"),
            _lit("trap-group"),
            _Secret(SecretKind.SNMP_COMMUNITY),
            anchored_end=False,
            next_words=_lit(
                "targets",
                "categories",
                "version",
                "destination-port",
                "routing-instance",
                "logical-system",
            ),
        ),
        rule("leaf", _LEAF_WORD, _Secret(_leaf_kind)),
    )


_RULES = _build_rules()


def _match(rule: _Rule, words: list[str]) -> tuple[list[int], list[int]] | None:
    """Positions of the secrets and of the literal words, if ``rule`` fits ``words``."""
    size = len(rule.elements)
    if len(words) < size:
        return None
    starts = [len(words) - size] if rule.anchored_end else range(len(words) - size + 1)
    for start in starts:
        secrets: list[int] = []
        literals: list[int] = []
        for offset, element in enumerate(rule.elements):
            position = start + offset
            word = words[position]
            if isinstance(element, _Secret):
                secrets.append(position)
            elif element is None:
                continue
            elif isinstance(element, re.Pattern):
                if element.fullmatch(word) is None:
                    break
                literals.append(position)
            elif word in element:
                literals.append(position)
            else:
                break
        else:
            after = start + size
            if (
                rule.next_words is not None
                and after < len(words)
                and words[after] not in rule.next_words
            ):
                continue
            return secrets, literals
    return None


def _kind_of(rule: _Rule, position: int, words: list[str]) -> SecretKind:
    secret = next(element for element in rule.elements if isinstance(element, _Secret))
    if isinstance(secret.kind, SecretKind):
        return secret.kind
    return secret.kind(words, words[position - 1] if position else "")


# --- URLs ----------------------------------------------------------------------------------

_URL_AUTHORITY = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*://)(?P<authority>[^/\s\"]*)")


def _url_password_span(raw: str) -> tuple[int, int] | None:
    """Start and end of the password in ``scheme://user:password@host``, if there is one."""
    match = _URL_AUTHORITY.search(raw)
    if match is None:
        return None
    authority = match.group("authority")
    at = authority.rfind("@")
    if at == -1:
        return None
    colon = authority.find(":")
    if colon == -1 or colon > at:
        return None
    base = match.start("authority")
    return base + colon + 1, base + at


# --- the redactor --------------------------------------------------------------------------


class _JunosRun(LineRedactor):
    """One redaction run. Follows quoted strings across lines, so one is made per configuration."""

    vendor = Vendor.JUNOS
    placeholder_template = DEFAULT_TEMPLATE

    def __init__(self) -> None:
        self._open = False  # a quoted string is open at the end of the last line seen
        self._continued = False  # the current line starts inside a quoted string

    def begin_line(self, body: str) -> None:
        self._continued = self._open
        self._open = _scan(body, self._open)

    def redact_line(self, line: str, session: RedactionSession) -> str:
        if self._continued or self._open:
            raise UnparsableLine  # part of a quoted string that runs over several lines
        words = _words(line)
        if words is None:
            raise UnparsableLine
        if not words:
            return line
        verb = words[0].raw.lower()
        if verb.startswith("#"):
            return self._comment(line, session)
        if verb not in _VERBS:
            if _STATE_LINE.fullmatch(line.strip()):
                return line
            raise UnparsableLine  # not a set-format statement (braces format, a prompt, ...)

        path = words[1:]
        text = [word.text.lower() for word in path]
        handled: set[int] = set()
        result = line
        for rule in _RULES:
            found = _match(rule, text)
            if found is None:
                continue
            secrets, literals = found
            handled.update(literals)
            for position in sorted(secrets, reverse=True):
                result = self._replace(
                    result, path[position], _kind_of(rule, position, text), session
                )
            break
        result = self._replace_url_passwords(result, session)

        after = _words(result)
        if after is None or len(after) != len(words):
            raise UnparsableLine
        if _unresolved(after[1:], handled, session):
            raise UnparsableLine
        return result

    def _replace(self, line: str, word: _Word, kind: SecretKind, session: RedactionSession) -> str:
        inner = word.inner
        if inner is None:
            raise UnparsableLine  # quoted and bare text mixed: the value cannot be isolated
        if not inner:
            return line  # an empty value hides nothing
        placeholder = session.replace(kind, inner)
        if word.raw.startswith('"'):
            placeholder = f'"{placeholder}"'
        return line[: word.start] + placeholder + line[word.end :]

    def _replace_url_passwords(self, line: str, session: RedactionSession) -> str:
        words = _words(line)
        if words is None:
            raise UnparsableLine
        for word in reversed(words):
            span = _url_password_span(word.raw)
            if span is None or span[0] == span[1]:
                continue
            start, end = word.start + span[0], word.start + span[1]
            line = (
                line[:start]
                + session.replace(SecretKind.USER_PASSWORD, line[start:end])
                + line[end:]
            )
        return line

    def _comment(self, line: str, session: RedactionSession) -> str:
        values = session.strip_placeholders(line).split()
        for index, value in enumerate(values):
            if _is_secret_word(value.lower(), snmp=True) and index + 1 < len(values):
                nxt = values[index + 1].lower()
                if not _is_secret_word(nxt, snmp=True):
                    raise UnparsableLine
        return line


def _known_shape(word: str, lower: list[str], index: int) -> bool:
    """True for the exact shapes that use a secret word without holding a secret."""
    rest = lower[index + 1 :]
    before = lower[:index]
    if word == "password":
        return rest[0] in _PASSWORD_OPTIONS
    if word == "authentication-key" and "ntp" in before:
        # ``ntp authentication-key 1`` and ``... 1 type md5``: a key id, no key
        return rest[0].isdigit() and (len(rest) == 1 or (len(rest) == 3 and rest[1] == "type"))
    if word == "key" and rest[0].isdigit():
        if "ntp" in before:
            return len(rest) == 1  # ``ntp server ... key 1``
        if "key-chain" in before:
            return len(rest) == 1 or rest[1] in _KEY_CHAIN_OPTIONS  # ``key-chain NAME key 1 ...``
    return False


def _unresolved(path: list[_Word], handled: set[int], session: RedactionSession) -> bool:
    """True if a word that introduces a secret is followed by something that may be one."""
    texts = [word.text for word in path]
    lower = [text.lower() for text in texts]
    for index, word in enumerate(lower):
        if index in handled:
            continue
        snmp = "snmp" in lower[:index]
        if not _is_secret_word(word, snmp=snmp):
            continue
        rest = texts[index + 1 :]
        if not rest:
            continue
        following = lower[index + 1]
        if session.is_placeholder(rest[0]):
            continue
        if _is_secret_word(following, snmp=snmp):
            continue  # a chain of secret words: the next one is checked in turn
        if _known_shape(word, lower, index):
            continue
        return True
    return False


class JunosRedactor:
    """Redacts a Junos configuration collected in set format."""

    vendor = Vendor.JUNOS
    placeholder_template = DEFAULT_TEMPLATE

    def redact(self, text: str, session: RedactionSession) -> str:
        return _JunosRun().redact(text, session)
