"""PAN-OS redaction: the XML a firewall returns for its configuration.

The PAN-OS API transport hands back ``<response>`` or ``<config>`` XML, so these rules work
on elements, not lines. The document is read once with expat, which reports where every
element starts and ends in the input; the secret values are then cut out of the original
text at exactly those places and replaced with placeholders. Everything else is kept
byte for byte, so the result is still the same well-formed document and no XML is ever
rebuilt from a tree.

What is replaced, decided by the element name only:

* leaves whose name ends in ``password``, ``passwd``, ``pwd``, ``passphrase``, ``secret``,
  ``psk`` or ``phash`` (admin hashes, LDAP bind passwords, RADIUS and TACACS+ secrets, SNMPv3
  ``authpwd`` and ``privpwd``, proxy passwords), and everything under such an element;
* leaves whose name ends in ``key`` or ``token`` (pre-shared keys, routing authentication
  keys, API keys, private keys, public SSH keys), and everything under ``pre-shared-key``;
* SNMP community strings.

Anything else whose name looks like it carries a secret (``key-index``, a ``credentials``
container, ``password-reset``) is *dropped* with its whole subtree and listed in the report,
the same way line-based vendors drop a line they cannot parse. A few exact non-secret names
(``password-profile``, ``key-id``, ``password-complexity``,
``password-change``) are kept.

The rules are strict on purpose. The configuration is refused if it is not well-formed XML,
declares a document type, has text mixed with child elements, nests deeper than any real
configuration, or has an attribute named like a secret. After editing, the output is parsed
again and must contain nothing the rules would still touch.
"""

# ruff: noqa: S105  (names such as "password-complexity" are element names, not passwords)

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.parsers import expat
from xml.sax.saxutils import escape

from terminus.gateway.policy import Vendor
from terminus.redact.errors import RedactionRefused, RefusalReason
from terminus.redact.session import RedactionSession, SecretKind

_MAX_DEPTH = 256

# Name endings that mean "this holds a password or secret" for a leaf or a container.
_STRONG_SUFFIXES = ("password", "passwd", "pwd", "passphrase", "secret", "psk", "phash")
# Words that make an element name suspicious when it is not one of the shapes above.
_FUZZY_SUBSTRINGS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "phash",
    "psk",
    "credential",
    "token",
    "pre-shared",
    "preshared",
)
# Containers named like a secret that hold only settings about secrets.
_KEPT_CONTAINERS = frozenset({"password-complexity", "password-profiles", "password-change"})
# Leaves named like a secret that hold the name of a profile or a key number, not a secret.
_KEPT_LEAVES = frozenset({"password-profile", "key-id"})

_ROUTING_WORDS = ("bgp", "ospf", "ospfv3", "rip", "routing", "auth-profile", "bfd")
_VPN_WORDS = ("ike", "ipsec", "vpn", "pre-shared-key", "tunnel")
_WORD_SPLIT = re.compile(r"[-_.]")


@dataclass
class _Frame:
    name: str
    line: int
    start: int
    group_kind: SecretKind | None  # set when this element or an ancestor holds a secret group
    content_start: int | None = None
    has_child: bool = False
    mixed_text: bool = False
    text: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Finding:
    """Something to edit: replace ``start:end`` with a placeholder, or cut it out.

    ``kind`` is None for a cut. ``value`` is the decoded text of a replaced value.
    """

    start: int
    end: int
    line: int
    kind: SecretKind | None
    value: str = ""


def _local(name: str) -> str:
    return name.rsplit(":", 1)[-1].lower()


def _words(name: str) -> list[str]:
    return [w for w in _WORD_SPLIT.split(name) if w]


def _under(ancestors: list[str], names: tuple[str, ...]) -> bool:
    return any(a in names or any(a.startswith(n) for n in names) for a in ancestors)


def _key_kind(name: str, ancestors: list[str]) -> SecretKind:
    if name.endswith(("private-key", "privatekey")):
        return SecretKind.PRIVATE_KEY
    if name.endswith(("public-key", "publickey", "ssh-key", "ssh-pub-key")):
        return SecretKind.SSH_PUBLIC_KEY
    if name.endswith(("pre-shared-key", "preshared-key")):
        return SecretKind.PRE_SHARED_KEY
    if name.endswith(("api-key", "apikey", "access-key", "token")):
        return SecretKind.API_KEY
    if _under(ancestors, _ROUTING_WORDS):
        return SecretKind.ROUTING_AUTH_KEY
    if _under(ancestors, _VPN_WORDS):
        return SecretKind.PRE_SHARED_KEY
    return SecretKind.GENERIC_SECRET


def _strong_kind(name: str, ancestors: list[str]) -> SecretKind | None:
    """Kind for a leaf or container whose name ends like a secret, else None."""
    if not name.endswith(_STRONG_SUFFIXES):
        return None
    if name.endswith("phash"):
        return SecretKind.PASSWORD_HASH
    if name.endswith("psk"):
        return SecretKind.PRE_SHARED_KEY
    if name in ("authpwd", "privpwd"):
        return SecretKind.SNMP_V3_KEY
    if name.endswith("secret"):
        if _under(ancestors, ("tacplus",)):
            return SecretKind.TACACS_KEY
        if _under(ancestors, ("radius",)):
            return SecretKind.RADIUS_KEY
        return SecretKind.GENERIC_SECRET
    return SecretKind.USER_PASSWORD


def _group_kind(name: str, ancestors: list[str]) -> SecretKind | None:
    """Kind for an element that makes everything below it secret, if it is one."""
    if name in ("pre-shared-key", "preshared-key"):
        return SecretKind.PRE_SHARED_KEY
    return _strong_kind(name, ancestors)


def _leaf_kind(name: str, ancestors: list[str]) -> SecretKind | None:
    strong = _strong_kind(name, ancestors)
    if strong is not None:
        return strong
    if name.endswith(("community", "community-string")) and (
        "snmp" in name or _under(ancestors, ("snmp",))
    ):
        return SecretKind.SNMP_COMMUNITY
    if name.endswith(("key", "token")):
        return _key_kind(name, ancestors)
    return None


def _fuzzy_leaf(name: str) -> bool:
    return (
        name not in _KEPT_LEAVES
        and (
            any(word in name for word in _FUZZY_SUBSTRINGS)
            or "community" in name
            or "key" in _words(name)
            or name.endswith("keys")
        )
    )  # fmt: skip


def _fuzzy_container(name: str) -> bool:
    return name not in _KEPT_CONTAINERS and any(word in name for word in _FUZZY_SUBSTRINGS)


def _suspicious_attribute(name: str) -> bool:
    return _fuzzy_leaf(name) or name.endswith(("key", "community"))


def _refuse(line: int) -> RedactionRefused:
    return RedactionRefused(RefusalReason.BAD_XML, f"line {line}")


def _scan(text: str, session: RedactionSession) -> tuple[bytes, list[_Finding]]:
    """Parse ``text`` and list every edit its secrets need. Never changes the session."""
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise RedactionRefused(RefusalReason.BAD_XML) from None

    parser = expat.ParserCreate("utf-8")
    stack: list[_Frame] = []
    findings: list[_Finding] = []
    root_seen: list[bool] = []

    def line() -> int:
        return int(parser.CurrentLineNumber)

    def index() -> int:
        return int(parser.CurrentByteIndex)

    def touch() -> None:
        """The first event inside an element marks where its start tag ended."""
        if stack and stack[-1].content_start is None:
            stack[-1].content_start = index()

    def on_start(name: str, attributes: dict[str, str]) -> None:
        touch()
        if len(stack) >= _MAX_DEPTH:
            raise _refuse(line())
        local = _local(name)
        for attr, value in attributes.items():
            if _suspicious_attribute(_local(attr)) and value and not session.is_placeholder(value):
                raise _refuse(line())
        ancestors = [f.name for f in stack]
        inherited = stack[-1].group_kind if stack else None
        own = _group_kind(local, ancestors)
        if stack:
            stack[-1].has_child = True
        root_seen.append(True)
        stack.append(_Frame(local, line(), index(), own or inherited))

    def on_text(chunk: str) -> None:
        touch()
        frame = stack[-1]
        frame.text.append(chunk)
        if chunk.strip():
            frame.mixed_text = True

    def on_end(name: str) -> None:
        frame = stack.pop()
        end_index = index()
        if frame.content_start is None:
            frame.content_start = end_index
        content_start = frame.content_start
        self_closing = data[content_start - 2 : content_start] == b"/>"
        if self_closing:
            return  # no content, nothing to hide
        closing = b"</" + name.encode("utf-8")
        if data[content_start - 1 : content_start] != b">" or not data.startswith(
            closing, end_index
        ):
            raise RedactionRefused(RefusalReason.BAD_XML, f"line {frame.line}")
        if frame.has_child and frame.mixed_text:
            raise _refuse(frame.line)  # text between elements: no safe way to see what it is
        after = data.find(b">", end_index)
        if after == -1:
            raise _refuse(frame.line)
        element_end = after + 1
        ancestors = [f.name for f in stack]

        if frame.has_child:
            if _group_kind(frame.name, ancestors) is None and _fuzzy_container(frame.name):
                findings.append(_Finding(frame.start, element_end, frame.line, None))
            return
        value = "".join(frame.text)
        if not value.strip() or session.is_placeholder(value):
            return
        kind = _leaf_kind(frame.name, ancestors) or frame.group_kind
        if kind is not None:
            findings.append(_Finding(content_start, end_index, frame.line, kind, value))
        elif _fuzzy_leaf(frame.name):
            findings.append(_Finding(frame.start, element_end, frame.line, None))

    def on_comment(_: str) -> None:
        touch()
        start = index()
        if not data.startswith(b"<!--", start):
            raise _refuse(line())
        stop = data.find(b"-->", start + 4)
        if stop == -1:
            raise _refuse(line())
        findings.append(_Finding(start, stop + 3, line(), None))

    def refuse_markup(*_: object) -> None:
        raise _refuse(line())

    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    parser.CharacterDataHandler = on_text
    parser.CommentHandler = on_comment
    parser.StartDoctypeDeclHandler = refuse_markup
    parser.EntityDeclHandler = refuse_markup
    parser.ProcessingInstructionHandler = refuse_markup
    parser.StartCdataSectionHandler = lambda: touch()

    failed_line = 0
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        failed_line = max(1, int(getattr(exc, "lineno", 1)))
    if failed_line:
        raise _refuse(failed_line)
    if not root_seen:
        raise RedactionRefused(RefusalReason.BAD_XML)
    return data, findings


class PanosRedactor:
    """Redacts PAN-OS configuration XML (the API's ``<response>`` or ``<config>`` document)."""

    @property
    def vendor(self) -> Vendor:
        return Vendor.PANOS

    @property
    def placeholder_template(self) -> str:
        # No angle brackets: a placeholder is element text and must not look like markup.
        return "[redacted:{kind}:{n}]"

    def redact(self, text: str, session: RedactionSession) -> str:
        data, findings = _scan(text, session)
        # Outer edits first; an edit inside one that is already cut or replaced is moot.
        findings.sort(key=lambda f: (f.start, -f.end))
        out: list[bytes] = []
        position = 0
        for found in findings:
            if found.start < position:
                continue
            if found.kind is None:
                if session.settings.on_unparsable == "refuse":
                    raise RedactionRefused(RefusalReason.UNPARSABLE_LINE, str(found.line))
                session.note_dropped(found.line)
                replacement = b""
            else:
                replacement = session.replace(found.kind, found.value).encode("utf-8")
            out.append(data[position : found.start])
            out.append(replacement)
            position = found.end
        out.append(data[position:])
        result = b"".join(out).decode("utf-8")

        self._check_escaped_copies(result, session)
        _, remaining = _scan(result, session)
        if remaining:
            raise RedactionRefused(RefusalReason.REDACTOR_FAILED, "audit")
        return result

    @staticmethod
    def _check_escaped_copies(output: str, session: RedactionSession) -> None:
        """A secret that was replaced must not survive in its escaped XML form either.

        The engine looks for the decoded value; in a document the same text may be written
        ``a&amp;b``. Only values with characters XML escapes can differ, so only those are
        checked here.
        """
        haystack = session.strip_placeholders(output)
        for kind, value in session.issued_secrets():
            for variant in {
                escape(value),
                escape(value, {'"': "&quot;", "'": "&apos;"}),
                escape(value, {"'": "&#39;"}),
            }:
                if variant != value and variant in haystack:
                    raise RedactionRefused(RefusalReason.LEFTOVER_SECRET, kind.value)
