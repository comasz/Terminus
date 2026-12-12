"""One redaction run: hands out stable placeholders and counts what was replaced.

A session covers a single configuration. Within it the same secret always gets the same
placeholder (``<redacted:snmp-community:1>``), so two uses of one community stay visibly
equal for analysis, while the value itself is gone. Numbers are assigned per kind in order
of first appearance. The session holds the replaced values in memory only so the engine can
check that none of them survives in the output; it never exposes them in a repr, a report
or an error, and it cannot be pickled.
"""

# ruff: noqa: S105  (enum labels such as "password-hash" are names, not passwords)

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import NoReturn

from terminus.gateway.policy import Vendor
from terminus.redact.errors import UnparsableLine
from terminus.settings import RedactionSettings

DEFAULT_TEMPLATE = "<redacted:{kind}:{n}>"

_PRINTABLE_ASCII_NO_SPACE = re.compile(r"[\x21-\x7e]+")


class SecretKind(StrEnum):
    """What a redacted value was. The value of each member appears in the placeholder."""

    PASSWORD_HASH = "password-hash"
    ENABLE_SECRET = "enable-secret"
    USER_PASSWORD = "user-password"
    PRE_SHARED_KEY = "pre-shared-key"
    SNMP_COMMUNITY = "snmp-community"
    SNMP_V3_KEY = "snmp-v3-key"
    RADIUS_KEY = "radius-key"
    TACACS_KEY = "tacacs-key"
    ROUTING_AUTH_KEY = "routing-auth-key"  # BGP, OSPF, IS-IS and similar
    API_KEY = "api-key"
    CERTIFICATE = "certificate"
    PRIVATE_KEY = "private-key"
    SSH_PUBLIC_KEY = "ssh-public-key"  # not secret, but it names who may log in
    GENERIC_SECRET = "generic-secret"  # a secret whose purpose the rules cannot tell


@dataclass(frozen=True)
class RedactionReport:
    """What a redaction replaced, per kind, without any value.

    ``dropped_lines`` are 1-based line numbers of the input. A line-based redactor drops a
    line it cannot parse safely, and the report is how an operator learns that it happened.
    """

    vendor: Vendor
    replacements: dict[str, int]
    distinct_secrets: dict[str, int]
    dropped_lines: tuple[int, ...] = ()

    @property
    def total_replacements(self) -> int:
        return sum(self.replacements.values())

    def to_dict(self) -> dict[str, object]:
        """A plain, JSON-ready form with stable key order."""
        return {
            "vendor": self.vendor.value,
            "replacements": dict(sorted(self.replacements.items())),
            "distinct_secrets": dict(sorted(self.distinct_secrets.items())),
            "dropped_lines": list(self.dropped_lines),
        }


def _check_template(template: str) -> None:
    if template.count("{kind}") != 1 or template.count("{n}") != 1:
        raise ValueError("placeholder template must contain {kind} and {n} exactly once")
    rest = template.replace("{kind}", "").replace("{n}", "")
    if "{" in rest or "}" in rest:
        raise ValueError("placeholder template may not contain other braces")
    sample = template.replace("{kind}", "password-hash").replace("{n}", "1")
    if not _PRINTABLE_ASCII_NO_SPACE.fullmatch(sample):
        raise ValueError("placeholder template must be printable ASCII without spaces")


def _placeholder_pattern(template: str) -> re.Pattern[str]:
    escaped = re.escape(template)
    for token, expr in (("{kind}", "[a-z0-9-]+"), ("{n}", "[0-9]+")):
        escaped = escaped.replace(re.escape(token), expr)
    return re.compile(escaped)


@dataclass
class RedactionSession:
    """Placeholders, counts and dropped lines for one configuration."""

    settings: RedactionSettings
    template: str = DEFAULT_TEMPLATE
    _ordinals: dict[tuple[SecretKind, str], int] = field(default_factory=dict, repr=False)
    _next: dict[SecretKind, int] = field(default_factory=dict, repr=False)
    _counts: dict[SecretKind, int] = field(default_factory=dict, repr=False)
    _dropped: list[int] = field(default_factory=list, repr=False)
    _hits: int = field(default=0, repr=False)
    _pattern: re.Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        _check_template(self.template)
        self._pattern = _placeholder_pattern(self.template)

    def __repr__(self) -> str:
        return f"RedactionSession({len(self._ordinals)} secrets, {len(self._dropped)} dropped)"

    def __reduce__(self) -> NoReturn:
        raise TypeError("a RedactionSession holds secrets and cannot be pickled")

    # --- used by redaction rules -------------------------------------------------------

    def replace(self, kind: SecretKind, value: str) -> str:
        """Return the placeholder for ``value`` and remember that it was replaced.

        An empty value is a rule bug, not a secret, and raises ``ValueError`` (which makes
        the engine refuse the configuration). A value that already is a placeholder from
        this template is returned unchanged, so redacting redacted text changes nothing.
        """
        if not value:
            raise ValueError("empty secret")
        self._hits += 1
        if self._pattern.fullmatch(value):
            return value
        key = (kind, value)
        ordinal = self._ordinals.get(key)
        if ordinal is None:
            ordinal = self._next.get(kind, 0) + 1
            self._next[kind] = ordinal
            self._ordinals[key] = ordinal
        self._counts[kind] = self._counts.get(kind, 0) + 1
        return self.template.replace("{kind}", kind.value).replace("{n}", str(ordinal))

    def redact_group(
        self, line: str, match: re.Match[str], group: str | int, kind: SecretKind
    ) -> str:
        """Return ``line`` with the text of ``group`` in ``match`` replaced by a placeholder.

        ``match`` must come from ``line``. A group that did not take part in the match means
        the rule cannot isolate the secret, so the line is unparsable.
        """
        value = match.group(group)
        if value is None:
            raise UnparsableLine
        return line[: match.start(group)] + self.replace(kind, value) + line[match.end(group) :]

    # --- used by the line framework and the engine -----------------------------------

    @property
    def rule_hits(self) -> int:
        """How many times a rule has handled a secret; compared before and after a line.

        Counts values that were already placeholders too, so redacted text passes the
        line framework's net unchanged. The report counts real replacements only.
        """
        return self._hits

    def note_dropped(self, line_number: int) -> None:
        self._dropped.append(line_number)

    def issued_secrets(self) -> Iterator[tuple[SecretKind, str]]:
        """Every replaced value. For the engine's leftover check only; never log these."""
        return iter(self._ordinals)

    def strip_placeholders(self, text: str, replacement: str = " ") -> str:
        """Replace each placeholder with ``replacement`` (a space by default).

        What is left is the text a secret could hide in. A rule that needs to know where a
        placeholder stood passes a marker word instead.
        """
        return self._pattern.sub(lambda _match: replacement, text)

    def is_placeholder(self, text: str) -> bool:
        """True if ``text`` is exactly one placeholder of this session's template."""
        return self._pattern.fullmatch(text) is not None

    def contains_placeholder(self, text: str) -> bool:
        return self._pattern.search(text) is not None

    def report(self, vendor: Vendor) -> RedactionReport:
        distinct: dict[str, int] = {}
        for key in self._ordinals:
            distinct[key[0].value] = distinct.get(key[0].value, 0) + 1
        return RedactionReport(
            vendor=vendor,
            replacements={k.value: n for k, n in self._counts.items()},
            distinct_secrets=distinct,
            dropped_lines=tuple(self._dropped),
        )
