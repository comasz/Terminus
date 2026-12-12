"""Redaction errors.

Nothing in an error may carry configuration text or a secret value. A refusal states
why in fixed words and, at most, a line number, a secret *kind* or an exception class name.
"""

# ruff: noqa: S105  (enum labels such as "password-hash" are names, not passwords)

from __future__ import annotations

from enum import StrEnum


class RefusalReason(StrEnum):
    """Why a configuration was refused instead of being redacted."""

    NOT_TEXT = "input is not text"
    TOO_LARGE = "configuration is larger than the configured limit"
    BINARY = "configuration contains NUL characters"
    NO_REDACTOR = "no redaction rules for this vendor"
    BAD_XML = "XML that cannot be parsed safely"
    BAD_ARMOUR = "key or certificate block that cannot be parsed"
    UNPARSABLE_LINE = "line that could not be parsed safely"
    REDACTOR_FAILED = "redaction rules failed"
    LEFTOVER_SECRET = "a replaced secret still appears in the output"
    LEFTOVER_ARMOUR = "key or certificate armour remains in the output"


class RedactionError(Exception):
    """Base class for redaction failures."""


class RedactionRefused(RedactionError):  # noqa: N818 - a refusal, not an error condition
    """The configuration cannot be redacted completely, so nothing may be stored.

    ``detail`` is limited to a line number, a secret kind or an exception class name.
    """

    def __init__(self, reason: RefusalReason, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        text = f"redaction refused: {reason.value}"
        super().__init__(f"{text} ({detail})" if detail else text)


class UnparsableLine(RedactionError):  # noqa: N818
    """Raised by a line rule that recognises a secret-bearing line but cannot isolate the secret.

    The line is then dropped or the configuration refused, according to settings. It is
    never kept. Carries no text.
    """
