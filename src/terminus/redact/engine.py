"""The redaction engine: the one way a configuration becomes safe to store.

``ConfigRedactor.redact`` takes the raw text a collector got through the gateway and returns
a ``RedactedConfig``, or refuses. It never returns partly redacted text. The steps are:

1. Refuse input that is not text, holds NUL characters or exceeds the size limit.
2. Replace every PEM key and certificate block (all vendors).
3. Run the vendor's redactor.
4. Check the result, independently of the vendor rules: no secret that was replaced may
   still appear in it, and no key or certificate armour may remain.

If a vendor redactor raises anything, returns something that is not text, or the checks in
step 4 fail, the whole configuration is refused with a reason that names no text. Only a
``RedactedConfig`` may be handed to storage, indexing, display or analysis.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Protocol

from terminus.gateway.policy import Vendor
from terminus.redact.cisco import CiscoRedactor
from terminus.redact.errors import RedactionRefused, RefusalReason
from terminus.redact.junos import JunosRedactor
from terminus.redact.panos import PanosRedactor
from terminus.redact.pem import ARMOUR_LEFTOVER, redact_pem_blocks
from terminus.redact.session import RedactionReport, RedactionSession
from terminus.settings import RedactionSettings

_PROOF = object()
_WORD_CHARS = "A-Za-z0-9_"


class Redactor(Protocol):
    """Per-vendor redaction rules."""

    @property
    def vendor(self) -> Vendor: ...

    @property
    def placeholder_template(self) -> str:
        """Form of the placeholders; XML redactors need one without angle brackets."""
        ...

    def redact(self, text: str, session: RedactionSession) -> str:
        """Return ``text`` with every secret replaced through ``session``."""
        ...


@dataclass(frozen=True)
class RedactedConfig:
    """A configuration that has been through the engine. Safe to store.

    Only ``ConfigRedactor.redact`` creates one; building it any other way raises. That is
    a guard against passing raw text by mistake, not against a determined caller.
    """

    text: str
    report: RedactionReport
    _proof: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._proof is not _PROOF:
            raise TypeError("a RedactedConfig is created by ConfigRedactor.redact only")


def default_redactors() -> dict[Vendor, Redactor]:
    """The redactors shipped with Terminus, by vendor.

    A vendor that is not listed is refused, so a platform without rules is never passed
    through unredacted.
    """
    redactors: dict[Vendor, Redactor] = {
        vendor: CiscoRedactor(vendor) for vendor in (Vendor.ASA, Vendor.IOS, Vendor.NXOS)
    }
    redactors[Vendor.JUNOS] = JunosRedactor()
    redactors[Vendor.PANOS] = PanosRedactor()
    return redactors


class ConfigRedactor:
    """Redacts configurations with the redactor registered for their vendor."""

    def __init__(
        self,
        settings: RedactionSettings | None = None,
        redactors: Mapping[Vendor, Redactor] | None = None,
    ) -> None:
        self._settings = settings or RedactionSettings()
        if self._settings.on_unparsable not in ("drop", "refuse"):
            raise ValueError('on_unparsable must be "drop" or "refuse"')
        if self._settings.max_config_bytes < 1 or self._settings.max_line_length < 1:
            raise ValueError("redaction size limits must be positive")
        if self._settings.leftover_check_whole_word_below < 0:
            raise ValueError("leftover_check_whole_word_below may not be negative")
        chosen = default_redactors() if redactors is None else dict(redactors)
        for vendor, redactor in chosen.items():
            if redactor.vendor is not vendor:
                raise ValueError(f"redactor for {vendor.value} is registered under another vendor")
            RedactionSession(self._settings, redactor.placeholder_template)  # validates it
        self._redactors = chosen

    def redact(self, vendor: Vendor, text: str) -> RedactedConfig:
        """Return the redacted configuration or raise ``RedactionRefused``."""
        if not isinstance(text, str):
            raise RedactionRefused(RefusalReason.NOT_TEXT)
        if len(text.encode("utf-8", errors="replace")) > self._settings.max_config_bytes:
            raise RedactionRefused(RefusalReason.TOO_LARGE)
        if "\x00" in text:
            raise RedactionRefused(RefusalReason.BINARY)
        redactor = self._redactors.get(vendor)
        if redactor is None:
            raise RedactionRefused(RefusalReason.NO_REDACTOR, vendor.value)

        session = RedactionSession(self._settings, redactor.placeholder_template)
        failure: str | None = None
        result: object = None
        try:
            result = redactor.redact(redact_pem_blocks(text, session), session)
        except RedactionRefused:
            raise
        except Exception as exc:  # noqa: BLE001 - any rule failure must refuse, never pass text on
            failure = type(exc).__name__
        # Raised outside the except block so the original exception, whose message might
        # quote a secret, is not attached to the refusal.
        if failure is not None:
            raise RedactionRefused(RefusalReason.REDACTOR_FAILED, failure)
        if not isinstance(result, str):
            raise RedactionRefused(RefusalReason.REDACTOR_FAILED, "not text")

        self._verify(result, session)
        return RedactedConfig(result, session.report(vendor), _PROOF)

    def _verify(self, output: str, session: RedactionSession) -> None:
        """Independent check of the finished text; raises if anything secret remains."""
        if ARMOUR_LEFTOVER.search(output):
            raise RedactionRefused(RefusalReason.LEFTOVER_ARMOUR)
        haystack = session.strip_placeholders(output)
        short = self._settings.leftover_check_whole_word_below
        for kind, value in session.issued_secrets():
            if _survives(value, haystack, whole_word=len(value) < short):
                raise RedactionRefused(RefusalReason.LEFTOVER_SECRET, kind.value)


def _survives(value: str, haystack: str, *, whole_word: bool) -> bool:
    if not whole_word:
        return value in haystack
    pattern = rf"(?<![{_WORD_CHARS}]){re.escape(value)}(?![{_WORD_CHARS}])"
    return re.search(pattern, haystack) is not None


def redact_config(
    vendor: Vendor, text: str, settings: RedactionSettings | None = None
) -> RedactedConfig:
    """Redact ``text`` with the shipped redactors. Raises ``RedactionRefused``."""
    return ConfigRedactor(settings).redact(vendor, text)
