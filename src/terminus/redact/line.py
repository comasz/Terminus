"""Base class for redactors that work line by line (Cisco ASA / IOS / NX-OS and Junos).

A vendor subclass supplies ``redact_line``. This class supplies the fail-closed parts:

* Lines end only at ``\\n``, ``\\r\\n`` or ``\\r``. A line holding any other control
  character (a vertical tab, form feed, escape, NUL, or a Unicode line or paragraph
  separator) is not parsed at all: a secret could hide behind a break that a rule's
  patterns do not see, so the line is unparsable.
* A line longer than the configured limit is unparsable, which also bounds the work any
  pattern can do.
* ``redact_line`` raises ``UnparsableLine`` when it recognises a secret-bearing line but
  cannot isolate the secret. Settings decide whether the line is then dropped (and listed
  in the report) or the whole configuration is refused. It is never kept.
* ``sensitive_pattern`` is a default-deny net. If a line still matches it after
  ``redact_line`` and nothing on it was replaced, a rule has missed some secret-bearing
  syntax, so the line is unparsable too. The pattern should match words such as
  ``password``, ``secret`` or ``community`` that a vendor uses for secrets. It is applied
  to the line with its placeholders removed (a placeholder names its kind, and a key block
  already replaced earlier in the run is not a miss); lines a rule handled are not caught.
* A rule that returns anything but a single line of text is a bug and refuses the
  configuration.
* ``on_skipped_line`` tells a rule that tracks context that a line was not parsed.
* ``begin_line`` tells a rule that tracks context about every line, in order, before any
  check: even a line that is too long or holds a control character is announced, so state
  that runs across lines (an open quote) cannot lose count.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from collections.abc import Iterator

from terminus.gateway.policy import Vendor
from terminus.redact.errors import RedactionRefused, RefusalReason, UnparsableLine
from terminus.redact.session import DEFAULT_TEMPLATE, RedactionSession

_NEWLINE = re.compile(r"\r\n|\r|\n")
# Everything except printable characters and tab: C0 and C1 controls, DEL, and the Unicode
# line and paragraph separators.
_UNSAFE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f  ]")


def split_lines(text: str) -> Iterator[tuple[str, str]]:
    """Yield ``(body, line ending)`` pairs; the last line may have no ending."""
    pos = 0
    for match in _NEWLINE.finditer(text):
        yield text[pos : match.start()], match.group()
        pos = match.end()
    if pos < len(text):
        yield text[pos:], ""


class LineRedactor(ABC):
    """A redactor that rewrites one line at a time."""

    vendor: Vendor
    placeholder_template: str = DEFAULT_TEMPLATE
    # Words that mark a line as secret-bearing. A matching line that no rule replaced
    # anything on is unparsable. None switches the net off.
    sensitive_pattern: re.Pattern[str] | None = None

    @abstractmethod
    def redact_line(self, line: str, session: RedactionSession) -> str:
        """Return ``line`` (no line ending) with its secrets replaced via ``session``.

        Return the line unchanged if it holds no secret. Raise ``UnparsableLine`` if it
        holds one that cannot be isolated.
        """

    def begin_line(self, body: str) -> None:
        """Called with every line, in order, before the line is checked or parsed."""
        return None

    def on_skipped_line(self, body: str) -> None:
        """Called with a line that was dropped or refused instead of being parsed.

        A rule that tracks context from earlier lines (the block a line belongs to) uses
        this to forget that context when the line that set it may have been the one skipped.
        """
        return None

    def redact(self, text: str, session: RedactionSession) -> str:
        limit = session.settings.max_line_length
        drop = session.settings.on_unparsable == "drop"
        out: list[str] = []
        for number, (body, ending) in enumerate(split_lines(text), start=1):
            self.begin_line(body)
            try:
                if len(body) > limit or _UNSAFE.search(body):
                    raise UnparsableLine
                before = session.rule_hits
                result = self.redact_line(body, session)
                if not isinstance(result, str) or _NEWLINE.search(result) or _UNSAFE.search(result):
                    raise TypeError("redact_line must return a single line of text")
                if (
                    self.sensitive_pattern is not None
                    and session.rule_hits == before
                    and self.sensitive_pattern.search(session.strip_placeholders(result))
                ):
                    raise UnparsableLine
            except UnparsableLine:
                self.on_skipped_line(body)
                if not drop:
                    detail = f"line {number}"
                    raise RedactionRefused(RefusalReason.UNPARSABLE_LINE, detail) from None
                session.note_dropped(number)
                continue
            out.append(result + ending)
        return "".join(out)
