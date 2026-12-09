"""Key and certificate blocks (PEM armour), redacted for every vendor.

A private key or certificate in a configuration spans many lines and looks the same on
every platform, so this pass runs on the whole text before any vendor rules. Each block,
armour lines included, becomes one placeholder. A block that cannot be parsed (no closing
line, a closing line with a different label, an odd label) refuses the configuration: the
text after an unclosed ``BEGIN`` line is exactly what must not be kept.
"""

from __future__ import annotations

import re

from terminus.redact.errors import RedactionRefused, RefusalReason
from terminus.redact.session import RedactionSession, SecretKind

_BEGIN = "-----BEGIN "
_DASHES = "-----"
_LABEL = re.compile(r"[A-Z0-9][A-Z0-9 ]{0,63}")

# Armour in any spelling the pass above does not handle (four dashes, a space after the
# dashes, lower case). Seeing one in the output means a block went through unredacted.
ARMOUR_LEFTOVER = re.compile(r"-{3,}\s*BEGIN\b", re.IGNORECASE)


def redact_pem_blocks(text: str, session: RedactionSession) -> str:
    """Replace every ``-----BEGIN X-----`` ... ``-----END X-----`` block with a placeholder."""
    out: list[str] = []
    pos = 0
    while True:
        start = text.find(_BEGIN, pos)
        if start == -1:
            out.append(text[pos:])
            return "".join(out)
        label_start = start + len(_BEGIN)
        label_end = text.find(_DASHES, label_start)
        if label_end == -1 or not _LABEL.fullmatch(text[label_start:label_end]):
            raise RedactionRefused(RefusalReason.BAD_ARMOUR)
        label = text[label_start:label_end]
        closing = f"-----END {label}-----"
        close_at = text.find(closing, label_end + len(_DASHES))
        if close_at == -1:
            raise RedactionRefused(RefusalReason.BAD_ARMOUR)
        end = close_at + len(closing)
        kind = SecretKind.PRIVATE_KEY if "PRIVATE" in label else SecretKind.CERTIFICATE
        out.append(text[pos:start])
        out.append(session.replace(kind, text[start:end]))
        pos = end
