"""Per-vendor redaction of secrets in configurations, applied before storage.

``ConfigRedactor.redact`` is the entry point: raw text in, a ``RedactedConfig`` or a
``RedactionRefused`` out. See docs/01-collection-spec.md.
"""

from terminus.redact.cisco import CiscoRedactor
from terminus.redact.engine import ConfigRedactor, RedactedConfig, Redactor, redact_config
from terminus.redact.errors import RedactionError, RedactionRefused, RefusalReason, UnparsableLine
from terminus.redact.junos import JunosRedactor
from terminus.redact.line import LineRedactor
from terminus.redact.panos import PanosRedactor
from terminus.redact.session import RedactionReport, RedactionSession, SecretKind

__all__ = [
    "CiscoRedactor",
    "ConfigRedactor",
    "JunosRedactor",
    "LineRedactor",
    "PanosRedactor",
    "RedactedConfig",
    "RedactionError",
    "RedactionRefused",
    "RedactionReport",
    "RedactionSession",
    "Redactor",
    "RefusalReason",
    "SecretKind",
    "UnparsableLine",
    "redact_config",
]
