"""Credential loader: credentials are looked up by name in the environment.

A credential name such as ``fw-edge`` maps to environment variables
``TERMINUS_CRED_FW_EDGE_USERNAME`` and ``TERMINUS_CRED_FW_EDGE_PASSWORD``, or
``TERMINUS_CRED_FW_EDGE_API_KEY`` for API-key devices. Values are never printed:
``repr``/``str`` of a credential are masked and errors name only the missing
variable, never a value.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_PREFIX = "TERMINUS_CRED_"
_MASK = "***"


class CredentialError(Exception):
    """Raised when a credential name is invalid or its variables are missing."""


@dataclass(frozen=True)
class Credential:
    """A device credential. Secret fields are excluded from repr and str."""

    name: str
    username: str = field(default="", repr=False)
    password: str = field(default="", repr=False)
    api_key: str = field(default="", repr=False)

    def __repr__(self) -> str:
        return f"Credential(name={self.name!r}, secret={_MASK})"

    __str__ = __repr__

    def __reduce__(self) -> tuple[object, ...]:
        raise TypeError("credentials cannot be serialised")


def env_var_prefix(name: str) -> str:
    """Return the environment variable prefix for a credential name."""
    if not _NAME_RE.fullmatch(name):
        raise CredentialError("credential name must be 1-64 letters, digits, '-' or '_'")
    return f"{_PREFIX}{name.upper().replace('-', '_')}_"


def load_credential(name: str, environ: Mapping[str, str]) -> Credential:
    """Load a credential by name from ``environ`` (pass ``os.environ`` in production)."""
    prefix = env_var_prefix(name)
    api_key = environ.get(prefix + "API_KEY", "")
    if api_key:
        return Credential(name=name, api_key=api_key)
    username = environ.get(prefix + "USERNAME", "")
    password = environ.get(prefix + "PASSWORD", "")
    if not username:
        raise CredentialError(f"missing environment variable {prefix}USERNAME or {prefix}API_KEY")
    if not password:
        raise CredentialError(f"missing environment variable {prefix}PASSWORD")
    return Credential(name=name, username=username, password=password)
