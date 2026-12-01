"""Settings loader.

Every threshold, port list, schedule and retention period lives in a TOML
settings file. Each value has a documented default in the dataclass definitions and in
``settings.example.toml``. Unknown keys and wrongly typed values are rejected so
a typo can never silently fall back to a default. Credentials are never read
from settings: they come from the environment, by name, at connection time.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any, get_type_hints


class SettingsError(ValueError):
    """Raised when a settings file is malformed or holds an invalid value."""


@dataclass(frozen=True)
class CollectionSettings:
    """Read-only collection behaviour (docs/01-collection-spec.md)."""

    schedule_cron: str = "0 2 * * *"  # when scheduled pulls run
    connect_timeout_seconds: int = 15
    command_timeout_seconds: int = 60
    max_retries: int = 2
    min_seconds_between_commands: float = 1.0  # per-device rate limit
    keep_raw_configs: bool = False  # raw configs are kept only if the operator enables it


@dataclass(frozen=True)
class AnalysisSettings:
    """Thresholds for the finding families (docs/02-analysis-spec.md)."""

    high_risk_ports: tuple[int, ...] = (21, 23, 69, 135, 139, 445, 3389)
    management_ports: tuple[int, ...] = (22, 23, 161, 443, 8443)
    wide_ipv4_prefix_length: int = 16  # source/destination prefixes shorter than this are wide
    unused_rule_days: int = 90
    severity_weights: dict[str, int] = field(
        default_factory=lambda: {"low": 1, "medium": 3, "high": 7, "critical": 10}
    )


@dataclass(frozen=True)
class RetentionSettings:
    """How long stored data is kept."""

    snapshot_days: int = 365
    flow_days: int = 30


@dataclass(frozen=True)
class Settings:
    """Top-level settings."""

    collection: CollectionSettings = field(default_factory=CollectionSettings)
    analysis: AnalysisSettings = field(default_factory=AnalysisSettings)
    retention: RetentionSettings = field(default_factory=RetentionSettings)
    register_path: str = "register.local.yaml"  # location of the approved-flow register


def _build[T](cls: type[T], data: dict[str, Any], where: str) -> T:
    hints = get_type_hints(cls)
    known = {f.name for f in fields(cls)}  # type: ignore[arg-type]
    unknown = sorted(set(data) - known)
    if unknown:
        raise SettingsError(f"unknown setting(s) in [{where}]: {', '.join(unknown)}")
    kwargs: dict[str, Any] = {}
    for name, value in data.items():
        kwargs[name] = _coerce(hints[name], value, f"{where}.{name}")
    return cls(**kwargs)


def _coerce(hint: Any, value: Any, path: str) -> Any:
    if isinstance(hint, type) and is_dataclass(hint):
        if not isinstance(value, dict):
            raise SettingsError(f"{path} must be a table")
        return _build(hint, value, path)
    origin = getattr(hint, "__origin__", None)
    if origin is tuple:
        if not isinstance(value, list):
            raise SettingsError(f"{path} must be a list")
        item = hint.__args__[0]
        return tuple(_coerce(item, v, path) for v in value)
    if origin is dict:
        if not isinstance(value, dict):
            raise SettingsError(f"{path} must be a table")
        vtype = hint.__args__[1]
        return {str(k): _coerce(vtype, v, f"{path}.{k}") for k, v in value.items()}
    if hint is float and isinstance(value, int) and not isinstance(value, bool):
        return float(value)
    if not isinstance(value, hint) or (hint is int and isinstance(value, bool)):
        raise SettingsError(f"{path} must be {hint.__name__}, got {type(value).__name__}")
    return value


def load_settings(path: Path | None = None) -> Settings:
    """Load settings from ``path``; with no path, return the documented defaults."""
    if path is None:
        return Settings()
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except FileNotFoundError as exc:
        raise SettingsError(f"settings file not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise SettingsError(f"settings file is not valid TOML: {exc}") from exc
    return _build(Settings, data, "settings")
