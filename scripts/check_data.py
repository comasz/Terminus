"""Fail if collected data is tracked by git.

Configurations, flow data, logs, databases and exports must never be
committed. Small hand-written synthetic fixtures are allowed only under
``tests/fixtures/``.
"""

from __future__ import annotations

import re
import subprocess  # noqa: S404
import sys
import tomllib
from collections.abc import Iterable
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path, PurePosixPath

FORBIDDEN_DIRS = frozenset({"data", "snapshots", "configs", "flows", "exports"})
# Never allowed anywhere, fixtures included.
FORBIDDEN_SUFFIXES = frozenset(
    {".log", ".db", ".sqlite", ".sqlite3", ".pcap", ".pcapng", ".nfcapd", ".pem", ".key", ".p12"}
)
# Device-configuration-like files: allowed only as synthetic test fixtures.
CONFIG_SUFFIXES = frozenset({".cfg", ".conf", ".config", ".ios", ".junos", ".set", ".xml"})
FIXTURE_DIR = ("tests", "fixtures")

# The approved-flow register and the settings are the operator's own files. Only the
# example register is tracked, and it may name reserved documentation networks only.
LOCAL_FILE = re.compile(r"^(?:register|settings)\.local\.", re.IGNORECASE)
REGISTER_NAME = re.compile(r"^register[^/]*\.(?:toml|ya?ml)$", re.IGNORECASE)
EXAMPLE_REGISTER = "register.example.toml"
REGISTER_TABLE = re.compile(r"^\s*\[\[\s*entries\s*\]\]", re.MULTILINE)
RESERVED_NETWORKS = tuple(
    ip_network(text)
    for text in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def violations(paths: Iterable[str]) -> list[str]:
    """Return a message for each tracked path that looks like collected data."""
    found: list[str] = []
    for raw in paths:
        path = PurePosixPath(raw)
        parts = path.parts
        suffix = path.suffix.lower()
        in_fixtures = parts[:2] == FIXTURE_DIR
        if path.name == ".env" or (path.name.startswith(".env.") and path.name != ".env.example"):
            found.append(f"{raw}: environment file is tracked")
        elif LOCAL_FILE.match(path.name):
            found.append(f"{raw}: local operator file is tracked")
        elif suffix in FORBIDDEN_SUFFIXES:
            found.append(f"{raw}: {suffix} files must not be tracked")
        elif parts and parts[0] in FORBIDDEN_DIRS:
            found.append(f"{raw}: top-level {parts[0]}/ holds collected data")
        elif suffix in CONFIG_SUFFIXES and not in_fixtures and parts[0] not in {"docs"}:
            found.append(f"{raw}: configuration-like file outside tests/fixtures/")
        elif REGISTER_NAME.match(path.name) and parts[0] != "tests" and raw != EXAMPLE_REGISTER:
            found.append(f"{raw}: a register belongs in register.local.toml, never in git")
    return found


def _inside(network: IPv4Network | IPv6Network, outer: IPv4Network | IPv6Network) -> bool:
    if isinstance(network, IPv4Network) and isinstance(outer, IPv4Network):
        return network.subnet_of(outer)
    if isinstance(network, IPv6Network) and isinstance(outer, IPv6Network):
        return network.subnet_of(outer)
    return False


def register_violations(name: str, text: str) -> list[str]:
    """Check one tracked TOML file that looks like a register (it has ``[[entries]]``).

    Outside ``tests/`` only the example register may exist, and each network in it must be
    a reserved documentation network. Anything unreadable is reported rather than skipped.
    """
    if PurePosixPath(name).parts[0] == "tests" or not REGISTER_TABLE.search(text):
        return []
    if name != EXAMPLE_REGISTER:
        return [f"{name}: looks like an approved-flow register; keep it out of git"]
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return [f"{name}: the example register is not valid TOML"]
    found: list[str] = []
    entries = data.get("entries", [])
    for index, entry in enumerate(entries if isinstance(entries, list) else [], start=1):
        for side in ("source", "destination"):
            endpoint = entry.get(side) if isinstance(entry, dict) else None
            raw = endpoint.get("network") if isinstance(endpoint, dict) else None
            if raw is None:
                continue
            try:
                network = ip_network(raw)
            except (TypeError, ValueError):
                found.append(f"{name}: entry {index} {side} is not a network")
                continue
            if not any(_inside(network, reserved) for reserved in RESERVED_NETWORKS):
                found.append(f"{name}: entry {index} {side} is not a reserved example network")
    return found


def tracked_files() -> list[str]:
    out = subprocess.run(  # noqa: S603
        ["git", "ls-files", "-z"],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [p for p in out.split("\0") if p]


def main() -> int:
    files = tracked_files()
    problems = violations(files)
    for name in files:
        if name.lower().endswith(".toml") and Path(name).is_file():
            try:
                text = Path(name).read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                problems.append(f"{name}: cannot be read")
                continue
            problems.extend(register_violations(name, text))
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        print(f"check-data: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("check-data: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
