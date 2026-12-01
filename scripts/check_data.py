"""Fail if collected data is tracked by git.

Configurations, flow data, logs, databases and exports must never be
committed. Small hand-written synthetic fixtures are allowed only under
``tests/fixtures/``.
"""

from __future__ import annotations

import subprocess  # noqa: S404
import sys
from collections.abc import Iterable
from pathlib import PurePosixPath

FORBIDDEN_DIRS = frozenset({"data", "snapshots", "configs", "flows", "exports"})
# Never allowed anywhere, fixtures included.
FORBIDDEN_SUFFIXES = frozenset(
    {".log", ".db", ".sqlite", ".sqlite3", ".pcap", ".pcapng", ".nfcapd", ".pem", ".key", ".p12"}
)
# Device-configuration-like files: allowed only as synthetic test fixtures.
CONFIG_SUFFIXES = frozenset({".cfg", ".conf", ".config", ".ios", ".junos", ".set", ".xml"})
FIXTURE_DIR = ("tests", "fixtures")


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
        elif suffix in FORBIDDEN_SUFFIXES:
            found.append(f"{raw}: {suffix} files must not be tracked")
        elif parts and parts[0] in FORBIDDEN_DIRS:
            found.append(f"{raw}: top-level {parts[0]}/ holds collected data")
        elif suffix in CONFIG_SUFFIXES and not in_fixtures and parts[0] not in {"docs"}:
            found.append(f"{raw}: configuration-like file outside tests/fixtures/")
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
    problems = violations(tracked_files())
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        print(f"check-data: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("check-data: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
