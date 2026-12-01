"""Project-specific secret checks, run after gitleaks.

``task check-secrets`` runs gitleaks first. This script adds checks gitleaks
does not cover: private key blocks and obvious device-config secret lines in
tracked files. Synthetic test values must carry the marker ``SYNTHETIC`` on
the same line.
"""

from __future__ import annotations

import re
import subprocess  # noqa: S404
import sys
from pathlib import Path

MARKER = "SYNTHETIC"
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("cisco type 5/7/8/9 secret", re.compile(r"\b(?:secret|password)\s+[5789]\s+\S{8,}")),
    ("snmp community string", re.compile(r"snmp-server\s+community\s+(?!<)\S+")),
    ("ppk or pre-shared key", re.compile(r"\b(?:pre-shared-key|psk)\s+(?:0\s+|local\s+)?\S{8,}")),
)
# This file and its tests spell the patterns out on purpose.
SKIP = {"scripts/check_secrets.py", "tests/test_check_secrets.py"}


def scan_text(name: str, text: str) -> list[str]:
    found: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if MARKER in line:
            continue
        for label, pattern in PATTERNS:
            if pattern.search(line):
                found.append(f"{name}:{lineno}: {label}")
    return found


def tracked_files() -> list[str]:
    out = subprocess.run(  # noqa: S603
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [p for p in out.split("\0") if p]


def main() -> int:
    problems: list[str] = []
    for name in tracked_files():
        if name in SKIP:
            continue
        path = Path(name)
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        problems.extend(scan_text(name, text))
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        print(f"check-secrets: {len(problems)} finding(s)", file=sys.stderr)
        return 1
    print("check-secrets (project rules): ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
