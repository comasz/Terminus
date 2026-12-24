"""Fail if any module outside ``terminus.gateway`` imports a device client.

This is the core safety invariant: every device connection goes through the
gateway, so no other code may import an SSH, Telnet, NETCONF or device-API
client. The check parses source files and looks at imports (including literal
``importlib.import_module("x")`` and ``__import__("x")`` calls), so mentions in
strings or comments are not flagged.
"""

from __future__ import annotations

import ast
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path

BANNED_MODULES: frozenset[str] = frozenset(
    {
        "netmiko",
        "scrapli",
        "paramiko",
        "ncclient",
        "asyncssh",
        "telnetlib",
        "telnetlib3",
        "pexpect",
        "napalm",
        "pyeapi",
        "jnpr",
        "panos",
        "pan",
        "pysnmp",
        "requests",
        "httpx",
        "urllib3",
        "aiohttp",
    }
)
# Stdlib clients where the top-level package is too broad to ban outright.
BANNED_DOTTED: frozenset[str] = frozenset({"http.client", "urllib.request"})

# Reviewed exceptions: files outside the gateway that may import one named standard-library HTTP
# client. NetBox is an inventory system, not a device, so its read-only GET transport lives in
# the environment model package. Each entry is one file and one stdlib module; a device-client
# package must never be listed here (tests/test_check_gateway.py pins this list).
ALLOWED_OUTSIDE_GATEWAY: dict[Path, frozenset[str]] = {
    Path("src") / "terminus" / "envmodel" / "netbox_http.py": frozenset({"http.client"}),
}

SCAN_ROOTS = ("src", "tests", "scripts")
GATEWAY_DIR = Path("src") / "terminus" / "gateway"
# This file lists the banned names by design.
SELF = Path("scripts") / "check_gateway.py"


def _is_banned(name: str) -> bool:
    if name.split(".")[0] in BANNED_MODULES:
        return True
    return any(name == d or name.startswith(d + ".") for d in BANNED_DOTTED)


def _is_allowed(rel: Path, name: str) -> bool:
    return any(
        name == allowed or name.startswith(allowed + ".")
        for allowed in ALLOWED_OUTSIDE_GATEWAY.get(rel, frozenset())
    )


def _imported_names(tree: ast.AST) -> Iterator[tuple[int, str]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                yield node.lineno, node.module
                for alias in node.names:
                    yield node.lineno, f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Call) and node.args:
            func = node.func
            fname = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            arg = node.args[0]
            if (
                fname in {"import_module", "__import__"}
                and isinstance(arg, ast.Constant)
                and isinstance(arg.value, str)
            ):
                yield node.lineno, arg.value


def find_violations(root: Path) -> list[str]:
    """Return one message per banned import found outside the gateway."""
    problems: list[str] = []
    for scan in SCAN_ROOTS:
        base = root / scan
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            rel = path.relative_to(root)
            if rel == SELF or GATEWAY_DIR in rel.parents:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(rel))
            seen: set[tuple[int, str]] = set()
            for lineno, name in _imported_names(tree):
                if (
                    _is_banned(name)
                    and not _is_allowed(rel, name)
                    and (lineno, name.split(".")[0]) not in seen
                ):
                    seen.add((lineno, name.split(".")[0]))
                    problems.append(f"{rel}:{lineno}: imports {name!r} outside terminus.gateway")
    return problems


def main(argv: Iterable[str] | None = None) -> int:
    args = list(argv if argv is not None else sys.argv[1:])
    root = Path(args[0]) if args else Path.cwd()
    problems = find_violations(root)
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        print(f"check-gateway: {len(problems)} violation(s)", file=sys.stderr)
        return 1
    print("check-gateway: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
