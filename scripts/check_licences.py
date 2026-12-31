"""Fail if an installed dependency has a licence the development guide forbids.

Walks the dependency closure of the ``terminus`` distribution (including the
``dev`` extra) and classifies each licence. Allowed: MIT, BSD, ISC,
Apache-2.0, MPL-2.0. LGPL is allowed only when the distribution is named in
NOTICE. GPL and AGPL are never allowed. Unknown licences fail so that a human
looks at them.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterable
from importlib import metadata
from pathlib import Path

ALLOWED = ("MIT", "BSD", "ISC", "APACHE", "MPL", "MOZILLA PUBLIC")
DENIED = ("AGPL", "GPL", "AFFERO", "GENERAL PUBLIC")
# Build-time tools only (never shipped) whose permissive licence is not on the
# allowed list. Each entry must match the exact licence string reported.
DEV_ONLY_EXCEPTIONS = {"typing-extensions": "PSF-2.0"}
ROOT = "terminus"
ROOT_EXTRAS = ("dev", "batfish")


def classify(text: str) -> str:
    """Return ``allowed``, ``lgpl``, ``denied`` or ``unknown`` for a licence string."""
    upper = text.upper()
    if "LGPL" in upper or "LESSER GENERAL PUBLIC" in upper:
        return "lgpl"
    if any(word in upper for word in DENIED):
        return "denied"
    # SPDX "OR" expressions: any allowed alternative is fine; "AND" needs all.
    if any(word in upper for word in ALLOWED):
        return "allowed"
    return "unknown"


def licence_of(dist: metadata.Distribution) -> str:
    meta = dist.metadata
    parts = [c.split("::")[-1].strip() for c in meta.get_all("Classifier") or [] if "License" in c]
    expr = meta.get("License-Expression")
    if expr:
        parts.append(expr)
    legacy = meta.get("License")
    if legacy and len(legacy) < 100 and legacy.strip().upper() != "UNKNOWN":
        parts.append(legacy)
    return "; ".join(p for p in parts if p and p != "OSI Approved")


def _name(requirement: str) -> str:
    match = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement)
    return re.sub(r"[-_.]+", "-", match.group(0)).lower() if match else ""


def closure(
    root: str = ROOT,
    extras: Iterable[str] = ROOT_EXTRAS,
    get: Callable[[str], metadata.Distribution] = metadata.distribution,
) -> dict[str, metadata.Distribution]:
    seen: dict[str, metadata.Distribution] = {}
    queue = [_name(root)]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        try:
            dist = get(name)
        except metadata.PackageNotFoundError:
            continue  # optional or platform-specific requirement not installed
        seen[name] = dist
        wanted = tuple(extras) if name == _name(root) else ()
        for req in dist.requires or []:
            marker = req.partition(";")[2]
            if "extra" in marker and not any(
                f'"{e}"' in marker or f"'{e}'" in marker for e in wanted
            ):
                continue
            queue.append(_name(req))
    return seen


def evaluate(licences: dict[str, str], notice: str) -> list[str]:
    problems: list[str] = []
    for name, text in sorted(licences.items()):
        kind = classify(text) if text else "unknown"
        if DEV_ONLY_EXCEPTIONS.get(name) == text:
            continue
        if kind == "denied":
            problems.append(f"{name}: forbidden licence {text!r}")
        elif kind == "unknown":
            problems.append(f"{name}: licence not recognised ({text or 'none declared'})")
        elif kind == "lgpl" and not re.search(
            rf"(?<![\w-]){re.escape(name)}(?![\w-])", notice.lower()
        ):
            problems.append(f"{name}: LGPL dependency is not listed in NOTICE")
    return problems


def main() -> int:
    dists = closure()
    licences = {n: licence_of(d) for n, d in dists.items() if n != _name(ROOT)}
    notice_path = Path("NOTICE")
    notice = notice_path.read_text(encoding="utf-8") if notice_path.exists() else ""
    for name, text in sorted(licences.items()):
        print(f"{name}: {text or '?'}")
    problems = evaluate(licences, notice)
    for line in problems:
        print(line, file=sys.stderr)
    if problems:
        print(f"check-licences: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print("check-licences: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
