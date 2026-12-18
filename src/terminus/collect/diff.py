"""Compare two snapshots: which configurations were added, removed or changed.

Snapshots hold redacted text only, so a diff holds redacted text only. For every device and
artefact the comparison says whether it is in both snapshots and whether the text changed,
and for a changed one it gives the line counts and a unified diff.

Three things are worth knowing:

* Placeholders are numbered per configuration (``<redacted:snmp-community:2>``). Adding one
  secret near the top renumbers the rest, which would light up every line that holds a
  secret. So placeholders are compared by kind only, with the number dropped. A secret that
  was *rotated* looks the same either way: the value is never stored, so no diff can show it.
* A device whose collection failed in one of the snapshots is not reported as removed or
  added: its configuration is simply unknown there (``ChangeKind.UNKNOWN``). Reporting a
  missing pull as a deleted configuration would be a false alarm, or worse, hide a real one.
* Line endings do not matter (LF, CRLF and CR all end a line, as in redaction).

The comparison reads files only through the snapshot store, which checks them against the
manifest, so a damaged snapshot raises ``SnapshotCorrupt`` instead of producing a diff.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from enum import StrEnum

from terminus.collect.snapshot import SnapshotInfo, SnapshotStore, StoredItem
from terminus.gateway.policy import Vendor

# "<redacted:kind:3>" (line based platforms) and "[redacted:kind:3]" (PAN-OS XML).
_PLACEHOLDER_NUMBER = re.compile(r"([<\[]redacted:[a-z0-9-]+):[0-9]+(?=[>\]])")
_LINE_END = re.compile(r"\r\n|\r|\n")


class ChangeKind(StrEnum):
    ADDED = "added"  # only in the newer snapshot
    REMOVED = "removed"  # only in the older snapshot
    CHANGED = "changed"  # in both, and the text differs
    UNCHANGED = "unchanged"  # in both, and the text is the same
    UNKNOWN = "unknown"  # in one only, and the device failed to collect in the other


@dataclass(frozen=True)
class ConfigChange:
    """The comparison of one device's artefact in two snapshots."""

    device: str
    artefact: str
    kind: ChangeKind
    vendor: Vendor  # of the newer snapshot, or of the older one when only that has it
    vendor_changed: bool = False  # the two snapshots filed it under different platforms
    lines_added: int = 0  # exact; for an added configuration, its number of lines
    lines_removed: int = 0  # exact; for a removed configuration, its number of lines
    diff: tuple[str, ...] = ()  # unified diff of a changed configuration, possibly cut
    diff_truncated: bool = False  # ``diff`` was cut at the configured number of lines


@dataclass(frozen=True)
class SnapshotDiff:
    """Everything that differs between an older and a newer snapshot."""

    old_id: str
    new_id: str
    changes: tuple[ConfigChange, ...]  # every device and artefact, sorted by name

    def of_kind(self, *kinds: ChangeKind) -> tuple[ConfigChange, ...]:
        return tuple(change for change in self.changes if change.kind in kinds)

    @property
    def differs(self) -> bool:
        """True if anything was added, removed or changed. Unknown does not count."""
        return bool(self.of_kind(ChangeKind.ADDED, ChangeKind.REMOVED, ChangeKind.CHANGED))


def compare(
    store: SnapshotStore,
    old_id: str,
    new_id: str,
    *,
    context_lines: int = 3,
    max_diff_lines: int = 2000,
) -> SnapshotDiff:
    """Compare snapshot ``old_id`` with snapshot ``new_id``.

    ``context_lines`` is how many unchanged lines surround each change in the diff text;
    ``max_diff_lines`` cuts the diff text of one configuration (the counts stay exact).
    Raises ``SnapshotNotFound`` or ``SnapshotCorrupt`` from the store, and ``ValueError`` for
    a negative limit.
    """
    for name, value in (("context_lines", context_lines), ("max_diff_lines", max_diff_lines)):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    old, new = store.info(old_id), store.info(new_id)
    old_items = {(i.device.lower(), i.artefact): i for i in old.items}
    new_items = {(i.device.lower(), i.artefact): i for i in new.items}
    changes = [
        _compare_item(
            store, old, new, old_items.get(key), new_items.get(key), context_lines, max_diff_lines
        )
        for key in sorted(old_items.keys() | new_items.keys())
    ]
    return SnapshotDiff(old.id, new.id, tuple(changes))


def _compare_item(
    store: SnapshotStore,
    old: SnapshotInfo,
    new: SnapshotInfo,
    before: StoredItem | None,
    after: StoredItem | None,
    context_lines: int,
    max_diff_lines: int,
) -> ConfigChange:
    if before is not None and after is not None:
        return _compare_both(store, old.id, new.id, before, after, context_lines, max_diff_lines)
    if before is not None:
        failed_after = {f.device.lower() for f in new.failures}
        gone = ChangeKind.UNKNOWN if before.device.lower() in failed_after else ChangeKind.REMOVED
        return ConfigChange(
            before.device,
            before.artefact,
            gone,
            before.vendor,
            lines_removed=before.line_count if gone is ChangeKind.REMOVED else 0,
        )
    if after is None:
        raise ValueError("a configuration must be in at least one snapshot")
    failed_before = {f.device.lower() for f in old.failures}
    kind = ChangeKind.UNKNOWN if after.device.lower() in failed_before else ChangeKind.ADDED
    return ConfigChange(
        after.device,
        after.artefact,
        kind,
        after.vendor,
        lines_added=after.line_count if kind is ChangeKind.ADDED else 0,
    )


def _compare_both(
    store: SnapshotStore,
    old_id: str,
    new_id: str,
    before: StoredItem,
    after: StoredItem,
    context_lines: int,
    max_diff_lines: int,
) -> ConfigChange:
    vendor_changed = before.vendor is not after.vendor
    if before.sha256 == after.sha256 and not vendor_changed:
        return ConfigChange(after.device, after.artefact, ChangeKind.UNCHANGED, after.vendor)
    old_text = store.read(old_id, before.device, before.artefact)
    new_text = store.read(new_id, after.device, after.artefact)
    old_lines, new_lines = _lines(old_text), _lines(new_text)
    old_key = [_PLACEHOLDER_NUMBER.sub(r"\1", line) for line in old_lines]
    new_key = [_PLACEHOLDER_NUMBER.sub(r"\1", line) for line in new_lines]
    if old_key == new_key and not vendor_changed:
        # Only placeholder numbers (or line endings) differ: the same configuration.
        return ConfigChange(after.device, after.artefact, ChangeKind.UNCHANGED, after.vendor)
    # Popular lines (blank, "!", "exit") are not used as anchors, which keeps the work
    # bounded on large files; the result is always a correct, if sometimes longer, diff.
    matcher = SequenceMatcher(None, old_key, new_key)
    removed = added = 0
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            removed += i2 - i1
            added += j2 - j1
    diff, truncated = _unified(
        matcher,
        old_lines,
        new_lines,
        f"{old_id}/{before.device}/{before.artefact}",
        f"{new_id}/{after.device}/{after.artefact}",
        context_lines,
        max_diff_lines,
    )
    return ConfigChange(
        after.device,
        after.artefact,
        ChangeKind.CHANGED,
        after.vendor,
        vendor_changed=vendor_changed,
        lines_added=added,
        lines_removed=removed,
        diff=diff,
        diff_truncated=truncated,
    )


def _lines(text: str) -> list[str]:
    lines = _LINE_END.split(text)
    if lines and lines[-1] == "":
        lines.pop()  # the text ended with a line end
    return lines


def _unified(
    matcher: SequenceMatcher[str],
    old_lines: list[str],
    new_lines: list[str],
    old_label: str,
    new_label: str,
    context_lines: int,
    max_diff_lines: int,
) -> tuple[tuple[str, ...], bool]:
    """The unified diff text, cut at ``max_diff_lines``. Context lines are the newer text."""
    out = [f"--- {old_label}", f"+++ {new_label}"]
    for group in matcher.get_grouped_opcodes(context_lines):
        first, last = group[0], group[-1]
        out.append(
            f"@@ -{_range(first[1], last[2])} +{_range(first[3], last[4])} @@",
        )
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                out.extend(" " + line for line in new_lines[j1:j2])
                continue
            out.extend("-" + line for line in old_lines[i1:i2])
            out.extend("+" + line for line in new_lines[j1:j2])
        if len(out) > max_diff_lines:
            return tuple(out[:max_diff_lines]), True
    return tuple(out), False


def _range(start: int, stop: int) -> str:
    """A hunk range as unified diffs write it: 1-based start, length left out when 1."""
    beginning, length = start + 1, stop - start
    if length == 1:
        return str(beginning)
    if length == 0:
        beginning -= 1
    return f"{beginning},{length}"
