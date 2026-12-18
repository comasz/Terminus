"""The snapshot store: redacted configurations on disk, with metadata and hashes.

A snapshot is the redacted configurations of the devices collected in one run, plus a
manifest: the time, and for each configuration its device, platform, artefact name, size,
SHA-256 and redaction report (counts only), and the devices whose collection failed (with an
error class name only). Snapshots are append-only: one directory per snapshot, written under
a temporary name and renamed into place, so a reader never sees a half-written snapshot, and
an existing snapshot is never replaced.

Layout under the store root::

    <root>/<snapshot id>/manifest.json
    <root>/<snapshot id>/devices/<device>/<artefact>.txt

The store accepts only ``RedactedConfig`` values, so unredacted text cannot be stored by
mistake, and it re-checks that each was redacted for the platform it is filed under. Names
that become path parts are validated, files are created owner-only, and on reading every
directory must be a real directory (never a link), every file is opened without following
links, and the size and hash in the manifest must match: a file that was edited, replaced or
truncated after writing is reported as corrupt, never returned.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from terminus.gateway.inventory import is_valid_device_name
from terminus.gateway.policy import Vendor
from terminus.redact.engine import RedactedConfig

FORMAT_VERSION = 1
MAX_MANIFEST_BYTES = 16 * 1024 * 1024  # a manifest larger than this is not read

_ID_FORMAT = "%Y%m%dT%H%M%SZ"
_ID = re.compile(r"\d{8}T\d{6}Z")
_ARTEFACT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_ERROR_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_REPORT_KEYS = {"vendor", "replacements", "distinct_secrets", "dropped_lines"}
_MANIFEST = "manifest.json"
# Leftovers of a save that was killed (".tmp") or of a prune that was killed ("pruning").
_LEFTOVER = re.compile(r"\.(\d{8}T\d{6}Z)\.[0-9a-f]{32}\.(tmp|pruning)")
_DEVICES = "devices"


class SnapshotError(Exception):
    """Base class for snapshot store errors. Messages never contain configuration text."""


class SnapshotRefused(SnapshotError):
    """The snapshot to be written is not acceptable; nothing was written."""


class SnapshotExists(SnapshotError):
    """A snapshot with that id already exists. Snapshots are never replaced."""


class SnapshotNotFound(SnapshotError):
    """There is no snapshot or no configuration with that name."""


class SnapshotCorrupt(SnapshotError):
    """A stored snapshot does not match its manifest or is not a plain directory tree."""


@dataclass(frozen=True)
class SnapshotItem:
    """One redacted configuration to store: a device's ``artefact`` (for example
    ``running-config``), redacted for ``vendor``."""

    device: str
    vendor: Vendor
    artefact: str
    config: RedactedConfig


@dataclass(frozen=True)
class CollectionFailure:
    """A device whose collection failed. ``detail`` is an error class name, never text."""

    device: str
    detail: str


@dataclass(frozen=True)
class StoredItem:
    """Manifest metadata of one stored configuration."""

    device: str
    vendor: Vendor
    artefact: str
    sha256: str
    size_bytes: int
    line_count: int
    report: Mapping[str, Any]  # RedactionReport.to_dict(): counts and line numbers only


@dataclass(frozen=True)
class PruneResult:
    """What ``SnapshotStore.prune`` did. Names only, never any text."""

    removed: tuple[str, ...]  # ids of the snapshots that were deleted, oldest first
    removed_leftovers: int  # stale temporary folders deleted
    failed: tuple[str, ...]  # ids or folder names that could not be deleted


@dataclass(frozen=True)
class SnapshotInfo:
    """The manifest of a snapshot."""

    id: str
    taken_at: datetime
    items: tuple[StoredItem, ...]
    failures: tuple[CollectionFailure, ...]

    def item(self, device: str, artefact: str) -> StoredItem:
        for item in self.items:
            if (item.device, item.artefact) == (device, artefact):
                return item
        raise SnapshotNotFound(f"{self.id} has no {artefact!r} for {device!r}")

    @property
    def devices(self) -> tuple[str, ...]:
        return tuple(sorted({item.device for item in self.items}))


def snapshot_id(taken_at: datetime) -> str:
    """The id of a snapshot taken at ``taken_at``: its UTC time to the second."""
    if taken_at.tzinfo is None:
        raise SnapshotRefused("the snapshot time must have a time zone")
    return taken_at.astimezone(UTC).strftime(_ID_FORMAT)


class SnapshotStore:
    """Reads and writes snapshots under one root directory."""

    def __init__(self, root: Path) -> None:
        self._root = root

    @property
    def root(self) -> Path:
        return self._root

    # -- writing ---------------------------------------------------------------------------

    def save(
        self,
        taken_at: datetime,
        items: Sequence[SnapshotItem],
        failures: Sequence[CollectionFailure] = (),
    ) -> SnapshotInfo:
        """Write a snapshot and return its manifest.

        Raises ``SnapshotRefused`` for input that is not acceptable (nothing is written) and
        ``SnapshotExists`` if there is already a snapshot for that second.
        """
        sid = snapshot_id(taken_at)
        _check_items(items, failures)
        stored: list[StoredItem] = []
        payloads: list[tuple[SnapshotItem, bytes]] = []
        for item in sorted(items, key=lambda i: (i.device.lower(), i.artefact)):
            try:
                data = item.config.text.encode("utf-8")
            except UnicodeEncodeError:
                raise SnapshotRefused(
                    f"the {item.artefact} of {item.device} is not valid text"
                ) from None
            payloads.append((item, data))
            stored.append(
                StoredItem(
                    device=item.device,
                    vendor=item.vendor,
                    artefact=item.artefact,
                    sha256=hashlib.sha256(data).hexdigest(),
                    size_bytes=len(data),
                    line_count=len(item.config.text.splitlines()),
                    report=item.config.report.to_dict(),
                )
            )
        info = SnapshotInfo(
            id=sid,
            taken_at=taken_at.astimezone(UTC).replace(microsecond=0),
            items=tuple(stored),
            failures=tuple(sorted(failures, key=lambda f: f.device.lower())),
        )
        self._write(info, payloads)
        return info

    def _write(self, info: SnapshotInfo, payloads: Sequence[tuple[SnapshotItem, bytes]]) -> None:
        final = self._root / info.id
        if os.path.lexists(final):
            raise SnapshotExists(info.id)
        self._root.mkdir(parents=True, exist_ok=True, mode=0o700)
        staging = self._root / f".{info.id}.{uuid.uuid4().hex}.tmp"
        try:
            staging.mkdir(mode=0o700)
            for item, data in payloads:
                folder = staging / _DEVICES / item.device
                for part in (folder.parent, folder):
                    part.mkdir(exist_ok=True, mode=0o700)
                _write_new(folder / f"{item.artefact}.txt", data)
            manifest = json.dumps(_manifest_dict(info), indent=2, sort_keys=True) + "\n"
            _write_new(staging / _MANIFEST, manifest.encode("ascii"))
            try:
                staging.rename(final)
            except OSError:
                # A directory that appeared meanwhile is a lost race, not a failure to hide.
                if os.path.lexists(final):
                    raise SnapshotExists(info.id) from None
                raise
            _sync_directory(self._root)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    # -- pruning ---------------------------------------------------------------------------

    def prune(
        self,
        now: datetime,
        keep_days: int,
        stale_staging_after: timedelta = timedelta(hours=24),
    ) -> PruneResult:
        """Delete snapshots taken more than ``keep_days`` days before ``now``.

        The age is read from the snapshot's folder name, so a damaged snapshot can be pruned
        too. The newest snapshot and the newest readable one are never deleted, however old,
        so the analysis always has something to work on. Temporary folders left by a killed
        save or prune are deleted once they are older than ``stale_staging_after``. A
        snapshot is first renamed out of sight and then deleted, so a reader sees it whole or
        not at all; links are never followed, and nothing outside the store is touched.
        Anything that cannot be deleted is reported in ``failed`` and the rest goes on.
        """
        if now.tzinfo is None:
            raise ValueError("now must have a time zone")
        if not _is_count(keep_days) or keep_days < 1:
            raise ValueError("keep_days must be a positive integer")
        if stale_staging_after < timedelta(0):
            raise ValueError("stale_staging_after cannot be negative")
        if not self._root.is_dir():
            return PruneResult((), 0, ())
        ids: list[str] = []
        leftovers: list[str] = []
        with os.scandir(self._root) as entries:
            for entry in entries:
                if _ID.fullmatch(entry.name):
                    ids.append(entry.name)
                elif _LEFTOVER.fullmatch(entry.name):
                    leftovers.append(entry.name)
        ids.sort()
        protected = set(ids[-1:])
        for sid in reversed(ids):
            try:
                self.info(sid)
            except SnapshotError:
                continue
            protected.add(sid)
            break
        cutoff = now - timedelta(days=keep_days)
        removed: list[str] = []
        failed: list[str] = []
        for sid in ids:
            taken = datetime.strptime(sid, _ID_FORMAT).replace(tzinfo=UTC)  # noqa: DTZ007
            if sid in protected or taken >= cutoff:
                continue
            (removed if self._delete(sid, sid) else failed).append(sid)
        stale = now.timestamp() - stale_staging_after.total_seconds()
        gone = 0
        for name in sorted(leftovers):
            try:
                if os.lstat(self._root / name).st_mtime >= stale:
                    continue
            except OSError:
                continue
            if self._delete(name, name):
                gone += 1
            else:
                failed.append(name)
        return PruneResult(tuple(removed), gone, tuple(failed))

    def _delete(self, name: str, label: str) -> bool:
        """Delete the plain directory ``name`` under the root. False if it was not possible."""
        folder = self._root / name
        try:
            if not stat.S_ISDIR(os.lstat(folder).st_mode):
                return False  # a link or a file named like a snapshot is left alone
            if _LEFTOVER.fullmatch(name) is None:
                hidden = self._root / f".{label}.{uuid.uuid4().hex}.pruning"
                folder.rename(hidden)
                folder = hidden
            shutil.rmtree(folder)
        except OSError:
            return False
        return True

    # -- reading ---------------------------------------------------------------------------

    def snapshots(self) -> list[SnapshotInfo]:
        """Every readable snapshot, oldest first. A damaged one raises ``SnapshotCorrupt``."""
        if not self._root.is_dir():
            return []
        with os.scandir(self._root) as entries:
            ids = sorted(entry.name for entry in entries if _ID.fullmatch(entry.name))
        return [self.info(sid) for sid in ids]

    def latest(self) -> SnapshotInfo | None:
        snapshots = self.snapshots()
        return snapshots[-1] if snapshots else None

    def info(self, sid: str) -> SnapshotInfo:
        """Read and validate the manifest of snapshot ``sid``."""
        if not _ID.fullmatch(sid):
            raise SnapshotNotFound("not a snapshot id")
        folder = self._root / sid
        if not os.path.lexists(folder):
            raise SnapshotNotFound(sid)
        _require_plain_dir(folder, sid)
        raw = _read_plain_file(folder / _MANIFEST, MAX_MANIFEST_BYTES, f"{sid} manifest")
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            raise SnapshotCorrupt(f"{sid}: the manifest is not valid JSON") from None
        return _parse_manifest(sid, data)

    def read(self, sid: str, device: str, artefact: str) -> str:
        """The stored text of ``artefact`` of ``device`` in snapshot ``sid``.

        The size and SHA-256 must match the manifest, or ``SnapshotCorrupt`` is raised.
        """
        info = self.info(sid)
        item = info.item(device, artefact)
        folder = self._root / sid / _DEVICES / item.device
        _require_plain_dir(folder.parent, f"{sid}/{_DEVICES}")
        _require_plain_dir(folder, f"{sid}/{_DEVICES}/{item.device}")
        data = _read_plain_file(
            folder / f"{item.artefact}.txt", item.size_bytes, f"{sid}/{device}/{artefact}"
        )
        if len(data) != item.size_bytes or hashlib.sha256(data).hexdigest() != item.sha256:
            raise SnapshotCorrupt(f"{sid}/{device}/{artefact} does not match its manifest")
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            raise SnapshotCorrupt(f"{sid}/{device}/{artefact} is not valid text") from None

    def verify(self, sid: str) -> SnapshotInfo:
        """Read every configuration of ``sid`` and check it against the manifest.

        Also reports files and folders the manifest does not list. Returns the manifest.
        """
        info = self.info(sid)
        for item in info.items:
            self.read(sid, item.device, item.artefact)
        expected = {f"{i.device}/{i.artefact}.txt" for i in info.items}
        found = _tree_files(self._root / sid / _DEVICES, sid)
        if found != expected:
            raise SnapshotCorrupt(f"{sid} holds files that its manifest does not list")
        return info


# -- helpers -------------------------------------------------------------------------------


def _check_items(items: Sequence[SnapshotItem], failures: Iterable[CollectionFailure]) -> None:
    if not items:
        raise SnapshotRefused("a snapshot needs at least one configuration")
    seen: set[tuple[str, str]] = set()
    spelling: dict[str, tuple[str, Vendor]] = {}  # lower-cased device name -> name, platform
    for item in items:
        if not isinstance(item.config, RedactedConfig):
            raise SnapshotRefused("only redacted configurations can be stored")
        if not isinstance(item.vendor, Vendor) or item.config.report.vendor is not item.vendor:
            raise SnapshotRefused(
                f"the configuration of {item.device[:64]!r} was not redacted for its platform"
            )
        if not is_valid_device_name(item.device):
            raise SnapshotRefused("a device name is not a plain name")
        if not _ARTEFACT.fullmatch(item.artefact):
            raise SnapshotRefused(f"the artefact name of {item.device} is not a plain name")
        # Two spellings of one name would share a folder on a case-insensitive file system.
        if spelling.setdefault(item.device.lower(), (item.device, item.vendor)) != (
            item.device,
            item.vendor,
        ):
            raise SnapshotRefused(f"{item.device} is listed under two names or platforms")
        key = (item.device, item.artefact)
        if key in seen:
            raise SnapshotRefused(f"{item.artefact} of {item.device} is listed twice")
        seen.add(key)
    failed: set[str] = set()
    for failure in failures:
        if not is_valid_device_name(failure.device) or not _ERROR_CLASS.fullmatch(failure.detail):
            raise SnapshotRefused("a collection failure must name a device and an error class")
        if failure.device.lower() in failed:
            raise SnapshotRefused(f"{failure.device} is listed as failed twice")
        failed.add(failure.device.lower())
    # A device may fail in one artefact and succeed in another, so a device may appear
    # both in the items and in the failures.


def _manifest_dict(info: SnapshotInfo) -> dict[str, Any]:
    return {
        "format": FORMAT_VERSION,
        "id": info.id,
        "taken_at": info.taken_at.isoformat(),
        "items": [
            {
                "device": i.device,
                "vendor": i.vendor.value,
                "artefact": i.artefact,
                "sha256": i.sha256,
                "size_bytes": i.size_bytes,
                "line_count": i.line_count,
                "report": dict(i.report),
            }
            for i in info.items
        ],
        "failures": [{"device": f.device, "detail": f.detail} for f in info.failures],
    }


def _parse_manifest(sid: str, data: object) -> SnapshotInfo:
    def bad(why: str) -> SnapshotCorrupt:
        return SnapshotCorrupt(f"{sid}: the manifest {why}")

    if not isinstance(data, dict) or set(data) != {"format", "id", "taken_at", "items", "failures"}:
        raise bad("has the wrong shape")
    if data["format"] != FORMAT_VERSION or isinstance(data["format"], bool):
        raise bad("has an unknown format")
    if data["id"] != sid:
        raise bad("belongs to another snapshot")
    try:
        taken_at = datetime.fromisoformat(str(data["taken_at"]))
    except ValueError:
        raise bad("has an invalid time") from None
    if taken_at.tzinfo is None or snapshot_id(taken_at) != sid:
        raise bad("has a time that does not match its id")
    raw_items, raw_failures = data["items"], data["failures"]
    if not isinstance(raw_items, list) or not isinstance(raw_failures, list) or not raw_items:
        raise bad("has no configurations")
    items: list[StoredItem] = []
    seen: set[tuple[str, str]] = set()
    for entry in raw_items:
        item = _parse_item(entry, bad)
        key = (item.device.lower(), item.artefact)
        if key in seen:
            raise bad("lists a configuration twice")
        seen.add(key)
        items.append(item)
    failures: list[CollectionFailure] = []
    for entry in raw_failures:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"device", "detail"}
            or not isinstance(entry["device"], str)
            or not isinstance(entry["detail"], str)
            or not is_valid_device_name(entry["device"])
            or not _ERROR_CLASS.fullmatch(entry["detail"])
        ):
            raise bad("has an invalid failure entry")
        failures.append(CollectionFailure(entry["device"], entry["detail"]))
    return SnapshotInfo(sid, taken_at.astimezone(UTC), tuple(items), tuple(failures))


def _parse_item(entry: object, bad: Any) -> StoredItem:
    keys = {"device", "vendor", "artefact", "sha256", "size_bytes", "line_count", "report"}
    if not isinstance(entry, dict) or set(entry) != keys:
        raise bad("has an invalid configuration entry")
    device, artefact, digest = entry["device"], entry["artefact"], entry["sha256"]
    size, lines, report = entry["size_bytes"], entry["line_count"], entry["report"]
    if not (
        isinstance(device, str)
        and is_valid_device_name(device)
        and isinstance(artefact, str)
        and _ARTEFACT.fullmatch(artefact)
        and isinstance(digest, str)
        and _SHA256.fullmatch(digest)
        and _is_count(size)
        and _is_count(lines)
        and isinstance(report, dict)
        and set(report) == _REPORT_KEYS
        and report["vendor"] == entry["vendor"]
    ):
        raise bad("has an invalid configuration entry")
    try:
        vendor = Vendor(entry["vendor"])
    except ValueError:
        raise bad("names an unknown platform") from None
    return StoredItem(device, vendor, artefact, digest, size, lines, report)


def _is_count(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _write_new(path: Path, data: bytes) -> None:
    """Create ``path`` (owner-only, failing if it exists), write ``data`` and flush it."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def _sync_directory(path: Path) -> None:
    """Make the new directory entry durable; best effort, since not every system allows it."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _require_plain_dir(path: Path, label: str) -> None:
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        raise SnapshotCorrupt(f"{label} is missing") from None
    if not stat.S_ISDIR(mode):
        raise SnapshotCorrupt(f"{label} is not a plain directory")


def _read_plain_file(path: Path, limit: int, label: str) -> bytes:
    """Read a regular file without following a link; refuse one larger than ``limit``."""
    try:
        # O_NONBLOCK so that opening a pipe someone put in place returns at once (and is then
        # refused as not a regular file) instead of waiting for a writer forever.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | _NOFOLLOW)
    except OSError:
        raise SnapshotCorrupt(f"{label} is missing or not a plain file") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SnapshotCorrupt(f"{label} is not a plain file")
        if info.st_size > limit:
            raise SnapshotCorrupt(f"{label} is larger than expected")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            # Bounded by the real size too, so a huge limit claimed by a manifest allocates nothing.
            data = handle.read(min(limit, info.st_size) + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise SnapshotCorrupt(f"{label} is larger than expected")
    return data


def _tree_files(devices_dir: Path, sid: str) -> set[str]:
    """Every entry below ``devices/`` as ``device/file``; anything not a plain file or
    directory is corruption."""
    _require_plain_dir(devices_dir, f"{sid}/{_DEVICES}")
    found: set[str] = set()
    with os.scandir(devices_dir) as devices:
        for device in devices:
            _require_plain_dir(Path(device.path), f"{sid}/{_DEVICES}/{device.name}")
            with os.scandir(device.path) as entries:
                for entry in entries:
                    if not stat.S_ISREG(os.lstat(entry.path).st_mode):
                        raise SnapshotCorrupt(f"{sid} holds something that is not a plain file")
                    found.add(f"{device.name}/{entry.name}")
    return found
