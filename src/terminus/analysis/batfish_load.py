"""Load a stored snapshot into Batfish and say how much of it Batfish understood.

The only way in is a snapshot id in the snapshot store, and the store holds nothing but
redacted configurations (it accepts no other type, and ``verify`` checks every file against
its manifest before anything is sent). The upload is bounded by ``max_upload_bytes``.

Batfish is never trusted to have understood a file. Every device of the snapshot ends up in
one of two places: parsed with nothing left over, or named in the report's coverage gaps with
a plain reason (the collection failed, Batfish returned no result, the file is empty, the
format is unknown or not the platform it was collected from, lines were not understood, no
device was built from it). A status Terminus does not know is a gap too.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum

from terminus.analysis.batfish import (
    BatfishOptions,
    BatfishRefused,
    BatfishService,
    FileStatus,
    InitIssue,
    ParsedFile,
)
from terminus.collect.collector import ARTEFACT
from terminus.collect.snapshot import SnapshotInfo, SnapshotStore, StoredItem
from terminus.gateway.policy import Vendor

CONFIG_SUFFIX = ".cfg"
PARSE_WARNING = "Parse warning"

# The file formats Batfish reports for each platform Terminus collects. A file it recognised as
# something else was read by the wrong parser, and is a gap.
EXPECTED_FORMATS: Mapping[Vendor, frozenset[str]] = {
    Vendor.PANOS: frozenset({"PALO_ALTO", "PALO_ALTO_NESTED"}),
    Vendor.ASA: frozenset({"CISCO_ASA"}),
    Vendor.IOS: frozenset({"CISCO_IOS"}),
    Vendor.NXOS: frozenset({"CISCO_NX"}),
    Vendor.JUNOS: frozenset({"FLAT_JUNIPER", "JUNIPER"}),
}

_FOLDER = re.compile(r"^(?:\./)?(?:configs/)?")


class GapKind(StrEnum):
    """Why a device is not fully covered by the analysis."""

    NOT_COLLECTED = "not_collected"
    NO_RESULT = "no_result"
    EMPTY = "empty"
    FAILED = "failed"
    UNRECOGNISED_FORMAT = "unrecognised_format"
    WRONG_FORMAT = "wrong_format"
    PARTLY_PARSED = "partly_parsed"
    NOT_MODELLED = "not_modelled"
    UNKNOWN_STATUS = "unknown_status"


@dataclass(frozen=True)
class CoverageGap:
    """A device the analysis cannot rely on. ``reason`` is one plain sentence without any
    configuration text."""

    device: str
    kind: GapKind
    reason: str


@dataclass(frozen=True)
class LoadedSnapshot:
    """A snapshot as it stands in Batfish.

    ``devices`` are the devices whose configuration was uploaded, ``files`` Batfish's parse
    result for each file, ``issues`` everything it noticed, and ``gaps`` the devices that are
    not fully covered (also the devices whose collection failed). ``reused`` is true when
    Batfish already held a snapshot of that name, which is then not uploaded again.
    """

    snapshot_id: str
    network: str
    devices: tuple[str, ...]
    files: tuple[ParsedFile, ...]
    issues: tuple[InitIssue, ...]
    gaps: tuple[CoverageGap, ...]
    reused: bool

    @property
    def fully_parsed(self) -> bool:
        """True when every device was uploaded, parsed and modelled with nothing left over."""
        return bool(self.devices) and not self.gaps

    def gaps_of(self, device: str) -> tuple[CoverageGap, ...]:
        return tuple(g for g in self.gaps if g.device.casefold() == device.casefold())


def load_snapshot(
    service: BatfishService,
    store: SnapshotStore,
    snapshot_id: str,
    options: BatfishOptions,
    artefact: str = ARTEFACT,
) -> LoadedSnapshot:
    """Upload stored snapshot ``snapshot_id`` to Batfish and report how it was parsed.

    Only the ``artefact`` of each device is uploaded, as ``<device>.cfg``. The snapshot is
    verified against its manifest first; a damaged one raises ``SnapshotCorrupt`` and nothing
    is sent. Raises :class:`BatfishRefused` if there is nothing to upload or it is larger than
    ``options.max_upload_bytes``.
    """
    info = store.verify(snapshot_id)
    items = sorted((i for i in info.items if i.artefact == artefact), key=lambda i: i.device)
    if not items:
        raise BatfishRefused(f"snapshot {info.id} has no {artefact} to upload")
    total = sum(i.size_bytes for i in items)
    if total > options.max_upload_bytes:
        raise BatfishRefused(
            f"snapshot {info.id} holds {total} bytes of configuration, "
            f"more than the {options.max_upload_bytes} allowed"
        )
    reused = info.id in set(service.snapshot_names(options.network))
    if not reused:
        files = {
            f"{i.device}{CONFIG_SUFFIX}": store.read(info.id, i.device, artefact) for i in items
        }
        service.load_snapshot(options.network, info.id, files)
    parsed = tuple(service.file_parse_status(options.network, info.id))
    issues = tuple(service.init_issues(options.network, info.id))
    return LoadedSnapshot(
        snapshot_id=info.id,
        network=options.network,
        devices=tuple(i.device for i in items),
        files=parsed,
        issues=issues,
        gaps=coverage_gaps(info, items, parsed, issues),
        reused=reused,
    )


def coverage_gaps(
    info: SnapshotInfo,
    items: Sequence[StoredItem],
    parsed: Iterable[ParsedFile],
    issues: Iterable[InitIssue],
) -> tuple[CoverageGap, ...]:
    """The devices of ``items`` (and the failed collections of ``info``) that are not fully
    covered, by Batfish's answers ``parsed`` and ``issues``. Ordered by device, then reason."""
    by_device: dict[str, list[ParsedFile]] = {}
    for result in parsed:
        by_device.setdefault(_device_of(result.name), []).append(result)
    warnings: Counter[str] = Counter(_device_of(i.file) for i in issues if i.kind == PARSE_WARNING)
    gaps = [
        CoverageGap(f.device, GapKind.NOT_COLLECTED, "the collection of this device failed")
        for f in info.failures
    ]
    for item in items:
        key = item.device.casefold()
        results = by_device.get(key, [])
        if len(results) != 1:
            reason = (
                "Batfish gave no parse result for this device"
                if not results
                else "Batfish gave more than one parse result for this device"
            )
            gaps.append(CoverageGap(item.device, GapKind.NO_RESULT, reason))
            continue
        gaps.extend(_file_gaps(item, results[0], warnings[key]))
    return tuple(sorted(gaps, key=lambda g: (g.device.casefold(), g.kind.value)))


def _file_gaps(item: StoredItem, result: ParsedFile, warnings: int) -> list[CoverageGap]:
    device = item.device
    out: list[CoverageGap] = []
    status = result.status
    if status is FileStatus.EMPTY:
        out.append(CoverageGap(device, GapKind.EMPTY, "Batfish found the configuration empty"))
    elif status is FileStatus.FAILED:
        out.append(CoverageGap(device, GapKind.FAILED, "Batfish could not parse the configuration"))
    elif status is FileStatus.UNKNOWN:
        out.append(
            CoverageGap(
                device,
                GapKind.UNRECOGNISED_FORMAT,
                "Batfish could not tell what kind of configuration this is",
            )
        )
    elif status is FileStatus.OTHER:
        out.append(
            CoverageGap(
                device, GapKind.UNKNOWN_STATUS, "Batfish gave a parse status Terminus does not know"
            )
        )
    elif status is FileStatus.PARTIALLY_UNRECOGNIZED:
        count = f"{warnings} line(s)" if warnings else "some lines"
        out.append(
            CoverageGap(
                device,
                GapKind.PARTLY_PARSED,
                f"Batfish did not understand {count} of the configuration",
            )
        )
    if (
        status not in (FileStatus.EMPTY, FileStatus.UNKNOWN, FileStatus.FAILED)
        and result.file_format not in EXPECTED_FORMATS[item.vendor]
    ):
        out.append(
            CoverageGap(
                device,
                GapKind.WRONG_FORMAT,
                f"Batfish read the configuration as a different platform than {item.vendor.value}",
            )
        )
    if status in (FileStatus.PASSED, FileStatus.PARTIALLY_UNRECOGNIZED) and not result.hostnames:
        out.append(
            CoverageGap(
                device, GapKind.NOT_MODELLED, "Batfish built no device from the configuration"
            )
        )
    return out


def _device_of(file_name: str) -> str:
    """The device a Batfish file name belongs to (``configs/fw1.cfg`` is ``fw1``), casefolded.
    An empty name, or one that is not ours, gives a name no device has."""
    name = _FOLDER.sub("", file_name)
    if not name.endswith(CONFIG_SUFFIX) or "/" in name:
        return "\x00" + file_name
    return name[: -len(CONFIG_SUFFIX)].casefold()
