from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from terminus.analysis.batfish import (
    BatfishOptions,
    BatfishRefused,
    BatfishService,
    BatfishUnavailable,
    DeviceModel,
    FileStatus,
    InitIssue,
    ParsedFile,
    load_batfish_options,
)
from terminus.analysis.batfish_load import (
    EXPECTED_FORMATS,
    CoverageGap,
    GapKind,
    LoadedSnapshot,
    load_snapshot,
)
from terminus.collect.snapshot import (
    CollectionFailure,
    SnapshotCorrupt,
    SnapshotItem,
    SnapshotStore,
)
from terminus.gateway.policy import Vendor
from terminus.redact import redact_config
from terminus.settings import Settings

T0 = datetime(2026, 12, 31, 2, 0, 0, tzinfo=UTC)
SID = "20261231T020000Z"

# Synthetic configurations; the secrets are obviously fake.
IOS_TEXT = (
    "hostname rtr1\nsnmp-server community SYNTHETIC-fake-community RO\n"
    "interface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n"
)
JUNOS_TEXT = (
    "set system host-name srx1\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24\n"
)
FAKE_VALUE = "SYNTHETIC-fake-community"


class FakeBatfish:
    """An in-memory Batfish: records uploads, answers with whatever the test sets."""

    def __init__(self) -> None:
        self.snapshots: dict[tuple[str, str], dict[str, str]] = {}
        self.parsed: list[ParsedFile] | None = None  # None: parse everything as it should be
        self.issues: list[InitIssue] = []
        self.calls: list[str] = []
        self.fail_load = False

    def snapshot_names(self, network: str) -> Sequence[str]:
        self.calls.append("names")
        return [s for n, s in self.snapshots if n == network]

    def load_snapshot(self, network: str, snapshot: str, files: Mapping[str, str]) -> None:
        self.calls.append("load")
        if self.fail_load:
            raise BatfishUnavailable("no service")
        self.snapshots[(network, snapshot)] = dict(files)

    def file_parse_status(self, network: str, snapshot: str) -> Sequence[ParsedFile]:
        self.calls.append("status")
        if self.parsed is not None:
            return self.parsed
        formats = {"rtr1.cfg": "CISCO_IOS", "srx1.cfg": "FLAT_JUNIPER"}
        return [
            ParsedFile(f"configs/{name}", FileStatus.PASSED, formats[name], (name[:-4],))
            for name in sorted(self.snapshots[(network, snapshot)])
        ]

    def init_issues(self, network: str, snapshot: str) -> Sequence[InitIssue]:
        self.calls.append("issues")
        return self.issues

    def device_model(self, network: str, snapshot: str, node: str) -> DeviceModel:
        self.calls.append("model")
        return DeviceModel(node, {}, {}, {}, ())

    def delete_snapshot(self, network: str, snapshot: str) -> None:
        self.snapshots.pop((network, snapshot), None)


def as_service(fake: FakeBatfish) -> BatfishService:
    return fake  # the fake must satisfy the Protocol (checked by mypy)


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return SnapshotStore(tmp_path / "snapshots")


@pytest.fixture
def options() -> BatfishOptions:
    return load_batfish_options(Settings())


def save(
    store: SnapshotStore,
    failures: Sequence[CollectionFailure] = (),
    items: Sequence[tuple[str, Vendor, str]] = (
        ("rtr1", Vendor.IOS, IOS_TEXT),
        ("srx1", Vendor.JUNOS, JUNOS_TEXT),
    ),
    artefact: str = "running-config",
) -> str:
    built = [SnapshotItem(d, v, artefact, redact_config(v, t)) for d, v, t in items]
    return store.save(T0, built, failures).id


def gaps(loaded: LoadedSnapshot) -> list[tuple[str, GapKind]]:
    return [(g.device, g.kind) for g in loaded.gaps]


def test_loads_the_redacted_text_of_every_device(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    fake = FakeBatfish()
    loaded = load_snapshot(as_service(fake), store, save(store), options)
    assert loaded.snapshot_id == SID
    assert loaded.network == "terminus"
    assert loaded.devices == ("rtr1", "srx1")
    assert loaded.gaps == ()
    assert loaded.fully_parsed
    assert loaded.reused is False
    uploaded = fake.snapshots[("terminus", SID)]
    assert sorted(uploaded) == ["rtr1.cfg", "srx1.cfg"]
    assert uploaded["srx1.cfg"] == JUNOS_TEXT


def test_the_secret_never_reaches_the_service(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    fake = FakeBatfish()
    load_snapshot(as_service(fake), store, save(store), options)
    sent = "\n".join(fake.snapshots[("terminus", SID)].values())
    assert FAKE_VALUE not in sent
    assert "redacted" in sent


def test_nothing_is_sent_for_a_damaged_snapshot(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    sid = save(store)
    path = store.root / sid / "devices" / "rtr1" / "running-config.txt"
    path.write_text(IOS_TEXT.replace("192.0.2.1", "192.0.2.9"), encoding="utf-8")
    fake = FakeBatfish()
    with pytest.raises(SnapshotCorrupt):
        load_snapshot(as_service(fake), store, sid, options)
    assert fake.calls == []


def test_a_snapshot_over_the_size_limit_is_not_sent(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    sid = save(store)
    size = sum(i.size_bytes for i in store.info(sid).items)
    fake = FakeBatfish()
    with pytest.raises(BatfishRefused):
        load_snapshot(as_service(fake), store, sid, replace(options, max_upload_bytes=size - 1))
    assert fake.calls == []
    load_snapshot(as_service(fake), store, sid, replace(options, max_upload_bytes=size))


def test_a_snapshot_with_nothing_to_upload_is_refused(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    sid = save(store, items=(("rtr1", Vendor.IOS, IOS_TEXT),), artefact="other-config")
    fake = FakeBatfish()
    with pytest.raises(BatfishRefused):
        load_snapshot(as_service(fake), store, sid, options)
    assert fake.calls == []
    assert load_snapshot(
        as_service(fake), store, sid, options, artefact="other-config"
    ).devices == ("rtr1",)


def test_only_the_named_artefact_is_uploaded(store: SnapshotStore, options: BatfishOptions) -> None:
    sid = store.save(
        T0,
        [
            SnapshotItem("rtr1", Vendor.IOS, "running-config", redact_config(Vendor.IOS, IOS_TEXT)),
            SnapshotItem(
                "rtr1", Vendor.IOS, "startup-config", redact_config(Vendor.IOS, "hostname x\n")
            ),
        ],
    ).id
    fake = FakeBatfish()
    load_snapshot(as_service(fake), store, sid, options)
    assert list(fake.snapshots[("terminus", SID)]) == ["rtr1.cfg"]


def test_a_failed_upload_is_reported_not_hidden(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    fake = FakeBatfish()
    fake.fail_load = True
    with pytest.raises(BatfishUnavailable):
        load_snapshot(as_service(fake), store, save(store), options)
    assert "status" not in fake.calls


def test_a_snapshot_already_in_batfish_is_not_uploaded_again(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    sid = save(store)
    fake = FakeBatfish()
    first = load_snapshot(as_service(fake), store, sid, options)
    second = load_snapshot(as_service(fake), store, sid, options)
    assert fake.calls.count("load") == 1
    assert (first.reused, second.reused) == (False, True)
    assert second.files == first.files


def test_the_network_comes_from_the_options(store: SnapshotStore, options: BatfishOptions) -> None:
    fake = FakeBatfish()
    loaded = load_snapshot(as_service(fake), store, save(store), replace(options, network="audit"))
    assert loaded.network == "audit"
    assert ("audit", SID) in fake.snapshots


# -- coverage gaps ----------------------------------------------------------------------------


def status(name: str, state: FileStatus, fmt: str, hosts: tuple[str, ...] = ()) -> ParsedFile:
    return ParsedFile(f"configs/{name}", state, fmt, hosts)


def loaded_with(
    store: SnapshotStore,
    options: BatfishOptions,
    parsed: list[ParsedFile],
    issues: Sequence[InitIssue] = (),
    failures: Sequence[CollectionFailure] = (),
) -> LoadedSnapshot:
    fake = FakeBatfish()
    fake.parsed = parsed
    fake.issues = list(issues)
    return load_snapshot(as_service(fake), store, save(store, failures), options)


GOOD_IOS = status("rtr1.cfg", FileStatus.PASSED, "CISCO_IOS", ("rtr1",))
GOOD_SRX = status("srx1.cfg", FileStatus.PASSED, "FLAT_JUNIPER", ("srx1",))


def test_a_clean_parse_has_no_gaps(store: SnapshotStore, options: BatfishOptions) -> None:
    assert loaded_with(store, options, [GOOD_IOS, GOOD_SRX]).gaps == ()


def test_a_device_batfish_said_nothing_about_is_a_gap(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    loaded = loaded_with(store, options, [GOOD_IOS])
    assert gaps(loaded) == [("srx1", GapKind.NO_RESULT)]
    assert not loaded.fully_parsed


def test_two_results_for_one_device_are_a_gap(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    loaded = loaded_with(store, options, [GOOD_IOS, GOOD_IOS, GOOD_SRX])
    assert gaps(loaded) == [("rtr1", GapKind.NO_RESULT)]


def test_a_result_for_a_file_that_is_not_ours_covers_nobody(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    other = status("rtr1.cfg.bak", FileStatus.PASSED, "CISCO_IOS", ("rtr1",))
    nested = ParsedFile("configs/sub/srx1.cfg", FileStatus.PASSED, "FLAT_JUNIPER", ("srx1",))
    loaded = loaded_with(
        store, options, [other, nested, ParsedFile("", FileStatus.PASSED, "x", ("a",))]
    )
    assert gaps(loaded) == [("rtr1", GapKind.NO_RESULT), ("srx1", GapKind.NO_RESULT)]


@pytest.mark.parametrize(
    ("state", "kind"),
    [
        (FileStatus.EMPTY, GapKind.EMPTY),
        (FileStatus.FAILED, GapKind.FAILED),
        (FileStatus.UNKNOWN, GapKind.UNRECOGNISED_FORMAT),
        (FileStatus.OTHER, GapKind.UNKNOWN_STATUS),
    ],
)
def test_every_status_but_passed_is_a_gap(
    store: SnapshotStore, options: BatfishOptions, state: FileStatus, kind: GapKind
) -> None:
    loaded = loaded_with(
        store, options, [status("rtr1.cfg", state, "CISCO_IOS", ("rtr1",)), GOOD_SRX]
    )
    assert (("rtr1", kind)) in gaps(loaded)
    assert all(d == "rtr1" for d, _ in gaps(loaded))


def test_partly_understood_counts_the_warnings_without_quoting_them(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    parsed = [
        status("rtr1.cfg", FileStatus.PARTIALLY_UNRECOGNIZED, "CISCO_IOS", ("rtr1",)),
        GOOD_SRX,
    ]
    issues = [
        InitIssue(
            "configs/rtr1.cfg", "Parse warning", "This syntax is unrecognized", (11,), "frobnicate"
        ),
        InitIssue(
            "configs/rtr1.cfg", "Parse warning", "This syntax is unrecognized", (12,), "twiddle"
        ),
        InitIssue("configs/srx1.cfg", "Parse warning", "This syntax is unrecognized", (3,), "x"),
        InitIssue("configs/rtr1.cfg", "Convert warning", "something", (5,), ""),
    ]
    loaded = loaded_with(store, options, parsed, issues)
    [gap] = loaded.gaps
    assert (gap.device, gap.kind) == ("rtr1", GapKind.PARTLY_PARSED)
    assert "2 line(s)" in gap.reason
    assert "frobnicate" not in gap.reason
    assert loaded.issues == tuple(issues)


def test_partly_understood_without_issues_still_says_so(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    parsed = [
        status("rtr1.cfg", FileStatus.PARTIALLY_UNRECOGNIZED, "CISCO_IOS", ("rtr1",)),
        GOOD_SRX,
    ]
    [gap] = loaded_with(store, options, parsed).gaps
    assert gap.kind is GapKind.PARTLY_PARSED
    assert "some lines" in gap.reason


def test_a_file_read_as_another_platform_is_a_gap(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    parsed = [status("rtr1.cfg", FileStatus.PASSED, "CISCO_NX", ("rtr1",)), GOOD_SRX]
    assert gaps(loaded_with(store, options, parsed)) == [("rtr1", GapKind.WRONG_FORMAT)]


def test_a_file_that_built_no_device_is_a_gap(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    parsed = [status("rtr1.cfg", FileStatus.PASSED, "CISCO_IOS", ()), GOOD_SRX]
    assert gaps(loaded_with(store, options, parsed)) == [("rtr1", GapKind.NOT_MODELLED)]


def test_a_failed_collection_is_a_gap_even_when_everything_else_parsed(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    loaded = loaded_with(
        store, options, [GOOD_IOS, GOOD_SRX], failures=[CollectionFailure("asa9", "TimeoutError")]
    )
    assert gaps(loaded) == [("asa9", GapKind.NOT_COLLECTED)]
    assert not loaded.fully_parsed
    assert "TimeoutError" not in loaded.gaps[0].reason


def test_file_names_match_devices_without_regard_to_case(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    parsed = [
        status("RTR1.cfg", FileStatus.PASSED, "CISCO_IOS", ("rtr1",)),
        status("SRX1.cfg", FileStatus.PASSED, "FLAT_JUNIPER", ("srx1",)),
    ]
    assert loaded_with(store, options, parsed).gaps == ()


def test_gaps_are_ordered_by_device_then_reason(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    parsed = [
        status("rtr1.cfg", FileStatus.PARTIALLY_UNRECOGNIZED, "CISCO_NX", ()),
        status("srx1.cfg", FileStatus.EMPTY, "EMPTY"),
    ]
    loaded = loaded_with(store, options, parsed, failures=[CollectionFailure("aaa", "OSError")])
    assert gaps(loaded) == [
        ("aaa", GapKind.NOT_COLLECTED),
        ("rtr1", GapKind.NOT_MODELLED),
        ("rtr1", GapKind.PARTLY_PARSED),
        ("rtr1", GapKind.WRONG_FORMAT),
        ("srx1", GapKind.EMPTY),
    ]


def test_gaps_of_a_device_ignores_case(store: SnapshotStore, options: BatfishOptions) -> None:
    loaded = loaded_with(store, options, [GOOD_IOS])
    assert loaded.gaps_of("SRX1") == (
        CoverageGap("srx1", GapKind.NO_RESULT, "Batfish gave no parse result for this device"),
    )
    assert loaded.gaps_of("rtr1") == ()


def test_every_platform_has_expected_formats() -> None:
    assert set(EXPECTED_FORMATS) == set(Vendor)
    assert all(EXPECTED_FORMATS[v] for v in Vendor)


def test_nothing_loaded_is_never_fully_parsed() -> None:
    empty = LoadedSnapshot(SID, "terminus", (), (), (), (), False)
    assert not empty.fully_parsed


@pytest.mark.parametrize(
    ("state", "kind", "fmt"),
    [
        (FileStatus.UNKNOWN, GapKind.UNRECOGNISED_FORMAT, "UNKNOWN"),
        (FileStatus.EMPTY, GapKind.EMPTY, "EMPTY"),
        (FileStatus.FAILED, GapKind.FAILED, "UNKNOWN"),
    ],
)
def test_a_file_batfish_could_not_read_is_one_gap_not_two(
    store: SnapshotStore, options: BatfishOptions, state: FileStatus, kind: GapKind, fmt: str
) -> None:
    loaded = loaded_with(store, options, [status("rtr1.cfg", state, fmt, ()), GOOD_SRX])
    assert gaps(loaded) == [("rtr1", kind)]


def test_device_names_with_capitals_are_matched_and_counted(
    store: SnapshotStore, options: BatfishOptions
) -> None:
    sid = save(store, items=(("Core-FW", Vendor.IOS, IOS_TEXT),))
    fake = FakeBatfish()
    fake.parsed = [
        ParsedFile(
            "configs/Core-FW.cfg", FileStatus.PARTIALLY_UNRECOGNIZED, "CISCO_IOS", ("core-fw",)
        )
    ]
    fake.issues = [
        InitIssue("configs/Core-FW.cfg", "Parse warning", "d", (1,)),
        InitIssue("configs/core-fw.cfg", "Parse warning", "d", (2,)),
    ]
    loaded = load_snapshot(as_service(fake), store, sid, options)
    [gap] = loaded.gaps
    assert (gap.device, gap.kind) == ("Core-FW", GapKind.PARTLY_PARSED)
    assert "2 line(s)" in gap.reason
    assert loaded.gaps_of("core-fw") == loaded.gaps
