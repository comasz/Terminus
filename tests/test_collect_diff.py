import difflib
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from terminus.collect.diff import ChangeKind, ConfigChange, SnapshotDiff, compare
from terminus.collect.snapshot import (
    CollectionFailure,
    SnapshotCorrupt,
    SnapshotItem,
    SnapshotNotFound,
    SnapshotStore,
)
from terminus.gateway.policy import Vendor
from terminus.redact import redact_config

# Synthetic configurations; the community strings are obviously fake.
BASE = """\
hostname rtr1
!
snmp-server community SYNTHETIC-fake-one RO
snmp-server community SYNTHETIC-fake-two RW
!
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
!
end
"""
T0 = datetime(2026, 12, 17, 2, 0, 5, tzinfo=UTC)
T1 = T0 + timedelta(days=1)
RUNNING = "running-config"


def item(
    device: str = "rtr1",
    text: str = BASE,
    vendor: Vendor = Vendor.IOS,
    artefact: str = RUNNING,
) -> SnapshotItem:
    return SnapshotItem(device, vendor, artefact, redact_config(vendor, text))


def two_snapshots(
    tmp_path: Path,
    old: list[SnapshotItem],
    new: list[SnapshotItem],
    old_failures: tuple[CollectionFailure, ...] = (),
    new_failures: tuple[CollectionFailure, ...] = (),
) -> tuple[SnapshotStore, str, str]:
    store = SnapshotStore(tmp_path / "snapshots")
    a = store.save(T0, old, old_failures)
    b = store.save(T1, new, new_failures)
    return store, a.id, b.id


def only(diff: SnapshotDiff) -> ConfigChange:
    assert len(diff.changes) == 1
    return diff.changes[0]


def test_identical_snapshots_are_unchanged(tmp_path: Path) -> None:
    store, a, b = two_snapshots(tmp_path, [item()], [item()])
    diff = compare(store, a, b)
    change = only(diff)
    assert (change.kind, change.device, change.artefact) == (
        ChangeKind.UNCHANGED,
        "rtr1",
        RUNNING,
    )
    assert (change.lines_added, change.lines_removed, change.diff) == (0, 0, ())
    assert not diff.differs
    assert (diff.old_id, diff.new_id) == (a, b)


def test_a_changed_line_gives_counts_and_a_unified_diff(tmp_path: Path) -> None:
    new = BASE.replace("192.0.2.1 255.255.255.0", "192.0.2.9 255.255.255.0")
    store, a, b = two_snapshots(tmp_path, [item()], [item(text=new)])
    diff = compare(store, a, b)
    change = only(diff)
    assert change.kind is ChangeKind.CHANGED
    assert (change.lines_added, change.lines_removed) == (1, 1)
    assert not change.diff_truncated and not change.vendor_changed
    assert change.diff == (
        f"--- {a}/rtr1/{RUNNING}",
        f"+++ {b}/rtr1/{RUNNING}",
        "@@ -4,6 +4,6 @@",
        " snmp-server community <redacted:snmp-community:2> RW",
        " !",
        " interface GigabitEthernet0/0",
        "- ip address 192.0.2.1 255.255.255.0",
        "+ ip address 192.0.2.9 255.255.255.0",
        " !",
        " end",
    )
    assert diff.differs


def test_context_lines_setting(tmp_path: Path) -> None:
    new = BASE.replace("192.0.2.1 255.255.255.0", "192.0.2.9 255.255.255.0")
    store, a, b = two_snapshots(tmp_path, [item()], [item(text=new)])
    assert only(compare(store, a, b, context_lines=0)).diff[2:] == (
        "@@ -7 +7 @@",
        "- ip address 192.0.2.1 255.255.255.0",
        "+ ip address 192.0.2.9 255.255.255.0",
    )
    assert len(only(compare(store, a, b, context_lines=1)).diff) == 2 + 1 + 4


def test_renumbered_placeholders_are_not_a_change(tmp_path: Path) -> None:
    # A new community at the top renumbers the other two placeholders. Only the new line is
    # a difference.
    new = BASE.replace(
        "snmp-server community SYNTHETIC-fake-one",
        "snmp-server community SYNTHETIC-fake-zero RO\nsnmp-server community SYNTHETIC-fake-one",
    )
    store, a, b = two_snapshots(tmp_path, [item()], [item(text=new)])
    change = only(compare(store, a, b))
    assert change.kind is ChangeKind.CHANGED
    assert (change.lines_added, change.lines_removed) == (1, 0)
    assert [line for line in change.diff if line[0] in "+-"][2:] == [
        "+snmp-server community <redacted:snmp-community:1> RO"
    ]
    # Context lines are the newer text, with the newer numbering.
    assert " snmp-server community <redacted:snmp-community:2> RO" in change.diff
    assert " snmp-server community <redacted:snmp-community:1> RO" not in change.diff[3:5]


def test_placeholder_numbers_alone_do_not_make_a_change(tmp_path: Path) -> None:
    # Two communities whose order of first appearance flips: the numbers differ, nothing else.
    old = (
        "snmp-server community SYNTHETIC-fake-one RO\nsnmp-server community SYNTHETIC-fake-one RW\n"
    )
    new = (
        "snmp-server community SYNTHETIC-fake-two RO\nsnmp-server community SYNTHETIC-fake-one RW\n"
    )
    store, a, b = two_snapshots(tmp_path, [item(text=old)], [item(text=new)])
    old_text = store.read(a, "rtr1", RUNNING)
    new_text = store.read(b, "rtr1", RUNNING)
    assert old_text != new_text  # the stored text differs ...
    assert only(compare(store, a, b)).kind is ChangeKind.UNCHANGED  # ... the configuration not


def test_a_rotated_secret_is_invisible(tmp_path: Path) -> None:
    new = BASE.replace("SYNTHETIC-fake-one", "SYNTHETIC-fake-rotated")
    store, a, b = two_snapshots(tmp_path, [item()], [item(text=new)])
    assert only(compare(store, a, b)).kind is ChangeKind.UNCHANGED


def test_panos_placeholders_are_compared_by_kind_too(tmp_path: Path) -> None:
    def xml(*hashes: str) -> str:
        users = "".join(
            f"<entry name='u{i}'><phash>{h}</phash></entry>" for i, h in enumerate(hashes)
        )
        return f"<config><shared><local-user>{users}</local-user></shared></config>"

    # Both users share one hash in the old text (1, 1) and have two in the new one (1, 2).
    old = item(text=xml("SYNTHETIC-fake-a", "SYNTHETIC-fake-a"), vendor=Vendor.PANOS)
    new = item(text=xml("SYNTHETIC-fake-z", "SYNTHETIC-fake-a"), vendor=Vendor.PANOS)
    store, a, b = two_snapshots(tmp_path, [old], [new])
    assert "[redacted:password-hash:2]" in store.read(b, "rtr1", RUNNING)
    assert "[redacted:password-hash:2]" not in store.read(a, "rtr1", RUNNING)
    assert only(compare(store, a, b)).kind is ChangeKind.UNCHANGED


def test_line_endings_are_not_a_change(tmp_path: Path) -> None:
    store, a, b = two_snapshots(
        tmp_path, [item(text=BASE)], [item(text=BASE.replace("\n", "\r\n"))]
    )
    assert store.read(b, "rtr1", RUNNING).count("\r\n") == BASE.count("\n")
    assert only(compare(store, a, b)).kind is ChangeKind.UNCHANGED


def test_added_and_removed_devices(tmp_path: Path) -> None:
    store, a, b = two_snapshots(
        tmp_path,
        [item("rtr1"), item("sw-old", "hostname old\n")],
        [item("rtr1"), item("fw-new", "set system host-name new\n", Vendor.JUNOS)],
    )
    diff = compare(store, a, b)
    assert [(c.device, c.kind) for c in diff.changes] == [
        ("fw-new", ChangeKind.ADDED),
        ("rtr1", ChangeKind.UNCHANGED),
        ("sw-old", ChangeKind.REMOVED),
    ]
    added, _, removed = diff.changes
    assert (added.vendor, added.lines_added, added.lines_removed, added.diff) == (
        Vendor.JUNOS,
        1,
        0,
        (),
    )
    assert (removed.vendor, removed.lines_added, removed.lines_removed) == (Vendor.IOS, 0, 1)
    assert diff.differs


def test_a_second_artefact_of_one_device_is_its_own_entry(tmp_path: Path) -> None:
    store, a, b = two_snapshots(
        tmp_path,
        [item(artefact=RUNNING)],
        [item(artefact=RUNNING), item(artefact="version", text="hostname v\n")],
    )
    assert [(c.artefact, c.kind) for c in compare(store, a, b).changes] == [
        (RUNNING, ChangeKind.UNCHANGED),
        ("version", ChangeKind.ADDED),
    ]


def test_a_failed_collection_is_unknown_not_removed(tmp_path: Path) -> None:
    store, a, b = two_snapshots(
        tmp_path,
        [item("rtr1"), item("rtr2", "hostname two\n")],
        [item("rtr1")],
        new_failures=(CollectionFailure("rtr2", "TransportTimeout"),),
    )
    diff = compare(store, a, b)
    assert [(c.device, c.kind) for c in diff.changes] == [
        ("rtr1", ChangeKind.UNCHANGED),
        ("rtr2", ChangeKind.UNKNOWN),
    ]
    assert diff.changes[1].lines_removed == 0
    assert not diff.differs


def test_failures_match_device_names_whatever_the_case(tmp_path: Path) -> None:
    store, a, b = two_snapshots(
        tmp_path,
        [item("rtr1"), item("RTR2", "hostname two\n")],
        [item("rtr1")],
        new_failures=(CollectionFailure("rtr2", "TransportTimeout"),),
    )
    assert compare(store, a, b).changes[1].kind is ChangeKind.UNKNOWN
    store2, c, d = two_snapshots(
        tmp_path / "other",
        [item("rtr1")],
        [item("rtr1"), item("RTR2", "hostname two\n")],
        old_failures=(CollectionFailure("rtr2", "TransportTimeout"),),
    )
    assert compare(store2, c, d).changes[1].kind is ChangeKind.UNKNOWN


def test_a_failed_collection_in_the_old_snapshot_is_unknown_not_added(tmp_path: Path) -> None:
    store, a, b = two_snapshots(
        tmp_path,
        [item("rtr1")],
        [item("rtr1"), item("rtr2", "hostname two\n")],
        old_failures=(CollectionFailure("rtr2", "TransportTimeout"),),
    )
    change = compare(store, a, b).changes[1]
    assert (change.device, change.kind, change.lines_added) == ("rtr2", ChangeKind.UNKNOWN, 0)


def test_a_failure_does_not_hide_a_real_comparison(tmp_path: Path) -> None:
    # The device failed in one artefact but its running config was collected both times.
    store, a, b = two_snapshots(
        tmp_path,
        [item()],
        [item(text=BASE + "ntp server 192.0.2.5\n")],
        new_failures=(CollectionFailure("rtr1", "TransportTimeout"),),
    )
    assert only(compare(store, a, b)).kind is ChangeKind.CHANGED


def test_a_failure_in_the_other_snapshot_does_not_excuse_a_missing_device(tmp_path: Path) -> None:
    # rtr2 failed in the OLD snapshot, and is missing from the NEW one: that is a removal
    # only if it was there before, which is unknown; it was not in the old snapshot at all.
    store, a, b = two_snapshots(
        tmp_path,
        [item("rtr1"), item("rtr2", "hostname two\n")],
        [item("rtr1")],
        old_failures=(CollectionFailure("rtr2", "TransportTimeout"),),
    )
    assert [c.kind for c in compare(store, a, b).changes] == [
        ChangeKind.UNCHANGED,
        ChangeKind.REMOVED,
    ]


def test_device_names_match_whatever_the_case(tmp_path: Path) -> None:
    store, a, b = two_snapshots(tmp_path, [item("RTR1")], [item("rtr1")])
    change = only(compare(store, a, b))
    assert (change.kind, change.device) == (ChangeKind.UNCHANGED, "rtr1")


def test_a_platform_change_is_a_change(tmp_path: Path) -> None:
    text = "hostname same\n"
    store, a, b = two_snapshots(
        tmp_path, [item(text=text, vendor=Vendor.IOS)], [item(text=text, vendor=Vendor.ASA)]
    )
    change = only(compare(store, a, b))
    assert change.kind is ChangeKind.CHANGED
    assert change.vendor is Vendor.ASA and change.vendor_changed
    assert (change.lines_added, change.lines_removed) == (0, 0)


def test_a_long_diff_is_cut_but_the_counts_stay_exact(tmp_path: Path) -> None:
    old = "".join(f"hostname old{i}\n" for i in range(40))
    new = "".join(f"hostname new{i}\n" for i in range(40))
    store, a, b = two_snapshots(tmp_path, [item(text=old)], [item(text=new)])
    full = only(compare(store, a, b))
    assert not full.diff_truncated and len(full.diff) == 2 + 1 + 80
    cut = only(compare(store, a, b, max_diff_lines=10))
    assert cut.diff_truncated
    assert cut.diff == full.diff[:10]
    assert (
        (cut.lines_added, cut.lines_removed) == (40, 40) == (full.lines_added, full.lines_removed)
    )
    assert not only(compare(store, a, b, max_diff_lines=len(full.diff))).diff_truncated
    assert only(compare(store, a, b, max_diff_lines=len(full.diff) - 1)).diff_truncated
    nothing = only(compare(store, a, b, max_diff_lines=0))
    assert nothing.diff == () and nothing.diff_truncated and nothing.lines_added == 40


@pytest.mark.parametrize("name", ["context_lines", "max_diff_lines"])
@pytest.mark.parametrize("value", [-1, True, 1.5])
def test_bad_limits_are_refused(tmp_path: Path, name: str, value: object) -> None:
    store, a, b = two_snapshots(tmp_path, [item()], [item()])
    with pytest.raises(ValueError, match=name):
        compare(store, a, b, **{name: value})  # type: ignore[arg-type]


def test_unknown_snapshots_are_reported(tmp_path: Path) -> None:
    store, a, _ = two_snapshots(tmp_path, [item()], [item()])
    with pytest.raises(SnapshotNotFound):
        compare(store, a, "20200101T000000Z")
    with pytest.raises(SnapshotNotFound):
        compare(store, "../x", a)


def test_a_tampered_file_stops_the_comparison(tmp_path: Path) -> None:
    new = BASE.replace("192.0.2.1", "192.0.2.9")
    store, a, b = two_snapshots(tmp_path, [item()], [item(text=new)])
    (store.root / b / "devices" / "rtr1" / f"{RUNNING}.txt").write_text(new + "ntp x\n")
    with pytest.raises(SnapshotCorrupt):
        compare(store, a, b)


def test_a_snapshot_compares_with_itself(tmp_path: Path) -> None:
    store, a, _ = two_snapshots(tmp_path, [item()], [item()])
    assert not compare(store, a, a).differs


def test_the_diff_holds_no_unredacted_text(tmp_path: Path) -> None:
    new = BASE.replace("SYNTHETIC-fake-one", "SYNTHETIC-fake-three") + "ntp server 192.0.2.5\n"
    store, a, b = two_snapshots(tmp_path, [item()], [item(text=new)])
    text = "\n".join(only(compare(store, a, b)).diff)
    assert "SYNTHETIC" not in text and "ntp server 192.0.2.5" in text


def test_matches_difflib_on_plain_text(tmp_path: Path) -> None:
    # Without placeholders the diff text must be exactly what difflib gives.
    rng = random.Random(7)  # noqa: S311 - test data, not security
    words = ["hostname a", "ntp server 192.0.2.5", "!", "exit", "ip route 198.51.100.0/24 x", "end"]
    for round_ in range(25):
        old = [rng.choice(words) + f" {rng.randrange(6)}" for _ in range(rng.randrange(1, 40))]
        new = list(old)
        for _ in range(rng.randrange(0, 6)):
            op = rng.choice(["ins", "del", "rep"])
            at = rng.randrange(0, len(new) + 1)
            if op == "ins" or not new:
                new.insert(at, rng.choice(words) + f" {rng.randrange(6)}")
            elif op == "del":
                del new[min(at, len(new) - 1)]
            else:
                new[min(at, len(new) - 1)] = rng.choice(words) + " changed"
        if not new:
            new = ["hostname a"]
        context = rng.randrange(0, 5)
        store, a, b = two_snapshots(
            tmp_path / str(round_),
            [item(text="\n".join(old) + "\n")],
            [item(text="\n".join(new) + "\n")],
        )
        change = only(compare(store, a, b, context_lines=context, max_diff_lines=10_000))
        expected = list(
            difflib.unified_diff(
                old,
                new,
                fromfile=f"{a}/rtr1/{RUNNING}",
                tofile=f"{b}/rtr1/{RUNNING}",
                n=context,
                lineterm="",
            )
        )
        if old == new:
            assert change.kind is ChangeKind.UNCHANGED
            continue
        assert list(change.diff) == expected
        assert change.lines_added == sum(
            1 for line in expected[2:] if line.startswith("+") and not line.startswith("@@")
        )
        assert change.lines_removed == sum(1 for line in expected[2:] if line.startswith("-"))
