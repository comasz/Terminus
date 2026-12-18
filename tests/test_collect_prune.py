import os
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from terminus.collect.snapshot import (
    CollectionFailure,
    SnapshotItem,
    SnapshotStore,
    snapshot_id,
)
from terminus.gateway.policy import Vendor
from terminus.redact import redact_config

NOW = datetime(2026, 12, 18, 6, 0, 0, tzinfo=UTC)
HOUR = timedelta(hours=1)


def make(store: SnapshotStore, taken_at: datetime) -> str:
    item = SnapshotItem(
        "rtr1", Vendor.IOS, "running-config", redact_config(Vendor.IOS, "hostname a\n")
    )
    return store.save(taken_at, [item], [CollectionFailure("rtr2", "TransportTimeout")]).id


def ids(store: SnapshotStore) -> list[str]:
    return sorted(p.name for p in store.root.iterdir() if not p.name.startswith("."))


def hidden(store: SnapshotStore) -> list[str]:
    return sorted(p.name for p in store.root.iterdir() if p.name.startswith("."))


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return SnapshotStore(tmp_path / "snapshots")


def test_old_snapshots_are_removed_and_recent_ones_kept(store: SnapshotStore) -> None:
    old = make(store, NOW - timedelta(days=40))
    older = make(store, NOW - timedelta(days=90))
    recent = make(store, NOW - timedelta(days=5))
    newest = make(store, NOW - timedelta(days=1))
    result = store.prune(NOW, 30)
    assert result.removed == (older, old)
    assert (result.removed_leftovers, result.failed) == (0, ())
    assert ids(store) == [recent, newest]
    assert [s.id for s in store.snapshots()] == [recent, newest]
    assert store.verify(newest).id == newest


def test_the_cutoff_is_exact(store: SnapshotStore) -> None:
    on_cutoff = make(store, NOW - timedelta(days=30))
    just_over = make(store, NOW - timedelta(days=30, seconds=1))
    newest = make(store, NOW)
    result = store.prune(NOW, 30)
    assert result.removed == (just_over,)
    assert ids(store) == [on_cutoff, newest]


def test_the_newest_snapshot_survives_however_old(store: SnapshotStore) -> None:
    only = make(store, NOW - timedelta(days=900))
    older = make(store, NOW - timedelta(days=1000))
    result = store.prune(NOW, 30)
    assert result.removed == (older,)
    assert ids(store) == [only]


def test_the_newest_readable_snapshot_survives_a_damaged_newer_one(store: SnapshotStore) -> None:
    good = make(store, NOW - timedelta(days=100))
    older = make(store, NOW - timedelta(days=200))
    broken = make(store, NOW - timedelta(days=50))
    (store.root / broken / "manifest.json").write_text("not json")
    result = store.prune(NOW, 30)
    # The damaged one is the newest by name, so it stays; so does the newest readable one.
    assert result.removed == (older,)
    assert ids(store) == [good, broken]


def test_a_damaged_old_snapshot_can_be_pruned(store: SnapshotStore) -> None:
    broken = make(store, NOW - timedelta(days=100))
    (store.root / broken / "manifest.json").unlink()
    newest = make(store, NOW - timedelta(days=1))
    assert store.prune(NOW, 30).removed == (broken,)
    assert ids(store) == [newest]


def test_snapshots_from_the_future_are_kept(store: SnapshotStore) -> None:
    make(store, NOW - timedelta(days=100))
    future = make(store, NOW + timedelta(days=3))
    make(store, NOW - timedelta(days=2))
    store.prune(NOW, 1)
    assert future in ids(store)


def test_nothing_to_prune_changes_nothing(store: SnapshotStore) -> None:
    a = make(store, NOW - timedelta(days=2))
    b = make(store, NOW - timedelta(days=1))
    assert store.prune(NOW, 30).removed == ()
    assert ids(store) == [a, b]


def test_a_missing_or_empty_store_is_fine(tmp_path: Path, store: SnapshotStore) -> None:
    assert store.prune(NOW, 30).removed == ()
    store.root.mkdir()
    assert store.prune(NOW, 30).removed == ()


def test_time_zones_do_not_shift_the_cutoff(store: SnapshotStore) -> None:
    make(store, NOW - timedelta(days=31))
    newest = make(store, NOW)
    plus_ten = NOW.astimezone(timezone(timedelta(hours=10)))
    assert store.prune(plus_ten, 30).removed == (snapshot_id(NOW - timedelta(days=31)),)
    assert ids(store) == [newest]


@pytest.mark.parametrize("days", [0, -1, True, 1.5])
def test_a_bad_retention_is_refused_and_deletes_nothing(store: SnapshotStore, days: object) -> None:
    make(store, NOW - timedelta(days=500))
    newest = make(store, NOW)
    with pytest.raises(ValueError, match="keep_days"):
        store.prune(NOW, days)  # type: ignore[arg-type]
    assert len(ids(store)) == 2 and newest in ids(store)


def test_a_time_without_a_zone_is_refused(store: SnapshotStore) -> None:
    make(store, NOW)
    with pytest.raises(ValueError, match="time zone"):
        store.prune(datetime(2026, 12, 18), 30)


def test_a_negative_staging_age_is_refused(store: SnapshotStore) -> None:
    make(store, NOW)
    with pytest.raises(ValueError, match="stale_staging_after"):
        store.prune(NOW, 30, timedelta(seconds=-1))


def set_age(path: Path, age: timedelta) -> None:
    stamp = (NOW - age).timestamp()
    os.utime(path, (stamp, stamp), follow_symlinks=False)


def test_stale_temporary_folders_are_removed_and_fresh_ones_kept(store: SnapshotStore) -> None:
    make(store, NOW - timedelta(days=1))
    stale = store.root / f".20261201T020000Z.{'a' * 32}.tmp"
    stale.mkdir()
    (stale / "junk").write_text("x")
    set_age(stale, 30 * HOUR)
    fresh = store.root / f".20261218T050000Z.{'b' * 32}.tmp"
    fresh.mkdir()
    set_age(fresh, HOUR)
    half_pruned = store.root / f".20261101T020000Z.{'c' * 32}.pruning"
    half_pruned.mkdir()
    set_age(half_pruned, 48 * HOUR)
    result = store.prune(NOW, 30)
    assert result.removed_leftovers == 2
    assert hidden(store) == [fresh.name]
    assert not stale.exists() and not half_pruned.exists()


def test_the_staging_age_is_the_given_one(store: SnapshotStore) -> None:
    make(store, NOW - timedelta(days=1))
    folder = store.root / f".20261201T020000Z.{'a' * 32}.tmp"
    folder.mkdir()
    set_age(folder, 3 * HOUR)
    assert store.prune(NOW, 30, timedelta(hours=4)).removed_leftovers == 0
    assert store.prune(NOW, 30, timedelta(hours=2)).removed_leftovers == 1


def test_other_files_and_folders_are_never_touched(store: SnapshotStore) -> None:
    make(store, NOW - timedelta(days=1))
    make(store, NOW)
    keep = [
        store.root / "notes.txt",
        store.root / "20261201",  # not an id
        store.root / ".hidden",
        store.root / ".20261201T020000Z.short.tmp",  # not a leftover name
        store.root / f".20261201T020000Z.{'a' * 32}.other",
        store.root / f".20261201T020000Z.{'a' * 32}.x",
        store.root / f"20261201T020000Z.{'a' * 32}.tmp",  # no leading dot
    ]
    keep[0].write_text("x")
    for path in keep[1:]:
        path.mkdir()
    for path in keep:
        set_age(path, 500 * 24 * HOUR)
    store.prune(NOW, 1)
    assert all(path.exists() for path in keep)


def test_a_link_named_like_a_snapshot_is_not_followed(tmp_path: Path, store: SnapshotStore) -> None:
    make(store, NOW)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep me")
    link = store.root / "20200101T000000Z"
    link.symlink_to(outside, target_is_directory=True)
    stale_link = store.root / f".20200101T000000Z.{'d' * 32}.tmp"
    stale_link.symlink_to(outside, target_is_directory=True)
    result = store.prune(NOW, 30)
    assert (outside / "precious.txt").read_text() == "keep me"
    assert link.is_symlink() and stale_link.is_symlink()
    assert result.removed == () and "20200101T000000Z" in result.failed


def test_a_file_named_like_a_snapshot_is_left_alone(store: SnapshotStore) -> None:
    make(store, NOW)
    path = store.root / "20200101T000000Z"
    path.write_text("not a snapshot")
    result = store.prune(NOW, 30)
    assert path.read_text() == "not a snapshot"
    assert result.failed == ("20200101T000000Z",)


def test_links_inside_a_snapshot_are_not_followed(tmp_path: Path, store: SnapshotStore) -> None:
    old = make(store, NOW - timedelta(days=100))
    make(store, NOW)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "precious.txt").write_text("keep me")
    (store.root / old / "devices" / "rtr1" / "extra").symlink_to(outside, target_is_directory=True)
    assert store.prune(NOW, 30).removed == (old,)
    assert (outside / "precious.txt").read_text() == "keep me"


def test_one_failure_does_not_stop_the_rest(
    store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    stuck = make(store, NOW - timedelta(days=300))
    gone = make(store, NOW - timedelta(days=200))
    make(store, NOW)
    real = store._delete

    def flaky(name: str, label: str) -> bool:
        return False if name == stuck else real(name, label)

    monkeypatch.setattr(store, "_delete", flaky)
    result = store.prune(NOW, 30)
    assert result.removed == (gone,) and result.failed == (stuck,)


def test_a_failed_delete_after_the_rename_leaves_a_stale_folder_for_next_time(
    store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = make(store, NOW - timedelta(days=100))
    newest = make(store, NOW)
    monkeypatch.setattr("terminus.collect.snapshot.shutil.rmtree", _raise_os_error)
    result = store.prune(NOW, 30)
    assert result.failed == (old,) and result.removed == ()
    assert ids(store) == [newest]  # no longer listed, so readers never see half a snapshot
    assert [s.id for s in store.snapshots()] == [newest]
    leftover = hidden(store)
    assert len(leftover) == 1 and leftover[0].endswith(".pruning")
    set_age(store.root / leftover[0], 48 * HOUR)
    monkeypatch.undo()
    assert store.prune(NOW, 30).removed_leftovers == 1
    assert hidden(store) == []


def _raise_os_error(*_args: object, **_kwargs: object) -> None:
    raise OSError("simulated")


def test_snapshot_ids_are_never_reused_for_the_hidden_name(store: SnapshotStore) -> None:
    # A snapshot can be written again for the same second once the old one is gone.
    old = make(store, NOW - timedelta(days=100))
    make(store, NOW)
    store.prune(NOW, 30)
    assert make(store, NOW - timedelta(days=100)) == old


def test_a_folder_that_cannot_be_deleted_is_reported(store: SnapshotStore) -> None:
    old = make(store, NOW - timedelta(days=100))
    make(store, NOW)
    stale = store.root / f".20261201T020000Z.{'a' * 32}.tmp"
    (stale / "inner").mkdir(parents=True)
    (stale / "inner" / "f").write_text("x")
    set_age(stale, 48 * HOUR)
    locked = [store.root / old / "devices" / "rtr1", stale / "inner"]
    for folder in locked:
        folder.chmod(0o500)  # its files cannot be unlinked
    try:
        result = store.prune(NOW, 30)
    finally:
        for folder in locked:
            for path in store.root.rglob(folder.name):
                path.chmod(0o700)
    assert os.geteuid() == 0 or (result.removed, result.removed_leftovers) == ((), 0)
    if os.geteuid() != 0:
        assert result.failed == (old, stale.name)
        # The failed prune of a leftover does not pile up another renamed copy.
        assert [n for n in hidden(store) if n.endswith(".pruning")] == [
            n for n in hidden(store) if n.startswith(f".{old}")
        ]
        assert stale.exists()


def test_a_leftover_that_vanishes_is_not_a_failure(
    store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    make(store, NOW)
    stale = store.root / f".20261201T020000Z.{'a' * 32}.tmp"
    stale.mkdir()
    real = os.lstat

    def lstat(path: str | os.PathLike[str], *args: object, **kwargs: object) -> os.stat_result:
        if str(path).endswith(".tmp"):
            raise FileNotFoundError(path)
        return real(path, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr("terminus.collect.snapshot.os.lstat", lstat)
    result = store.prune(NOW, 30)
    assert (result.removed_leftovers, result.failed) == (0, ())
