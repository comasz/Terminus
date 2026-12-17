import hashlib
import json
import os
import stat
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from terminus.collect.snapshot import (
    FORMAT_VERSION,
    CollectionFailure,
    SnapshotCorrupt,
    SnapshotError,
    SnapshotExists,
    SnapshotInfo,
    SnapshotItem,
    SnapshotNotFound,
    SnapshotRefused,
    SnapshotStore,
    snapshot_id,
)
from terminus.gateway.policy import Vendor
from terminus.redact import RedactedConfig, RedactionReport, redact_config

# Synthetic configuration with fake secrets; values are obviously not real.
IOS_TEXT = """\
hostname rtr1
!
enable secret 9 SYNTHETIC-fake-enable-value
snmp-server community SYNTHETIC-fake-community RO
!
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
!
end
"""
FAKE_VALUES = ("SYNTHETIC-fake-enable-value", "SYNTHETIC-fake-community")
JUNOS_TEXT = (
    "set system host-name srx1\nset interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24\n"
)

T0 = datetime(2026, 12, 17, 2, 0, 5, tzinfo=UTC)


def redacted(vendor: Vendor = Vendor.IOS, text: str = IOS_TEXT) -> RedactedConfig:
    return redact_config(vendor, text)


def item(
    device: str = "rtr1",
    artefact: str = "running-config",
    vendor: Vendor = Vendor.IOS,
    text: str = IOS_TEXT,
) -> SnapshotItem:
    return SnapshotItem(device, vendor, artefact, redacted(vendor, text))


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return SnapshotStore(tmp_path / "snapshots")


def manifest_path(store: SnapshotStore, sid: str = "20261217T020005Z") -> Path:
    return store.root / sid / "manifest.json"


def config_path(
    store: SnapshotStore, device: str = "rtr1", artefact: str = "running-config"
) -> Path:
    return store.root / "20261217T020005Z" / "devices" / device / f"{artefact}.txt"


def edit_manifest(store: SnapshotStore, change: Any) -> None:
    path = manifest_path(store)
    data = json.loads(path.read_text())
    change(data)
    path.write_text(json.dumps(data))


# -- saving and reading ---------------------------------------------------------------------


def test_a_saved_snapshot_is_read_back_exactly(store: SnapshotStore) -> None:
    config = redacted()
    info = store.save(T0, [SnapshotItem("rtr1", Vendor.IOS, "running-config", config)])
    assert info.id == "20261217T020005Z"
    assert store.read(info.id, "rtr1", "running-config") == config.text


def test_the_stored_text_holds_no_secret_value(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    everything = b"".join(p.read_bytes() for p in store.root.rglob("*") if p.is_file())
    for value in FAKE_VALUES:
        assert value.encode() not in everything
    assert "<redacted:" in store.read(info.id, "rtr1", "running-config")
    assert info.id in os.listdir(store.root)


def test_the_manifest_describes_each_configuration(store: SnapshotStore) -> None:
    config = redacted()
    info = store.save(T0, [SnapshotItem("rtr1", Vendor.IOS, "running-config", config)])
    (stored,) = info.items
    data = config.text.encode()
    assert stored.sha256 == hashlib.sha256(data).hexdigest()
    assert stored.size_bytes == len(data)
    assert stored.line_count == len(IOS_TEXT.splitlines())
    assert stored.report == config.report.to_dict()
    assert stored.vendor is Vendor.IOS
    assert info.taken_at == T0
    on_disk = json.loads(manifest_path(store).read_text())
    assert on_disk["format"] == FORMAT_VERSION
    assert on_disk["items"][0]["sha256"] == stored.sha256
    assert store.info(info.id) == info


def test_the_manifest_holds_no_configuration_text_and_no_secret(store: SnapshotStore) -> None:
    store.save(T0, [item()])
    text = manifest_path(store).read_text()
    assert "hostname" not in text
    for value in FAKE_VALUES:
        assert value not in text


def test_several_devices_and_artefacts_are_stored_sorted(store: SnapshotStore) -> None:
    info = store.save(
        T0,
        [
            item("srx1", "config", Vendor.JUNOS, JUNOS_TEXT),
            item("rtr1", "running-config"),
            item("rtr1", "access-lists", text="ip access-list standard A\n permit 192.0.2.1\n"),
        ],
    )
    assert [(i.device, i.artefact) for i in info.items] == [
        ("rtr1", "access-lists"),
        ("rtr1", "running-config"),
        ("srx1", "config"),
    ]
    assert info.devices == ("rtr1", "srx1")
    assert store.read(info.id, "srx1", "config") == JUNOS_TEXT
    assert store.verify(info.id) == info


def test_failures_are_recorded_with_an_error_class_only(store: SnapshotStore) -> None:
    info = store.save(
        T0, [item()], [CollectionFailure("fw9", "ConnectionFailed"), CollectionFailure("a", "X")]
    )
    assert [(f.device, f.detail) for f in info.failures] == [
        ("a", "X"),
        ("fw9", "ConnectionFailed"),
    ]
    assert store.info(info.id).failures == info.failures


def test_a_device_may_appear_in_items_and_failures(store: SnapshotStore) -> None:
    info = store.save(T0, [item()], [CollectionFailure("rtr1", "CommandFailed")])
    assert store.info(info.id).failures[0].device == "rtr1"


def test_the_time_is_stored_in_utc_to_the_second(store: SnapshotStore) -> None:
    local = datetime(2026, 12, 17, 4, 0, 5, 999999, tzinfo=timezone(timedelta(hours=2)))
    info = store.save(local, [item()])
    assert info.id == "20261217T020005Z"
    assert info.taken_at == T0
    assert info.taken_at.utcoffset() == timedelta(0)


def test_a_time_without_a_zone_is_refused(store: SnapshotStore) -> None:
    with pytest.raises(SnapshotRefused, match="time zone"):
        store.save(datetime(2026, 12, 17, 2, 0, 5), [item()])
    assert not store.root.exists()


def test_snapshots_are_listed_oldest_first_and_latest_is_the_newest(store: SnapshotStore) -> None:
    assert store.snapshots() == []
    assert store.latest() is None
    for hours in (3, 1, 2):
        store.save(T0 + timedelta(hours=hours), [item()])
    assert [s.id for s in store.snapshots()] == [
        "20261217T030005Z",
        "20261217T040005Z",
        "20261217T050005Z",
    ]
    latest = store.latest()
    assert latest is not None
    assert latest.id == "20261217T050005Z"


def test_an_existing_snapshot_is_never_replaced(store: SnapshotStore) -> None:
    store.save(T0, [item()])
    before = config_path(store).read_bytes()
    other = item(text="hostname other\n")
    with pytest.raises(SnapshotExists):
        store.save(T0, [other])
    assert config_path(store).read_bytes() == before
    assert [p.name for p in store.root.iterdir()] == ["20261217T020005Z"]  # no temp left


def test_a_failed_write_leaves_nothing_behind(
    store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.save(T0 - timedelta(hours=1), [item()])
    real = os.fsync
    calls = 0

    def failing(fd: int) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("disk full")
        real(fd)

    monkeypatch.setattr(os, "fsync", failing)
    with pytest.raises(OSError, match="disk full"):
        store.save(T0, [item(), item("rtr2")])
    monkeypatch.undo()
    assert [p.name for p in store.root.iterdir()] == ["20261217T010005Z"]
    assert [s.id for s in store.snapshots()] == ["20261217T010005Z"]


def test_files_and_folders_are_owner_only(store: SnapshotStore) -> None:
    store.save(T0, [item()])
    for path in [store.root, *store.root.rglob("*")]:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode & 0o077 == 0, path
        if path.is_file():
            assert mode == 0o600, path


def test_text_that_cannot_be_encoded_is_refused(store: SnapshotStore) -> None:
    config = redacted()
    broken = RedactedConfig.__new__(RedactedConfig)
    object.__setattr__(broken, "text", "ok \ud800 lone surrogate")
    object.__setattr__(broken, "report", config.report)
    object.__setattr__(broken, "_proof", None)
    with pytest.raises(SnapshotRefused, match="not valid text"):
        store.save(T0, [SnapshotItem("rtr1", Vendor.IOS, "running-config", broken)])
    assert not store.root.exists() or list(store.root.iterdir()) == []


def test_non_ascii_text_round_trips(store: SnapshotStore) -> None:
    text = "hostname rtr1\n! café 中文\ninterface Gi0/0\n"
    info = store.save(T0, [item(text=text)])
    assert store.read(info.id, "rtr1", "running-config") == text


def test_the_empty_text_and_crlf_round_trip(store: SnapshotStore) -> None:
    info = store.save(T0, [item("a", text="hostname a\r\nend\r\n"), item("b", text="")])
    assert store.read(info.id, "a", "running-config") == redacted(text="hostname a\r\nend\r\n").text
    assert store.read(info.id, "b", "running-config") == ""


# -- what is refused before anything is written ---------------------------------------------


def refused(store: SnapshotStore, *args: Any, **kwargs: Any) -> str:
    with pytest.raises(SnapshotRefused) as info:
        store.save(*args, **kwargs)
    assert not store.root.exists() or list(store.root.iterdir()) == []
    return str(info.value)


def test_raw_text_is_refused(store: SnapshotStore) -> None:
    raw = SnapshotItem("rtr1", Vendor.IOS, "running-config", IOS_TEXT)  # type: ignore[arg-type]
    assert "only redacted" in refused(store, T0, [raw])
    fake = SnapshotItem("rtr1", Vendor.IOS, "running-config", object())  # type: ignore[arg-type]
    assert "only redacted" in refused(store, T0, [fake])


def test_a_hand_built_redacted_config_is_not_possible() -> None:
    report = redacted().report
    with pytest.raises(TypeError):
        RedactedConfig(IOS_TEXT, report)


def test_a_configuration_filed_under_another_platform_is_refused(store: SnapshotStore) -> None:
    wrong = SnapshotItem("srx1", Vendor.JUNOS, "config", redacted(Vendor.IOS))
    assert "not redacted for its platform" in refused(store, T0, [wrong])


def test_a_platform_that_is_not_a_vendor_is_refused(store: SnapshotStore) -> None:
    wrong = SnapshotItem("rtr1", "ios", "running-config", redacted())  # type: ignore[arg-type]
    assert "not redacted for its platform" in refused(store, T0, [wrong])


def test_the_report_of_the_config_is_not_taken_from_the_caller(store: SnapshotStore) -> None:
    report = redacted().report
    assert isinstance(report, RedactionReport)
    assert report.vendor is Vendor.IOS


def test_no_configurations_is_refused(store: SnapshotStore) -> None:
    assert "at least one" in refused(store, T0, [])
    assert "at least one" in refused(store, T0, [], [CollectionFailure("rtr1", "X")])


@pytest.mark.parametrize(
    "device",
    [
        "", ".", "..", "../x", "a/b", "a\\b", "/etc", ".hidden", "-x", "a b", "a\nb",
        "x" * 65, "café", "a:b", "nul\x00", "~",
    ],
)  # fmt: skip
def test_device_names_that_are_not_plain_are_refused(store: SnapshotStore, device: str) -> None:
    assert "not a plain name" in refused(store, T0, [item(device=device)])
    assert "must name a device" in refused(
        store, T0, [item()], [CollectionFailure(device, "ConnectionFailed")]
    )


@pytest.mark.parametrize(
    "artefact",
    [
        "", ".", "..", "../x", "a/b", "A", "Running-Config", ".hidden", "-x", "a b", "a\nb",
        "x" * 65, "a.txt/", "manifest\x00",
    ],
)  # fmt: skip
def test_artefact_names_that_are_not_plain_are_refused(store: SnapshotStore, artefact: str) -> None:
    assert "artefact name" in refused(store, T0, [item(artefact=artefact)])


@pytest.mark.parametrize(
    "detail", ["", "has space", "text: secret value", "a\nb", "1x", "x" * 65, "../x", "a-b"]
)
def test_failure_details_must_be_error_class_names(store: SnapshotStore, detail: str) -> None:
    assert "error class" in refused(store, T0, [item()], [CollectionFailure("rtr1", detail)])


def test_duplicates_are_refused(store: SnapshotStore) -> None:
    assert "listed twice" in refused(store, T0, [item(), item()])
    assert "failed twice" in refused(
        store, T0, [item()], [CollectionFailure("a", "X"), CollectionFailure("A", "Y")]
    )


def test_two_spellings_of_one_device_are_refused(store: SnapshotStore) -> None:
    both = [item("Rtr1"), item("rtr1", "other")]
    assert "two names or platforms" in refused(store, T0, both)


def test_one_device_under_two_platforms_is_refused(store: SnapshotStore) -> None:
    both = [item("rtr1"), item("rtr1", "other", Vendor.JUNOS, JUNOS_TEXT)]
    assert "two names or platforms" in refused(store, T0, both)


def test_a_device_called_manifest_json_cannot_clobber_the_manifest(store: SnapshotStore) -> None:
    info = store.save(T0, [item("manifest.json")])
    assert store.read(info.id, "manifest.json", "running-config") == redacted().text
    assert store.verify(info.id).devices == ("manifest.json",)


# -- reading damaged or tampered snapshots --------------------------------------------------


def test_unknown_snapshots_and_configurations_are_not_found(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    with pytest.raises(SnapshotNotFound):
        store.info("20200101T000000Z")
    with pytest.raises(SnapshotNotFound):
        store.read(info.id, "rtr2", "running-config")
    with pytest.raises(SnapshotNotFound):
        store.read(info.id, "rtr1", "other")


@pytest.mark.parametrize("sid", ["", "..", "../x", "latest", "2026", "20261217T020005", "x" * 300])
def test_a_snapshot_id_that_is_not_an_id_is_not_found(store: SnapshotStore, sid: str) -> None:
    store.save(T0, [item()])
    with pytest.raises(SnapshotNotFound):
        store.info(sid)
    with pytest.raises(SnapshotNotFound):
        store.read(sid, "rtr1", "running-config")


def test_reading_names_that_try_to_leave_the_snapshot_finds_nothing(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    for device, artefact in [("../..", "x"), ("rtr1", "../../manifest"), ("/etc", "passwd")]:
        with pytest.raises(SnapshotNotFound):
            store.read(info.id, device, artefact)


def test_a_changed_configuration_is_reported_corrupt(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    path = config_path(store)
    path.write_text(path.read_text() + "permit any any\n")
    with pytest.raises(SnapshotCorrupt, match="larger than expected"):
        store.read(info.id, "rtr1", "running-config")


def test_a_same_size_edit_is_caught_by_the_hash(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    path = config_path(store)
    data = bytearray(path.read_bytes())
    data[0] ^= 1
    path.write_bytes(bytes(data))
    with pytest.raises(SnapshotCorrupt, match="does not match"):
        store.read(info.id, "rtr1", "running-config")
    with pytest.raises(SnapshotCorrupt):
        store.verify(info.id)


def test_a_truncated_configuration_is_reported_corrupt(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    config_path(store).write_bytes(b"")
    with pytest.raises(SnapshotCorrupt, match="does not match"):
        store.read(info.id, "rtr1", "running-config")


def test_a_missing_configuration_is_reported_corrupt(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    config_path(store).unlink()
    with pytest.raises(SnapshotCorrupt, match="missing"):
        store.read(info.id, "rtr1", "running-config")


def test_a_configuration_replaced_by_a_link_is_not_followed(
    store: SnapshotStore, tmp_path: Path
) -> None:
    info = store.save(T0, [item()])
    target = tmp_path / "elsewhere.txt"
    target.write_bytes(config_path(store).read_bytes())  # even identical content
    config_path(store).unlink()
    config_path(store).symlink_to(target)
    with pytest.raises(SnapshotCorrupt):
        store.read(info.id, "rtr1", "running-config")


def test_a_device_folder_replaced_by_a_link_is_not_followed(
    store: SnapshotStore, tmp_path: Path
) -> None:
    info = store.save(T0, [item()])
    folder = config_path(store).parent
    moved = tmp_path / "moved"
    folder.rename(moved)
    folder.symlink_to(moved, target_is_directory=True)
    with pytest.raises(SnapshotCorrupt, match="not a plain directory"):
        store.read(info.id, "rtr1", "running-config")


def test_a_snapshot_folder_that_is_a_link_is_not_followed(
    store: SnapshotStore, tmp_path: Path
) -> None:
    info = store.save(T0, [item()])
    real = store.root / info.id
    moved = tmp_path / "moved"
    real.rename(moved)
    real.symlink_to(moved, target_is_directory=True)
    with pytest.raises(SnapshotCorrupt, match="not a plain directory"):
        store.info(info.id)
    with pytest.raises(SnapshotCorrupt):
        store.snapshots()


def test_a_configuration_that_is_a_directory_or_pipe_is_not_read(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    path = config_path(store)
    path.unlink()
    path.mkdir()
    with pytest.raises(SnapshotCorrupt):
        store.read(info.id, "rtr1", "running-config")
    path.rmdir()
    os.mkfifo(path)
    with pytest.raises(SnapshotCorrupt, match="not a plain file"):
        store.read(info.id, "rtr1", "running-config")


def test_a_file_the_manifest_does_not_list_fails_verification(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    (config_path(store).parent / "extra.txt").write_text("password hunter2\n")
    assert store.read(info.id, "rtr1", "running-config")  # reading the listed file still works
    with pytest.raises(SnapshotCorrupt, match="does not list"):
        store.verify(info.id)


def test_a_folder_the_manifest_does_not_list_fails_verification(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    (config_path(store).parent.parent / "rtr9").mkdir()
    (config_path(store).parent.parent / "rtr9" / "a.txt").write_text("x")
    with pytest.raises(SnapshotCorrupt, match="does not list"):
        store.verify(info.id)


def test_a_link_inside_a_device_folder_fails_verification(
    store: SnapshotStore, tmp_path: Path
) -> None:
    info = store.save(T0, [item()])
    (config_path(store).parent / "link.txt").symlink_to(tmp_path)
    with pytest.raises(SnapshotCorrupt, match="not a plain file"):
        store.verify(info.id)


def test_a_manifest_that_is_not_json_is_corrupt(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    for text in ("", "{", "null", "[]", '{"a": ' * 5000):
        manifest_path(store).write_text(text)
        with pytest.raises(SnapshotCorrupt):
            store.info(info.id)


def test_an_oversized_manifest_is_not_read(
    store: SnapshotStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = store.save(T0, [item()])
    monkeypatch.setattr("terminus.collect.snapshot.MAX_MANIFEST_BYTES", 10)
    with pytest.raises(SnapshotCorrupt, match="larger than expected"):
        store.info(info.id)


def test_a_missing_manifest_is_corrupt(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    manifest_path(store).unlink()
    with pytest.raises(SnapshotCorrupt, match="missing"):
        store.info(info.id)


def mutate(path: str, value: object) -> Any:
    def change(data: dict[str, Any]) -> None:
        target: Any = data
        *parents, last = path.split(".")
        for part in parents:
            target = target[int(part)] if part.isdigit() else target[part]
        if value is DELETE:
            del target[last]
        else:
            target[int(last) if last.isdigit() else last] = value

    return change


DELETE = object()


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("format", 2),
        ("format", True),
        ("format", "1"),
        ("id", "20200101T000000Z"),
        ("taken_at", "yesterday"),
        ("taken_at", "2026-12-17T02:00:05"),  # no zone
        ("taken_at", "2026-12-17T03:00:05+00:00"),  # does not match the id
        ("taken_at", 5),
        ("items", []),
        ("items", {}),
        ("items", "x"),
        ("failures", {}),
        ("failures", [1]),
        ("failures", [{"device": "a"}]),
        ("failures", [{"device": "../a", "detail": "X"}]),
        ("failures", [{"device": "a", "detail": "free text here"}]),
        ("failures", [{"device": "a", "detail": "X", "more": 1}]),
        ("items.0.device", "../x"),
        ("items.0.device", 5),
        ("items.0.artefact", "../x"),
        ("items.0.artefact", "A"),
        ("items.0.vendor", "vax"),
        ("items.0.vendor", 3),
        ("items.0.sha256", "abc"),
        ("items.0.sha256", "A" * 64),
        ("items.0.sha256", 5),
        ("items.0.size_bytes", -1),
        ("items.0.size_bytes", True),
        ("items.0.size_bytes", 1.5),
        ("items.0.size_bytes", "5"),
        ("items.0.line_count", -1),
        ("items.0.report", []),
        ("items.0.report", {}),
        ("items.0.report.vendor", "junos"),
        ("items.0.extra", 1),
        ("extra", 1),
        ("items.0.report", None),
    ],
)
def test_a_manifest_that_is_wrong_in_any_field_is_corrupt(
    store: SnapshotStore, path: str, value: object
) -> None:
    info = store.save(T0, [item()])
    edit_manifest(store, mutate(path, value))
    with pytest.raises(SnapshotCorrupt):
        store.info(info.id)
    with pytest.raises(SnapshotCorrupt):
        store.read(info.id, "rtr1", "running-config")


@pytest.mark.parametrize(
    "path", ["format", "id", "taken_at", "items", "failures", "items.0.sha256"]
)
def test_a_manifest_missing_a_field_is_corrupt(store: SnapshotStore, path: str) -> None:
    info = store.save(T0, [item()])
    edit_manifest(store, mutate(path, DELETE))
    with pytest.raises(SnapshotCorrupt):
        store.info(info.id)


def test_a_manifest_listing_a_configuration_twice_is_corrupt(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])

    def change(data: dict[str, Any]) -> None:
        data["items"].append(dict(data["items"][0]))

    edit_manifest(store, change)
    with pytest.raises(SnapshotCorrupt, match="twice"):
        store.info(info.id)


def test_a_manifest_cannot_point_the_store_at_another_file(store: SnapshotStore) -> None:
    info = store.save(T0, [item("rtr1"), item("rtr2", text="hostname two\n")])

    def change(data: dict[str, Any]) -> None:
        data["items"][0]["device"] = "rtr2"  # now claims rtr2's name for rtr1's hash

    edit_manifest(store, change)
    with pytest.raises(SnapshotCorrupt):
        store.read(info.id, "rtr2", "running-config")


def test_a_huge_size_in_the_manifest_does_not_allocate(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    edit_manifest(store, mutate("items.0.size_bytes", 10**15))
    with pytest.raises(SnapshotCorrupt, match="does not match"):
        store.read(info.id, "rtr1", "running-config")


def test_a_stray_file_or_folder_in_the_root_is_ignored(store: SnapshotStore) -> None:
    store.save(T0, [item()])
    (store.root / "notes.txt").write_text("x")
    (store.root / "20261217").mkdir()
    (store.root / ".20261217T020006Z.abc.tmp").mkdir()
    assert [s.id for s in store.snapshots()] == ["20261217T020005Z"]


def test_errors_never_quote_configuration_text(store: SnapshotStore) -> None:
    info = store.save(T0, [item()])
    path = config_path(store)
    path.write_text("enable secret 9 SYNTHETIC-leaked-value\n")
    with pytest.raises(SnapshotError) as caught:
        store.read(info.id, "rtr1", "running-config")
    assert "SYNTHETIC" not in str(caught.value)
    assert "SYNTHETIC" not in repr(caught.value)


def test_snapshot_id_is_the_utc_time() -> None:
    assert snapshot_id(T0) == "20261217T020005Z"
    assert snapshot_id(T0.astimezone(timezone(timedelta(hours=-5)))) == "20261217T020005Z"
    assert snapshot_id(T0.replace(tzinfo=timezone(timedelta(hours=-5)))) == "20261217T070005Z"


def test_item_lookup_reports_what_is_missing() -> None:
    info = SnapshotInfo("20261217T020005Z", T0, (), ())
    with pytest.raises(SnapshotNotFound, match="no 'x' for 'y'"):
        info.item("y", "x")


def test_an_empty_folder_or_link_with_the_snapshot_id_is_not_replaced(
    store: SnapshotStore, tmp_path: Path
) -> None:
    (store.root / "20261217T020005Z").mkdir(parents=True)
    with pytest.raises(SnapshotExists):
        store.save(T0, [item()])
    assert list((store.root / "20261217T020005Z").iterdir()) == []
    (store.root / "20261217T020005Z").rmdir()
    (store.root / "20261217T020005Z").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(SnapshotExists):
        store.save(T0, [item()])
    assert list(tmp_path.glob("devices")) == []


def test_a_devices_folder_replaced_by_a_link_is_not_followed(
    store: SnapshotStore, tmp_path: Path
) -> None:
    info = store.save(T0, [item()])
    devices = config_path(store).parent.parent
    moved = tmp_path / "moved"
    devices.rename(moved)
    devices.symlink_to(moved, target_is_directory=True)
    with pytest.raises(SnapshotCorrupt, match="not a plain directory"):
        store.read(info.id, "rtr1", "running-config")
