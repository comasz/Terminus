"""Collection runner tests: a fake job, a fake clock and a fake stop request.

Nothing here connects to a device. The last tests drive the real collector with the fake
SSH shells of the collector tests.
"""

import logging
import os
import stat
import subprocess
import sys
import threading
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from terminus.collect.collector import CollectionResult
from terminus.collect.runner import (
    LOCK_NAME,
    MAX_WAIT_SECONDS,
    AlreadyRunning,
    CollectionLock,
    CollectionRunner,
    RunnerError,
    runner_problems,
)
from terminus.collect.snapshot import (
    CollectionFailure,
    PruneResult,
    SnapshotInfo,
    SnapshotItem,
    SnapshotStore,
)
from terminus.gateway.policy import Vendor
from terminus.redact import redact_config
from terminus.settings import CollectionSettings, RetentionSettings, Settings
from test_collect_collector import ENV, JUN, RTR, SECRET, build, good_connector

START = datetime(2026, 12, 22, 1, 0, 0, tzinfo=UTC)


class FakeTime:
    """A clock that only moves when a wait or a job moves it."""

    def __init__(self, start: datetime = START) -> None:
        self.current = start

    def now(self) -> datetime:
        return self.current

    def advance(self, **kwargs: float) -> None:
        self.current += timedelta(**kwargs)


class FakeStop:
    """A stop request that lets time pass in each wait and stops at a chosen moment."""

    def __init__(self, clock: FakeTime, stop_at: datetime | None = None) -> None:
        self.clock = clock
        self.stop_at = stop_at
        self.waits: list[float] = []
        self.stopped = False

    def is_set(self) -> bool:
        return self.stopped

    def wait(self, timeout: float | None = None) -> bool:
        assert timeout is not None
        self.waits.append(timeout)
        self.clock.advance(seconds=timeout)
        if self.stop_at is not None and self.clock.current >= self.stop_at:
            self.stopped = True
        return self.stopped


class FakeJob:
    """Stands in for the collector. Each run takes ``duration`` and gives the next outcome."""

    def __init__(
        self, clock: FakeTime, store: SnapshotStore, duration: timedelta = timedelta(minutes=3)
    ) -> None:
        self.clock = clock
        self.store = store
        self.duration = duration
        self.started: list[datetime] = []
        self.outcomes: list[object] = []  # an exception to raise, or "empty" or "partial"

    def run(self, taken_at: datetime | None = None) -> CollectionResult:
        assert taken_at is not None
        self.started.append(taken_at)
        self.clock.advance(seconds=self.duration.total_seconds())
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if isinstance(outcome, BaseException):
            raise outcome
        if outcome == "nothing":
            return CollectionResult(None, (), ())
        if outcome == "empty":
            return CollectionResult(None, (), (CollectionFailure("rtr1", "TransportTimeout"),))
        failures = (CollectionFailure("rtr2", "ConnectionRefusedError"),) if outcome else ()
        info = save(self.store, taken_at, failures)
        return CollectionResult(info, ("rtr1",), failures)


def save(
    store: SnapshotStore, taken_at: datetime, failures: tuple[CollectionFailure, ...] = ()
) -> SnapshotInfo:
    item = SnapshotItem(
        "rtr1", Vendor.IOS, "running-config", redact_config(Vendor.IOS, "hostname a\n")
    )
    return store.save(taken_at, [item], failures)


def settings_with(
    cron: str = "0 2 * * *", gap: int = 15, days: int = 30, staging_hours: int = 24
) -> Settings:
    return Settings(
        collection=CollectionSettings(schedule_cron=cron, min_minutes_between_runs=gap),
        retention=RetentionSettings(snapshot_days=days, stale_staging_hours=staging_hours),
    )


@pytest.fixture
def store(tmp_path: Path) -> SnapshotStore:
    return SnapshotStore(tmp_path / "snapshots")


@pytest.fixture
def clock() -> FakeTime:
    return FakeTime()


def make_runner(
    store: SnapshotStore, clock: FakeTime, settings: Settings | None = None
) -> tuple[CollectionRunner, FakeJob]:
    job = FakeJob(clock, store)
    return CollectionRunner(job, store, settings or settings_with(), now=clock.now), job


def snapshot_ids(store: SnapshotStore) -> list[str]:
    return [info.id for info in store.snapshots()]


# -- settings --------------------------------------------------------------------------------


def test_good_settings_have_no_problems() -> None:
    settings = Settings()
    assert runner_problems(settings.collection, settings.retention) == []


def test_every_settings_problem_is_listed_together() -> None:
    collection = CollectionSettings(schedule_cron="@daily", min_minutes_between_runs=0)
    retention = RetentionSettings(snapshot_days=0, stale_staging_hours=-1)
    problems = runner_problems(collection, retention)
    assert len(problems) == 4
    assert "schedule_cron" in problems[0]
    assert "min_minutes_between_runs" in problems[1]
    assert "snapshot_days" in problems[2]
    assert "stale_staging_hours" in problems[3]


def test_the_runner_refuses_to_start_with_bad_settings(
    store: SnapshotStore, clock: FakeTime
) -> None:
    with pytest.raises(RunnerError) as caught:
        make_runner(store, clock, settings_with(cron="* * *", days=0))
    assert len(caught.value.problems) == 2
    assert "schedule_cron" in str(caught.value)


def test_the_default_gap_is_fifteen_minutes() -> None:
    assert CollectionSettings().min_minutes_between_runs == 15


# -- one cycle -------------------------------------------------------------------------------


def test_run_once_collects_and_reports(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock)
    report = runner.run_once()
    assert job.started == [START]
    assert report.started_at == START
    assert report.finished_at == START + timedelta(minutes=3)
    assert report.collection is not None and report.collection.snapshot is not None
    assert report.collection_error is None
    assert report.prune is not None and report.prune_error is None
    assert report.complete
    assert snapshot_ids(store) == ["20261222T010000Z"]


def test_a_device_failure_makes_the_report_incomplete(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, job = make_runner(store, clock)
    job.outcomes = ["partial"]
    report = runner.run_once()
    assert report.collection is not None and report.collection.failures
    assert not report.complete


def test_a_run_that_stores_nothing_is_incomplete(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock)
    job.outcomes = ["empty"]
    report = runner.run_once()
    assert report.collection is not None and report.collection.snapshot is None
    assert not report.complete
    assert snapshot_ids(store) == []


def test_a_job_that_raises_is_reported_by_class_name_and_pruning_still_runs(
    store: SnapshotStore, clock: FakeTime
) -> None:
    old = save(store, START - timedelta(days=100))
    newer = save(store, START - timedelta(days=60))
    runner, job = make_runner(store, clock)
    job.outcomes = [OSError(f"disk full for {SECRET}")]
    report = runner.run_once()
    assert report.collection is None
    assert report.collection_error == "OSError"
    assert not report.complete
    assert report.prune is not None
    # The oldest was pruned; the newest stays however old.
    assert report.prune.removed == (old.id,)
    assert snapshot_ids(store) == [newer.id]


def test_pruning_follows_the_retention_settings(store: SnapshotStore, clock: FakeTime) -> None:
    ancient = save(store, START - timedelta(days=45))
    recent = save(store, START - timedelta(days=5))
    runner, _job = make_runner(store, clock, settings_with(days=30))
    report = runner.run_once()
    assert report.prune is not None and report.prune.removed == (ancient.id,)
    assert snapshot_ids(store) == [recent.id, "20261222T010000Z"]


def test_pruning_uses_the_time_after_the_collection(store: SnapshotStore, clock: FakeTime) -> None:
    # One minute inside the cutoff when the run starts, but outside it when the run (three
    # minutes) is over: pruning judges by the time it actually runs.
    edge = save(store, START - timedelta(days=30) + timedelta(minutes=1))
    runner, _job = make_runner(store, clock, settings_with(days=30))
    report = runner.run_once()
    assert report.prune is not None and report.prune.removed == (edge.id,)


def test_stale_staging_folders_are_cleaned_after_the_configured_hours(
    store: SnapshotStore, clock: FakeTime
) -> None:
    save(store, START - timedelta(days=1))
    leftover = store.root / f".20261201T020000Z.{'a' * 32}.tmp"
    leftover.mkdir()
    stamp = (START - timedelta(hours=30)).timestamp()
    os.utime(leftover, (stamp, stamp))
    fresh = store.root / f".20261222T000000Z.{'b' * 32}.tmp"
    fresh.mkdir()
    two_hours_ago = (START - timedelta(hours=2)).timestamp()
    os.utime(fresh, (two_hours_ago, two_hours_ago))
    runner, _job = make_runner(store, clock, settings_with(staging_hours=24))
    report = runner.run_once()
    assert report.prune is not None and report.prune.removed_leftovers == 1
    assert not leftover.exists() and fresh.exists()


def test_a_pruning_error_is_reported_by_class_name(
    store: SnapshotStore, clock: FakeTime, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner, _job = make_runner(store, clock)

    def broken(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(f"/secret/path/{SECRET}")

    monkeypatch.setattr(store, "prune", broken)
    report = runner.run_once()
    assert report.collection is not None and report.collection.snapshot is not None
    assert report.prune is None and report.prune_error == "PermissionError"
    assert not report.complete
    assert snapshot_ids(store) == ["20261222T010000Z"]


def test_a_run_with_no_devices_is_not_complete(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock)
    job.outcomes = ["nothing"]
    report = runner.run_once()
    assert report.collection is not None and report.collection.snapshot is None
    assert report.collection.failures == ()
    assert not report.complete


def test_a_failed_prune_makes_the_report_incomplete(store: SnapshotStore, clock: FakeTime) -> None:
    runner, _job = make_runner(store, clock)
    report = runner.run_once()
    assert report.prune is not None
    failed = replace(report.prune, failed=("20250101T000000Z",))
    assert not replace(report, prune=failed).complete


# -- logging ---------------------------------------------------------------------------------


def test_logs_hold_ids_names_and_counts_only(
    store: SnapshotStore, clock: FakeTime, caplog: pytest.LogCaptureFixture
) -> None:
    save(store, START - timedelta(days=90))
    save(store, START - timedelta(days=80))
    runner, job = make_runner(store, clock)
    job.outcomes = ["partial"]
    with caplog.at_level(logging.INFO, logger="terminus.collect"):
        runner.run_once()
    text = "\n".join(record.getMessage() for record in caplog.records)
    assert "collection started" in text
    assert "stored snapshot 20261222T010000Z: 1 collected, 1 failed" in text
    assert "device rtr2 failed: ConnectionRefusedError" in text
    assert "pruning removed 2 snapshots and 0 leftover folders" in text


def test_an_exception_message_never_reaches_the_log(
    store: SnapshotStore, clock: FakeTime, caplog: pytest.LogCaptureFixture
) -> None:
    runner, job = make_runner(store, clock)
    job.outcomes = [RuntimeError(f"password {SECRET}")]
    with caplog.at_level(logging.DEBUG, logger="terminus.collect"):
        runner.run_once()
    text = "\n".join(record.getMessage() for record in caplog.records)
    assert "collection failed: RuntimeError" in text
    assert SECRET not in text
    assert "password" not in text
    assert all(record.exc_info is None for record in caplog.records)


def test_folders_that_could_not_be_pruned_are_logged_by_name(
    store: SnapshotStore,
    clock: FakeTime,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner, _job = make_runner(store, clock)
    result = PruneResult((), 0, ("20250101T000000Z",))
    monkeypatch.setattr(store, "prune", lambda *_args: result)
    with caplog.at_level(logging.INFO, logger="terminus.collect"):
        runner.run_once()
    assert "pruning could not delete 20250101T000000Z" in caplog.text


def test_a_run_that_stores_nothing_is_logged_as_an_error(
    store: SnapshotStore, clock: FakeTime, caplog: pytest.LogCaptureFixture
) -> None:
    runner, job = make_runner(store, clock)
    job.outcomes = ["empty"]
    with caplog.at_level(logging.INFO, logger="terminus.collect"):
        runner.run_once()
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert errors == ["collection stored nothing: no device could be collected"]


# -- the lock --------------------------------------------------------------------------------


def test_the_lock_file_is_created_owner_only_in_the_snapshot_folder(tmp_path: Path) -> None:
    folder = tmp_path / "a" / "snapshots"
    with CollectionLock(folder):
        path = folder / LOCK_NAME
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700


def test_a_second_holder_is_refused_until_the_first_lets_go(tmp_path: Path) -> None:
    with CollectionLock(tmp_path), pytest.raises(AlreadyRunning), CollectionLock(tmp_path):
        pass
    with CollectionLock(tmp_path):  # free again
        pass


def test_a_refused_second_holder_does_not_free_the_first(tmp_path: Path) -> None:
    with CollectionLock(tmp_path):
        with pytest.raises(AlreadyRunning), CollectionLock(tmp_path):
            pass
        with pytest.raises(AlreadyRunning), CollectionLock(tmp_path):
            pass


def test_the_lock_is_freed_when_the_body_raises(tmp_path: Path) -> None:
    with pytest.raises(KeyError), CollectionLock(tmp_path):
        raise KeyError("x")
    with CollectionLock(tmp_path):
        pass


def test_a_link_in_place_of_the_lock_file_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere"
    target.write_text("keep")
    (tmp_path / LOCK_NAME).symlink_to(target)
    with pytest.raises(OSError), CollectionLock(tmp_path):  # noqa: PT011
        pass
    assert target.read_text() == "keep"


def test_a_pipe_in_place_of_the_lock_file_is_refused(tmp_path: Path) -> None:
    os.mkfifo(tmp_path / LOCK_NAME)
    with pytest.raises(OSError, match="not a plain file"), CollectionLock(tmp_path):
        pass


HOLDER = """
import sys, time
from pathlib import Path
from terminus.collect.runner import CollectionLock
with CollectionLock(Path(sys.argv[1])):
    print("locked", flush=True)
    time.sleep(60)  # held until the test kills this process
"""


def test_the_lock_works_between_processes_and_dies_with_the_process(tmp_path: Path) -> None:
    holder = subprocess.Popen(  # noqa: S603 - runs this interpreter on the fixed script above
        [sys.executable, "-I", "-c", HOLDER, str(tmp_path)],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "locked"
        with pytest.raises(AlreadyRunning), CollectionLock(tmp_path):
            pass
        holder.kill()  # killed, not released: the system still drops the lock
        holder.wait(30)
        with CollectionLock(tmp_path):
            pass
    finally:
        holder.kill()
        holder.wait(30)
        if holder.stdout is not None:
            holder.stdout.close()


def test_a_second_runner_stops_and_collects_nothing(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock)
    with CollectionLock(store.root):
        with pytest.raises(AlreadyRunning):
            runner.run_once()
        with pytest.raises(AlreadyRunning):
            runner.run_forever(FakeStop(clock))
    assert job.started == []
    assert snapshot_ids(store) == []


def test_the_lock_folder_is_not_taken_for_a_snapshot(store: SnapshotStore, clock: FakeTime) -> None:
    runner, _job = make_runner(store, clock)
    runner.run_once()
    assert (store.root / LOCK_NAME).exists()
    assert snapshot_ids(store) == ["20261222T010000Z"]
    store.prune(START + timedelta(days=1000), 1)
    assert (store.root / LOCK_NAME).exists()


# -- the schedule ----------------------------------------------------------------------------


def test_next_due_is_the_first_scheduled_minute_after_the_run(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, _job = make_runner(store, clock, settings_with("0 2 * * *"))
    finished = datetime(2026, 12, 22, 2, 3, tzinfo=UTC)
    assert runner.next_due(finished, None) == datetime(2026, 12, 23, 2, 0, tzinfo=UTC)
    assert runner.next_due(datetime(2026, 12, 22, 1, 59, tzinfo=UTC), None) == datetime(
        2026, 12, 22, 2, 0, tzinfo=UTC
    )


def test_a_run_that_ends_on_a_scheduled_minute_does_not_run_again_at_once(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, _job = make_runner(store, clock, settings_with("*/10 * * * *", gap=1))
    due = runner.next_due(datetime(2026, 12, 22, 2, 10, tzinfo=UTC), None)
    assert due == datetime(2026, 12, 22, 2, 20, tzinfo=UTC)


def test_the_minimum_gap_holds_off_a_schedule_that_is_too_busy(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, _job = make_runner(store, clock, settings_with("* * * * *", gap=15))
    started = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)
    finished = datetime(2026, 12, 22, 2, 1, tzinfo=UTC)
    assert runner.next_due(finished, started) == datetime(2026, 12, 22, 2, 15, tzinfo=UTC)
    assert runner.next_due(finished, None) == datetime(2026, 12, 22, 2, 2, tzinfo=UTC)


def test_the_gap_counts_from_the_start_of_the_previous_run(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, _job = make_runner(store, clock, settings_with("* * * * *", gap=15))
    started = datetime(2026, 12, 22, 2, 0, tzinfo=UTC)
    finished = datetime(2026, 12, 22, 2, 40, tzinfo=UTC)  # the run took longer than the gap
    assert runner.next_due(finished, started) == datetime(2026, 12, 22, 2, 41, tzinfo=UTC)


def test_the_loop_runs_at_each_scheduled_time(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 24, 3, 0, tzinfo=UTC))
    assert runner.run_forever(stop) == 3
    assert job.started == [
        datetime(2026, 12, 22, 2, 0, tzinfo=UTC),
        datetime(2026, 12, 23, 2, 0, tzinfo=UTC),
        datetime(2026, 12, 24, 2, 0, tzinfo=UTC),
    ]
    assert snapshot_ids(store) == [
        "20261222T020000Z",
        "20261223T020000Z",
        "20261224T020000Z",
    ]


def test_nothing_runs_at_start_up(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock, stop_at=START + timedelta(minutes=30))
    assert runner.run_forever(stop) == 0
    assert job.started == []


def test_a_run_missed_while_the_runner_was_down_is_not_made_up(
    store: SnapshotStore, clock: FakeTime
) -> None:
    clock.current = datetime(2026, 12, 22, 9, 0, tzinfo=UTC)  # after today's 02:00
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 23, 1, 0, tzinfo=UTC))
    assert runner.run_forever(stop) == 0
    assert job.started == []


def test_a_run_that_overruns_its_slot_skips_the_slots_it_covered(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, job = make_runner(store, clock, settings_with("*/10 * * * *", gap=1))
    job.duration = timedelta(minutes=25)
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 22, 3, 25, tzinfo=UTC))
    runner.run_forever(stop)
    # Runs start at 01:10 and end at 01:35, so the next is 01:40, then 02:05 -> 02:10.
    starts = [t.strftime("%H:%M") for t in job.started]
    assert starts[:3] == ["01:10", "01:40", "02:10"]
    # No run starts while another is still going, and none starts twice in a slot.
    for earlier, later in zip(job.started, job.started[1:], strict=False):
        assert later - earlier >= job.duration


def test_a_failing_run_does_not_stop_the_schedule(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    job.outcomes = [OSError("disk"), "empty"]
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 24, 3, 0, tzinfo=UTC))
    assert runner.run_forever(stop) == 3
    assert snapshot_ids(store) == ["20261224T020000Z"]


def test_a_busy_schedule_still_respects_the_gap(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock, settings_with("* * * * *", gap=15))
    job.duration = timedelta(minutes=1)
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 22, 3, 0, tzinfo=UTC))
    runner.run_forever(stop)
    for earlier, later in zip(job.started, job.started[1:], strict=False):
        assert later - earlier >= timedelta(minutes=15)
    assert len(job.started) >= 4


def test_waits_are_short_so_the_clock_is_looked_at_often(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, _job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 22, 1, 30, tzinfo=UTC))
    runner.run_forever(stop)
    assert stop.waits and max(stop.waits) <= MAX_WAIT_SECONDS
    assert sum(stop.waits) == pytest.approx(30 * 60, abs=MAX_WAIT_SECONDS)


def test_the_last_wait_ends_on_the_due_time(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 22, 2, 30, tzinfo=UTC))
    runner.run_forever(stop)
    assert job.started == [datetime(2026, 12, 22, 2, 0, tzinfo=UTC)]


def test_a_stop_during_a_wait_ends_the_loop_without_a_run(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock, stop_at=START + timedelta(seconds=10))
    assert runner.run_forever(stop) == 0
    assert job.started == []


def test_a_stop_requested_before_start_runs_nothing(store: SnapshotStore, clock: FakeTime) -> None:
    runner, job = make_runner(store, clock)
    stop = FakeStop(clock)
    stop.stopped = True
    assert runner.run_forever(stop) == 0
    assert stop.waits == [] and job.started == []


def test_a_stop_during_a_run_is_noticed_after_the_run(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stop = FakeStop(clock)
    original = job.run

    def run_and_stop(taken_at: datetime | None = None) -> CollectionResult:
        result = original(taken_at)
        stop.stopped = True
        return result

    job.run = run_and_stop  # type: ignore[method-assign]
    assert runner.run_forever(stop) == 1
    assert snapshot_ids(store) == ["20261222T020000Z"]


def test_a_clock_that_jumps_forward_runs_once_not_for_every_missed_slot(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, job = make_runner(store, clock, settings_with("*/10 * * * *", gap=1))
    jumped = False

    class JumpingStop(FakeStop):
        def wait(self, timeout: float | None = None) -> bool:
            nonlocal jumped
            if not jumped:
                jumped = True
                self.clock.advance(hours=5)  # the machine slept
            return super().wait(timeout)

    stop = JumpingStop(clock, stop_at=START + timedelta(hours=5, minutes=20))
    runner.run_forever(stop)
    assert len(job.started) <= 3
    assert job.started[0] >= START + timedelta(hours=5)


def test_a_clock_that_goes_backwards_waits_longer_and_never_runs_early(
    store: SnapshotStore, clock: FakeTime
) -> None:
    runner, job = make_runner(store, clock, settings_with("0 2 * * *"))
    stepped = False

    class BackStop(FakeStop):
        def wait(self, timeout: float | None = None) -> bool:
            nonlocal stepped
            if not stepped and self.clock.current >= datetime(2026, 12, 22, 1, 30, tzinfo=UTC):
                stepped = True
                self.clock.advance(minutes=-20)
            return super().wait(timeout)

    stop = BackStop(clock, stop_at=datetime(2026, 12, 22, 2, 45, tzinfo=UTC))
    runner.run_forever(stop)
    assert job.started and job.started[0] >= datetime(2026, 12, 22, 2, 0, tzinfo=UTC)


def test_the_loop_works_with_a_real_event(store: SnapshotStore) -> None:
    job_calls: list[datetime] = []

    class QuickJob:
        def run(self, taken_at: datetime | None = None) -> CollectionResult:
            assert taken_at is not None
            job_calls.append(taken_at)
            return CollectionResult(None, (), ())

    event = threading.Event()
    event.set()
    runner = CollectionRunner(QuickJob(), store, settings_with())
    assert runner.run_forever(event) == 0  # a stop that is already set returns at once
    assert job_calls == []


# -- the real collector ----------------------------------------------------------------------


@pytest.fixture
def two_devices(tmp_path: Path) -> Iterator[tuple[CollectionRunner, SnapshotStore, FakeTime]]:
    collector, store, _runtime = build(tmp_path, (RTR, JUN), good_connector())
    clock = FakeTime(datetime(2026, 12, 22, 2, 0, 5, tzinfo=UTC))
    yield CollectionRunner(collector, store, settings_with(), now=clock.now), store, clock


def test_a_scheduled_run_with_the_real_collector_stores_a_redacted_snapshot(
    two_devices: tuple[CollectionRunner, SnapshotStore, FakeTime],
    caplog: pytest.LogCaptureFixture,
) -> None:
    runner, store, _clock = two_devices
    with caplog.at_level(logging.DEBUG, logger="terminus.collect"):
        report = runner.run_once()
    assert report.complete
    assert report.collection is not None
    assert report.collection.collected == ("jun1", "rtr1")
    assert snapshot_ids(store) == ["20261222T020005Z"]
    config = store.read("20261222T020005Z", "rtr1", "running-config")
    assert SECRET not in config
    assert SECRET not in "\n".join(record.getMessage() for record in caplog.records)
    assert ENV["TERMINUS_CRED_RTR1_PASSWORD"] not in caplog.text


def test_the_loop_with_the_real_collector_collects_at_the_scheduled_time(
    two_devices: tuple[CollectionRunner, SnapshotStore, FakeTime],
) -> None:
    runner, store, clock = two_devices
    stop = FakeStop(clock, stop_at=datetime(2026, 12, 23, 2, 30, tzinfo=UTC))
    assert runner.run_forever(stop) == 1
    ids = snapshot_ids(store)
    assert len(ids) == 1 and ids[0].startswith("20261223T0200")
