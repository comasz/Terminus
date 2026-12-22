"""Scheduled collection: run the collector on the cron schedule and prune after each run.

``CollectionRunner.run_once`` does one cycle: collect every device into a snapshot, then
delete the snapshots that are past the retention period. ``run_forever`` repeats that on
``[collection] schedule_cron`` until it is asked to stop.

Rules the runner keeps, so that a schedule can never turn into a flood of device reads:

- **One run at a time, one runner at a time.** Runs never overlap. A lock file in the
  snapshot folder is held for as long as a runner works, so a second ``terminus collect``
  against the same folder stops instead of reading the devices twice.
- **No catch-up.** A run that was missed (the machine was off, or the last run overran its
  slot) is not made up for. After each run the runner waits for the first scheduled minute
  after that run finished.
- **A floor between runs.** A run never starts sooner than
  ``[collection] min_minutes_between_runs`` after the previous one started, whatever the
  schedule says.
- **A failing run does not stop the schedule.** An error in one run, in the snapshot write
  or in pruning is logged by its class name and the next run is waited for.
- **Logs name no text.** Log lines hold snapshot ids, device names, counts and error class
  names, never configuration text, command output, credentials or an exception message.

Pruning runs after every cycle, also after a cycle that stored nothing, and keeps the
newest snapshots as ``SnapshotStore.prune`` describes. This module sends nothing to a
device; the collector it drives does that through the gateway.
"""

from __future__ import annotations

import fcntl
import logging
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import TracebackType
from typing import Protocol, Self

from terminus.collect.collector import CollectionResult
from terminus.collect.schedule import CronSchedule, ScheduleError
from terminus.collect.snapshot import PruneResult, SnapshotStore
from terminus.settings import CollectionSettings, RetentionSettings, Settings

LOCK_NAME = ".collect.lock"  # inside the snapshot folder; not a snapshot name
MAX_WAIT_SECONDS = 30.0  # the longest single wait, so the wall clock is looked at often

log = logging.getLogger("terminus.collect")


class RunnerError(ValueError):
    """The scheduling settings cannot work. ``problems`` lists every one."""

    def __init__(self, problems: tuple[str, ...]) -> None:
        super().__init__("invalid collection schedule settings: " + "; ".join(problems))
        self.problems = problems


class AlreadyRunning(RuntimeError):  # noqa: N818 - names the state, like a status
    """Another collection runner holds the lock of this snapshot folder."""


class CollectionJob(Protocol):
    """What the runner runs: a ``Collector``, or a stand-in in tests."""

    def run(self, taken_at: datetime | None = None) -> CollectionResult: ...


class StopSignal(Protocol):
    """A request to stop. ``threading.Event`` satisfies it."""

    def is_set(self) -> bool: ...

    def wait(self, timeout: float | None = None) -> bool:
        """Wait up to ``timeout`` seconds; True if a stop was requested."""
        ...


@dataclass(frozen=True)
class RunReport:
    """What one cycle did. Names, counts and error class names only, never text."""

    started_at: datetime
    finished_at: datetime
    collection: CollectionResult | None  # None when the run itself failed
    collection_error: str | None  # error class name when it did
    prune: PruneResult | None  # None when pruning itself failed
    prune_error: str | None

    @property
    def complete(self) -> bool:
        """True when a snapshot was stored with every device in it and pruning worked."""
        return (
            self.collection is not None
            and self.collection.snapshot is not None
            and not self.collection.failures
            and self.prune is not None
            and not self.prune.failed
        )


def runner_problems(collection: CollectionSettings, retention: RetentionSettings) -> list[str]:
    """Describe scheduling settings that cannot work."""
    problems: list[str] = []
    try:
        CronSchedule.parse(collection.schedule_cron)
    except ScheduleError as exc:
        problems.append(f"[collection] schedule_cron: {exc}")
    if collection.min_minutes_between_runs < 1:
        problems.append("[collection] min_minutes_between_runs must be 1 or more")
    if retention.snapshot_days < 1:
        problems.append("[retention] snapshot_days must be 1 or more")
    if retention.stale_staging_hours < 0:
        problems.append("[retention] stale_staging_hours cannot be negative")
    return problems


class CollectionLock:
    """An exclusive, non-blocking lock on a file in the snapshot folder.

    The lock is released when the object is closed or the process ends, so a killed runner
    never leaves it stuck.
    """

    def __init__(self, folder: Path) -> None:
        self._path = folder / LOCK_NAME
        self._fd: int | None = None

    def __enter__(self) -> Self:
        self._path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(f"{LOCK_NAME} is not a plain file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise AlreadyRunning(
                    "another collection is running against this snapshot folder"
                ) from None
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._fd is not None:
            os.close(self._fd)  # closing the descriptor drops the lock
            self._fd = None


def _utc_now() -> datetime:
    return datetime.now(UTC)


class CollectionRunner:
    """Runs collection cycles once or on the schedule."""

    def __init__(
        self,
        job: CollectionJob,
        store: SnapshotStore,
        settings: Settings,
        *,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        """Raises :class:`RunnerError` if the scheduling settings cannot work."""
        problems = runner_problems(settings.collection, settings.retention)
        if problems:
            raise RunnerError(tuple(problems))
        self._job = job
        self._store = store
        self._schedule = CronSchedule.parse(settings.collection.schedule_cron)
        self._min_gap = timedelta(minutes=settings.collection.min_minutes_between_runs)
        self._keep_days = settings.retention.snapshot_days
        self._stale = timedelta(hours=settings.retention.stale_staging_hours)
        self._now = now

    @property
    def schedule(self) -> CronSchedule:
        return self._schedule

    def next_due(self, finished: datetime, last_started: datetime | None) -> datetime:
        """When the next run is due: the first scheduled minute after ``finished`` that is
        also at least the minimum gap after ``last_started``."""
        earliest = finished + timedelta(microseconds=1)
        if last_started is not None:
            earliest = max(earliest, last_started + self._min_gap)
        return self._schedule.next_at_or_after(earliest)

    def run_once(self) -> RunReport:
        """One cycle: collect, then prune. Raises :class:`AlreadyRunning` if another runner
        holds the lock. Failures inside the cycle are reported, not raised."""
        with CollectionLock(self._store.root):
            return self._cycle()

    def run_forever(self, stop: StopSignal) -> int:
        """Run on the schedule until ``stop`` is set; returns the number of cycles run.

        Raises :class:`AlreadyRunning` if another runner holds the lock. The first run is
        the first scheduled minute after this call; nothing runs at start-up. A cycle in
        progress is finished before the stop is noticed.
        """
        cycles = 0
        with CollectionLock(self._store.root):
            last_started: datetime | None = None
            finished = self._now()
            while True:
                due = self.next_due(finished, last_started)
                log.info("next collection at %s", due.isoformat())
                if not self._wait_until(due, stop):
                    break
                last_started = self._now()
                self._cycle()
                cycles += 1
                finished = self._now()
        return cycles

    def _wait_until(self, due: datetime, stop: StopSignal) -> bool:
        """Wait until ``due``. False if a stop was requested first."""
        while True:
            if stop.is_set():
                return False
            remaining = (due - self._now()).total_seconds()
            if remaining <= 0:
                return True
            if stop.wait(min(remaining, MAX_WAIT_SECONDS)):
                return False

    def _cycle(self) -> RunReport:
        started = self._now()
        log.info("collection started")
        collection: CollectionResult | None = None
        collection_error: str | None = None
        try:
            collection = self._job.run(started)
        except Exception as exc:  # noqa: BLE001 - the schedule must outlive one failed run
            collection_error = type(exc).__name__
            log.error("collection failed: %s", collection_error)
        else:
            _log_collection(collection)
        prune: PruneResult | None = None
        prune_error: str | None = None
        try:
            prune = self._store.prune(self._now(), self._keep_days, self._stale)
        except Exception as exc:  # noqa: BLE001 - the same
            prune_error = type(exc).__name__
            log.error("pruning failed: %s", prune_error)
        else:
            _log_prune(prune)
        return RunReport(started, self._now(), collection, collection_error, prune, prune_error)


def _log_collection(result: CollectionResult) -> None:
    for failure in result.failures:
        log.warning("device %s failed: %s", failure.device, failure.detail)
    if result.snapshot is None:
        log.error("collection stored nothing: no device could be collected")
    else:
        log.info(
            "collection stored snapshot %s: %d collected, %d failed",
            result.snapshot.id,
            len(result.collected),
            len(result.failures),
        )


def _log_prune(result: PruneResult) -> None:
    if result.removed or result.removed_leftovers:
        log.info(
            "pruning removed %d snapshots and %d leftover folders",
            len(result.removed),
            result.removed_leftovers,
        )
    for name in result.failed:
        log.warning("pruning could not delete %s", name)
