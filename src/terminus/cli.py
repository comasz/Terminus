"""The ``terminus`` command line.

``terminus collect`` reads the configuration of every device in the settings file through
the gateway, redacts it and stores a snapshot. With ``--once`` it does that one time and
exits; without it, it keeps running and collects on ``[collection] schedule_cron``,
pruning old snapshots after each run, until it receives SIGINT or SIGTERM.

Exit codes: 0 when everything worked (a ``--once`` run stored every device; a loop stopped
on request), 1 when a ``--once`` run finished with failures, 2 when it could not start
(bad settings, a refused inventory, an audit log that cannot be written, another runner on
the same snapshot folder).

Nothing is printed or logged that could hold a credential or configuration text: device
names, snapshot ids, counts and error class names only.
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import FrameType
from typing import TextIO

from terminus import __version__
from terminus.collect.collector import Collector, CollectorError
from terminus.collect.runner import AlreadyRunning, CollectionRunner, RunnerError, RunReport
from terminus.collect.snapshot import SnapshotStore
from terminus.gateway.inventory import InventoryError
from terminus.gateway.panos import ApiFetcher
from terminus.gateway.ssh import SshConnector
from terminus.gateway.startup import StartupError, start_gateway
from terminus.settings import Settings, SettingsError, load_settings

DEFAULT_SETTINGS_FILE = "settings.local.toml"  # git-ignored; used when it exists

EXIT_OK = 0
EXIT_FAILURES = 1
EXIT_NOT_STARTED = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="terminus",
        description="A read-only auditor for on-premises network boundaries.",
    )
    parser.add_argument("--version", action="version", version=f"terminus {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser(
        "collect",
        help="read the device configurations, redact them and store a snapshot",
        description=(
            "Read the configuration of every device in the settings through the gateway "
            "(allowlisted read commands only), redact it and store one snapshot. Runs on "
            "[collection] schedule_cron until stopped, or once with --once."
        ),
    )
    collect.add_argument(
        "--settings",
        metavar="FILE",
        help=f"settings file (default: ./{DEFAULT_SETTINGS_FILE} if it exists, else the defaults)",
    )
    collect.add_argument(
        "--once",
        action="store_true",
        help="collect now, once, and exit instead of following the schedule",
    )
    return parser


def _settings_path(argument: str | None) -> Path | None:
    if argument is not None:
        return Path(argument)
    default = Path(DEFAULT_SETTINGS_FILE)
    return default if default.is_file() else None


def _summary(report: RunReport, out: TextIO) -> None:
    if report.collection_error is not None:
        print(f"collection failed: {report.collection_error}", file=out)
    elif report.collection is not None:
        result = report.collection
        if result.snapshot is None:
            print("no device could be collected; no snapshot stored", file=out)
        else:
            print(f"snapshot {result.snapshot.id}: {len(result.collected)} collected", file=out)
        for failure in result.failures:
            print(f"failed: {failure.device} ({failure.detail})", file=out)
    if report.prune_error is not None:
        print(f"pruning failed: {report.prune_error}", file=out)


def main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    stop: threading.Event | None = None,
    ssh_connector: SshConnector | None = None,
    api_fetcher: ApiFetcher | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> int:
    """Run the command line. The keyword arguments replace the process's environment, the
    stop request, the network clients and the output streams, for tests."""
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=err
        )
    try:
        settings = load_settings(_settings_path(args.settings))
        runner = _build_runner(
            settings,
            os.environ if environ is None else environ,
            ssh_connector=ssh_connector,
            api_fetcher=api_fetcher,
        )
        if args.once:
            report = runner.run_once()
            _summary(report, out)
            return EXIT_OK if report.complete else EXIT_FAILURES
        stop = stop or threading.Event()
        with _stop_on_signals(stop):
            runner.run_forever(stop)
        return EXIT_OK
    except (
        SettingsError,
        InventoryError,
        StartupError,
        CollectorError,
        RunnerError,
        AlreadyRunning,
    ) as exc:
        print(f"terminus: {exc}", file=err)
        return EXIT_NOT_STARTED


def _build_runner(
    settings: Settings,
    environ: Mapping[str, str],
    *,
    ssh_connector: SshConnector | None,
    api_fetcher: ApiFetcher | None,
) -> CollectionRunner:
    runtime = start_gateway(settings)
    if not len(runtime.inventory):
        raise StartupError("no devices are configured: add [[devices]] tables to the settings")
    store = SnapshotStore(Path(settings.collection.snapshot_dir))
    collector = Collector(
        runtime, store, environ, ssh_connector=ssh_connector, api_fetcher=api_fetcher
    )
    return CollectionRunner(collector, store, settings)


class _stop_on_signals:  # noqa: N801 - a context manager used like a function
    """Turn the first SIGINT or SIGTERM into a stop request, and put the old handlers back.

    The stop is noticed between runs; a run in progress is finished. A second signal gets
    the previous behaviour (for SIGINT, an interrupt), so a stuck run can still be ended.
    """

    def __init__(self, stop: threading.Event) -> None:
        self._stop = stop
        self._previous: dict[int, object] = {}

    def _handler(self, signum: int, frame: FrameType | None) -> None:
        self._stop.set()
        logging.getLogger("terminus.collect").info("stop requested; finishing the current run")
        for number, previous in self._previous.items():
            signal.signal(number, previous)  # type: ignore[arg-type]

    def __enter__(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return  # signals can only be handled from the main thread
        for number in (signal.SIGINT, signal.SIGTERM):
            self._previous[number] = signal.signal(number, self._handler)

    def __exit__(self, *_exc: object) -> None:
        for number, previous in self._previous.items():
            signal.signal(number, previous)  # type: ignore[arg-type]
        self._previous.clear()
