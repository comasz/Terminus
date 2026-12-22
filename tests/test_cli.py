"""Command-line tests: fake SSH shells, synthetic settings, no network.

Fake secrets carry the ``SYNTHETIC`` marker so the project secret check skips them.
"""

import io
import logging
import signal
import subprocess
import sys
import threading
import tomllib
from pathlib import Path

import pytest

from terminus import __version__
from terminus.cli import DEFAULT_SETTINGS_FILE, _stop_on_signals, main
from terminus.collect.runner import LOCK_NAME, CollectionLock
from terminus.collect.snapshot import SnapshotStore
from test_collect_collector import ENV, SECRET, FakeConnector, FakeFetcher, good_connector

PASSWORD = ENV["TERMINUS_CRED_RTR1_PASSWORD"]


def settings_text(tmp_path: Path, devices: str = "both", extra: str = "") -> str:
    text = (
        "[collection]\n"
        "min_seconds_between_commands = 0.0\n"
        f'snapshot_dir = "{tmp_path / "snapshots"}"\n'
        f"{extra}"
        "[gateway]\n"
        f'audit_log_path = "{tmp_path / "audit.jsonl"}"\n'
    )
    rtr = '[[devices]]\nname = "rtr1"\nvendor = "ios"\naddress = "192.0.2.10"\n'
    jun = '[[devices]]\nname = "jun1"\nvendor = "junos"\naddress = "192.0.2.11"\n'
    if devices in ("both", "rtr"):
        text += rtr
    if devices in ("both", "jun"):
        text += jun
    return text


@pytest.fixture
def settings_file(tmp_path: Path) -> Path:
    path = tmp_path / "settings.toml"
    path.write_text(settings_text(tmp_path))
    return path


def run(
    *argv: str,
    connector: FakeConnector | None = None,
    stop: threading.Event | None = None,
) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(
        list(argv),
        environ=ENV,
        stop=stop,
        ssh_connector=connector or good_connector(),
        api_fetcher=FakeFetcher(),
        out=out,
        err=err,
    )
    return code, out.getvalue(), err.getvalue()


def snapshots(tmp_path: Path) -> list[str]:
    return [info.id for info in SnapshotStore(tmp_path / "snapshots").snapshots()]


# -- collect --once --------------------------------------------------------------------------


def test_once_collects_every_device_and_exits_zero(tmp_path: Path, settings_file: Path) -> None:
    code, out, err = run("collect", "--once", "--settings", str(settings_file))
    assert code == 0
    ids = snapshots(tmp_path)
    assert len(ids) == 1
    assert f"snapshot {ids[0]}: 2 collected" in out
    store = SnapshotStore(tmp_path / "snapshots")
    assert SECRET not in store.read(ids[0], "rtr1", "running-config")
    for text in (out, err):
        assert SECRET not in text
        assert PASSWORD not in text


def test_once_with_a_failing_device_exits_one_and_names_it(
    tmp_path: Path, settings_file: Path
) -> None:
    connector = good_connector()
    connector.unreachable = {"192.0.2.11"}
    code, out, _err = run(
        "collect", "--once", "--settings", str(settings_file), connector=connector
    )
    assert code == 1
    assert "1 collected" in out
    assert "failed: jun1 (" in out
    assert len(snapshots(tmp_path)) == 1


def test_once_when_nothing_can_be_collected_exits_one(tmp_path: Path, settings_file: Path) -> None:
    connector = good_connector()
    connector.unreachable = {"192.0.2.10", "192.0.2.11"}
    code, out, _err = run(
        "collect", "--once", "--settings", str(settings_file), connector=connector
    )
    assert code == 1
    assert "no device could be collected; no snapshot stored" in out
    assert snapshots(tmp_path) == []


def test_once_sends_only_the_configured_reads(tmp_path: Path, settings_file: Path) -> None:
    connector = good_connector()
    run("collect", "--once", "--settings", str(settings_file), connector=connector)
    assert connector.written["192.0.2.10"] == ["terminal length 0", "show running-config"]
    assert connector.written["192.0.2.11"] == [
        "set cli screen-length 0",
        "show configuration | display set",
    ]


def test_once_prunes_old_snapshots(tmp_path: Path) -> None:
    path = tmp_path / "settings.toml"
    path.write_text(settings_text(tmp_path, "rtr") + "[retention]\nsnapshot_days = 1\n")
    store = SnapshotStore(tmp_path / "snapshots")
    # An old snapshot made by an earlier run.
    first, _out, _err = run("collect", "--once", "--settings", str(path))
    assert first == 0
    old = store.root / "20200101T000000Z"
    (store.root / snapshots(tmp_path)[0]).rename(old)
    code, out, _err = run("collect", "--once", "--settings", str(path))
    assert code == 0
    assert "20200101T000000Z" not in snapshots(tmp_path)
    assert len(snapshots(tmp_path)) == 1
    assert out.count("snapshot ") == 1


def test_progress_is_logged_to_the_error_stream(
    tmp_path: Path, settings_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])  # as in a fresh process
    monkeypatch.setattr(root, "level", logging.WARNING)
    code, out, err = run("collect", "--once", "--settings", str(settings_file))
    for handler in root.handlers:
        root.removeHandler(handler)
    assert code == 0
    assert "INFO collection started" in err
    assert "INFO collection stored snapshot" in err
    assert "collection started" not in out
    assert PASSWORD not in err and SECRET not in err


# -- refusals to start -----------------------------------------------------------------------


def test_a_missing_settings_file_is_refused(tmp_path: Path) -> None:
    code, out, err = run("collect", "--once", "--settings", str(tmp_path / "nope.toml"))
    assert code == 2
    assert out == ""
    assert err.startswith("terminus: settings file not found")


def test_a_bad_settings_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "settings.toml"
    path.write_text("[collection]\nschedule_cron_typo = 1\n")
    code, _out, err = run("collect", "--once", "--settings", str(path))
    assert code == 2
    assert "unknown setting" in err


def test_a_bad_schedule_is_refused_before_anything_is_collected(
    tmp_path: Path,
) -> None:
    path = tmp_path / "settings.toml"
    path.write_text(settings_text(tmp_path, extra='schedule_cron = "every night"\n'))
    connector = good_connector()
    code, _out, err = run("collect", "--once", "--settings", str(path), connector=connector)
    assert code == 2
    assert "schedule_cron" in err
    assert connector.written == {}
    assert snapshots(tmp_path) == []


def test_no_devices_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "settings.toml"
    path.write_text(settings_text(tmp_path, "none"))
    code, _out, err = run("collect", "--once", "--settings", str(path))
    assert code == 2
    assert "no devices are configured" in err


def test_a_bad_inventory_is_refused_with_every_problem(tmp_path: Path) -> None:
    path = tmp_path / "settings.toml"
    path.write_text(
        settings_text(tmp_path, "none")
        + '[[devices]]\nname = "bad name"\nvendor = "cisco"\naddress = "192.0.2.1"\n'
    )
    connector = good_connector()
    code, _out, err = run("collect", "--once", "--settings", str(path), connector=connector)
    assert code == 2
    assert err.startswith("terminus: ")
    assert connector.written == {}


def test_an_unwritable_audit_log_stops_start_up(tmp_path: Path, settings_file: Path) -> None:
    (tmp_path / "audit.jsonl").mkdir()  # a folder where the log file should be
    connector = good_connector()
    code, _out, err = run(
        "collect", "--once", "--settings", str(settings_file), connector=connector
    )
    assert code == 2
    assert "audit log" in err
    assert connector.written == {}


def test_a_config_command_the_gateway_would_refuse_stops_start_up(tmp_path: Path) -> None:
    path = tmp_path / "settings.toml"
    path.write_text(
        settings_text(tmp_path, "rtr")
        + '[collection.config_commands]\nios = "configure terminal"\n'
    )
    connector = good_connector()
    code, _out, err = run("collect", "--once", "--settings", str(path), connector=connector)
    assert code == 2
    assert "refuse" in err
    assert connector.written == {}


def test_a_second_collection_on_the_same_folder_is_refused(
    tmp_path: Path, settings_file: Path
) -> None:
    connector = good_connector()
    with CollectionLock(tmp_path / "snapshots"):
        code, _out, err = run(
            "collect", "--once", "--settings", str(settings_file), connector=connector
        )
        loop_code, _out2, err2 = run(
            "collect", "--settings", str(settings_file), connector=connector, stop=threading.Event()
        )
    assert code == 2 and loop_code == 2
    assert "another collection is running" in err
    assert "another collection is running" in err2
    assert connector.written == {}
    assert snapshots(tmp_path) == []
    assert (tmp_path / "snapshots" / LOCK_NAME).exists()


def test_errors_never_hold_the_credentials(tmp_path: Path) -> None:
    path = tmp_path / "settings.toml"
    path.write_text(settings_text(tmp_path))
    code, out, err = run("collect", "--once", "--settings", str(path), connector=good_connector())
    assert code == 0
    for text in (out, err):
        assert PASSWORD not in text
        assert "audit-user" not in text


# -- the settings file lookup ----------------------------------------------------------------


def test_the_local_settings_file_is_used_when_it_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / DEFAULT_SETTINGS_FILE).write_text(settings_text(tmp_path, "rtr"))
    monkeypatch.chdir(tmp_path)
    code, out, _err = run("collect", "--once")
    assert code == 0
    assert "1 collected" in out


def test_without_a_settings_file_the_defaults_have_no_devices(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    code, _out, err = run("collect", "--once")
    assert code == 2
    assert "no devices are configured" in err


# -- the loop --------------------------------------------------------------------------------


def test_the_loop_returns_zero_when_stopped_and_collects_nothing_at_start(
    tmp_path: Path, settings_file: Path
) -> None:
    stop = threading.Event()
    stop.set()
    connector = good_connector()
    code, out, _err = run(
        "collect", "--settings", str(settings_file), connector=connector, stop=stop
    )
    assert code == 0
    assert out == ""
    assert connector.written == {}
    assert snapshots(tmp_path) == []


def test_the_loop_puts_the_signal_handlers_back(tmp_path: Path, settings_file: Path) -> None:
    before = signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)
    stop = threading.Event()
    stop.set()
    run("collect", "--settings", str(settings_file), stop=stop)
    assert (signal.getsignal(signal.SIGINT), signal.getsignal(signal.SIGTERM)) == before


def test_a_signal_asks_the_loop_to_stop_and_a_second_one_gets_the_old_behaviour() -> None:
    stop = threading.Event()
    before = signal.getsignal(signal.SIGTERM)
    with _stop_on_signals(stop):
        assert signal.getsignal(signal.SIGTERM) != before
        signal.raise_signal(signal.SIGTERM)
        assert stop.is_set()
        assert signal.getsignal(signal.SIGTERM) == before  # a second signal is not swallowed
    assert signal.getsignal(signal.SIGTERM) == before


def test_sigint_is_handled_the_same_way() -> None:
    stop = threading.Event()
    before = signal.getsignal(signal.SIGINT)
    with _stop_on_signals(stop):
        signal.raise_signal(signal.SIGINT)
        assert stop.is_set()
    assert signal.getsignal(signal.SIGINT) == before


def test_handlers_are_not_installed_off_the_main_thread() -> None:
    stop = threading.Event()
    problems: list[BaseException] = []

    def work() -> None:
        try:
            with _stop_on_signals(stop):
                pass
        except BaseException as exc:  # noqa: BLE001 - reported to the test
            problems.append(exc)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    assert problems == [] and not stop.is_set()


def test_the_stop_message_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    with (
        caplog.at_level(logging.INFO, logger="terminus.collect"),
        _stop_on_signals(threading.Event()),
    ):
        signal.raise_signal(signal.SIGTERM)
    assert "stop requested" in caplog.text


# -- the command itself ----------------------------------------------------------------------


def test_a_command_is_required() -> None:
    with pytest.raises(SystemExit) as caught:
        run()
    assert caught.value.code == 2


def test_an_unknown_command_is_refused() -> None:
    with pytest.raises(SystemExit) as caught:
        run("scan")
    assert caught.value.code == 2


def test_there_is_no_command_that_writes_or_probes() -> None:
    from terminus.cli import build_parser

    parser = build_parser()
    choices = next(a for a in parser._actions if a.dest == "command").choices  # noqa: SLF001
    assert choices is not None
    assert sorted(choices) == ["collect"]


def test_the_command_is_installed_as_terminus() -> None:
    root = Path(__file__).parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text())
    assert project["project"]["scripts"] == {"terminus": "terminus.cli:main"}


def test_python_dash_m_terminus_runs_the_command_line() -> None:
    result = subprocess.run(  # noqa: S603 - this interpreter, fixed arguments
        [sys.executable, "-I", "-m", "terminus", "--version"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == f"terminus {__version__}"
