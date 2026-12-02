from pathlib import Path

import pytest

from terminus.settings import Settings, SettingsError, load_settings

EXAMPLE = Path(__file__).parent.parent / "settings.example.toml"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "settings.toml"
    path.write_text(text)
    return path


def test_no_file_gives_defaults() -> None:
    assert load_settings() == Settings()


def test_example_file_matches_defaults() -> None:
    assert load_settings(EXAMPLE) == Settings()


def test_partial_override_keeps_other_defaults(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, "[retention]\nflow_days = 7\n"))
    assert s.retention.flow_days == 7
    assert s.retention.snapshot_days == 365


def test_lists_and_tables(tmp_path: Path) -> None:
    text = "[analysis]\nhigh_risk_ports = [23]\n[analysis.severity_weights]\nlow = 2\n"
    s = load_settings(write(tmp_path, text))
    assert s.analysis.high_risk_ports == (23,)
    assert s.analysis.severity_weights == {"low": 2}


def test_int_accepted_for_float(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, "[collection]\nmin_seconds_between_commands = 2\n"))
    assert s.collection.min_seconds_between_commands == 2.0


@pytest.mark.parametrize(
    "text",
    [
        "bogus = 1\n",
        "[collection]\nbogus = 1\n",
        '[retention]\nflow_days = "7"\n',
        "[retention]\nflow_days = true\n",
        "[analysis]\nhigh_risk_ports = 23\n",
        '[analysis]\nhigh_risk_ports = ["x"]\n',
        "collection = 3\n",
        "[[[bad\n",
    ],
)
def test_invalid_settings_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "nope.toml")


def test_gateway_allowlists_override(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, '[gateway.allowlists]\nios = ["show version"]\n'))
    assert s.gateway.allowlists == {"ios": ("show version",)}
