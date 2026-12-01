import pytest

import check_data


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.production",
        "data/snapshot.txt",
        "snapshots/fw1.txt",
        "app.log",
        "state.sqlite3",
        "capture.pcap",
        "nested/flows.nfcapd",
        "tests/fixtures/id.pem",
        "running.cfg",
        "ops/firewall.conf",
    ],
)
def test_collected_data_is_flagged(path: str) -> None:
    assert check_data.violations([path])


@pytest.mark.parametrize(
    "path",
    [
        ".env.example",
        "src/terminus/settings.py",
        "tests/fixtures/asa_synthetic.cfg",
        "tests/fixtures/junos_synthetic.conf",
        "docs/example.conf",
        "settings.example.toml",
    ],
)
def test_normal_files_pass(path: str) -> None:
    assert check_data.violations([path]) == []
