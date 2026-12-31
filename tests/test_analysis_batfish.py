from dataclasses import replace
from typing import Any

import pytest

from terminus.analysis.batfish import (
    MAX_ISSUE_TEXT,
    BatfishError,
    BatfishSettingsError,
    FileStatus,
    clean_text,
    is_loopback,
    load_batfish_options,
)
from terminus.settings import BatfishSettings, Settings


def settings_with(**changes: Any) -> Settings:
    return replace(Settings(), batfish=replace(BatfishSettings(), **changes))


def test_the_defaults_are_accepted() -> None:
    options = load_batfish_options(Settings())
    assert (options.host, options.port, options.ssl, options.network) == (
        "localhost",
        9996,
        False,
        "terminus",
    )
    assert options.timeout_seconds == 120.0
    assert options.verify_ssl_certs is True


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST", "127.0.0.1", "127.9.9.9", "::1"])
def test_loopback_hosts_may_skip_tls(host: str) -> None:
    assert is_loopback(host)
    assert load_batfish_options(settings_with(host=host)).host == host


@pytest.mark.parametrize(
    "host", ["bf.example.com", "192.0.2.10", "10.0.0.5", "2001:db8::1", "batfish"]
)
def test_other_machines_need_tls(host: str) -> None:
    assert not is_loopback(host)
    with pytest.raises(BatfishSettingsError) as caught:
        load_batfish_options(settings_with(host=host))
    assert "ssl = true" in caught.value.problems[0]
    assert load_batfish_options(settings_with(host=host, ssl=True)).ssl is True


def test_certificate_checking_cannot_be_turned_off_with_tls() -> None:
    with pytest.raises(BatfishSettingsError, match="verify_ssl_certs"):
        load_batfish_options(settings_with(host="bf.example.com", ssl=True, verify_ssl_certs=False))
    # Without TLS the option does nothing, and loopback needs no certificate.
    assert load_batfish_options(settings_with(verify_ssl_certs=False)).ssl is False


@pytest.mark.parametrize(
    "changes",
    [
        {"host": ""},
        {"host": "-bad"},
        {"host": "a b"},
        {"host": "http://localhost"},
        {"host": "localhost:9996"},
        {"host": "::1::"},
        {"host": "fe80::1%eth0"},
        {"host": "h" * 254},
        {"port": 0},
        {"port": 65536},
        {"port": True},
        {"timeout_seconds": 0.5},
        {"timeout_seconds": 3601},
        {"network": ""},
        {"network": "1net"},
        {"network": "a/b"},
        {"network": "a" * 65},
        {"max_upload_bytes": 0},
        {"max_upload_bytes": 4 * 1024**3 + 1},
        {"max_upload_bytes": True},
    ],
)
def test_bad_values_are_refused(changes: dict[str, object]) -> None:
    with pytest.raises(BatfishSettingsError):
        load_batfish_options(settings_with(**changes))


def test_a_scoped_address_is_not_a_host() -> None:
    with pytest.raises(BatfishSettingsError) as caught:
        load_batfish_options(settings_with(host="fe80::1%eth0", ssl=True))
    assert caught.value.problems == ("host must be a host name or IP address",)


def test_every_problem_is_reported_together() -> None:
    with pytest.raises(BatfishSettingsError) as caught:
        load_batfish_options(settings_with(host="", port=0, network="1", max_upload_bytes=0))
    assert len(caught.value.problems) == 4
    assert isinstance(caught.value, BatfishError)
    assert isinstance(caught.value, ValueError)


def test_limits_are_inclusive() -> None:
    options = load_batfish_options(
        settings_with(port=65535, timeout_seconds=3600, max_upload_bytes=4 * 1024**3, network="a")
    )
    assert options.port == 65535
    assert options.max_upload_bytes == 4 * 1024**3
    assert load_batfish_options(settings_with(port=1, timeout_seconds=1)).timeout_seconds == 1.0


@pytest.mark.parametrize(
    ("text", "status"),
    [
        ("PASSED", FileStatus.PASSED),
        ("PARTIALLY_UNRECOGNIZED", FileStatus.PARTIALLY_UNRECOGNIZED),
        ("FAILED", FileStatus.FAILED),
        ("EMPTY", FileStatus.EMPTY),
        ("UNKNOWN", FileStatus.UNKNOWN),
        ("passed", FileStatus.OTHER),
        ("IGNORED", FileStatus.OTHER),
        ("", FileStatus.OTHER),
    ],
)
def test_file_status_words(text: str, status: FileStatus) -> None:
    assert FileStatus.of(text) is status


def test_clean_text_keeps_printable_ascii_and_cuts() -> None:
    assert clean_text("permit tcp any") == "permit tcp any"
    assert clean_text("a\x00b\nc\x1b[31m\u00e9") == "a?b?c?[31m?"
    assert len(clean_text("x" * 1000)) == MAX_ISSUE_TEXT
    assert clean_text("abcdef", 3) == "abc"
    assert clean_text(None) == ""
    assert clean_text(5) == ""
