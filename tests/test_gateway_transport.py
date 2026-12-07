import pytest

from terminus.gateway import ssh
from terminus.gateway.session import GatewayError
from terminus.gateway.transport import (
    CommandNotApproved,
    CommandTimeout,
    DeviceRejectedCommand,
    NotConnected,
    OutputTooLarge,
    TransportConfigError,
    TransportError,
    UnsafeCommand,
    validate_host,
    validate_port,
)


@pytest.mark.parametrize(
    "error",
    [
        TransportConfigError,
        UnsafeCommand,
        CommandNotApproved,
        NotConnected,
        CommandTimeout,
        OutputTooLarge,
        DeviceRejectedCommand,
    ],
)
def test_every_transport_error_is_a_gateway_error(error: type[Exception]) -> None:
    assert issubclass(error, TransportError)
    assert issubclass(error, GatewayError)


def test_config_errors_are_value_errors() -> None:
    assert issubclass(TransportConfigError, ValueError)


def test_the_ssh_transport_raises_the_shared_error_types() -> None:
    # One class per failure, whichever transport raised it.
    names = vars(ssh)
    assert names["CommandTimeout"] is CommandTimeout
    assert names["UnsafeCommand"] is UnsafeCommand
    assert names["OutputTooLarge"] is OutputTooLarge


@pytest.mark.parametrize(
    "host",
    [
        "fw1.example.com",
        "fw-1_a.example.com",
        "192.0.2.10",
        "2001:db8::10",
        "fw1",
        "a" * 253,
    ],
)
def test_plain_hosts_are_accepted(host: str) -> None:
    validate_host(host)


@pytest.mark.parametrize(
    "host",
    [
        "",
        " ",
        "fw1 example.com",
        "fw1\nexample.com",
        "fw1.example.com\n",
        "fw1.example.com\r\nX-Injected: 1",
        "fwé1.example.com",
        "fw1.example.com/path",
        "user@fw1.example.com",
        "fw1.example.com:443/x",
        "fw1.example.com?x=1",
        "fw1.example.com#x",
        "fw1.example.com\\x",
        "[2001:db8::10]",
        "fe80::1%eth0",
        "-fw1.example.com",
        ".fw1",
        "a" * 254,
    ],
)
def test_hosts_that_could_change_meaning_are_rejected(host: str) -> None:
    with pytest.raises(TransportConfigError):
        validate_host(host)


@pytest.mark.parametrize("port", [1, 22, 443, 65535])
def test_valid_ports(port: int) -> None:
    validate_port(port)


@pytest.mark.parametrize("port", [0, -1, 65536, 10**9])
def test_invalid_ports(port: int) -> None:
    with pytest.raises(TransportConfigError):
        validate_port(port)
