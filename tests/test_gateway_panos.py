import ast
import json
import shutil
import socket
import ssl
import subprocess  # noqa: S404 - only to make throw-away test certificates with openssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import pytest

from terminus.gateway import panos
from terminus.gateway.audit import AuditLog
from terminus.gateway.credentials import Credential, load_credential
from terminus.gateway.panos import (
    ApiConnectionError,
    ApiHttpError,
    ApiRequest,
    ApiResponse,
    Expect,
    HttpsFetcher,
    MalformedResponse,
    PanosApiTransport,
    TlsVerificationFailed,
    UnsupportedCommand,
    build_call,
    build_tls_context,
    check_wire_query,
    inspect_xml,
)
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.session import (
    Clock,
    CommandFailed,
    CommandRefused,
    ConnectionFailed,
    Device,
    Gateway,
)
from terminus.gateway.transport import (
    CommandNotApproved,
    CommandTimeout,
    DeviceRejectedCommand,
    NotConnected,
    OutputTooLarge,
    TransportConfigError,
    TransportError,
    UnsafeCommand,
)
from terminus.settings import CollectionSettings, GatewaySettings, PanosApiSettings, Settings

# Obviously fake values for tests only.
KEY = "fake-api-key-not-real"
ENV = {
    "TERMINUS_CRED_API1_API_KEY": KEY,
    "TERMINUS_CRED_FW1_USERNAME": "audit-user",
    "TERMINUS_CRED_FW1_PASSWORD": "fake-password-not-real",
}
CRED = load_credential("api1", ENV)
HOST = "fw1.example.com"
XPATH = "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"
EXPORT_QUERY = "type=export&category=configuration"

OK_BODY = '<response status="success" code="19"><result><zone name="trust"/></result></response>'
CONFIG_BODY = (
    '<config version="10.1.0"><devices><entry name="localhost.localdomain"/></devices></config>'
)


def q(*pairs: tuple[str, str]) -> str:
    """Encode a query exactly as the transport does."""
    return urlencode(list(pairs), quote_via=quote)


def success(body: str = OK_BODY) -> ApiResponse:
    return ApiResponse(200, body.encode())


def _always(body: str) -> Callable[[ApiRequest], ApiResponse]:
    """A fetcher reply that answers every request with a 200 and ``body``."""
    return lambda request: success(body)


class FakeFetcher:
    """Records every request and answers with ``reply``."""

    def __init__(self, reply: Callable[[ApiRequest], ApiResponse] | None = None) -> None:
        self.requests: list[ApiRequest] = []
        self.reply = reply or (lambda request: success())

    def __call__(self, request: ApiRequest, /) -> ApiResponse:
        self.requests.append(request)
        return self.reply(request)


class Rig:
    """A transport wired to a fake fetcher."""

    def __init__(
        self,
        *,
        reply: Callable[[ApiRequest], ApiResponse] | None = None,
        gateway_settings: GatewaySettings | None = None,
        api_settings: PanosApiSettings | None = None,
        credential: Credential = CRED,
    ) -> None:
        self.fetcher = FakeFetcher(reply)
        self.policy = CommandPolicy(gateway_settings or GatewaySettings())
        self.api_settings = api_settings or PanosApiSettings()
        self.transport = PanosApiTransport(
            HOST, credential, self.policy, self.api_settings, fetcher=self.fetcher
        )

    def connect(self) -> PanosApiTransport:
        self.transport.connect(10.0)
        return self.transport

    def run(self, command: str) -> str:
        return self.connect().run(command, 5.0)


def permissive(*entries: str) -> GatewaySettings:
    return GatewaySettings(allowlists={"panos": entries})


# --- construction ----------------------------------------------------------------------


@pytest.mark.parametrize("key", ["", "has space", "new\nline", "café", "a;b", "a" * 4097])
def test_a_malformed_api_key_is_rejected_without_echoing_it(key: str) -> None:
    cred = Credential(name="api1", api_key=key)
    with pytest.raises(TransportConfigError) as exc:
        PanosApiTransport(HOST, cred, CommandPolicy(GatewaySettings()), PanosApiSettings())
    assert key.strip() not in str(exc.value) or not key.strip()


def test_a_username_and_password_credential_is_not_an_api_key() -> None:
    cred = load_credential("fw1", ENV)
    with pytest.raises(TransportConfigError) as exc:
        PanosApiTransport(HOST, cred, CommandPolicy(GatewaySettings()), PanosApiSettings())
    assert "fake-password-not-real" not in str(exc.value)
    assert "audit-user" not in str(exc.value)


@pytest.mark.parametrize("host", ["", "fw1 example.com", "fw1\nexample.com", "fw1.example.com/x"])
def test_bad_host_rejected(host: str) -> None:
    with pytest.raises(TransportConfigError):
        PanosApiTransport(host, CRED, CommandPolicy(GatewaySettings()), PanosApiSettings())


@pytest.mark.parametrize("port", [0, -1, 65536])
def test_bad_port_rejected(port: int) -> None:
    with pytest.raises(TransportConfigError):
        PanosApiTransport(
            HOST, CRED, CommandPolicy(GatewaySettings()), PanosApiSettings(), port=port
        )


def test_non_positive_output_limit_rejected() -> None:
    with pytest.raises(TransportConfigError):
        PanosApiTransport(
            HOST, CRED, CommandPolicy(GatewaySettings()), PanosApiSettings(max_output_bytes=0)
        )


def test_repr_does_not_reveal_the_key() -> None:
    text = repr(Rig().transport)
    assert KEY not in text
    assert HOST in text


def test_api_request_repr_hides_the_headers_that_hold_the_key() -> None:
    request = ApiRequest(HOST, 443, "/api/?x=1", {panos.KEY_HEADER: KEY}, 5.0, 100)
    assert KEY not in repr(request)
    assert KEY not in str(request)


# --- connecting ------------------------------------------------------------------------


def test_connect_sends_nothing() -> None:
    rig = Rig()
    rig.connect()
    assert rig.fetcher.requests == []


def test_connect_twice_is_an_error() -> None:
    rig = Rig()
    rig.connect()
    with pytest.raises(TransportError):
        rig.transport.connect(10.0)


def test_run_before_connect_and_after_close() -> None:
    rig = Rig()
    with pytest.raises(NotConnected):
        rig.transport.run("export configuration", 5.0)
    rig.connect()
    rig.transport.close()
    rig.transport.close()  # safe to repeat
    with pytest.raises(NotConnected):
        rig.transport.run("export configuration", 5.0)
    assert rig.fetcher.requests == []


def test_the_transport_can_be_reconnected_after_close() -> None:
    rig = Rig()
    rig.connect()
    rig.transport.close()
    assert rig.run("export configuration") == OK_BODY


def test_a_missing_ca_file_is_a_config_error_at_connect(tmp_path: Path) -> None:
    transport = PanosApiTransport(
        HOST,
        CRED,
        CommandPolicy(GatewaySettings()),
        PanosApiSettings(ca_file_path=str(tmp_path / "missing.pem")),
    )
    with pytest.raises(TransportConfigError):
        transport.connect(5.0)
    with pytest.raises(NotConnected):
        transport.run("export configuration", 5.0)


def test_a_ca_file_that_is_not_pem_is_a_config_error_at_connect(tmp_path: Path) -> None:
    bad = tmp_path / "ca.pem"
    bad.write_text("this is not a certificate\n")
    transport = PanosApiTransport(
        HOST, CRED, CommandPolicy(GatewaySettings()), PanosApiSettings(ca_file_path=str(bad))
    )
    with pytest.raises(TransportConfigError):
        transport.connect(5.0)


def test_non_positive_timeout_is_refused_before_sending() -> None:
    rig = Rig()
    rig.connect()
    for timeout in (0.0, -1.0):
        with pytest.raises(TransportConfigError):
            rig.transport.run("export configuration", timeout)
    assert rig.fetcher.requests == []


# --- mapping approved commands to requests ---------------------------------------------

MAPPING = [
    (
        f"config show {XPATH}",
        (("type", "config"), ("action", "show"), ("xpath", XPATH)),
        Expect.RESPONSE,
    ),
    (
        "CONFIG GET /config/shared/Address",
        (("type", "config"), ("action", "get"), ("xpath", "/config/shared/Address")),
        Expect.RESPONSE,
    ),
    (
        "config show /config",
        (("type", "config"), ("action", "show"), ("xpath", "/config")),
        Expect.RESPONSE,
    ),
    (
        "export configuration",
        (("type", "export"), ("category", "configuration")),
        Expect.EXPORT,
    ),
    (
        "Export CONFIGURATION",
        (("type", "export"), ("category", "configuration")),
        Expect.EXPORT,
    ),
    (
        "op show system info",
        (("type", "op"), ("cmd", "<show><system><info></info></system></show>")),
        Expect.RESPONSE,
    ),
    (
        "OP SHOW SYSTEM INFO",
        (("type", "op"), ("cmd", "<show><system><info></info></system></show>")),
        Expect.RESPONSE,
    ),
    (
        "op show interface all",
        (("type", "op"), ("cmd", "<show><interface>all</interface></show>")),
        Expect.RESPONSE,
    ),
    (
        "op show interface ethernet1/1",
        (("type", "op"), ("cmd", "<show><interface>ethernet1/1</interface></show>")),
        Expect.RESPONSE,
    ),
    (
        "op show routing route",
        (("type", "op"), ("cmd", "<show><routing><route></route></routing></show>")),
        Expect.RESPONSE,
    ),
]  # fmt: skip


def test_every_default_allowlist_entry_is_a_request_the_mapper_can_build() -> None:
    # A default entry the mapper cannot turn into a request would never be sent at all.
    for entry in Settings().gateway.allowlists["panos"]:
        command = f"{entry} {XPATH}" if entry.startswith("config ") else entry
        assert build_call(command).params


def test_zones_are_read_from_the_configuration_tree_with_the_default_allowlist() -> None:
    # There is no "op show zone": zones live in the configuration, which config show reads.
    zones = f"{XPATH}/zone"
    rig = Rig()
    rig.run(f"config show {zones}")
    (request,) = rig.fetcher.requests
    assert dict(parse_qsl(urlsplit(request.target).query)) == {
        "type": "config",
        "action": "show",
        "xpath": zones,
    }
    assert not rig.policy.is_sendable(Vendor.PANOS, "op show zone")


@pytest.mark.parametrize(("command", "params", "expect"), MAPPING)
def test_commands_map_to_exactly_one_read_only_request(
    command: str, params: tuple[tuple[str, str], ...], expect: Expect
) -> None:
    call = build_call(command)
    assert call.params == params
    assert call.expect is expect
    check_wire_query(q(*call.params))  # and the final check agrees


@pytest.mark.parametrize(
    "command",
    [
        "op show interface ethernet1/1 extra",
        "op show interface all extra",
        "op show " + " ".join(["a"] * 10),
        "op show interface eth<1",
        "op show a&b",
        "op show a=b",
        "op show -x",
        "op show 1abc",
        "op show all",
        "op request restart system",
        "op ping host",
        "op",
        "op show",
        "config",
        "config show",
        "config show /config extra",
        "config show /other",
        "config show config",
        "config show /config/x'] | /config/y",
        "config show /config/x[@name='a b']",
        "config set /config",
        "config edit /config",
        "config delete /config",
        "config multi-move /config",
        "export",
        "export configuration extra",
        "export certificate",
        "export device-state",
        "import configuration",
        "keygen",
        "ping 192.0.2.1",
        "",
        "   ",
    ],
)
def test_other_commands_have_no_request_shape(command: str) -> None:
    with pytest.raises(UnsupportedCommand):
        build_call(command)


@pytest.mark.parametrize(
    "xpath",
    [
        "/config/devices/entry[@name='x']/../..",
        "/config//entry",
        "/config/x|/config/y",
        '/config/x[@name="x"]',
        "/config/x[@name='']",
        "/config/x[@name='a/b']",
        "/config/x[1]",
        "/config/x[@name='a'][@name='b']",
        "/config/x[@other='a']",
        "/config/*",
        "/config/x/text()",
        "/config/count(x)",
        "/config/x/",
        "/config/x&key=other",
        "/config/x?a=b",
        "/config/x#frag",
        "/config/child::x",
        "/config/1x",
        "/config/x%2Fy",
        "/config/" + "a" * 1100,
        "config/x",
        "/CONFIG/x",
    ],
)
def test_xpaths_must_be_plain_element_paths(xpath: str) -> None:
    with pytest.raises(UnsupportedCommand):
        build_call(f"config show {xpath}")


def test_a_valid_request_has_the_expected_wire_form() -> None:
    rig = Rig()
    rig.run(f"config show {XPATH}")
    (request,) = rig.fetcher.requests
    assert (request.host, request.port, request.timeout) == (HOST, 443, 5.0)
    assert request.max_bytes == PanosApiSettings().max_output_bytes
    parts = urlsplit(request.target)
    assert parts.path == "/api/"
    assert parse_qsl(parts.query, strict_parsing=True) == [
        ("type", "config"),
        ("action", "show"),
        ("xpath", XPATH),
    ]


def test_the_key_travels_in_a_header_and_nowhere_else() -> None:
    commands = [
        f"config show {XPATH}",
        "config get /config/shared",
        "export configuration",
        "op show system info",
        "op show interface all",
    ]
    rig = Rig()
    rig.connect()
    for command in commands:
        rig.transport.run(command, 5.0)
    assert len(rig.fetcher.requests) == len(commands)
    for request in rig.fetcher.requests:
        assert request.headers[panos.KEY_HEADER] == KEY
        assert KEY not in request.target
        assert "key" not in dict(parse_qsl(urlsplit(request.target).query))
        assert [v for v in request.headers.values() if KEY in v] == [KEY]
        assert request.target.startswith("/api/?")
        assert "http" not in request.target


def test_the_port_and_output_limit_come_from_the_caller_and_settings() -> None:
    fetcher = FakeFetcher()
    transport = PanosApiTransport(
        HOST,
        CRED,
        CommandPolicy(GatewaySettings()),
        PanosApiSettings(max_output_bytes=1234),
        port=8443,
        fetcher=fetcher,
    )
    transport.connect(5.0)
    transport.run("export configuration", 7.5)
    (request,) = fetcher.requests
    assert (request.port, request.max_bytes, request.timeout) == (8443, 1234, 7.5)


# --- the policy and the mapper both gate every command ---------------------------------

NOT_APPROVED = [
    "config set /config/x",
    "config edit /config/x",
    "config delete /config/x",
    "config rename /config/x",
    "config move /config/x",
    "config clone /config/x",
    "config override /config/x",
    "config multi-move /config/x",
    "config multi-clone /config/x",
    "config commit",
    "config complete /config/x",
    "commit",
    "set cli pager off",
    "delete config",
    "op request restart system",
    "op request license install",
    "op debug software restart",
    "op clear session all",
    "op test security-policy-match",
    "op set cli pager off",
    "op delete x",
    "op load config",
    "op save config",
    "op show system info; op request restart",
    "op show system info | match x",
    "op show system info && op request restart",
    "op show system info\nop request restart",
    "op show <request/>",
    "export certificate",
    "export device-state",
    "export tech-support",
    "import configuration",
    "keygen",
    "show system info",
    "terminal length 0",
    "set cli screen-length 0",
    "CONFIG SET /config/x",
    "Op Request Restart",
    "Config   Commit",
    "",
    "   ",
    "\t",
    "config show /config\tconfig set /config",
    "config show /config set",
    "config show /confıg",
    "config show \x00/config",
    "config show /config\x1b[0m",
    "x" * 3000,
]


@pytest.mark.parametrize("command", NOT_APPROVED)
def test_commands_the_policy_would_not_send_never_reach_the_fetcher(command: str) -> None:
    rig = Rig()
    rig.connect()
    with pytest.raises(TransportError):
        rig.transport.run(command, 5.0)
    assert rig.fetcher.requests == []


@pytest.mark.parametrize(
    "command",
    [
        "config set /config/x",
        "config edit /config/x",
        "config delete /config/x",
        "config rename /config/x",
        "config move /config/x",
        "config commit",
        "op request restart system",
        "op debug software restart",
        "op clear session all",
        "op test security-policy-match",
        "op set cli pager off",
        "op delete x",
        "op load config",
        "op save config",
        "commit",
        "set cli screen-length 0",
    ],
)
def test_a_permissive_allowlist_cannot_unlock_state_changing_commands(command: str) -> None:
    rig = Rig(gateway_settings=permissive("config", "op", "export", "commit", "set", command))
    rig.connect()
    with pytest.raises(CommandNotApproved):
        rig.transport.run(command, 5.0)
    assert rig.fetcher.requests == []


# Commands with none of the three request shapes. The policy refuses most of them itself
# (a probe, or not "op show" / "export configuration"); the mapper must refuse all of them
# even when the policy has stopped judging.
OTHER_REQUEST_TYPES = [
    "op ping host 192.0.2.1",
    "op traceroute 192.0.2.1",
    "op ssh host",
    "op telnet host",
    "op tftp export",
    "op scp export x",
    "op grep pattern",
    "op show-not",
    "export certificate",
    "export device-state",
    "export tech-support",
    "export configuration include-key yes",
    "export log",
    "config show",
    "config get",
    "config show /config/devices extra",
    "ping 192.0.2.1",
    "user-id",
    "report",
    "log",
    "version",
]


@pytest.mark.parametrize("command", OTHER_REQUEST_TYPES)
def test_a_permissive_allowlist_cannot_make_the_mapper_send_other_request_types(
    command: str,
) -> None:
    entries = ("ping", "op", "export", "config", "user-id", "report", "log", "version")
    rig = Rig(gateway_settings=permissive(*entries))
    rig.connect()
    with pytest.raises(TransportError):
        rig.transport.run(command, 5.0)
    assert rig.fetcher.requests == []


class ApproveEverything(CommandPolicy):
    """A policy that has stopped judging, to show the mapper does not depend on it."""

    def is_sendable(self, vendor: Vendor | str, command: str) -> bool:
        return True


@pytest.mark.parametrize("command", OTHER_REQUEST_TYPES)
def test_the_mapper_refuses_other_request_types_even_if_the_policy_approves_everything(
    command: str,
) -> None:
    fetcher = FakeFetcher()
    transport = PanosApiTransport(
        HOST, CRED, ApproveEverything(GatewaySettings()), PanosApiSettings(), fetcher=fetcher
    )
    transport.connect(10.0)
    with pytest.raises(UnsupportedCommand):
        transport.run(command, 5.0)
    assert fetcher.requests == []


@pytest.mark.parametrize("char", ["\x00", "\n", "\r", "\t", "\x1b", "\x7f", "é", " "])
def test_control_and_non_ascii_characters_never_get_through(char: str) -> None:
    rig = Rig()
    rig.connect()
    with pytest.raises(UnsafeCommand):
        rig.transport.run(f"export{char}configuration", 5.0)
    with pytest.raises(UnsafeCommand):
        rig.transport.run(f"export configuration{char}", 5.0)
    assert rig.fetcher.requests == []


def test_session_setup_commands_are_not_an_api_request() -> None:
    # An operator who lists a pager command for PAN-OS gets the policy's yes, and the
    # transport's no: the XML API has no such request.
    settings = GatewaySettings(session_setup={"panos": ("terminal length 0",)})
    rig = Rig(gateway_settings=settings)
    rig.connect()
    assert rig.policy.is_sendable(Vendor.PANOS, "terminal length 0")
    with pytest.raises(UnsupportedCommand):
        rig.transport.run("terminal length 0", 5.0)
    assert rig.fetcher.requests == []


def test_the_transport_is_bound_to_panos_policy() -> None:
    # Commands that are fine for another vendor are not approved for PAN-OS.
    rig = Rig()
    rig.connect()
    for command in ("show running-config", "show version", "show configuration | display set"):
        with pytest.raises(CommandNotApproved):
            rig.transport.run(command, 5.0)
    assert rig.fetcher.requests == []


# --- the last check on the encoded query -----------------------------------------------

VALID_QUERIES = [
    q(("type", "config"), ("action", "show"), ("xpath", "/config")),
    q(("type", "config"), ("action", "get"), ("xpath", XPATH)),
    q(("type", "export"), ("category", "configuration")),
    q(("type", "op"), ("cmd", "<show><system><info></info></system></show>")),
    q(("type", "op"), ("cmd", "<show><interface>all</interface></show>")),
]


@pytest.mark.parametrize("query", VALID_QUERIES)
def test_valid_queries_pass_the_wire_check(query: str) -> None:
    check_wire_query(query)


HOSTILE_QUERIES = [
    # extra or duplicated parameters, including the key
    q(("type", "export"), ("category", "configuration"), ("key", "abc")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config"), ("key", "abc")),
    q(("type", "op"), ("cmd", "<show><a></a></show>"), ("key", "abc")),
    q(("type", "op"), ("cmd", "<show><a></a></show>"), ("cmd", "<show><a></a></show>")),
    q(("type", "export"), ("type", "export"), ("category", "configuration")),
    q(("type", "export"), ("category", "configuration"), ("include-key", "yes")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config"), ("target", "x")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config"), ("action", "set")),
    # write actions and other request types
    q(("type", "config"), ("action", "set"), ("xpath", "/config"), ("element", "<a/>")),
    q(("type", "config"), ("action", "set"), ("xpath", "/config")),
    q(("type", "config"), ("action", "edit"), ("xpath", "/config")),
    q(("type", "config"), ("action", "delete"), ("xpath", "/config")),
    q(("type", "config"), ("action", "rename"), ("xpath", "/config")),
    q(("type", "config"), ("action", "move"), ("xpath", "/config")),
    q(("type", "config"), ("action", "clone"), ("xpath", "/config")),
    q(("type", "config"), ("action", "override"), ("xpath", "/config")),
    q(("type", "config"), ("action", "multi-move"), ("xpath", "/config")),
    q(("type", "config"), ("action", "complete"), ("xpath", "/config")),
    q(("type", "config"), ("action", "SHOW"), ("xpath", "/config")),
    q(("type", "config"), ("action", "show "), ("xpath", "/config")),
    q(("type", "config"), ("action", ""), ("xpath", "/config")),
    q(("type", "config"), ("xpath", "/config")),
    q(("type", "config"), ("action", "show")),
    q(("type", "commit"), ("cmd", "<commit></commit>")),
    q(("type", "keygen"), ("user", "u"), ("password", "p")),
    q(("type", "user-id"), ("cmd", "<uid-message></uid-message>")),
    q(("type", "import"), ("category", "configuration")),
    q(("type", "log"), ("log-type", "traffic")),
    q(("type", "report"), ("reporttype", "dynamic")),
    q(("type", "version")),
    q(("type", "")),
    q(("type", "op "), ("cmd", "<show></show>")),
    q(("category", "configuration")),
    "",
    # export of anything but the configuration
    q(("type", "export"), ("category", "certificate")),
    q(("type", "export"), ("category", "device-state")),
    q(("type", "export"), ("category", "tech-support")),
    q(("type", "export"), ("category", "configuration ")),
    q(("type", "export")),
    # operational commands that are not one chain under <show>
    q(("type", "op"), ("cmd", "<request><restart><system></system></restart></request>")),
    q(("type", "op"), ("cmd", "<show></show><request></request>")),
    q(("type", "op"), ("cmd", "<show><a></a></show><request><restart></restart></request>")),
    q(("type", "op"), ("cmd", "<show></show><show></show>")),
    q(("type", "op"), ("cmd", "<show><a></a><b></b></show>")),
    q(("type", "op"), ("cmd", "<show>text<system></system></show>")),
    q(("type", "op"), ("cmd", "<show><a>t1</a>t2</show>")),
    q(("type", "op"), ("cmd", "<show><a>t1</a></show>x")),
    q(("type", "op"), ("cmd", "<show><a>t1<b></b></a></show>")),
    q(("type", "op"), ("cmd", "<show><system></show></system>")),
    q(("type", "op"), ("cmd", "<show>text</show>")),
    q(("type", "op"), ("cmd", "<show></show>")),
    q(("type", "op"), ("cmd", "<show><system></system>")),
    q(("type", "op"), ("cmd", "<show>")),
    q(("type", "op"), ("cmd", "</show>")),
    q(("type", "op"), ("cmd", "<show/>")),
    q(("type", "op"), ("cmd", "<show><a/></show>")),
    q(("type", "op"), ("cmd", "<show a='1'></show>")),
    q(("type", "op"), ("cmd", "<SHOW></SHOW>")),
    q(("type", "op"), ("cmd", "<show><![CDATA[x]]></show>")),
    q(("type", "op"), ("cmd", "<!--x--><show></show>")),
    q(("type", "op"), ("cmd", "<?xml version='1.0'?><show></show>")),
    q(("type", "op"), ("cmd", "<!DOCTYPE x><show></show>")),
    q(("type", "op"), ("cmd", "<show>a b</show>")),
    q(("type", "op"), ("cmd", "<show>a&amp;b</show>")),
    q(("type", "op"), ("cmd", "<show>a<b</show>")),
    q(("type", "op"), ("cmd", "<show>\n</show>")),
    q(("type", "op"), ("cmd", "<show><request></request></show>x")),
    q(("type", "op"), ("cmd", "show system info")),
    q(("type", "op"), ("cmd", "")),
    q(("type", "op"), ("cmd", "<show>" + "<a>" * 13 + "</a>" * 13 + "</show>")),
    q(("type", "op")),
    # xpaths that are not plain element paths
    q(("type", "config"), ("action", "show"), ("xpath", "/config/devices/entry[@name='x']/../..")),
    q(("type", "config"), ("action", "show"), ("xpath", "//entry")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config/x|/config/y")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config/*")),
    q(("type", "config"), ("action", "show"), ("xpath", "/other")),
    q(("type", "config"), ("action", "show"), ("xpath", "")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config/x y")),
    q(("type", "config"), ("action", "show"), ("xpath", "/config/" + "a" * 1100)),
    # encodings and separators that mean something else to a server
    EXPORT_QUERY + "&",
    "&" + EXPORT_QUERY,
    EXPORT_QUERY + "&&",
    "type=export;category=configuration",
    "type=export&category=%63onfiguration",
    "type=export&category=configuration%00",
    "type=export&category=configuration+",
    "type=export&category=Configuration",
    "type=export&category=configuration&category=configuration",
    "type=export&category=configuration#x",
    "type=export&category",
    "type",
    "type=export&" + "&".join(f"p{i}=1" for i in range(20)),
    "type=config&action=show&xpath=/config%2Fx",  # slash left encoded: not the canonical form
]


@pytest.mark.parametrize("query", HOSTILE_QUERIES)
def test_hostile_queries_are_stopped_by_the_wire_check(query: str) -> None:
    with pytest.raises(UnsafeCommand):
        check_wire_query(query)


def test_a_mapper_bug_cannot_reach_the_network(monkeypatch: pytest.MonkeyPatch) -> None:
    # If the mapper ever produced a write action, the independent check would still stop it
    # before anything is sent.
    rig = Rig()
    rig.connect()
    bad = panos.ApiCall(
        (("type", "config"), ("action", "set"), ("xpath", "/config")), Expect.RESPONSE
    )
    monkeypatch.setattr(panos, "build_call", lambda command: bad)
    with pytest.raises(UnsafeCommand):
        rig.transport.run("config show /config", 5.0)
    keyed = panos.ApiCall(
        (("type", "export"), ("category", "configuration"), ("key", KEY)), Expect.EXPORT
    )
    monkeypatch.setattr(panos, "build_call", lambda command: keyed)
    with pytest.raises(UnsafeCommand):
        rig.transport.run("export configuration", 5.0)
    assert rig.fetcher.requests == []


# --- reading the response --------------------------------------------------------------


def test_a_successful_response_is_returned_as_text() -> None:
    assert Rig().run("op show system info") == OK_BODY


def test_surrounding_whitespace_is_trimmed() -> None:
    rig = Rig(reply=lambda r: success(f"\n  {OK_BODY}\n"))
    assert rig.run("op show system info") == OK_BODY


def test_the_exported_configuration_document_is_accepted_for_export_only() -> None:
    rig = Rig(reply=lambda r: success(CONFIG_BODY))
    assert rig.run("export configuration") == CONFIG_BODY
    with pytest.raises(MalformedResponse):
        rig.transport.run("op show system info", 5.0)
    with pytest.raises(MalformedResponse):
        rig.transport.run(f"config show {XPATH}", 5.0)


def test_an_empty_result_is_still_a_success() -> None:
    body = '<response status="success" code="7"><result/></response>'
    assert Rig(reply=lambda r: success(body)).run("config get /config/shared") == body


def test_utf8_text_survives() -> None:
    body = '<response status="success"><result><d>café ✓</d></result></response>'
    assert Rig(reply=lambda r: ApiResponse(200, body.encode())).run("op show system info") == body


@pytest.mark.parametrize("code", ["403", "17", "0", "9999"])
def test_an_api_error_is_a_rejection_that_names_only_its_code(code: str) -> None:
    body = (
        f'<response status="error" code="{code}">'
        "<msg>Invalid Credential secret-text</msg></response>"
    )
    rig = Rig(reply=lambda r: success(body))
    with pytest.raises(DeviceRejectedCommand) as exc:
        rig.run("op show system info")
    assert code in str(exc.value)
    assert "secret-text" not in str(exc.value)
    assert "Invalid" not in str(exc.value)


@pytest.mark.parametrize("code", ["", "abc", "12345", "1&lt;2", "٣", "403 forbidden"])
def test_an_odd_error_code_is_not_repeated(code: str) -> None:
    body = f'<response status="error" code="{code}"><msg>x</msg></response>'
    with pytest.raises(DeviceRejectedCommand) as exc:
        Rig(reply=lambda r: success(body)).run("op show system info")
    assert str(exc.value) == "the device reported an API error"


@pytest.mark.parametrize("status", ["error", "unauth", "", "Success", "SUCCESS", "success "])
def test_only_exactly_success_counts(status: str) -> None:
    body = f'<response status="{status}"><result/></response>'
    with pytest.raises(DeviceRejectedCommand):
        Rig(reply=lambda r: success(body)).run("op show system info")


def test_a_response_without_a_status_is_rejected() -> None:
    with pytest.raises(DeviceRejectedCommand):
        Rig(reply=lambda r: success("<response><result/></response>")).run("op show system info")


def test_an_export_that_answers_with_an_error_is_rejected() -> None:
    body = '<response status="error" code="403"><msg>no</msg></response>'
    with pytest.raises(DeviceRejectedCommand):
        Rig(reply=lambda r: success(body)).run("export configuration")


@pytest.mark.parametrize("status", [100, 201, 204, 301, 302, 307, 400, 401, 403, 404, 500, 503])
def test_any_http_status_but_200_is_an_error(status: int) -> None:
    rig = Rig(reply=lambda r: ApiResponse(status, OK_BODY.encode()))
    with pytest.raises(ApiHttpError) as exc:
        rig.run("op show system info")
    assert str(status) in str(exc.value)
    assert "success" not in str(exc.value)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"   ",
        b"hello",
        b"<html><body>Bad Gateway</body></html>",
        b"<response status='success'>",  # truncated
        b"<response status='success'><result><a></result></response>",
        b"<response status='success'></response>trailing",
        b"<response status='success'></response><response status='success'></response>",
        b"<response status='success'><result>\xff</result></response>",
        b"\x00\x01\x02",
        b"<?xml version='1.0'?>",
        b"<response status='success'" + b"<" * 10,
    ],
)
def test_responses_that_are_not_complete_xml_documents_are_errors(body: bytes) -> None:
    rig = Rig(reply=lambda r: ApiResponse(200, body))
    with pytest.raises(MalformedResponse):
        rig.run("op show system info")


def test_a_truncated_configuration_is_never_returned() -> None:
    cut = CONFIG_BODY[: len(CONFIG_BODY) // 2].encode()
    rig = Rig(reply=lambda r: ApiResponse(200, cut))
    with pytest.raises(MalformedResponse):
        rig.run("export configuration")


def test_a_response_in_another_encoding_is_an_error() -> None:
    body = (
        '<?xml version="1.0" encoding="ISO-8859-1"?>'
        '<response status="success"><r>café</r></response>'
    )
    with pytest.raises(MalformedResponse):
        Rig(reply=lambda r: ApiResponse(200, body.encode("latin-1"))).run("op show system info")


BILLION_LAUGHS = (
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
    '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
    '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>'
    '<response status="success"><result>&lol3;</result></response>'
)


@pytest.mark.parametrize(
    "body",
    [
        BILLION_LAUGHS,
        '<!DOCTYPE r [<!ENTITY x "y">]><response status="success"><result>&x;</result></response>',
        '<!DOCTYPE r SYSTEM "http://127.0.0.1/x.dtd"><response status="success"/>',
        '<!DOCTYPE r PUBLIC "-//X//EN" "http://127.0.0.1/x.dtd"><response status="success"/>',
        '<!DOCTYPE r [<!ENTITY % p SYSTEM "file:///etc/passwd">%p;]><response status="success"/>',
        '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        '<response status="success">&x;</response>',
        '<!DOCTYPE config><config version="1"/>',
        '<!DOCTYPE r []><response status="success"/>',
    ],
)
def test_a_document_type_declaration_is_refused_before_anything_is_expanded(body: str) -> None:
    rig = Rig(reply=lambda r: success(body))
    with pytest.raises(MalformedResponse) as exc:
        rig.run("export configuration")
    assert "document type" in str(exc.value)


def test_comments_cdata_and_character_references_are_fine() -> None:
    body = (
        '<?xml version="1.0"?><!-- note --><response status="success"><result>'
        "<d><![CDATA[a <b> & c]]></d><e>&lt;x&gt; &amp; &#65;</e></result></response>"
    )
    assert Rig(reply=lambda r: success(body)).run("op show system info").endswith("</response>")


def test_inspect_xml_returns_the_root_and_its_attributes() -> None:
    assert inspect_xml(b'<response status="success" code="19"><a/></response>') == (
        "response",
        {"status": "success", "code": "19"},
    )
    assert inspect_xml(b"<config><a/></config>") == ("config", {})


def test_a_response_over_the_limit_is_discarded_even_if_the_fetcher_did_not_cap_it() -> None:
    rig = Rig(
        reply=lambda r: ApiResponse(
            200, b"<response status='success'>" + b" " * 200 + b"</response>"
        ),
        api_settings=PanosApiSettings(max_output_bytes=100),
    )
    with pytest.raises(OutputTooLarge):
        rig.run("export configuration")


def test_a_fetcher_failure_propagates_unchanged() -> None:
    def boom(request: ApiRequest) -> ApiResponse:
        raise CommandTimeout("the device did not answer in time")

    with pytest.raises(CommandTimeout):
        Rig(reply=boom).run("op show system info")


def test_transport_errors_never_contain_the_key_the_command_or_the_output() -> None:
    marker = "secret-output-marker"
    bodies = [
        f'<response status="error" code="403"><msg>{marker} {KEY}</msg></response>',
        f"<html>{marker} {KEY}",
        f'<!DOCTYPE r [<!ENTITY x "{marker}">]><response status="success">&x;</response>',
        f'<response status="success"><result>{marker}',
    ]
    for body in bodies:
        rig = Rig(reply=_always(body))
        with pytest.raises(TransportError) as exc:
            rig.run("op show system info")
        assert KEY not in str(exc.value)
        assert marker not in str(exc.value)
    rig = Rig()
    rig.connect()
    with pytest.raises(TransportError) as exc:
        rig.transport.run(f"config set /config/{KEY}", 5.0)
    assert KEY not in str(exc.value)
    assert "/config/" not in str(exc.value)


# --- sessions over the API transport ---------------------------------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def clock(self) -> Clock:
        return Clock(self.monotonic, self.sleep)


def _gateway(tmp_path: Path, rig: Rig, retries: int = 1) -> tuple[Gateway, Path]:
    audit = AuditLog(tmp_path / "audit.jsonl")
    gateway = Gateway(
        rig.policy,
        audit,
        CollectionSettings(max_retries=retries, min_seconds_between_commands=1.0),
        Settings().gateway.session_setup,
        FakeClock().clock(),
    )
    return gateway, audit.path


def _rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_a_session_sends_only_approved_requests_and_audits_each_action(tmp_path: Path) -> None:
    rig = Rig(reply=lambda r: success(CONFIG_BODY))
    gateway, log = _gateway(tmp_path, rig)
    with gateway.session(Device(HOST, Vendor.PANOS), rig.transport) as session:
        assert session.execute("export configuration") == CONFIG_BODY
        with pytest.raises(CommandRefused):
            session.execute("config set /config/x")
        with pytest.raises(CommandRefused):
            session.execute("op request restart system")
    assert [urlsplit(r.target).query for r in rig.fetcher.requests] == [EXPORT_QUERY]
    rows = _rows(log)
    assert [(r["command"], r["outcome"]) for r in rows] == [
        ("export configuration", "sent"),
        ("config set /config/x", "refused"),
        ("op request restart system", "refused"),
    ]
    text = log.read_text()
    assert KEY not in text
    assert "devices" not in text  # never the output


def test_a_device_error_is_audited_as_failed_with_its_class_only(tmp_path: Path) -> None:
    body = f'<response status="error" code="403"><msg>{KEY}</msg></response>'
    rig = Rig(reply=lambda r: success(body))
    gateway, log = _gateway(tmp_path, rig)
    with gateway.session(Device(HOST, Vendor.PANOS), rig.transport) as session:
        with pytest.raises(CommandFailed) as exc:
            session.execute("op show system info")
        assert KEY not in str(exc.value)
    (row,) = _rows(log)
    assert (row["outcome"], row["detail"]) == ("failed", "DeviceRejectedCommand")
    assert KEY not in log.read_text()


def test_a_network_failure_is_audited_without_the_message(tmp_path: Path) -> None:
    def down(request: ApiRequest) -> ApiResponse:
        raise OSError(f"connection to {HOST} failed with {KEY}")

    rig = Rig(reply=down)
    gateway, log = _gateway(tmp_path, rig)
    with (
        gateway.session(Device(HOST, Vendor.PANOS), rig.transport) as session,
        pytest.raises(CommandFailed),
    ):
        session.execute("export configuration")
    assert _rows(log)[0]["detail"] == "OSError"
    assert KEY not in log.read_text()


def test_panos_needs_no_session_setup_commands(tmp_path: Path) -> None:
    rig = Rig()
    gateway, log = _gateway(tmp_path, rig)
    with gateway.session(Device(HOST, Vendor.PANOS), rig.transport):
        pass
    assert rig.fetcher.requests == []
    assert not log.exists() or _rows(log) == []


def test_a_bad_ca_file_fails_the_connect_and_is_audited(tmp_path: Path) -> None:
    transport = PanosApiTransport(
        HOST,
        CRED,
        CommandPolicy(GatewaySettings()),
        PanosApiSettings(ca_file_path=str(tmp_path / "missing.pem")),
    )
    rig = Rig()
    gateway, log = _gateway(tmp_path, rig, retries=1)
    with (
        pytest.raises(ConnectionFailed),
        gateway.session(Device(HOST, Vendor.PANOS), transport),
    ):
        pass
    rows = _rows(log)
    assert [(r["command"], r["outcome"], r["detail"]) for r in rows] == [
        ("connect", "failed", "TransportConfigError"),
        ("connect", "failed", "TransportConfigError"),
    ]


def test_a_transport_for_another_vendor_cannot_be_driven_by_a_panos_session(
    tmp_path: Path,
) -> None:
    # The session judges the command for the vendor it was given; the transport judges it again
    # for PAN-OS. A command approved for another vendor still never goes out.
    rig = Rig()
    gateway, log = _gateway(tmp_path, rig)
    with (
        pytest.raises(CommandFailed),
        gateway.session(Device(HOST, Vendor.IOS), rig.transport),
    ):
        pass  # the session's own IOS pager command is refused by the transport
    assert rig.fetcher.requests == []
    assert _rows(log)[-1]["detail"] == "CommandNotApproved"


# --- TLS context -----------------------------------------------------------------------


def test_the_tls_context_always_verifies() -> None:
    context = build_tls_context()
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_a_missing_or_invalid_ca_file_is_an_error_not_a_fallback(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        build_tls_context(str(tmp_path / "missing.pem"))
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    with pytest.raises(ssl.SSLError):
        build_tls_context(str(bad))


# --- the HTTPS fetcher, against a fake connection --------------------------------------


class FakeSock:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


class World:
    """What the fake network does."""

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.connections: list[FakeHttpsConnection] = []
        self.status = 200
        self.chunks: list[bytes] = [OK_BODY.encode()]
        self.headers: dict[str, str] = {}
        self.connect_error: BaseException | None = None
        self.request_error: BaseException | None = None
        self.read_error: BaseException | None = None
        self.connect_cost = 0.0
        self.read_cost = 0.0
        self.reads = 0


class FakeHttpResponse:
    def __init__(self, world: World) -> None:
        self.world = world
        self.status = world.status

    def read1(self, amount: int = -1) -> bytes:
        self.world.reads += 1
        self.world.clock.now += self.world.read_cost
        if self.world.read_error is not None:
            raise self.world.read_error
        return self.world.chunks.pop(0) if self.world.chunks else b""

    def getheader(self, name: str) -> str | None:
        return self.world.headers.get(name)


class FakeHttpsConnection:
    def __init__(self, world: World, host: str, port: int, timeout: float, context: Any) -> None:
        self.world = world
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.sock: FakeSock | None = None
        self.events: list[str] = []
        self.sent: tuple[str, str, dict[str, str]] | None = None

    def connect(self) -> None:
        self.events.append("connect")
        self.world.clock.now += self.world.connect_cost
        if self.world.connect_error is not None:
            raise self.world.connect_error
        self.sock = FakeSock()

    def request(self, method: str, target: str, headers: dict[str, str]) -> None:
        self.events.append("request")
        self.sent = (method, target, dict(headers))
        if self.world.request_error is not None:
            raise self.world.request_error

    def getresponse(self) -> FakeHttpResponse:
        self.events.append("getresponse")
        return FakeHttpResponse(self.world)

    def close(self) -> None:
        self.events.append("close")


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    w = World()

    def factory(host: str, port: int, *, timeout: float, context: Any) -> FakeHttpsConnection:
        connection = FakeHttpsConnection(w, host, port, timeout, context)
        w.connections.append(connection)
        return connection

    monkeypatch.setattr(vars(panos)["http"].client, "HTTPSConnection", factory)
    return w


def _request(**changes: Any) -> ApiRequest:
    base = ApiRequest(HOST, 443, "/api/?" + EXPORT_QUERY, {panos.KEY_HEADER: KEY}, 10.0, 1_000_000)
    return replace(base, **changes)


def _fetcher(world: World) -> HttpsFetcher:
    return HttpsFetcher(monotonic=world.clock.monotonic)


def test_the_fetcher_connects_and_verifies_before_it_sends_anything(world: World) -> None:
    response = _fetcher(world)(_request())
    (connection,) = world.connections
    assert connection.events == ["connect", "request", "getresponse", "close"]
    assert response == ApiResponse(200, OK_BODY.encode())


def test_the_fetcher_sends_one_get_with_the_key_only_in_a_header(world: World) -> None:
    _fetcher(world)(_request())
    (connection,) = world.connections
    assert connection.sent is not None
    method, target, headers = connection.sent
    assert method == "GET"
    assert target == "/api/?" + EXPORT_QUERY
    assert headers[panos.KEY_HEADER] == KEY
    assert KEY not in target
    assert (connection.host, connection.port) == (HOST, 443)


def test_the_fetcher_uses_a_verifying_context(world: World) -> None:
    _fetcher(world)(_request())
    context = world.connections[0].context
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_the_fetcher_joins_chunks_and_passes_the_status_through(world: World) -> None:
    world.chunks = [b"<response status='success'>", b"<result/>", b"</response>"]
    world.status = 403
    response = _fetcher(world)(_request())
    assert response.status == 403
    assert response.body == b"<response status='success'><result/></response>"


def test_a_redirect_is_returned_not_followed(world: World) -> None:
    world.status = 302
    world.chunks = []
    response = _fetcher(world)(_request())
    assert response.status == 302
    assert len(world.connections) == 1
    assert world.connections[0].events.count("request") == 1


def test_the_socket_timeout_shrinks_to_the_time_left(world: World) -> None:
    world.read_cost = 1.0
    world.chunks = [b"a", b"b", b"c"]
    _fetcher(world)(_request(timeout=10.0))
    sock = world.connections[0].sock
    assert sock is not None
    assert sock.timeouts[0] == pytest.approx(10.0)
    assert sock.timeouts == sorted(sock.timeouts, reverse=True)
    assert all(t <= 10.0 for t in sock.timeouts)


def test_a_body_over_the_cap_stops_the_read(world: World) -> None:
    world.chunks = [b"x" * 40 for _ in range(100)]
    with pytest.raises(OutputTooLarge):
        _fetcher(world)(_request(max_bytes=100))
    assert world.reads == 3
    assert world.connections[0].events[-1] == "close"


def test_a_slow_sender_hits_the_overall_deadline(world: World) -> None:
    world.read_cost = 0.4
    world.chunks = [b"x"] * 100
    with pytest.raises(CommandTimeout):
        _fetcher(world)(_request(timeout=1.0))
    assert world.reads <= 3
    assert world.connections[0].events[-1] == "close"


def test_a_slow_connect_uses_up_the_deadline_before_anything_is_sent(world: World) -> None:
    world.connect_cost = 2.0
    with pytest.raises(CommandTimeout):
        _fetcher(world)(_request(timeout=1.0))
    assert "request" not in world.connections[0].events


def test_a_short_body_is_an_error(world: World) -> None:
    world.chunks = [b"<response status='success'/>"]
    world.headers = {"Content-Length": "500"}
    with pytest.raises(ApiConnectionError):
        _fetcher(world)(_request())


def test_a_body_of_the_declared_length_is_fine(world: World) -> None:
    body = OK_BODY.encode()
    world.chunks = [body]
    world.headers = {"Content-Length": str(len(body))}
    assert _fetcher(world)(_request()).body == body


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (ssl.SSLCertVerificationError("certificate verify failed for fw1"), TlsVerificationFailed),
        (TimeoutError("timed out"), CommandTimeout),
        (ConnectionRefusedError("refused"), ApiConnectionError),
        (ConnectionResetError("reset"), ApiConnectionError),
        (socket.gaierror("no such host"), ApiConnectionError),
        (ssl.SSLError("handshake failure"), ApiConnectionError),
        (OSError("network unreachable"), ApiConnectionError),
    ],
)
@pytest.mark.parametrize("stage", ["connect", "request", "read"])
def test_network_errors_become_fixed_text_errors_and_the_connection_is_closed(
    world: World, error: Exception, expected: type[Exception], stage: str
) -> None:
    error.args = (f"details about {HOST} and {KEY}",)
    setattr(world, f"{stage}_error", error)
    with pytest.raises(expected) as exc:
        _fetcher(world)(_request())
    assert KEY not in str(exc.value)
    assert HOST not in str(exc.value)
    assert exc.value.__cause__ is None
    assert world.connections[0].events[-1] == "close"


def test_a_broken_http_response_is_a_connection_error(world: World) -> None:
    http_client = vars(panos)["http"].client
    world.read_error = http_client.IncompleteRead(b"abc", 100)
    with pytest.raises(ApiConnectionError):
        _fetcher(world)(_request())
    world.read_error = http_client.BadStatusLine("garbage")
    with pytest.raises(ApiConnectionError):
        _fetcher(world)(_request())


def test_the_fetcher_refuses_to_start_with_an_unusable_ca_file(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        HttpsFetcher(str(tmp_path / "missing.pem"))


# --- the HTTPS fetcher, against a real TLS server on this machine ----------------------
#
# These talk only to a throw-away server on 127.0.0.1 with a certificate made for the test.
# They prove what the fakes cannot: that certificates, names and redirects are really handled
# the way the module says.


def _make_certificate(directory: Path, name: str, alt_names: str) -> tuple[Path, Path]:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl is not installed")
    cert, key = directory / f"{name}.pem", directory / f"{name}.key"
    command = [
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", str(key), "-out", str(cert), "-days", "2",
        "-subj", "/CN=fw1.example.com",
        "-addext", f"subjectAltName={alt_names}",
        "-addext", "basicConstraints=critical,CA:TRUE",
    ]  # fmt: skip
    done = subprocess.run(command, capture_output=True, check=False)  # noqa: S603
    if done.returncode != 0:
        pytest.skip("openssl could not make a test certificate")
    return cert, key


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[Path, Path]]:
    directory = tmp_path_factory.mktemp("tls")
    return {
        "good": _make_certificate(directory, "good", "DNS:fw1.example.com,IP:127.0.0.1"),
        "other": _make_certificate(directory, "other", "DNS:fw1.example.com,IP:127.0.0.1"),
        "wrong-name": _make_certificate(directory, "wrong", "DNS:other.example.com"),
    }


class TlsServer:
    """A one-purpose HTTPS server whose behaviour each test chooses."""

    def __init__(self, cert: Path, key: Path, behaviour: Callable[[BaseHTTPRequestHandler], None]):
        self.requests: list[tuple[str, dict[str, str]]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer.requests.append((self.path, dict(self.headers)))
                behaviour(self)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request: Any, client_address: Any) -> None:
                pass

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(cert), str(key))
        self.httpd = Server(("127.0.0.1", 0), Handler)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port: int = self.httpd.server_address[1]
        self.thread = threading.Thread(
            target=lambda: self.httpd.serve_forever(poll_interval=0.02), daemon=True
        )
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes, **headers: str) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", "application/xml")
    handler.send_header("Content-Length", str(len(body)))
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.end_headers()
    handler.wfile.write(body)


@pytest.fixture
def serve(
    certificates: dict[str, tuple[Path, Path]],
) -> Iterator[Callable[[Callable[[BaseHTTPRequestHandler], None], str], TlsServer]]:
    servers: list[TlsServer] = []

    def start(
        behaviour: Callable[[BaseHTTPRequestHandler], None], which: str = "good"
    ) -> TlsServer:
        server = TlsServer(*certificates[which], behaviour)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.stop()


def _real_transport(port: int, ca_file: Path | None, **settings: Any) -> PanosApiTransport:
    api_settings = PanosApiSettings(ca_file_path=str(ca_file) if ca_file else "", **settings)
    transport = PanosApiTransport(
        "127.0.0.1", CRED, CommandPolicy(GatewaySettings()), api_settings, port=port
    )
    transport.connect(5.0)
    return transport


def test_a_trusted_certificate_gives_a_verified_get_with_the_key_in_a_header(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: _send(h, 200, CONFIG_BODY.encode()))
    transport = _real_transport(server.port, certificates["good"][0])
    assert transport.run("export configuration", 5.0) == CONFIG_BODY
    ((path, headers),) = server.requests
    assert path == "/api/?" + EXPORT_QUERY
    assert headers["X-PAN-KEY"] == KEY
    assert KEY not in path


def test_an_untrusted_certificate_is_refused_and_nothing_is_sent(
    serve: Callable[..., TlsServer],
) -> None:
    server = serve(lambda h: _send(h, 200, CONFIG_BODY.encode()))
    transport = _real_transport(server.port, None)  # system trust store: never heard of it
    with pytest.raises(TlsVerificationFailed):
        transport.run("export configuration", 5.0)
    assert server.requests == []


def test_a_certificate_from_another_ca_is_refused(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: _send(h, 200, CONFIG_BODY.encode()), "good")
    transport = _real_transport(server.port, certificates["other"][0])
    with pytest.raises(TlsVerificationFailed):
        transport.run("export configuration", 5.0)
    assert server.requests == []


def test_a_certificate_for_another_name_is_refused(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: _send(h, 200, CONFIG_BODY.encode()), "wrong-name")
    transport = _real_transport(server.port, certificates["wrong-name"][0])  # trusted, wrong name
    with pytest.raises(TlsVerificationFailed):
        transport.run("export configuration", 5.0)
    assert server.requests == []


def test_a_redirect_is_not_followed_so_the_key_goes_nowhere_else(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    elsewhere = serve(lambda h: _send(h, 200, CONFIG_BODY.encode()))
    server = serve(
        lambda h: _send(h, 302, b"", Location=f"https://127.0.0.1:{elsewhere.port}/api/?x=1")
    )
    transport = _real_transport(server.port, certificates["good"][0])
    with pytest.raises(ApiHttpError, match="302"):
        transport.run("export configuration", 5.0)
    assert len(server.requests) == 1
    assert elsewhere.requests == []


def test_an_oversized_response_is_cut_off(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    big = b"<response status='success'><result>" + b"x" * 500_000 + b"</result></response>"
    server = serve(lambda h: _send(h, 200, big))
    transport = _real_transport(server.port, certificates["good"][0], max_output_bytes=10_000)
    with pytest.raises(OutputTooLarge):
        transport.run("export configuration", 5.0)


def test_a_response_cut_short_is_an_error_not_a_short_answer(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    def cut(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Length", "5000")
        handler.end_headers()
        handler.wfile.write(CONFIG_BODY[:20].encode())
        handler.wfile.flush()
        handler.close_connection = True

    server = serve(cut)
    transport = _real_transport(server.port, certificates["good"][0])
    with pytest.raises(ApiConnectionError):
        transport.run("export configuration", 5.0)


def test_a_slow_sender_cannot_hold_the_transport_past_its_timeout(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    def drip(handler: BaseHTTPRequestHandler) -> None:
        handler.send_response(200)
        handler.send_header("Content-Length", "100")
        handler.end_headers()
        for _ in range(100):
            handler.wfile.write(b"x")
            handler.wfile.flush()
            time.sleep(0.2)

    server = serve(drip)
    transport = _real_transport(server.port, certificates["good"][0])
    started = time.monotonic()
    with pytest.raises(CommandTimeout):
        transport.run("export configuration", 0.8)
    assert time.monotonic() - started < 4.0


def test_a_server_that_does_not_speak_tls_never_receives_the_request() -> None:
    received = bytearray()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)

    def accept() -> None:
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        with connection:
            connection.settimeout(2)
            try:
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                while chunk := connection.recv(4096):
                    received.extend(chunk)
            except OSError:
                pass

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    transport = _real_transport(listener.getsockname()[1], None)
    with pytest.raises(TransportError):
        transport.run("export configuration", 3.0)
    thread.join(5)
    listener.close()
    assert KEY.encode() not in received
    assert b"GET" not in received
    assert b"X-PAN-KEY" not in received


# --- static checks on the module -------------------------------------------------------


def _source() -> ast.AST:
    return ast.parse(Path(panos.__file__).read_text(encoding="utf-8"))


def test_the_module_uses_no_unsafe_http_or_tls_features() -> None:
    tree = _source()
    used = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    used |= {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    banned = {
        "HTTPConnection",
        "_create_unverified_context",
        "_create_default_https_context",
        "CERT_NONE",
        "CERT_OPTIONAL",
        "set_debuglevel",
        "urlopen",
        "putrequest",
        "putheader",
        "set_tunnel",
        "ProxyHandler",
        "getproxies",
        "PROTOCOL_TLS",
        "PROTOCOL_SSLv23",
        "wrap_socket",
        "load_default_certs",
        "ExternalEntityRefHandler",
    }
    assert not used & banned


def test_tls_verification_is_never_assigned_away() -> None:
    for node in ast.walk(_source()):
        targets: list[ast.expr] = []
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Attribute):
                assert target.attr not in {"check_hostname", "verify_mode", "verify_flags"}


def test_only_get_and_https_appear_in_the_module() -> None:
    constants = {n.value for n in ast.walk(_source()) if isinstance(n, ast.Constant)}
    strings = {c for c in constants if isinstance(c, str)}
    assert "GET" in strings
    assert not strings & {"POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "http://"}
    assert "key" not in strings
    assert not [s for s in strings if s.startswith(("key=", "&key", "?key"))]
    assert not [s for s in strings if "://" in s]


def test_the_key_header_is_not_part_of_any_url_building() -> None:
    assert panos.KEY_HEADER == "X-PAN-KEY"
    assert panos.API_PATH == "/api/"
