import json
import socket
import ssl
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

import pytest

from terminus.envmodel.netbox import Endpoint, NetBoxError, read_netbox
from terminus.envmodel.netbox_http import (
    HttpsPageFetcher,
    build_tls_context,
    make_page_fetcher,
    read_token,
)
from test_envmodel_netbox import config, prefix, vlan
from test_gateway_panos import TlsServer, _make_certificate

TOKEN = "0123456789abcdef0123456789abcdef01234567"  # noqa: S105 (SYNTHETIC made-up value)


@pytest.fixture(autouse=True)
def only_this_machine(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any attempt to reach another machine, or look one up, fail the test."""
    real_connect = socket.socket.connect

    def connect(self: socket.socket, address: Any) -> None:
        if address[0] != "127.0.0.1":
            raise AssertionError("a test tried to connect to another machine")
        real_connect(self, address)

    real_lookup = socket.getaddrinfo

    def lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host != "127.0.0.1":
            raise AssertionError("a test tried to look up a host name")
        return real_lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket, "getaddrinfo", lookup)


def fetcher_for(port: int, ca_file: Path | None, token: str = TOKEN, **changes: Any) -> Any:
    ca = str(ca_file) if ca_file else ""
    settings = config(url=f"https://127.0.0.1:{port}", ca_file_path=ca, **changes)
    return HttpsPageFetcher(settings, token)


# -- the token ------------------------------------------------------------------------------


def test_the_token_comes_from_the_named_variable() -> None:
    settings = config(token_env="TERMINUS_NB")  # noqa: S106 (a variable name)
    assert read_token(settings, {"TERMINUS_NB": f" {TOKEN}\n"}) == TOKEN


@pytest.mark.parametrize(
    "value", ["", "   ", "a b", "tok\ten", "tökén", "x" * 513, "a\x00b", "line1\nline2"]
)
def test_an_unusable_token_is_refused_without_echoing_it(value: str) -> None:
    with pytest.raises(NetBoxError) as caught:
        read_token(config(), {"TERMINUS_NETBOX_TOKEN": value})
    assert "TERMINUS_NETBOX_TOKEN" in str(caught.value)
    assert value.strip() == "" or value.strip() not in str(caught.value)


def test_a_missing_token_variable_is_named() -> None:
    with pytest.raises(NetBoxError, match="TERMINUS_NETBOX_TOKEN holds no NetBox token"):
        read_token(config(), {})


def test_make_page_fetcher_reads_the_token_now_and_sends_nothing() -> None:
    made = make_page_fetcher(config(), {"TERMINUS_NETBOX_TOKEN": TOKEN})
    assert isinstance(made, HttpsPageFetcher)
    assert TOKEN not in repr(made)
    assert repr(made) == "HttpsPageFetcher(host='netbox.example.com', port=443)"
    with pytest.raises(NetBoxError, match="holds no"):
        make_page_fetcher(config(), {})


def test_a_disabled_source_gets_no_fetcher_and_no_token_read() -> None:
    with pytest.raises(NetBoxError, match="not enabled"):
        make_page_fetcher(config(enabled=False), {"TERMINUS_NETBOX_TOKEN": TOKEN})


def test_a_hand_built_config_with_a_bad_address_is_refused_again() -> None:
    from dataclasses import replace

    good = config()
    bad = replace(good, settings=replace(good.settings, url="http://netbox.example.com"))
    with pytest.raises(NetBoxError, match="https://"):
        HttpsPageFetcher(bad, TOKEN)


# -- TLS context and request shape (no network) ------------------------------------------------


def test_the_tls_context_always_verifies() -> None:
    context = build_tls_context()
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_a_context_that_does_not_verify_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def unverified(*args: Any, **kwargs: Any) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    monkeypatch.setattr(ssl, "create_default_context", unverified)
    with pytest.raises(NetBoxError, match="verification could not be enabled"):
        build_tls_context()


def test_an_unreadable_ca_file_is_an_error_that_names_no_path(tmp_path: Path) -> None:
    missing = tmp_path / "nope.pem"
    with pytest.raises(NetBoxError) as caught:
        build_tls_context(str(missing))
    assert str(missing) not in str(caught.value)
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    with pytest.raises(NetBoxError):
        build_tls_context(str(junk))


@pytest.mark.parametrize(
    ("limit", "offset"),
    [(-1, 0), (1, -1), (10**10, 0), (1, 10**10), (True, 0), (1, False), (1.5, 0), ("1", 0)],
)
def test_limit_and_offset_must_be_plain_whole_numbers(limit: Any, offset: Any) -> None:
    with pytest.raises(NetBoxError, match="whole numbers"):
        make_page_fetcher(config(), {"TERMINUS_NETBOX_TOKEN": TOKEN})(
            Endpoint.PREFIXES, limit, offset
        )


def test_only_the_two_known_endpoints_can_be_asked_for() -> None:
    made = make_page_fetcher(config(), {"TERMINUS_NETBOX_TOKEN": TOKEN})
    for bad in ("devices", "../admin", "prefixes/../../x", "", None):
        with pytest.raises(NetBoxError, match="not an endpoint"):
            made(bad, 10, 0)  # type: ignore[arg-type]


# -- against a real TLS server on this machine -------------------------------------------------
#
# Only a throw-away server on 127.0.0.1 with a certificate made for the test. These prove what
# fakes cannot: certificates, names, redirects, sizes and time limits are really handled.


@pytest.fixture(scope="module")
def certificates(tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[Path, Path]]:
    directory = tmp_path_factory.mktemp("netbox-tls")
    return {
        "good": _make_certificate(directory, "good", "DNS:netbox.example.com,IP:127.0.0.1"),
        "other": _make_certificate(directory, "other", "DNS:netbox.example.com,IP:127.0.0.1"),
        "wrong-name": _make_certificate(directory, "wrong", "DNS:other.example.com"),
    }


@pytest.fixture
def serve(
    certificates: dict[str, tuple[Path, Path]],
) -> Iterator[Callable[..., TlsServer]]:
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


def send(
    handler: BaseHTTPRequestHandler,
    status: int,
    body: bytes,
    content_type: str = "application/json",
    **headers: str,
) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.end_headers()
    handler.wfile.write(body)


PAGE = json.dumps({"count": 0, "results": []}).encode()


def test_a_trusted_server_gets_one_verified_get_with_the_token_in_a_header(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE))
    fetch = fetcher_for(server.port, certificates["good"][0])
    assert fetch(Endpoint.PREFIXES, 50, 100) == PAGE
    ((path, headers),) = server.requests
    assert path == "/api/ipam/prefixes/?limit=50&offset=100"
    assert headers["Authorization"] == f"Token {TOKEN}"
    assert headers["Accept"] == "application/json"
    assert headers["Connection"] == "close"
    assert TOKEN not in path
    assert fetch(Endpoint.VLANS, 5, 0) == PAGE
    assert server.requests[1][0] == "/api/ipam/vlans/?limit=5&offset=0"


def test_a_newer_style_token_uses_the_bearer_scheme(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE))
    fake = "nbt_abc123.secretpart"  # noqa: S105 (SYNTHETIC made-up value)
    fetch = fetcher_for(server.port, certificates["good"][0], token=fake)
    fetch(Endpoint.VLANS, 1, 0)
    assert server.requests[0][1]["Authorization"] == f"Bearer {fake}"


def test_a_path_in_the_address_is_kept(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE))
    settings = config(
        url=f"https://127.0.0.1:{server.port}/netbox/", ca_file_path=str(certificates["good"][0])
    )
    HttpsPageFetcher(settings, TOKEN)(Endpoint.PREFIXES, 1, 0)
    assert server.requests[0][0] == "/netbox/api/ipam/prefixes/?limit=1&offset=0"


def test_an_untrusted_certificate_is_refused_and_nothing_is_sent(
    serve: Callable[..., TlsServer],
) -> None:
    server = serve(lambda h: send(h, 200, PAGE))
    with pytest.raises(NetBoxError, match="certificate was not accepted"):
        fetcher_for(server.port, None)(
            Endpoint.PREFIXES, 1, 0
        )  # the system store: never heard of it
    assert server.requests == []


def test_a_certificate_from_another_ca_is_refused(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE), "good")
    with pytest.raises(NetBoxError, match="certificate was not accepted"):
        fetcher_for(server.port, certificates["other"][0])(Endpoint.PREFIXES, 1, 0)
    assert server.requests == []


def test_a_certificate_for_another_name_is_refused(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE), "wrong-name")
    with pytest.raises(NetBoxError, match="certificate was not accepted"):
        fetcher_for(server.port, certificates["wrong-name"][0])(Endpoint.PREFIXES, 1, 0)
    assert server.requests == []


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_is_never_followed(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]], status: int
) -> None:
    server = serve(lambda h: send(h, status, b"", Location="https://evil.example.org/steal"))
    with pytest.raises(NetBoxError, match=f"status {status} .redirects are not followed"):
        fetcher_for(server.port, certificates["good"][0])(Endpoint.PREFIXES, 1, 0)
    assert len(server.requests) == 1


@pytest.mark.parametrize("status", [400, 401, 403, 404, 500, 503, 204, 201])
def test_any_status_but_200_is_an_error_that_does_not_echo_the_token_or_the_body(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]], status: int
) -> None:
    server = serve(lambda h: send(h, status, f"detail: {TOKEN}".encode()))
    with pytest.raises(NetBoxError) as caught:
        fetcher_for(server.port, certificates["good"][0])(Endpoint.PREFIXES, 1, 0)
    assert f"status {status}" in str(caught.value)
    assert TOKEN not in str(caught.value)
    assert "detail" not in str(caught.value)
    assert ("check the token" in str(caught.value)) == (status in (401, 403))


@pytest.mark.parametrize("content_type", ["text/html", "application/xml", "", "json"])
def test_an_answer_that_is_not_json_is_refused(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]], content_type: str
) -> None:
    server = serve(lambda h: send(h, 200, PAGE, content_type))
    with pytest.raises(NetBoxError, match="did not answer with JSON"):
        fetcher_for(server.port, certificates["good"][0])(Endpoint.PREFIXES, 1, 0)


def test_json_with_a_charset_is_accepted(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE, "Application/JSON; charset=utf-8"))
    assert fetcher_for(server.port, certificates["good"][0])(Endpoint.PREFIXES, 1, 0) == PAGE


def test_an_encoded_response_is_refused(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    server = serve(lambda h: send(h, 200, PAGE, Content_Encoding="gzip"))
    with pytest.raises(NetBoxError, match="encoded response"):
        fetcher_for(server.port, certificates["good"][0])(Endpoint.PREFIXES, 1, 0)


def test_a_response_over_the_byte_limit_is_aborted(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    big = json.dumps({"count": 0, "results": [], "pad": "x" * 5000}).encode()
    server = serve(lambda h: send(h, 200, big))
    with pytest.raises(NetBoxError, match="max_response_bytes"):
        fetcher_for(server.port, certificates["good"][0], max_response_bytes=1024)(
            Endpoint.PREFIXES, 1, 0
        )


def test_a_response_cut_short_is_an_error(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    def cut(h: BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", "500")
        h.end_headers()
        h.wfile.write(PAGE)
        h.close_connection = True

    server = serve(cut)
    with pytest.raises(NetBoxError, match="ended before its declared length"):
        fetcher_for(server.port, certificates["good"][0])(Endpoint.PREFIXES, 1, 0)


def test_a_server_that_does_not_answer_in_time_is_an_error(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    def slow(h: BaseHTTPRequestHandler) -> None:
        time.sleep(1.5)
        send(h, 200, PAGE)

    server = serve(slow)
    started = time.monotonic()
    with pytest.raises(NetBoxError, match="did not answer in time"):
        fetcher_for(server.port, certificates["good"][0], timeout_seconds=0.3)(
            Endpoint.PREFIXES, 1, 0
        )
    assert time.monotonic() - started < 1.2


def test_a_server_that_drips_its_answer_is_stopped_by_the_overall_deadline(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    def drip(h: BaseHTTPRequestHandler) -> None:
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", "100")
        h.end_headers()
        try:
            for _ in range(20):
                h.wfile.write(b" ")  # each byte arrives well inside the per-read time limit
                h.wfile.flush()
                time.sleep(0.15)
        except OSError:
            pass

    server = serve(drip)
    started = time.monotonic()
    with pytest.raises(NetBoxError, match="did not answer in time"):
        fetcher_for(server.port, certificates["good"][0], timeout_seconds=0.5)(
            Endpoint.PREFIXES, 1, 0
        )
    assert time.monotonic() - started < 1.5


def test_a_refused_connection_is_an_error_naming_only_the_class(
    certificates: dict[str, tuple[Path, Path]],
) -> None:
    with pytest.raises(NetBoxError, match=r"request to NetBox failed \(ConnectionRefusedError\)"):
        fetcher_for(1, certificates["good"][0], timeout_seconds=2.0)(Endpoint.PREFIXES, 1, 0)


def test_a_whole_read_through_a_real_connection(
    serve: Callable[..., TlsServer], certificates: dict[str, tuple[Path, Path]]
) -> None:
    prefixes = [prefix(f"10.{i}.0.0/16", ["production"]) for i in range(3)]
    vlans = [vlan(120, ["lab"])]

    def behave(h: BaseHTTPRequestHandler) -> None:
        path, _, query = h.path.partition("?")
        args = dict(part.split("=") for part in query.split("&"))
        items = {"/api/ipam/prefixes/": prefixes, "/api/ipam/vlans/": vlans}[path]
        start, size = int(args["offset"]), int(args["limit"])
        page = {"count": len(items), "next": None, "results": items[start : start + size]}
        send(h, 200, json.dumps(page).encode())

    server = serve(behave)
    settings = config(page_size=2)
    fetch = fetcher_for(server.port, certificates["good"][0], page_size=2)
    built = read_netbox(settings, fetch)
    assert built.address("10.2.9.9").environment == "prod"
    assert built.vlan(120).environment == "dev"
    assert [path for path, _ in server.requests] == [
        "/api/ipam/prefixes/?limit=2&offset=0",
        "/api/ipam/prefixes/?limit=2&offset=2",
        "/api/ipam/vlans/?limit=2&offset=0",
    ]
