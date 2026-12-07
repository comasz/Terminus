"""PAN-OS XML API transport: read-only requests to one firewall's management interface.

Together with the SSH transport this is the only code that talks to a device. It is a
:class:`~terminus.gateway.session.Transport`, so a session has already judged each command
before it gets here, but the transport does not rely on that:

* **Independent last check.** ``run`` re-judges every command with the command policy and
  requires a single printable ASCII line. Nothing is sent until that passes.
* **A strict mapper, not a pass-through.** A command is turned into an API request only if it
  has one of three shapes: ``config show|get <xpath>``, ``export configuration`` or
  ``op show ...``. The xpath must be a plain element path with ``[@name='...']`` predicates,
  and an operational command is built as one chain of nested elements under ``<show>``. The
  command text is never passed on as raw query or XML text, so it cannot add parameters,
  actions or sibling elements. Anything else, even if the policy allowed it (for example an
  ``op ping`` entry added to an allowlist), is refused.
* **The final query is checked again.** Before sending, the encoded query is parsed back and
  must be exactly one of the same three read-only shapes in canonical form. A bug in the
  mapper therefore cannot put a write action, a second ``cmd`` or an API key on the wire.
* **GET only, key in a header.** The API key travels in the ``X-PAN-KEY`` header and never in
  the URL, so it cannot end up in a log line, an error message or a proxy's access log.
* **TLS is always verified.** The certificate chain and the host name are checked against the
  operating system's trust store, or against only the operator's CA file when one is set;
  there is no setting, argument or fallback that turns this off. Plain HTTP is never used,
  redirects are never followed, and environment proxies are never consulted.
* **Responses are validated.** The body is capped, read against a deadline, checked for
  completeness and well-formed XML (a document type declaration is refused), and must report
  ``status="success"``. A truncated configuration is an error, never a short answer.

Errors carry fixed text and an error class, never device output, commands or credentials.
The returned text is the device's raw response; redaction is the collector's next step.
"""

from __future__ import annotations

import http.client
import re
import ssl
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol
from urllib.parse import parse_qsl, quote, urlencode
from xml.parsers import expat

from terminus.gateway.credentials import Credential
from terminus.gateway.policy import CommandPolicy, Vendor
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
from terminus.settings import PanosApiSettings

DEFAULT_PORT = 443
API_PATH = "/api/"
KEY_HEADER = "X-PAN-KEY"

_CHUNK = 65536
_MAX_COMMAND_LENGTH = 2048
_MAX_XPATH_LENGTH = 1024
_MAX_OP_WORDS = 10
_MAX_QUERY_FIELDS = 8

_API_KEY = re.compile(r"[A-Za-z0-9+/=_.\-]{1,4096}")
# /config, then element steps; a step may carry one [@name='value'] predicate. No functions,
# unions, wildcards, axes or whitespace.
_XPATH = re.compile(r"/config(?:/[A-Za-z][A-Za-z0-9_\-]*(?:\[@name='[A-Za-z0-9_.:\-]+'\])?)*")
_ELEMENT = re.compile(r"[a-z][a-z0-9\-]*")
_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:\-]*")
# Words in an operational command that are an argument (the text of the element before),
# not a nested element: "show interface all" is <show><interface>all</interface></show>.
_TEXT_ARGUMENTS = frozenset({"all"})
_CONFIG_READ_ACTIONS = frozenset({"show", "get"})
_OP_TOKEN = re.compile(r"<(/?)([a-z][a-z0-9\-]*)>|([A-Za-z0-9][A-Za-z0-9_./:\-]*)")
_MAX_OP_DEPTH = 12


class UnsupportedCommand(TransportError):
    """The command is not one of the read-only API request shapes; nothing was sent."""


class ApiConnectionError(TransportError):
    """The HTTPS request could not be completed (network error or truncated response)."""


class TlsVerificationFailed(TransportError):
    """The device's certificate was not accepted; nothing was sent."""


class ApiHttpError(TransportError):
    """The device answered with an HTTP status other than 200."""


class MalformedResponse(TransportError):
    """The response was not complete, well-formed XML of the expected kind."""


class Expect(StrEnum):
    """What a successful response to a request looks like."""

    RESPONSE = "response"  # <response status="success">...
    EXPORT = "export"  # the same, or the exported <config> document itself


@dataclass(frozen=True)
class ApiCall:
    """A read-only API request: ordered query parameters and the response to expect."""

    params: tuple[tuple[str, str], ...]
    expect: Expect


@dataclass(frozen=True)
class ApiRequest:
    """One HTTPS GET. ``headers`` holds the API key, so it is kept out of ``repr``."""

    host: str
    port: int
    target: str  # path and query; never contains the API key
    headers: Mapping[str, str] = field(repr=False)
    timeout: float
    max_bytes: int


@dataclass(frozen=True)
class ApiResponse:
    """The HTTP status and the (already size-capped) body."""

    status: int
    body: bytes = field(repr=False)


class ApiFetcher(Protocol):
    """Performs one HTTPS GET, with certificate verification, and returns the response."""

    def __call__(self, request: ApiRequest, /) -> ApiResponse: ...


def build_tls_context(ca_file: str = "") -> ssl.SSLContext:
    """A client context that always verifies the certificate chain and the host name.

    With a CA file, only that file is trusted; without one, the system trust store is used.
    """
    context = ssl.create_default_context(cafile=ca_file or None)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if context.verify_mode is not ssl.CERT_REQUIRED or not context.check_hostname:
        raise TransportConfigError("TLS verification could not be enabled")
    return context


class HttpsFetcher:
    """The default fetcher: a verified HTTPS GET with a size cap and an overall deadline."""

    def __init__(
        self, ca_file: str = "", *, monotonic: Callable[[], float] = time.monotonic
    ) -> None:
        self._context = build_tls_context(ca_file)
        self._monotonic = monotonic

    def __call__(self, request: ApiRequest, /) -> ApiResponse:
        deadline = self._monotonic() + request.timeout
        connection = http.client.HTTPSConnection(
            request.host, request.port, timeout=request.timeout, context=self._context
        )
        try:
            connection.connect()  # handshake: chain and host name are verified here
            self._limit_time(connection, deadline)
            connection.request("GET", request.target, headers=dict(request.headers))
            response = connection.getresponse()
            body = self._read_body(connection, response, request.max_bytes, deadline)
            return ApiResponse(response.status, body)
        except TransportError:
            raise
        except ssl.SSLCertVerificationError:
            raise TlsVerificationFailed("the device certificate was not accepted") from None
        except TimeoutError:
            raise CommandTimeout("the device did not answer in time") from None
        except (OSError, http.client.HTTPException) as exc:
            raise ApiConnectionError(f"the HTTPS request failed ({type(exc).__name__})") from None
        finally:
            connection.close()

    def _limit_time(self, connection: http.client.HTTPSConnection, deadline: float) -> None:
        remaining = deadline - self._monotonic()
        if remaining <= 0:
            raise CommandTimeout("the device did not answer in time")
        if connection.sock is not None:
            connection.sock.settimeout(remaining)

    def _read_body(
        self,
        connection: http.client.HTTPSConnection,
        response: http.client.HTTPResponse,
        max_bytes: int,
        deadline: float,
    ) -> bytes:
        body = bytearray()
        while True:
            self._limit_time(connection, deadline)
            chunk = response.read1(_CHUNK)  # at most one read, so a slow sender cannot stall us
            if not chunk:
                break
            body += chunk
            if len(body) > max_bytes:
                raise OutputTooLarge("the response is larger than the configured limit")
        declared = response.getheader("Content-Length")
        if (
            declared is not None
            and declared.isascii()
            and declared.isdigit()
            and len(body) != int(declared)
        ):
            raise ApiConnectionError("the response ended before its declared length")
        return bytes(body)


def build_call(command: str) -> ApiCall:
    """Map an approved command to a read-only API request, or raise :class:`UnsupportedCommand`.

    The three shapes (the verbs are case-insensitive, the xpath is not)::

        config show|get <xpath>   -> type=config&action=show|get&xpath=<xpath>
        export configuration      -> type=export&category=configuration
        op show <words...>        -> type=op&cmd=<show><word>...</word></show>
    """
    words = command.split()
    kind = words[0].lower() if words else ""
    if kind == "config":
        if len(words) != 3 or words[1].lower() not in _CONFIG_READ_ACTIONS:
            raise UnsupportedCommand("config requests are 'show' or 'get' with one xpath")
        xpath = words[2]
        if len(xpath) > _MAX_XPATH_LENGTH or not _XPATH.fullmatch(xpath):
            raise UnsupportedCommand("the xpath is not a plain element path")
        params = (("type", "config"), ("action", words[1].lower()), ("xpath", xpath))
        return ApiCall(params, Expect.RESPONSE)
    if kind == "export":
        if len(words) != 2 or words[1].lower() != "configuration":
            raise UnsupportedCommand("only the configuration can be exported")
        return ApiCall((("type", "export"), ("category", "configuration")), Expect.EXPORT)
    if kind == "op":
        return ApiCall((("type", "op"), ("cmd", _op_xml(words[1:]))), Expect.RESPONSE)
    raise UnsupportedCommand("only config, export and op show requests are supported")


def _op_xml(words: list[str]) -> str:
    """Build ``<show><a><b>text</b></a></show>`` from the words after ``op``."""
    if len(words) < 2 or words[0].lower() != "show" or len(words) > _MAX_OP_WORDS:
        raise UnsupportedCommand("operational requests must be 'show' commands with a subject")
    names: list[str] = []
    text = ""
    for index, word in enumerate(words):
        lowered = word.lower()
        if text:
            raise UnsupportedCommand("nothing can follow the argument of an operational command")
        if _ELEMENT.fullmatch(lowered) and lowered not in _TEXT_ARGUMENTS:
            names.append(lowered)
        elif index > 1 and _VALUE.fullmatch(word):  # an argument needs an element to sit in
            text = lowered if lowered in _TEXT_ARGUMENTS else word
        else:
            raise UnsupportedCommand("an operational command word is not usable")
    opening = "".join(f"<{name}>" for name in names)
    closing = "".join(f"</{name}>" for name in reversed(names))
    return f"{opening}{text}{closing}"


def check_wire_query(query: str) -> None:
    """Raise :class:`UnsafeCommand` unless ``query`` is exactly one read-only API request.

    This re-parses the final, encoded query rather than trusting the code that built it, so
    it is the last line of defence between the mapper and the network. The query must also
    be in canonical encoding, and may not repeat or add a parameter (in particular never
    ``key``: the API key is sent in a header).
    """
    try:
        pairs = parse_qsl(
            query, keep_blank_values=True, strict_parsing=True, max_num_fields=_MAX_QUERY_FIELDS
        )
    except ValueError:
        raise UnsafeCommand("the API query could not be parsed") from None
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names) or urlencode(pairs, quote_via=quote) != query:
        raise UnsafeCommand("the API query is not in canonical form")
    fields = dict(pairs)
    kind = fields.get("type")
    if kind == "config":
        valid = (
            set(fields) == {"type", "action", "xpath"}
            and fields["action"] in _CONFIG_READ_ACTIONS
            and len(fields["xpath"]) <= _MAX_XPATH_LENGTH
            and _XPATH.fullmatch(fields["xpath"]) is not None
        )
    elif kind == "export":
        valid = fields == {"type": "export", "category": "configuration"}
    elif kind == "op":
        valid = set(fields) == {"type", "cmd"} and _is_show_chain(fields["cmd"])
    else:
        valid = False
    if not valid:
        raise UnsafeCommand("the API query is not a read-only request")


def _is_show_chain(cmd: str) -> bool:
    """True for one chain of nested elements rooted at ``<show>``, with optional end text.

    The chain has at least one element below ``<show>``, and text may only sit in an element
    below ``<show>``.
    """
    stack: list[str] = []
    deepest = 0
    closing = False  # once an element has been closed, only closing tags may follow
    text_seen = False
    first = ""
    position = 0
    while position < len(cmd):
        token = _OP_TOKEN.match(cmd, position)
        if token is None:
            return False
        position = token.end()
        slash, name, text = token.groups()
        if text:
            if closing or text_seen or len(stack) < 2:
                return False
            text_seen = True
        elif slash:
            closing = True
            if not stack or stack.pop() != name:
                return False
        else:
            if closing or text_seen:
                return False
            if not stack:
                first = name
            stack.append(name)
            deepest = max(deepest, len(stack))
            if len(stack) > _MAX_OP_DEPTH:
                return False
    return not stack and closing and first == "show" and deepest >= 2


def inspect_xml(body: bytes) -> tuple[str, dict[str, str]]:
    """Check that ``body`` is complete, well-formed XML without a DTD; return the root.

    Parsing streams through the whole document without building a tree, so a large
    configuration costs little memory, and a document type declaration (the way to build an
    entity-expansion bomb) is refused before any entity can be defined.
    """
    roots: list[tuple[str, dict[str, str]]] = []
    parser = expat.ParserCreate()

    def on_start(name: str, attributes: dict[str, str]) -> None:
        roots.append((name, attributes))
        parser.StartElementHandler = None  # only the root is needed

    def refuse_dtd(*_: object) -> None:
        raise MalformedResponse("the response declares a document type")

    parser.StartElementHandler = on_start
    parser.StartDoctypeDeclHandler = refuse_dtd
    parser.EntityDeclHandler = refuse_dtd
    try:
        parser.Parse(body, True)
    except expat.ExpatError:
        raise MalformedResponse("the response is not complete, well-formed XML") from None
    if not roots:  # expat already refuses an empty document; this keeps a failure typed
        raise MalformedResponse("the response has no root element")
    return roots[0]


def interpret_response(response: ApiResponse, expect: Expect, max_bytes: int) -> str:
    """Return the response text if it is a successful answer to the request, else raise."""
    if response.status != 200:
        raise ApiHttpError(f"the device answered HTTP {response.status}")
    if len(response.body) > max_bytes:
        raise OutputTooLarge("the response is larger than the configured limit")
    root, attributes = inspect_xml(response.body)
    if root == "response":
        if attributes.get("status") != "success":
            raise DeviceRejectedCommand(_error_text(attributes))
    elif not (root == "config" and expect is Expect.EXPORT):
        raise MalformedResponse("the response is not the expected kind of document")
    try:
        return response.body.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise MalformedResponse("the response is not UTF-8 text") from None


def _error_text(attributes: Mapping[str, str]) -> str:
    code = attributes.get("code", "")
    if code.isascii() and code.isdigit() and len(code) <= 4:
        return f"the device reported an API error (code {code})"
    return "the device reported an API error"


class PanosApiTransport:
    """Read-only access to one PAN-OS firewall through its XML API."""

    def __init__(
        self,
        host: str,
        credential: Credential,
        policy: CommandPolicy,
        settings: PanosApiSettings,
        *,
        port: int = DEFAULT_PORT,
        fetcher: ApiFetcher | None = None,
    ) -> None:
        validate_host(host)
        validate_port(port)
        if not _API_KEY.fullmatch(credential.api_key):
            raise TransportConfigError(
                f"credential {credential.name!r} needs a valid API key for the PAN-OS API"
            )
        if settings.max_output_bytes <= 0:
            raise TransportConfigError("API settings must be positive")
        self._host = host
        self._port = port
        self._credential = credential
        self._policy = policy
        self._settings = settings
        self._configured_fetcher = fetcher
        self._active: ApiFetcher | None = None

    def __repr__(self) -> str:
        return f"PanosApiTransport(host={self._host!r}, port={self._port})"

    def connect(self, timeout: float) -> None:
        """Prepare to send requests. Sends nothing: every request is an audited command.

        A bad CA file shows up here; an unreachable device or a rejected key shows up on the
        first command, where the session audits it.
        """
        del timeout  # nothing is opened
        if self._active is not None:
            raise TransportError("already connected")
        fetcher = self._configured_fetcher
        if fetcher is None:
            try:
                fetcher = HttpsFetcher(self._settings.ca_file_path)
            except (OSError, ssl.SSLError):
                raise TransportConfigError("the CA file could not be loaded") from None
        self._active = fetcher

    def run(self, command: str, timeout: float) -> str:
        """Send one approved command as a read-only API request and return the response text."""
        self._check_command(command)
        fetcher = self._active
        if fetcher is None:
            raise NotConnected("the transport is not connected")
        if timeout <= 0:
            raise TransportConfigError("the timeout must be positive")
        call = build_call(command)
        query = urlencode(call.params, quote_via=quote)
        check_wire_query(query)
        request = ApiRequest(
            host=self._host,
            port=self._port,
            target=f"{API_PATH}?{query}",
            headers={
                KEY_HEADER: self._credential.api_key,
                "Accept": "application/xml",
                "User-Agent": "terminus",
            },
            timeout=timeout,
            max_bytes=self._settings.max_output_bytes,
        )
        return interpret_response(fetcher(request), call.expect, self._settings.max_output_bytes)

    def close(self) -> None:
        """Forget the connection state. Safe to call repeatedly."""
        self._active = None

    def _check_command(self, command: str) -> None:
        if (
            not command.strip()
            or not command.isascii()
            or not command.isprintable()
            or len(command) > _MAX_COMMAND_LENGTH
        ):
            raise UnsafeCommand("a command must be one short printable ASCII line")
        if not self._policy.is_sendable(Vendor.PANOS, command):
            raise CommandNotApproved("the command policy does not allow this command")
