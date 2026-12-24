"""The HTTPS transport for reading NetBox: one verified GET per page, nothing else.

NetBox is an inventory system, not a device on the audited network, so it is not reached through
the device gateway. This module is the only place outside ``terminus.gateway`` that may import an
HTTP client (``http.client``); ``scripts/check_gateway.py`` lists it by name as a reviewed
exception, and the exception covers only that one standard-library module in this one file.

What keeps it narrow:

* Only ``GET``, and only two fixed paths (``/api/ipam/prefixes/`` and ``/api/ipam/vlans/``) built
  from the endpoint and two integers. No caller can ask for another path, method or header.
* HTTPS only, with the certificate chain and host name always verified (TLS 1.2 or later). With a
  CA file, only that file is trusted. There is no setting that turns verification off.
* Redirects are never followed and no proxy is used, so the token goes to the configured host
  and nowhere else. A redirect is an error.
* The token is read from the environment variable the settings name, sent in one header, and
  never put in an error, a repr or a log line.
* The whole request has one deadline, and a response is cut off at ``max_response_bytes``.
"""

from __future__ import annotations

import http.client
import os
import ssl
import time
from collections.abc import Callable, Mapping
from urllib.parse import urlsplit

from terminus.envmodel.netbox import Endpoint, NetBoxConfig, NetBoxError, check_netbox_url

_PATHS: dict[Endpoint, str] = {
    Endpoint.PREFIXES: "/api/ipam/prefixes/",
    Endpoint.VLANS: "/api/ipam/vlans/",
}
_CHUNK = 65536
_MAX_TOKEN_LENGTH = 512


def build_tls_context(ca_file: str = "") -> ssl.SSLContext:
    """A client context that always verifies the certificate chain and the host name.

    With a CA file, only that file is trusted; without one, the system trust store is used.
    """
    try:
        context = ssl.create_default_context(cafile=ca_file or None)
    except (OSError, ssl.SSLError):
        raise NetBoxError("the NetBox CA file could not be read") from None
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if context.verify_mode is not ssl.CERT_REQUIRED or not context.check_hostname:
        raise NetBoxError("TLS verification could not be enabled")
    return context


def read_token(config: NetBoxConfig, environ: Mapping[str, str]) -> str:
    """The API token from the environment variable the settings name.

    Errors name the variable, never its value.
    """
    name = config.settings.token_env
    value = environ.get(name, "").strip()
    if not value:
        raise NetBoxError(f"the environment variable {name} holds no NetBox token")
    if (
        len(value) > _MAX_TOKEN_LENGTH
        or not value.isascii()
        or not value.isprintable()
        or " " in value
    ):
        raise NetBoxError(f"the environment variable {name} does not hold a usable token")
    return value


class HttpsPageFetcher:
    """Fetches NetBox pages over verified HTTPS. Make one with :func:`make_page_fetcher`."""

    def __init__(
        self,
        config: NetBoxConfig,
        token: str,
        *,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        reason = check_netbox_url(config.settings.url)
        if reason is not None:
            raise NetBoxError(f"the NetBox address {reason}")
        parts = urlsplit(config.settings.url)
        if parts.hostname is None:  # check_netbox_url has refused this already
            raise NetBoxError("the NetBox address must name a host")
        self._host = parts.hostname
        self._port = parts.port or 443
        self._base = parts.path.rstrip("/")
        self._timeout = config.settings.timeout_seconds
        self._max_bytes = config.settings.max_response_bytes
        self._context = build_tls_context(config.settings.ca_file_path)
        self._monotonic = monotonic
        # NetBox's newer tokens ("nbt_...") use the Bearer scheme, the older ones "Token".
        scheme = "Bearer" if token.startswith("nbt_") else "Token"
        self._headers = {
            "Accept": "application/json",
            "Authorization": f"{scheme} {token}",
            "Connection": "close",
            "User-Agent": "terminus",
        }

    def __repr__(self) -> str:
        return f"HttpsPageFetcher(host={self._host!r}, port={self._port})"

    def __call__(self, endpoint: Endpoint, limit: int, offset: int) -> bytes:
        path = _PATHS.get(endpoint)
        if path is None:
            raise NetBoxError("not an endpoint Terminus reads")
        for number in (limit, offset):
            if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number <= 10**9:
                raise NetBoxError("the page limit and offset must be whole numbers")
        target = f"{self._base}{path}?limit={limit}&offset={offset}"
        deadline = self._monotonic() + self._timeout
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=self._timeout, context=self._context
        )
        try:
            connection.connect()  # handshake: chain and host name are verified here
            self._limit_time(connection, deadline)
            connection.request("GET", target, headers=self._headers)
            response = connection.getresponse()
            self._check_response(response)
            return self._read_body(connection, response, deadline)
        except NetBoxError:
            raise
        except ssl.SSLCertVerificationError:
            raise NetBoxError("the NetBox certificate was not accepted") from None
        except TimeoutError:
            raise NetBoxError("NetBox did not answer in time") from None
        except (OSError, http.client.HTTPException) as exc:
            raise NetBoxError(f"the request to NetBox failed ({type(exc).__name__})") from None
        finally:
            connection.close()

    @staticmethod
    def _check_response(response: http.client.HTTPResponse) -> None:
        status = response.status
        if status != 200:
            hint = " (check the token)" if status in (401, 403) else ""
            if 300 <= status < 400:
                hint = " (redirects are not followed)"
            raise NetBoxError(f"NetBox answered with status {status}{hint}")
        kind = (response.getheader("Content-Type") or "").split(";")[0].strip().lower()
        if kind != "application/json":
            raise NetBoxError("NetBox did not answer with JSON")
        encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
        if encoding != "identity":
            raise NetBoxError("NetBox sent an encoded response that Terminus did not ask for")

    def _limit_time(self, connection: http.client.HTTPSConnection, deadline: float) -> None:
        remaining = deadline - self._monotonic()
        if remaining <= 0:
            raise NetBoxError("NetBox did not answer in time")
        if connection.sock is not None:
            connection.sock.settimeout(remaining)

    def _read_body(
        self,
        connection: http.client.HTTPSConnection,
        response: http.client.HTTPResponse,
        deadline: float,
    ) -> bytes:
        body = bytearray()
        while True:
            self._limit_time(connection, deadline)
            chunk = response.read1(_CHUNK)  # at most one read, so a slow sender cannot stall us
            if not chunk:
                break
            body += chunk
            if len(body) > self._max_bytes:
                raise NetBoxError("NetBox response is larger than max_response_bytes")
        declared = response.getheader("Content-Length")
        if (
            declared is not None
            and declared.isascii()
            and declared.isdigit()
            and len(body) != int(declared)
        ):
            raise NetBoxError("the NetBox response ended before its declared length")
        return bytes(body)


def make_page_fetcher(
    config: NetBoxConfig, environ: Mapping[str, str] | None = None
) -> HttpsPageFetcher:
    """A fetcher for the configured NetBox, with the token read from the environment now.

    Sends nothing until it is called.
    """
    if not config.enabled:
        raise NetBoxError("NetBox is not enabled in the settings")
    token = read_token(config, os.environ if environ is None else environ)
    return HttpsPageFetcher(config, token)
