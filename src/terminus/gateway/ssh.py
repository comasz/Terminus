"""SSH transport: an interactive, read-only shell to one network device.

This module is the only place in Terminus that imports an SSH client. It is a
:class:`~terminus.gateway.session.Transport`, so a session has already judged each command
before it gets here, but the transport does not rely on that:

* **Independent last check.** ``run`` re-judges every command with the command policy and
  also requires it to be a single printable ASCII line, so a newline can never smuggle a
  second command into the shell and calling the transport directly cannot bypass the
  allowlist. Nothing is written to the channel until both checks pass.
* **Only approved bytes on the wire.** The shell is opened with no commands of its own: the
  library's platform drivers (which send ``enable``, pager and width commands unaudited)
  are not used. Everything written is an approved command plus one newline.
* **Host keys are always verified** against the operator's own known_hosts file; unknown or
  changed keys are rejected, the agent and default key files are never consulted, and no
  setting can turn this off.
* **Fail closed.** A configuration-mode prompt, a pager waiting for a key, a prompt that
  never returns, output beyond the size cap or a closed channel ends the session: after
  any of them the transport closes itself instead of trying to carry on.

Errors carry fixed text and an error class, never device output or credentials.
"""

from __future__ import annotations

import contextlib
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

import paramiko

from terminus.gateway.credentials import Credential
from terminus.gateway.policy import CommandPolicy, Vendor
from terminus.gateway.session import GatewayError
from terminus.settings import SshSettings

DEFAULT_PORT = 22
_CHUNK = 4096
_TAIL_BYTES = 1024  # how much of the end of the output is inspected for a prompt
_MAX_DRAIN_READS = 64


class TransportError(GatewayError):
    """Base class for transport failures."""


class TransportConfigError(TransportError, ValueError):
    """The transport was built with an unusable target, credential or setting."""


class UnsafeCommand(TransportError):
    """The command is not a single printable ASCII line; nothing was written."""


class CommandNotApproved(TransportError):
    """The command policy would not send this command; nothing was written."""


class NotConnected(TransportError):
    """The transport is not connected."""


class ConfigurationModePrompt(TransportError):
    """The device presented a configuration-mode prompt; the session was closed."""


class PromptNotFound(TransportError):
    """No device prompt appeared after login."""


class CommandTimeout(TransportError):
    """The prompt did not return in time; the session was closed."""


class ChannelClosed(TransportError):
    """The device closed the channel; the session was closed."""


class OutputTooLarge(TransportError):
    """The output grew past the configured cap; the session was closed."""


class PagerDetected(TransportError):
    """The device is paging its output despite the session setup; the session was closed."""


class DeviceRejectedCommand(TransportError):
    """The device answered with an error instead of output."""


class SshChannel(Protocol):
    """The byte stream of one interactive shell."""

    def settimeout(self, timeout: float | None, /) -> None: ...

    def recv(self, nbytes: int, /) -> bytes:
        """Return the next bytes, b"" once closed, or raise ``TimeoutError`` if none arrive."""
        ...

    def sendall(self, data: bytes, /) -> None: ...

    def close(self) -> None: ...


class SshConnection(Protocol):
    """A logged-in, host-key-verified SSH connection that can open one shell."""

    def open_shell(self, width: int, /) -> SshChannel: ...

    def close(self) -> None: ...


# (host, port, credential, known_hosts file, timeout seconds) -> connection
SshConnector = Callable[[str, int, Credential, Path, float], SshConnection]


class _ParamikoConnection:
    def __init__(self, client: paramiko.SSHClient) -> None:
        self._client = client

    def open_shell(self, width: int, /) -> SshChannel:
        return self._client.invoke_shell(term="vt100", width=width, height=24)

    def close(self) -> None:
        self._client.close()


def connect_with_paramiko(
    host: str, port: int, credential: Credential, known_hosts: Path, timeout: float
) -> SshConnection:
    """Open a password-authenticated connection, verifying the host key first.

    The known_hosts file must exist (a missing file is an error, never "trust everything"),
    keys not in it are rejected, and neither the SSH agent nor default key files are used.
    Kerberos (GSS) authentication and key exchange are off by default and stay off.
    """
    client = paramiko.SSHClient()
    try:
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        client.load_host_keys(str(known_hosts))
        client.connect(
            hostname=host,
            port=port,
            username=credential.username,
            password=credential.password,
            allow_agent=False,
            look_for_keys=False,
            compress=False,
            timeout=timeout,
            banner_timeout=timeout,
            auth_timeout=timeout,
        )
    except BaseException:
        client.close()
        raise
    return _ParamikoConnection(client)


# CSI and OSC escape sequences and two-character escapes.
_ESCAPES = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
# Control characters except newline and tab (a lone carriage return is dropped too).
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# A device prompt: a hostname-like token (Junos adds user@) ending in # or >.
_PROMPT = re.compile(r"[\w.\-@:/()\[\]+]{1,80}[#>]")
# A pager waiting for a key at the very end of the output.
_PAGER = re.compile(
    r"(?:--\s*more\s*--|---\(more[^)\n]*\)---|<---\s*more\s*--->)\s*$", re.IGNORECASE
)
# A parenthesised mode marker before the final character: "host(config)#", "host(config-if)#".
_CISCO_MODE_PROMPT = re.compile(r"\([^)]*\)\s*[#>]$")
_ERROR_PREFIXES = (
    "% invalid", "% incomplete", "% ambiguous", "% unknown", "% bad",
    "error:", "syntax error", "unknown command", "invalid command",
)  # fmt: skip


def clean_terminal_text(raw: str) -> str:
    """Strip escape sequences and control characters; normalise line endings to newlines."""
    return _CONTROL.sub("", _ESCAPES.sub("", raw).replace("\r\n", "\n"))


def last_line(text: str) -> str:
    """The text after the final newline with trailing whitespace removed."""
    return text.rsplit("\n", 1)[-1].rstrip()


def is_configuration_prompt(vendor: Vendor, prompt: str) -> bool:
    """True if the prompt shows a configuration, edit or other non-operational mode.

    Junos operational prompts end in ``>`` and edit mode ends in ``#``. The Cisco family
    shows its mode in parentheses before the final character.
    """
    text = prompt.rstrip()
    if vendor is Vendor.JUNOS:
        return text.endswith("#")
    return bool(_CISCO_MODE_PROMPT.search(text))


class SshTransport:
    """A read-only interactive shell to one device, bound to its vendor and policy."""

    def __init__(
        self,
        host: str,
        vendor: Vendor,
        credential: Credential,
        policy: CommandPolicy,
        settings: SshSettings,
        *,
        port: int = DEFAULT_PORT,
        connector: SshConnector = connect_with_paramiko,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if vendor is Vendor.PANOS:
            raise TransportConfigError("PAN-OS is reached through its API, not SSH")
        if (
            not host
            or len(host) > 253
            or not host.isascii()
            or not host.isprintable()
            or " " in host
        ):
            raise TransportConfigError("invalid host")
        if not 1 <= port <= 65535:
            raise TransportConfigError("invalid port")
        if not credential.username or not credential.password:
            raise TransportConfigError(
                f"credential {credential.name!r} needs a username and password for SSH"
            )
        if (
            settings.max_output_bytes <= 0
            or settings.terminal_width <= 1
            or settings.prompt_settle_seconds <= 0
        ):
            raise TransportConfigError("SSH settings must be positive")
        self._host = host
        self._port = port
        self._vendor = vendor
        self._credential = credential
        self._policy = policy
        self._settings = settings
        self._connector = connector
        self._monotonic = monotonic
        self._connection: SshConnection | None = None
        self._channel: SshChannel | None = None
        self._prompt = ""

    def __repr__(self) -> str:
        return f"SshTransport(host={self._host!r}, port={self._port}, vendor={self._vendor.value})"

    def connect(self, timeout: float) -> None:
        """Log in, open the shell and learn the device prompt. Writes nothing."""
        if self._channel is not None:
            raise TransportError("already connected")
        connection = self._connector(
            self._host, self._port, self._credential, Path(self._settings.known_hosts_path), timeout
        )
        channel: SshChannel | None = None
        try:
            channel = connection.open_shell(self._settings.terminal_width)
            banner = self._read(
                channel, self._monotonic() + timeout, prompt=None, on_timeout=PromptNotFound
            )
            prompt = last_line(banner)
            if is_configuration_prompt(self._vendor, prompt):
                raise ConfigurationModePrompt("the device opened in a configuration-mode prompt")
        except BaseException:
            _close_quietly(channel)
            _close_quietly(connection)
            raise
        self._connection, self._channel, self._prompt = connection, channel, prompt

    def run(self, command: str, timeout: float) -> str:
        """Send one approved command and return its cleaned output."""
        self._check_command(command)
        channel = self._channel
        if channel is None:
            raise NotConnected("the transport is not connected")
        try:
            self._drain(channel)
            channel.sendall(command.encode("ascii") + b"\n")
            raw = self._read(channel, self._monotonic() + timeout, prompt=self._prompt)
        except BaseException:
            self.close()  # the shell state is unknown: never reuse it
            raise
        return self._finish(raw, command)

    def close(self) -> None:
        """Close the shell and connection. Safe to call repeatedly."""
        channel, connection = self._channel, self._connection
        self._channel = self._connection = None
        self._prompt = ""
        _close_quietly(channel)
        _close_quietly(connection)

    def _check_command(self, command: str) -> None:
        if (
            not command.strip()
            or not command.isascii()
            or not command.isprintable()
            or len(command) >= self._settings.terminal_width
        ):
            raise UnsafeCommand("a command must be one printable ASCII line that fits the terminal")
        if not self._policy.is_sendable(self._vendor, command):
            raise CommandNotApproved("the command policy does not allow this command")

    def _drain(self, channel: SshChannel) -> None:
        """Discard unsolicited bytes (late prompts, console messages) before sending."""
        channel.settimeout(0.0)
        for _ in range(_MAX_DRAIN_READS):
            try:
                if not channel.recv(_CHUNK):
                    return
            except TimeoutError:
                return

    def _read(
        self,
        channel: SshChannel,
        deadline: float,
        prompt: str | None,
        on_timeout: type[TransportError] = CommandTimeout,
    ) -> str:
        """Read until the prompt is back (or, with ``prompt=None``, a prompt appears)."""
        raw = bytearray()
        tail = ""
        while True:
            remaining = deadline - self._monotonic()
            if remaining <= 0:
                raise on_timeout("the prompt did not return in time")
            at_prompt = self._at_prompt(tail, prompt)
            channel.settimeout(
                min(remaining, self._settings.prompt_settle_seconds) if at_prompt else remaining
            )
            try:
                chunk = channel.recv(_CHUNK)
            except TimeoutError:
                if at_prompt:
                    return clean_terminal_text(raw.decode("utf-8", errors="replace"))
                continue
            if not chunk:
                raise ChannelClosed("the device closed the channel")
            raw += chunk
            if len(raw) > self._settings.max_output_bytes:
                raise OutputTooLarge("the output is larger than the configured limit")
            tail = clean_terminal_text(raw[-_TAIL_BYTES:].decode("utf-8", errors="replace"))
            if _PAGER.search(tail):
                raise PagerDetected("the device is waiting at a pager prompt")

    @staticmethod
    def _at_prompt(tail: str, prompt: str | None) -> bool:
        line = last_line(tail)
        if prompt is None:
            return bool(_PROMPT.fullmatch(line))
        return line == prompt

    def _finish(self, text: str, command: str) -> str:
        lines = text.split("\n")
        if lines and last_line(text) == self._prompt:
            lines.pop()
        if lines and lines[0].strip().endswith(command.strip()):
            lines.pop(0)  # the terminal's echo of the command
        output = "\n".join(line.rstrip() for line in lines).strip("\n")
        first = output.lstrip().split("\n", 1)[0].lower()
        if first.startswith(_ERROR_PREFIXES):
            raise DeviceRejectedCommand("the device reported an error for the command")
        return output


def _close_quietly(resource: SshChannel | SshConnection | None) -> None:
    """Close best-effort: a failure to close must never mask the error being handled."""
    if resource is not None:
        with contextlib.suppress(Exception):
            resource.close()
