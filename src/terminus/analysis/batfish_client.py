"""The Batfish service through its Python client (pybatfish).

This is the one module that imports the client, and it does so only when a connection is first
needed, so Terminus runs without it until analysis is asked for. Everything it sends goes to the
one configured Batfish service: configuration text of a redacted snapshot, and questions.
Environment proxy settings are switched off, so redacted configurations are never routed
through a proxy picked up from the environment.

A snapshot is written to a new owner-only temporary directory, uploaded, and the directory is
removed whatever happens. A snapshot that already exists in the service is never replaced. A
failure of the client or the service is reported by class name only, since its messages may
quote what was uploaded.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from terminus.analysis.batfish import (
    BatfishAnswerError,
    BatfishError,
    BatfishFailed,
    BatfishOptions,
    BatfishRefused,
    BatfishUnavailable,
    DeviceModel,
    FileStatus,
    InitIssue,
    InterfaceFilter,
    ParsedFile,
    clean_text,
)

CONFIG_FOLDER = "configs"
MAX_ROWS = 1_000_000  # an answer with more rows than this is not read
MAX_NAME_LENGTH = 255
MAX_JSON_DEPTH = 100  # nesting deeper than this in an answer is not read
MAX_JSON_NODES = 20_000_000  # values in one device's answer; more than this is not read
# Bulky text Batfish adds to explain a match; rule extraction never reads it.
_DROPPED_KEYS = frozenset({"traceElement", "traceElements", "vendorStructureId"})

_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.cfg")
_SNAPSHOT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_NETWORK_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
_NODE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}")

SessionFactory = Callable[..., Any]


def _pybatfish_session(**kwargs: Any) -> Any:
    try:
        from pybatfish.client.session import Session
    except ImportError:
        raise BatfishUnavailable(
            "the Batfish client library is not installed (install terminus[batfish])"
        ) from None
    return Session(**kwargs)


class PyBatfishService:
    """:class:`~terminus.analysis.batfish.BatfishService` backed by pybatfish.

    ``session_factory`` exists for tests; it is called with the pybatfish ``Session``
    arguments and must return an object with the same methods.
    """

    def __init__(
        self, options: BatfishOptions, session_factory: SessionFactory = _pybatfish_session
    ) -> None:
        self._options = options
        self._factory = session_factory
        self._session_object: Any = None

    # -- the Protocol ----------------------------------------------------------------------

    def snapshot_names(self, network: str) -> Sequence[str]:
        _check_network(network)
        session = self._session()
        names = self._call(lambda: session.list_networks())
        if network not in _strings(names, "the list of networks"):
            return ()
        self._call(lambda: session.set_network(network))
        return _strings(self._call(lambda: session.list_snapshots()), "the list of snapshots")

    def load_snapshot(self, network: str, snapshot: str, files: Mapping[str, str]) -> None:
        _check_network(network)
        _check_snapshot(snapshot)
        if not files:
            raise BatfishRefused("there is nothing to upload")
        for name in files:
            if _FILE_NAME.fullmatch(name) is None:
                raise BatfishRefused("a file name is not acceptable to upload")
        if snapshot in self.snapshot_names(network):
            raise BatfishRefused("the service already has a snapshot with that name")
        session = self._session()
        self._call(lambda: session.set_network(network))
        with _staged(snapshot, files) as folder:
            try:
                self._call(
                    lambda: session.init_snapshot(str(folder), name=snapshot, overwrite=False)
                )
            except BatfishError:
                self._discard(network, snapshot)
                raise

    def file_parse_status(self, network: str, snapshot: str) -> Sequence[ParsedFile]:
        rows = self._rows(
            network,
            snapshot,
            lambda q: q.fileParseStatus(),
            ("File_Name", "Status", "File_Format", "Nodes"),
        )
        return tuple(_parsed_file(row) for row in rows)

    def init_issues(self, network: str, snapshot: str) -> Sequence[InitIssue]:
        rows = self._rows(
            network,
            snapshot,
            lambda q: q.initIssues(),
            ("Source_Lines", "Type", "Details", "Line_Text"),
        )
        return tuple(issue for row in rows for issue in _issues(row))

    def device_model(self, network: str, snapshot: str, node: str) -> DeviceModel:
        if _NODE_NAME.fullmatch(node) is None:
            raise BatfishRefused("the device name is not acceptable")
        spec = "/^" + re.escape(node) + "$/"  # exactly this device, whatever its characters
        answer = self._answer(network, snapshot, lambda q: q.viModel(nodes=spec))
        return _device_model(node, answer)

    def delete_snapshot(self, network: str, snapshot: str) -> None:
        _check_network(network)
        _check_snapshot(snapshot)
        session = self._session()
        if network not in _strings(self._call(lambda: session.list_networks()), "networks"):
            return
        self._call(lambda: session.set_network(network))
        self._call(lambda: session.delete_snapshot(snapshot))

    # -- helpers ---------------------------------------------------------------------------

    def _session(self) -> Any:
        if self._session_object is None:
            o = self._options
            self._session_object = self._call(
                lambda: self._factory(
                    host=o.host,
                    port=o.port,
                    ssl=o.ssl,
                    verify_ssl_certs=o.verify_ssl_certs,
                    timeout=o.timeout_seconds,
                    # Proxies from the environment are switched off for the one service.
                    proxies={"http": None, "https": None},
                )
            )
        return self._session_object

    @staticmethod
    def _call[T](action: Callable[[], T]) -> T:
        """Run a client call. Errors become ours, with the class name only."""
        try:
            return action()
        except BatfishError:
            raise
        except OSError as exc:
            raise BatfishUnavailable(
                f"the Batfish service could not be reached ({type(exc).__name__})"
            ) from None
        except Exception as exc:
            raise BatfishFailed(f"the Batfish client failed ({type(exc).__name__})") from None

    def _answer(self, network: str, snapshot: str, question: Callable[[Any], Any]) -> Any:
        """The raw answer to a question (for the few that are not tables)."""
        _check_network(network)
        _check_snapshot(snapshot)
        session = self._session()
        self._call(lambda: session.set_network(network))
        return self._call(lambda: question(session.q).answer(snapshot=snapshot))

    def _rows(
        self,
        network: str,
        snapshot: str,
        question: Callable[[Any], Any],
        columns: Sequence[str],
    ) -> list[dict[str, Any]]:
        _check_network(network)
        _check_snapshot(snapshot)
        session = self._session()
        self._call(lambda: session.set_network(network))

        def ask() -> Any:
            return question(session.q).answer(snapshot=snapshot).frame()

        return _records(self._call(ask), columns)

    def _discard(self, network: str, snapshot: str) -> None:
        """Remove what a failed upload may have left, so a retry starts clean."""
        with suppress(BatfishError):
            self.delete_snapshot(network, snapshot)


@contextmanager
def _staged(snapshot: str, files: Mapping[str, str]) -> Iterator[Path]:
    """A temporary snapshot folder, ``<tmp>/<snapshot>/configs/<file>``, owner-only and removed
    on exit."""
    try:
        root = tempfile.mkdtemp(prefix="terminus-batfish-")
    except OSError as exc:
        raise BatfishFailed(f"the snapshot could not be staged ({type(exc).__name__})") from None
    try:
        folder = Path(root) / snapshot
        configs = folder / CONFIG_FOLDER
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            folder.mkdir(mode=0o700)
            configs.mkdir(mode=0o700)
            for name, text in files.items():
                with os.fdopen(os.open(configs / name, flags, 0o600), "wb") as handle:
                    handle.write(text.encode("utf-8"))
        except (OSError, UnicodeError) as exc:
            raise BatfishFailed(
                f"the snapshot could not be staged ({type(exc).__name__})"
            ) from None
        yield folder
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _check_network(name: str) -> None:
    if _NETWORK_NAME.fullmatch(name) is None:
        raise BatfishRefused("the network name is not acceptable")


def _check_snapshot(name: str) -> None:
    if _SNAPSHOT_NAME.fullmatch(name) is None:
        raise BatfishRefused("the snapshot name is not acceptable")


def _is_list(value: object) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, str | bytes)


def _strings(value: object, what: str) -> tuple[str, ...]:
    if not isinstance(value, Sequence) or isinstance(value, str | bytes):
        raise BatfishAnswerError(f"{what} is not a list of names")
    if not all(isinstance(v, str) for v in value):
        raise BatfishAnswerError(f"{what} is not a list of names")
    return tuple(value)


def _records(frame: object, columns: Sequence[str]) -> list[dict[str, Any]]:
    """The rows of an answer table, each a dict. Every wanted column must be there."""
    try:
        have = {str(c) for c in frame.columns}  # type: ignore[attr-defined]
        records = frame.to_dict("records")  # type: ignore[attr-defined]
    except Exception:
        raise BatfishAnswerError("an answer is not a table") from None
    missing = [c for c in columns if c not in have]
    if missing:
        raise BatfishAnswerError("an answer lacks the column(s) " + ", ".join(missing))
    if not isinstance(records, list) or len(records) > MAX_ROWS:
        raise BatfishAnswerError("an answer has an unexpected number of rows")
    if not all(isinstance(r, dict) for r in records):
        raise BatfishAnswerError("an answer row is not a record")
    return list(records)


def _name(value: object, what: str) -> str:
    if not isinstance(value, str) or len(value) > MAX_NAME_LENGTH:
        raise BatfishAnswerError(f"{what} is not a name")
    return clean_text(value, MAX_NAME_LENGTH)


def _parsed_file(row: Mapping[str, Any]) -> ParsedFile:
    nodes = row["Nodes"]
    if not _is_list(nodes) or not all(isinstance(n, str) for n in nodes):
        raise BatfishAnswerError("a parse result lists its devices wrongly")
    return ParsedFile(
        name=_name(row["File_Name"], "a file name"),
        status=FileStatus.of(_name(row["Status"], "a parse status")),
        file_format=_name(row["File_Format"], "a file format"),
        hostnames=tuple(clean_text(n, MAX_NAME_LENGTH) for n in nodes),
    )


def _issues(row: Mapping[str, Any]) -> list[InitIssue]:
    """One issue per file it names (one with no file if it names none)."""
    kind = clean_text(row["Type"], 80)
    detail = clean_text(row["Details"])
    text = clean_text(row["Line_Text"]) if row["Line_Text"] is not None else ""
    places = row["Source_Lines"]
    if places is None:
        places = []
    if not _is_list(places):
        raise BatfishAnswerError("an issue names its files wrongly")
    if not places:
        return [InitIssue("", kind, detail, (), text)]
    out: list[InitIssue] = []
    for place in places:
        file: Any = getattr(place, "filename", None)
        lines: Any = getattr(place, "lines", None)
        if not isinstance(file, str) or not _is_list(lines):
            raise BatfishAnswerError("an issue names its files wrongly")
        numbers = tuple(n for n in lines if isinstance(n, int) and not isinstance(n, bool))
        out.append(InitIssue(clean_text(file, MAX_NAME_LENGTH), kind, detail, numbers, text))
    return out


class _Budget:
    """How many values of an answer may still be read."""

    def __init__(self) -> None:
        self.left = MAX_JSON_NODES


def _plain(value: Any, budget: _Budget, depth: int = 0) -> Any:
    """A copy of JSON from an answer made only of dicts, lists, strings, numbers, booleans and
    None. Anything else, or anything too deep or too large, is refused."""
    budget.left -= 1
    if budget.left < 0 or depth > MAX_JSON_DEPTH:
        raise BatfishAnswerError("a device's answer is too large or too deeply nested to read")
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise BatfishAnswerError("a device's answer has a key that is not text")
            if key not in _DROPPED_KEYS:
                out[key] = _plain(item, budget, depth + 1)
        return out
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        return [_plain(item, budget, depth + 1) for item in value]
    raise BatfishAnswerError("a device's answer holds a value of an unexpected type")


def _structures(node: Mapping[str, Any], key: str) -> dict[str, Mapping[str, Any]]:
    found = node.get(key)
    if found is None:
        return {}
    if not isinstance(found, dict) or len(found) > MAX_ROWS:
        raise BatfishAnswerError(f"a device's {key} are not a table of names")
    for name, body in found.items():
        if len(name) > MAX_NAME_LENGTH or not isinstance(body, dict):
            raise BatfishAnswerError(f"a device's {key} has an entry that is not readable")
    return dict(found)


# The interface fields that hold a filter name, and whether the filter sees traffic arriving
# ("in") or leaving ("out"). The ASA access-group is the post-transformation incoming filter.
_INTERFACE_FILTERS = (
    ("incomingFilter", "in"),
    ("postTransformationIncomingFilter", "in"),
    ("outgoingFilter", "out"),
    ("preTransformationOutgoingFilter", "out"),
)
_SESSION_FILTERS = (("incomingAclName", "in"), ("outgoingAclName", "out"))


def _interface_filters(node: Mapping[str, Any]) -> tuple[InterfaceFilter, ...]:
    found: dict[tuple[str, str, str], InterfaceFilter] = {}
    for name, body in _structures(node, "interfaces").items():
        pairs: list[tuple[Any, str]] = [(body.get(field), d) for field, d in _INTERFACE_FILTERS]
        info = body.get("firewallSessionInterfaceInfo")
        if isinstance(info, Mapping):
            pairs += [(info.get(field), d) for field, d in _SESSION_FILTERS]
        for acl, direction in pairs:
            if acl is None:
                continue
            if not isinstance(acl, str) or len(acl) > MAX_NAME_LENGTH:
                raise BatfishAnswerError("an interface names its filter wrongly")
            found[(name, direction, acl)] = InterfaceFilter(name, direction, acl)
    return tuple(found[key] for key in sorted(found))


def _device_model(node: str, answer: Any) -> DeviceModel:
    """The wanted parts of one device from a ``viModel`` answer."""
    try:
        elements = answer["answerElements"]
        nodes = elements[0]["nodes"]
    except (KeyError, IndexError, TypeError):
        raise BatfishAnswerError("the model answer has an unexpected shape") from None
    if not isinstance(nodes, Mapping) or len(nodes) > 1:
        raise BatfishAnswerError("the model answer holds more than the one device asked for")
    if not nodes:
        raise BatfishAnswerError("Batfish has no model of the device")
    (reported, body), *_ = nodes.items()
    if not isinstance(reported, str) or reported.casefold() != node.casefold():
        raise BatfishAnswerError("the model answer is for another device")
    if not isinstance(body, Mapping):
        raise BatfishAnswerError("the model of a device is not readable")
    wanted = {
        key: body.get(key)
        for key in ("ipAccessLists", "zones", "ipSpaces", "interfaces")
        if body.get(key) is not None
    }
    model = _plain(wanted, _Budget())
    return DeviceModel(
        node=clean_text(reported, MAX_NAME_LENGTH),
        access_lists=_structures(model, "ipAccessLists"),
        zones=_structures(model, "zones"),
        ip_spaces=_structures(model, "ipSpaces"),
        filters=_interface_filters(model),
    )
