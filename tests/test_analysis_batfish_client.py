import copy
import os
import stat
import sys
import tempfile
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from terminus.analysis.batfish import (
    MAX_ISSUE_TEXT,
    BatfishAnswerError,
    BatfishFailed,
    BatfishOptions,
    BatfishRefused,
    BatfishService,
    BatfishUnavailable,
    FileStatus,
    InitIssue,
    InterfaceFilter,
    ParsedFile,
    load_batfish_options,
)
from terminus.analysis.batfish_client import PyBatfishService
from terminus.settings import BatfishSettings, Settings

SECRET = "SYNTHETIC-fake-secret-text"  # noqa: S105 (in fake client messages, to prove it is not repeated)


@dataclass(frozen=True)
class Place:
    """Stands in for pybatfish's FileLines."""

    filename: str
    lines: list[int]


class Nodes(tuple[str, ...]):
    """A sequence that is not a list, like the wrappers pybatfish puts in answers."""


@dataclass
class FakeFrame:
    columns: list[str]
    rows: list[dict[str, Any]]

    def to_dict(self, orient: str) -> list[dict[str, Any]]:
        assert orient == "records"
        return self.rows


STATUS_COLUMNS = ["File_Name", "Status", "File_Format", "Nodes"]
ISSUE_COLUMNS = ["Nodes", "Source_Lines", "Type", "Details", "Line_Text", "Parser_Context"]


@dataclass
class FakeSession:
    kwargs: dict[str, Any]
    networks: dict[str, set[str]] = field(default_factory=dict)
    network: str | None = None
    uploads: list[dict[str, Any]] = field(default_factory=list)
    deleted: list[tuple[str, str]] = field(default_factory=list)
    status_frame: FakeFrame = field(default_factory=lambda: FakeFrame(STATUS_COLUMNS, []))
    issue_frame: FakeFrame = field(default_factory=lambda: FakeFrame(ISSUE_COLUMNS, []))
    fail_upload: Exception | None = None
    asked: list[tuple[str, str | None, str | None]] = field(default_factory=list)
    model_answer: Any = None
    model_nodes: list[str] = field(default_factory=list)

    def list_networks(self) -> list[str]:
        return sorted(self.networks)

    def set_network(self, name: str) -> str:
        self.networks.setdefault(name, set())
        self.network = name
        return name

    def list_snapshots(self) -> list[str]:
        assert self.network is not None
        return sorted(self.networks[self.network])

    def init_snapshot(self, upload: str, name: str, overwrite: bool = False) -> str:
        assert self.network is not None
        folder = Path(upload)
        record: dict[str, Any] = {"name": name, "overwrite": overwrite, "path": folder, "files": {}}
        record["folder_mode"] = stat.S_IMODE(folder.stat().st_mode)
        record["configs_mode"] = stat.S_IMODE((folder / "configs").stat().st_mode)
        for entry in (folder / "configs").iterdir():
            record["files"][entry.name] = (
                entry.read_text(encoding="utf-8"),
                stat.S_IMODE(entry.stat().st_mode),
            )
        record["top"] = sorted(p.name for p in folder.iterdir())
        self.uploads.append(record)
        self.networks[self.network].add(name)  # a failed upload may leave a snapshot behind
        if self.fail_upload is not None:
            raise self.fail_upload
        return name

    def delete_snapshot(self, name: str) -> None:
        assert self.network is not None
        self.networks[self.network].discard(name)
        self.deleted.append((self.network, name))

    @property
    def q(self) -> "FakeSession":
        return self

    def fileParseStatus(self) -> "Asked":  # noqa: N802
        return Asked(self, "fileParseStatus", self.status_frame)

    def initIssues(self) -> "Asked":  # noqa: N802
        return Asked(self, "initIssues", self.issue_frame)

    def viModel(self, nodes: str) -> "AskedModel":  # noqa: N802
        self.model_nodes.append(nodes)
        return AskedModel(self)


@dataclass
class Asked:
    session: FakeSession
    question: str
    table: FakeFrame

    def answer(self, snapshot: str | None = None) -> "Asked":
        self.session.asked.append((self.question, snapshot, self.session.network))
        return self

    def frame(self) -> FakeFrame:
        return self.table


@dataclass
class AskedModel:
    session: FakeSession

    def answer(self, snapshot: str | None = None) -> Any:
        self.session.asked.append(("viModel", snapshot, self.session.network))
        return self.session.model_answer


class Harness:
    def __init__(self, options: BatfishOptions) -> None:
        self.options = options
        self.sessions: list[FakeSession] = []
        self.factory_error: Exception | None = None
        self.service: BatfishService = PyBatfishService(options, self._factory)

    def _factory(self, **kwargs: Any) -> FakeSession:
        if self.factory_error is not None:
            raise self.factory_error
        session = FakeSession(kwargs)
        self.sessions.append(session)
        return session

    @property
    def session(self) -> FakeSession:
        assert len(self.sessions) == 1
        return self.sessions[0]


@pytest.fixture
def options() -> BatfishOptions:
    return load_batfish_options(Settings())


@pytest.fixture
def harness(options: BatfishOptions) -> Harness:
    return Harness(options)


FILES = {"rtr1.cfg": "hostname rtr1\n", "srx1.cfg": "set system host-name srx1\n"}
SNAP = "20261231T020000Z"


# -- connecting -------------------------------------------------------------------------------


def test_nothing_connects_until_asked(harness: Harness) -> None:
    assert harness.sessions == []


def test_the_session_uses_the_settings_and_ignores_proxies(options: BatfishOptions) -> None:
    custom = replace(
        options,
        host="bf.example.com",
        port=9999,
        ssl=True,
        verify_ssl_certs=True,
        timeout_seconds=30.0,
    )
    harness = Harness(custom)
    harness.service.snapshot_names("terminus")
    assert harness.session.kwargs == {
        "host": "bf.example.com",
        "port": 9999,
        "ssl": True,
        "verify_ssl_certs": True,
        "timeout": 30.0,
        "proxies": {"http": None, "https": None},
    }


def test_one_session_serves_every_call(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.service.snapshot_names("terminus")
    harness.service.load_snapshot("terminus", SNAP, FILES)
    harness.service.file_parse_status("terminus", SNAP)
    assert len(harness.sessions) == 1


def test_an_unreachable_service_is_unavailable(harness: Harness) -> None:
    harness.factory_error = ConnectionError(f"cannot reach {SECRET}")
    with pytest.raises(BatfishUnavailable) as caught:
        harness.service.snapshot_names("terminus")
    assert "ConnectionError" in str(caught.value)
    assert SECRET not in str(caught.value)
    assert caught.value.__cause__ is None


def test_a_missing_client_library_is_unavailable(
    options: BatfishOptions, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(sys.modules, "pybatfish.client.session", None)
    with pytest.raises(BatfishUnavailable, match="not installed"):
        PyBatfishService(options).snapshot_names("terminus")


def test_a_client_failure_is_reported_by_class_only(harness: Harness) -> None:
    harness.factory_error = KeyError(SECRET)
    with pytest.raises(BatfishFailed) as caught:
        harness.service.snapshot_names("terminus")
    assert str(caught.value) == "the Batfish client failed (KeyError)"


# -- snapshot names ---------------------------------------------------------------------------


def test_a_missing_network_has_no_snapshots_and_is_not_created(harness: Harness) -> None:
    assert list(harness.service.snapshot_names("terminus")) == []
    assert harness.session.networks == {}


def test_existing_snapshots_are_listed(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.networks["terminus"] = {"b", "a"}
    harness.session.networks["other"] = {"zzz"}
    assert list(harness.service.snapshot_names("terminus")) == ["a", "b"]


@pytest.mark.parametrize("network", ["", "1net", "a/b", "a b", "../x", "n" * 65, "net\n"])
def test_a_bad_network_name_is_refused_before_connecting(harness: Harness, network: str) -> None:
    for call in (
        lambda: harness.service.snapshot_names(network),
        lambda: harness.service.load_snapshot(network, SNAP, FILES),
        lambda: harness.service.file_parse_status(network, SNAP),
        lambda: harness.service.init_issues(network, SNAP),
        lambda: harness.service.delete_snapshot(network, SNAP),
    ):
        with pytest.raises(BatfishRefused):
            call()
    assert harness.sessions == []


@pytest.mark.parametrize("snapshot", ["", "-x", "a/b", "a.b", "..", "a b", "s" * 129, "s\n"])
def test_a_bad_snapshot_name_is_refused_before_connecting(harness: Harness, snapshot: str) -> None:
    for call in (
        lambda: harness.service.load_snapshot("terminus", snapshot, FILES),
        lambda: harness.service.file_parse_status("terminus", snapshot),
        lambda: harness.service.init_issues("terminus", snapshot),
        lambda: harness.service.delete_snapshot("terminus", snapshot),
    ):
        with pytest.raises(BatfishRefused):
            call()
    assert harness.sessions == []


# -- uploading --------------------------------------------------------------------------------


def test_files_are_staged_under_configs_and_uploaded_once(harness: Harness) -> None:
    harness.service.load_snapshot("terminus", SNAP, FILES)
    [upload] = harness.session.uploads
    assert upload["name"] == SNAP
    assert upload["overwrite"] is False
    assert upload["top"] == ["configs"]
    assert {n: text for n, (text, _) in upload["files"].items()} == FILES
    assert harness.session.network == "terminus"
    assert SNAP in harness.session.networks["terminus"]


def test_the_staged_files_are_private_and_then_removed(harness: Harness) -> None:
    harness.service.load_snapshot("terminus", SNAP, FILES)
    [upload] = harness.session.uploads
    assert upload["folder_mode"] == 0o700
    assert upload["configs_mode"] == 0o700
    assert {mode for _, mode in upload["files"].values()} == {0o600}
    assert not upload["path"].exists()
    assert not upload["path"].parent.exists()  # the temporary root is gone too


def test_non_ascii_text_is_written_as_utf8(harness: Harness) -> None:
    harness.service.load_snapshot("terminus", SNAP, {"a.cfg": "description caf\u00e9\n"})
    assert harness.session.uploads[0]["files"]["a.cfg"][0] == "description caf\u00e9\n"


def test_the_staging_area_is_the_system_temporary_directory(
    harness: Harness, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    harness.service.load_snapshot("terminus", SNAP, FILES)
    assert harness.session.uploads[0]["path"].is_relative_to(tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".cfg",
        "a",
        "a.txt",
        "../a.cfg",
        "a/b.cfg",
        "/etc/a.cfg",
        ".hidden.cfg",
        "a b.cfg",
        "a\n.cfg",
        "a\x00.cfg",
        "x" * 300 + ".cfg",
    ],
)
def test_a_file_name_that_could_leave_the_folder_is_refused(harness: Harness, name: str) -> None:
    with pytest.raises(BatfishRefused):
        harness.service.load_snapshot("terminus", SNAP, {name: "x"})
    assert harness.sessions == []


def test_nothing_to_upload_is_refused(harness: Harness) -> None:
    with pytest.raises(BatfishRefused):
        harness.service.load_snapshot("terminus", SNAP, {})
    assert harness.sessions == []


def test_a_snapshot_that_exists_is_never_replaced(harness: Harness) -> None:
    harness.service.load_snapshot("terminus", SNAP, FILES)
    with pytest.raises(BatfishRefused, match="already"):
        harness.service.load_snapshot("terminus", SNAP, {"x.cfg": "other"})
    assert len(harness.session.uploads) == 1
    assert harness.session.deleted == []  # the existing snapshot is left alone


def test_a_failed_upload_is_cleaned_up_and_reported_by_class(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.fail_upload = RuntimeError(f"bad line: {SECRET}")
    with pytest.raises(BatfishFailed) as caught:
        harness.service.load_snapshot("terminus", SNAP, FILES)
    assert SECRET not in str(caught.value)
    assert "RuntimeError" in str(caught.value)
    assert harness.session.deleted == [("terminus", SNAP)]
    assert not harness.session.uploads[0]["path"].exists()
    assert SNAP not in harness.session.networks["terminus"]


def test_an_unreachable_service_during_upload_is_unavailable(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.fail_upload = TimeoutError()
    with pytest.raises(BatfishUnavailable):
        harness.service.load_snapshot("terminus", SNAP, FILES)


def test_the_staging_area_is_removed_when_writing_fails(
    harness: Harness, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    real_open = os.open

    def failing_open(path: Any, flags: int, mode: int = 0o777, **kw: Any) -> int:
        if str(path).endswith("srx1.cfg"):
            raise OSError("disk full")
        return real_open(path, flags, mode, **kw)

    monkeypatch.setattr(os, "open", failing_open)
    with pytest.raises(BatfishFailed, match="OSError"):
        harness.service.load_snapshot("terminus", SNAP, FILES)
    assert list(tmp_path.iterdir()) == []
    assert harness.session.uploads == []


# -- answers ----------------------------------------------------------------------------------


def status_row(**changes: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "File_Name": "configs/rtr1.cfg",
        "Status": "PASSED",
        "File_Format": "CISCO_IOS",
        "Nodes": Nodes(("rtr1",)),
    }
    row.update(changes)
    return row


def issue_row(**changes: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "Nodes": None,
        "Source_Lines": [Place("configs/rtr1.cfg", [11, 12])],
        "Type": "Parse warning",
        "Details": "This syntax is unrecognized",
        "Line_Text": "frobnicate the widgets",
        "Parser_Context": "[stanza]",
    }
    row.update(changes)
    return row


def test_parse_status_rows_become_typed_results(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.status_frame = FakeFrame(
        STATUS_COLUMNS,
        [
            status_row(),
            status_row(
                File_Name="configs/pa1.cfg",
                Status="PARTIALLY_UNRECOGNIZED",
                File_Format="PALO_ALTO",
                Nodes=["pa1"],
            ),
            status_row(
                File_Name="configs/e.cfg", Status="EMPTY", File_Format="EMPTY", Nodes=Nodes()
            ),
            status_row(File_Name="configs/n.cfg", Status="SURPRISE", File_Format="X", Nodes=[]),
        ],
    )
    result = harness.service.file_parse_status("terminus", SNAP)
    assert result == (
        ParsedFile("configs/rtr1.cfg", FileStatus.PASSED, "CISCO_IOS", ("rtr1",)),
        ParsedFile("configs/pa1.cfg", FileStatus.PARTIALLY_UNRECOGNIZED, "PALO_ALTO", ("pa1",)),
        ParsedFile("configs/e.cfg", FileStatus.EMPTY, "EMPTY", ()),
        ParsedFile("configs/n.cfg", FileStatus.OTHER, "X", ()),
    )
    assert harness.session.asked == [("fileParseStatus", SNAP, "terminus")]


def test_the_question_is_asked_of_the_named_snapshot_and_network(harness: Harness) -> None:
    harness.service.init_issues("terminus", SNAP)
    harness.service.file_parse_status("terminus", "other-snap")
    assert harness.session.asked == [
        ("initIssues", SNAP, "terminus"),
        ("fileParseStatus", "other-snap", "terminus"),
    ]


def test_issue_rows_become_typed_issues_one_per_file(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.issue_frame = FakeFrame(
        ISSUE_COLUMNS,
        [
            issue_row(),
            issue_row(
                Source_Lines=[Place("configs/a.cfg", [3]), Place("configs/b.cfg", [])],
                Line_Text=None,
            ),
            issue_row(
                Source_Lines=[], Type="Parse status", Details="File is empty", Line_Text=None
            ),
            issue_row(Source_Lines=None, Details="x"),
        ],
    )
    issues = harness.service.init_issues("terminus", SNAP)
    assert issues == (
        InitIssue(
            "configs/rtr1.cfg",
            "Parse warning",
            "This syntax is unrecognized",
            (11, 12),
            "frobnicate the widgets",
        ),
        InitIssue("configs/a.cfg", "Parse warning", "This syntax is unrecognized", (3,), ""),
        InitIssue("configs/b.cfg", "Parse warning", "This syntax is unrecognized", (), ""),
        InitIssue("", "Parse status", "File is empty", (), ""),
        InitIssue("", "Parse warning", "x", (), "frobnicate the widgets"),
    )


def test_text_from_an_answer_is_made_printable_and_short(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.issue_frame = FakeFrame(
        ISSUE_COLUMNS,
        [issue_row(Line_Text="a\x1b[31m\nb" + "z" * 1000, Details="d\x00" + "y" * 1000)],
    )
    [issue] = harness.service.init_issues("terminus", SNAP)
    assert issue.text.startswith("a?[31m?b")
    assert len(issue.text) == MAX_ISSUE_TEXT
    assert issue.detail.startswith("d?")
    assert len(issue.detail) == MAX_ISSUE_TEXT


@pytest.mark.parametrize("missing", STATUS_COLUMNS)
def test_a_parse_status_table_missing_a_column_is_refused(harness: Harness, missing: str) -> None:
    harness.service.snapshot_names("terminus")
    columns = [c for c in STATUS_COLUMNS if c != missing]
    harness.session.status_frame = FakeFrame(columns, [])
    with pytest.raises(BatfishAnswerError, match=missing):
        harness.service.file_parse_status("terminus", SNAP)


@pytest.mark.parametrize("missing", ["Source_Lines", "Type", "Details", "Line_Text"])
def test_an_issue_table_missing_a_column_is_refused(harness: Harness, missing: str) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.issue_frame = FakeFrame([c for c in ISSUE_COLUMNS if c != missing], [])
    with pytest.raises(BatfishAnswerError, match=missing):
        harness.service.init_issues("terminus", SNAP)


@pytest.mark.parametrize(
    "row",
    [
        status_row(File_Name=None),
        status_row(File_Name=5),
        status_row(File_Name="x" * 300),
        status_row(Status=None),
        status_row(File_Format=3),
        status_row(Nodes="rtr1"),
        status_row(Nodes=None),
        status_row(Nodes=[1]),
    ],
)
def test_a_malformed_parse_status_row_is_refused(harness: Harness, row: dict[str, Any]) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.status_frame = FakeFrame(STATUS_COLUMNS, [row])
    with pytest.raises(BatfishAnswerError):
        harness.service.file_parse_status("terminus", SNAP)


@pytest.mark.parametrize(
    "row",
    [
        issue_row(Source_Lines="configs/a.cfg"),
        issue_row(Source_Lines=[Place("a", [1]), "plain text"]),
        issue_row(Source_Lines=[Place(5, [1])]),  # type: ignore[arg-type]
        issue_row(Source_Lines=[Place("a", "1")]),  # type: ignore[arg-type]
    ],
)
def test_a_malformed_issue_row_is_refused(harness: Harness, row: dict[str, Any]) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.issue_frame = FakeFrame(ISSUE_COLUMNS, [row])
    with pytest.raises(BatfishAnswerError):
        harness.service.init_issues("terminus", SNAP)


def test_line_numbers_must_be_whole_numbers(harness: Harness) -> None:
    mixed: Any = [1, True, "2", 3.5, 4]
    harness.service.snapshot_names("terminus")
    harness.session.issue_frame = FakeFrame(
        ISSUE_COLUMNS, [issue_row(Source_Lines=[Place("a", mixed)])]
    )
    [issue] = harness.service.init_issues("terminus", SNAP)
    assert issue.lines == (1, 4)


@pytest.mark.parametrize("answer", [None, "text", 5, [1, 2]])
def test_an_answer_that_is_not_a_table_is_refused(harness: Harness, answer: Any) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.status_frame = answer
    with pytest.raises(BatfishAnswerError, match="not a table"):
        harness.service.file_parse_status("terminus", SNAP)


def test_a_table_whose_rows_are_not_records_is_refused(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.status_frame = FakeFrame(STATUS_COLUMNS, ["row"])  # type: ignore[list-item]
    with pytest.raises(BatfishAnswerError):
        harness.service.file_parse_status("terminus", SNAP)


def test_a_table_that_is_not_a_list_of_rows_is_refused(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    frame = FakeFrame(STATUS_COLUMNS, [])
    frame.rows = {"a": 1}  # type: ignore[assignment]
    harness.session.status_frame = frame
    with pytest.raises(BatfishAnswerError):
        harness.service.file_parse_status("terminus", SNAP)


@pytest.mark.parametrize("listing", [None, "terminus", [1], 5])
def test_a_list_of_networks_that_is_not_names_is_refused(
    options: BatfishOptions, listing: Any
) -> None:
    class Odd(FakeSession):
        def list_networks(self) -> Any:
            return listing

    service = PyBatfishService(options, lambda **kw: Odd(kw))
    with pytest.raises(BatfishAnswerError):
        service.snapshot_names("terminus")


def test_a_real_table_from_pandas_is_read(harness: Harness) -> None:
    pandas = pytest.importorskip("pandas")
    harness.service.snapshot_names("terminus")
    frame = pandas.DataFrame(
        {
            "File_Name": ["configs/rtr1.cfg"],
            "Status": ["PASSED"],
            "File_Format": ["CISCO_IOS"],
            "Nodes": [["rtr1"]],
        }
    )
    harness.session.status_frame = frame
    assert harness.service.file_parse_status("terminus", SNAP) == (
        ParsedFile("configs/rtr1.cfg", FileStatus.PASSED, "CISCO_IOS", ("rtr1",)),
    )


# -- deleting ---------------------------------------------------------------------------------


def test_a_snapshot_is_deleted_from_its_network(harness: Harness) -> None:
    harness.service.load_snapshot("terminus", SNAP, FILES)
    harness.service.delete_snapshot("terminus", SNAP)
    assert harness.session.deleted == [("terminus", SNAP)]
    assert list(harness.service.snapshot_names("terminus")) == []


def test_deleting_from_a_missing_network_does_nothing(harness: Harness) -> None:
    harness.service.delete_snapshot("terminus", SNAP)
    assert harness.session.deleted == []
    assert harness.session.networks == {}


def test_the_default_settings_point_at_this_machine_only() -> None:
    defaults = BatfishSettings()
    assert defaults.host == "localhost"
    assert defaults.ssl is False


def test_an_answer_with_too_many_rows_is_not_read(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("terminus.analysis.batfish_client.MAX_ROWS", 2)
    harness.service.snapshot_names("terminus")
    harness.session.status_frame = FakeFrame(STATUS_COLUMNS, [status_row()] * 2)
    assert len(harness.service.file_parse_status("terminus", SNAP)) == 2
    harness.session.status_frame = FakeFrame(STATUS_COLUMNS, [status_row()] * 3)
    with pytest.raises(BatfishAnswerError, match="rows"):
        harness.service.file_parse_status("terminus", SNAP)


# -- one device's model -----------------------------------------------------------------------

LINE = {
    "class": "org.batfish.datamodel.ExprAclLine",
    "action": "PERMIT",
    "name": "permit tcp any host 192.0.2.9 eq 443",
    "matchCondition": {"class": "org.batfish.datamodel.acl.TrueExpr"},
    "traceElement": {"fragments": [{"text": "a long explanation"}]},
    "vendorStructureId": {"filename": "configs/asa1.cfg"},
}


def answer(node: str = "asa1", **parts: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "name": node,
        "routingPolicies": {"huge": {"not": "read"}},
        "ipAccessLists": {"OUT": {"name": "OUT", "lines": [LINE]}},
        "zones": {"dmz": {"name": "dmz", "interfaces": ["outside"]}},
        "ipSpaces": {"web": {"class": "org.batfish.datamodel.EmptyIpSpace"}},
        "interfaces": {
            "outside": {
                "postTransformationIncomingFilter": "OUT",
                "preTransformationOutgoingFilter": "~COMBINED_OUTGOING_ACL~outside~",
                "incomingFilter": None,
                "firewallSessionInterfaceInfo": {"incomingAclName": None},
            }
        },
    }
    body.update(parts)
    return {"answerElements": [{"class": "VIModelAnswerElement", "nodes": {node: body}}]}


def test_the_wanted_parts_of_a_device_are_read(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer()
    model = harness.service.device_model("terminus", SNAP, "asa1")
    assert model.node == "asa1"
    assert list(model.access_lists) == ["OUT"]
    assert model.zones == {"dmz": {"name": "dmz", "interfaces": ["outside"]}}
    assert list(model.ip_spaces) == ["web"]
    assert model.filters == (
        InterfaceFilter("outside", "in", "OUT"),
        InterfaceFilter("outside", "out", "~COMBINED_OUTGOING_ACL~outside~"),
    )


def test_explanatory_text_is_dropped_and_other_parts_are_not_kept(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer()
    model = harness.service.device_model("terminus", SNAP, "asa1")
    line = model.access_lists["OUT"]["lines"][0]
    assert "traceElement" not in line and "vendorStructureId" not in line
    assert line["name"] == LINE["name"]
    assert not hasattr(model, "routingPolicies")


def test_the_question_names_exactly_one_device(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer("fw-1.example.com")
    harness.service.device_model("terminus", SNAP, "fw-1.example.com")
    assert harness.session.model_nodes == [r"/^fw\-1\.example\.com$/"]
    assert ("viModel", SNAP, "terminus") in harness.session.asked


def test_an_answer_for_another_device_is_refused(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer("other")
    with pytest.raises(BatfishAnswerError, match="another device"):
        harness.service.device_model("terminus", SNAP, "asa1")


def test_the_answer_may_spell_the_name_in_another_case(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer("asa1")
    assert harness.service.device_model("terminus", SNAP, "ASA1").node == "asa1"


def test_an_answer_with_two_devices_is_refused(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    both = answer("asa1")
    both["answerElements"][0]["nodes"]["asa2"] = {}
    harness.session.model_answer = both
    with pytest.raises(BatfishAnswerError, match="more than the one"):
        harness.service.device_model("terminus", SNAP, "asa1")


def test_an_answer_with_no_device_is_refused(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = {"answerElements": [{"nodes": {}}]}
    with pytest.raises(BatfishAnswerError, match="no model"):
        harness.service.device_model("terminus", SNAP, "asa1")


@pytest.mark.parametrize(
    "raw",
    [
        None,
        [],
        "text",
        {},
        {"answerElements": []},
        {"answerElements": [{}]},
        {"answerElements": [3]},
    ],
)
def test_an_answer_of_the_wrong_shape_is_refused(harness: Harness, raw: Any) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = raw
    with pytest.raises(BatfishAnswerError):
        harness.service.device_model("terminus", SNAP, "asa1")


@pytest.mark.parametrize(
    "part",
    [
        {"ipAccessLists": []},
        {"ipAccessLists": {"OUT": "text"}},
        {"zones": {"z": []}},
        {"ipSpaces": "x"},
        {"interfaces": {"i": "x"}},
        {"interfaces": {"i": {"incomingFilter": 3}}},
        {"interfaces": {"i": {"incomingFilter": ["a"]}}},
        {"ipAccessLists": {"x" * 256: {}}},
        {"ipAccessLists": {"OUT": {"lines": [{"a": {1: "non-text key"}}]}}},
        {"ipAccessLists": {"OUT": {"lines": [{"a": object()}]}}},
        {"ipAccessLists": {"OUT": {"lines": [{"a": b"bytes"}]}}},
    ],
)
def test_a_part_that_is_not_readable_refuses_the_answer(harness: Harness, part: Any) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer(**part)
    with pytest.raises(BatfishAnswerError):
        harness.service.device_model("terminus", SNAP, "asa1")


def test_deeply_nested_answers_are_refused(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    deep: Any = {"class": "x"}
    for _ in range(150):
        deep = {"conjuncts": [deep]}
    harness.session.model_answer = answer(ipAccessLists={"OUT": {"lines": [deep]}})
    with pytest.raises(BatfishAnswerError, match="too large or too deeply"):
        harness.service.device_model("terminus", SNAP, "asa1")


def test_too_many_values_are_refused(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("terminus.analysis.batfish_client.MAX_JSON_NODES", 20)
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer()
    with pytest.raises(BatfishAnswerError, match="too large"):
        harness.service.device_model("terminus", SNAP, "asa1")


def test_the_copy_is_independent_of_the_answer(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    raw = answer()
    keep = copy.deepcopy(raw)
    harness.session.model_answer = raw
    model = harness.service.device_model("terminus", SNAP, "asa1")
    raw["answerElements"][0]["nodes"]["asa1"]["zones"]["dmz"]["interfaces"].append("x")
    assert model.zones["dmz"]["interfaces"] == ["outside"]
    assert keep["answerElements"][0]["nodes"]["asa1"]["zones"]["dmz"]["interfaces"] == ["outside"]


def test_a_device_without_these_parts_has_none(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = {"answerElements": [{"nodes": {"r": {"name": "r"}}}]}
    model = harness.service.device_model("terminus", SNAP, "r")
    assert (model.access_lists, model.zones, model.ip_spaces, model.filters) == ({}, {}, {}, ())


def test_the_filters_of_every_interface_are_listed_once_in_order(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")
    harness.session.model_answer = answer(
        interfaces={
            "b": {"incomingFilter": "A", "firewallSessionInterfaceInfo": {"incomingAclName": "A"}},
            "a": {"outgoingFilter": "B", "firewallSessionInterfaceInfo": {"outgoingAclName": "C"}},
        }
    )
    model = harness.service.device_model("terminus", SNAP, "asa1")
    assert model.filters == (
        InterfaceFilter("a", "out", "B"),
        InterfaceFilter("a", "out", "C"),
        InterfaceFilter("b", "in", "A"),
    )


@pytest.mark.parametrize("node", ["", "-x", "a b", "a/b", "a\n", ".x", "n" * 256, "a|b", "a(b"])
def test_a_bad_device_name_is_refused_before_connecting(harness: Harness, node: str) -> None:
    with pytest.raises(BatfishRefused):
        harness.service.device_model("terminus", SNAP, node)
    assert harness.sessions == []


def test_a_bad_network_or_snapshot_is_refused_before_connecting(harness: Harness) -> None:
    with pytest.raises(BatfishRefused):
        harness.service.device_model("1bad", SNAP, "asa1")
    with pytest.raises(BatfishRefused):
        harness.service.device_model("terminus", "a/b", "asa1")
    assert harness.sessions == []


def test_a_model_question_failure_is_reported_by_class_only(harness: Harness) -> None:
    harness.service.snapshot_names("terminus")

    def boom(nodes: str) -> None:
        raise KeyError(SECRET)

    harness.session.viModel = boom  # type: ignore[method-assign,assignment]
    with pytest.raises(BatfishFailed) as caught:
        harness.service.device_model("terminus", SNAP, "asa1")
    assert SECRET not in str(caught.value)
    assert "KeyError" in str(caught.value)
