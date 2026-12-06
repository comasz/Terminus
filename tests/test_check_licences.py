from pathlib import Path

import pytest

import check_licences as cl

NOTICE = Path(__file__).parent.parent / "NOTICE"


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("MIT License; MIT", "allowed"),
        ("BSD-3-Clause", "allowed"),
        ("ISC License (ISCL)", "allowed"),
        ("Apache-2.0 OR BSD-2-Clause", "allowed"),
        ("Mozilla Public License 2.0 (MPL 2.0)", "allowed"),
        ("GNU General Public License v3 (GPLv3)", "denied"),
        ("AGPL-3.0-only", "denied"),
        ("GNU Lesser General Public License v3 (LGPLv3)", "lgpl"),
        ("Proprietary", "unknown"),
    ],
)
def test_classify(text: str, kind: str) -> None:
    assert cl.classify(text) == kind


def test_evaluate_reports_each_failure_kind() -> None:
    problems = cl.evaluate(
        {"a": "MIT", "b": "GPL-3.0", "c": "", "d": "LGPL-3.0", "e": "LGPL-3.0"},
        notice="This product uses e, unmodified.",
    )
    assert [p.split(":")[0] for p in problems] == ["b", "c", "d"]


def test_dev_only_exception_must_match_exactly() -> None:
    assert cl.evaluate({"typing-extensions": "PSF-2.0"}, "") == []
    assert cl.evaluate({"typing-extensions": "Other"}, "")


def test_installed_closure_passes() -> None:
    dists = cl.closure()
    assert "pytest" in dists
    licences = {n: cl.licence_of(d) for n, d in dists.items() if n != "terminus"}
    # The repository's own NOTICE must list every LGPL dependency (Paramiko).
    assert cl.evaluate(licences, NOTICE.read_text(encoding="utf-8")) == []


def test_paramiko_is_listed_in_notice() -> None:
    assert "paramiko" in cl.closure()
    assert cl.evaluate({"paramiko": "LGPL-2.1"}, NOTICE.read_text(encoding="utf-8")) == []
    assert cl.evaluate({"paramiko": "LGPL-2.1"}, "") == [
        "paramiko: LGPL dependency is not listed in NOTICE"
    ]
