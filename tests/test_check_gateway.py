from pathlib import Path

import pytest

import check_gateway


def _write(root: Path, rel: str, body: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def test_repo_is_clean() -> None:
    assert check_gateway.find_violations(Path(__file__).resolve().parents[1]) == []


@pytest.mark.parametrize(
    "line",
    [
        "import paramiko",
        "import netmiko.cisco",
        "from scrapli import Scrapli",
        "from ncclient import manager",
        "import asyncssh",
        "import requests",
        "from httpx import Client",
        "import http.client",
        "from urllib import request as r\nimport urllib.request",
        "import importlib\nimportlib.import_module('paramiko')",
        "__import__('netmiko')",
    ],
)
def test_banned_import_outside_gateway_is_found(tmp_path: Path, line: str) -> None:
    _write(tmp_path, "src/terminus/collect/bad.py", line + "\n")
    found = check_gateway.find_violations(tmp_path)
    assert found
    assert "src/terminus/collect/bad.py" in found[0]


def test_gateway_package_may_import_clients(tmp_path: Path) -> None:
    _write(tmp_path, "src/terminus/gateway/ssh.py", "import paramiko\n")
    assert check_gateway.find_violations(tmp_path) == []


def test_tests_and_scripts_are_also_checked(tmp_path: Path) -> None:
    _write(tmp_path, "tests/test_x.py", "import requests\n")
    _write(tmp_path, "scripts/x.py", "import ncclient\n")
    assert len(check_gateway.find_violations(tmp_path)) == 2


def test_names_in_strings_and_comments_are_ignored(tmp_path: Path) -> None:
    _write(tmp_path, "src/terminus/api/ok.py", '# import paramiko\nNAME = "netmiko"\nimport json\n')
    assert check_gateway.find_violations(tmp_path) == []


def test_main_exit_codes(tmp_path: Path) -> None:
    _write(tmp_path, "src/terminus/api/ok.py", "import json\n")
    assert check_gateway.main([str(tmp_path)]) == 0
    _write(tmp_path, "src/terminus/api/bad.py", "import paramiko\n")
    assert check_gateway.main([str(tmp_path)]) == 1
