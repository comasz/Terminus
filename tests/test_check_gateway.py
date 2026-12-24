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


NETBOX_HTTP = "src/terminus/envmodel/netbox_http.py"


def test_the_reviewed_exception_list_is_exactly_the_netbox_transport() -> None:
    # Adding to this list weakens the safety invariant: it needs a review, so this test must
    # change with it. Only a standard-library HTTP client may ever be named here.
    assert {str(path): names for path, names in check_gateway.ALLOWED_OUTSIDE_GATEWAY.items()} == {
        NETBOX_HTTP: frozenset({"http.client"})
    }
    for names in check_gateway.ALLOWED_OUTSIDE_GATEWAY.values():
        assert names <= check_gateway.BANNED_DOTTED
    assert (Path(__file__).resolve().parents[1] / NETBOX_HTTP).is_file()


@pytest.mark.parametrize(
    "line",
    ["import http.client", "from http.client import HTTPSConnection", "from http import client"],
)
def test_the_netbox_transport_may_import_http_client(tmp_path: Path, line: str) -> None:
    _write(tmp_path, NETBOX_HTTP, line + "\n")
    assert check_gateway.find_violations(tmp_path) == []


@pytest.mark.parametrize(
    "line",
    [
        "import urllib.request",
        "from urllib import request",
        "import requests",
        "import httpx",
        "import urllib3",
        "import aiohttp",
        "import paramiko",
        "import netmiko",
        "import ncclient",
        "import importlib\nimportlib.import_module('paramiko')",
        "__import__('requests')",
    ],
)
def test_the_exception_does_not_cover_anything_else_in_the_same_file(
    tmp_path: Path, line: str
) -> None:
    _write(tmp_path, NETBOX_HTTP, line + "\n")
    assert check_gateway.find_violations(tmp_path)


@pytest.mark.parametrize(
    "rel",
    [
        "src/terminus/envmodel/netbox.py",
        "src/terminus/envmodel/other_http.py",
        "src/terminus/envmodel/sub/netbox_http.py",
        "src/terminus/collect/netbox_http.py",
        "tests/netbox_http.py",
        "scripts/netbox_http.py",
    ],
)
def test_the_exception_covers_no_other_file(tmp_path: Path, rel: str) -> None:
    _write(tmp_path, rel, "import http.client\n")
    assert check_gateway.find_violations(tmp_path)
