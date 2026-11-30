import importlib

import pytest

import terminus

MODULES = [
    "gateway", "redact", "collect", "envmodel", "register",
    "analysis", "flows", "findings", "api",
]  # fmt: skip


def test_version_is_set() -> None:
    assert terminus.__version__


@pytest.mark.parametrize("name", MODULES)
def test_module_boundaries_exist(name: str) -> None:
    assert importlib.import_module(f"terminus.{name}").__doc__
