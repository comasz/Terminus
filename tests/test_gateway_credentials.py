import pickle

import pytest

from terminus.gateway.credentials import (
    Credential,
    CredentialError,
    env_var_prefix,
    load_credential,
)

# Obviously fake values for tests only.
ENV = {
    "TERMINUS_CRED_FW_EDGE_USERNAME": "audit-user",
    "TERMINUS_CRED_FW_EDGE_PASSWORD": "fake-password-not-real",
    "TERMINUS_CRED_PANOS1_API_KEY": "fake-api-key-not-real",
}


def test_loads_username_and_password_by_name() -> None:
    cred = load_credential("fw-edge", ENV)
    assert (cred.username, cred.password) == ("audit-user", "fake-password-not-real")


def test_loads_api_key() -> None:
    assert load_credential("panos1", ENV).api_key == "fake-api-key-not-real"


def test_missing_password_names_variable_only() -> None:
    env = {"TERMINUS_CRED_X_USERNAME": "audit-user"}
    with pytest.raises(CredentialError) as exc:
        load_credential("x", env)
    assert "TERMINUS_CRED_X_PASSWORD" in str(exc.value)
    assert "audit-user" not in str(exc.value)


def test_missing_everything() -> None:
    with pytest.raises(CredentialError, match="TERMINUS_CRED_NOPE_USERNAME"):
        load_credential("nope", {})


@pytest.mark.parametrize("bad", ["", "a b", "x;rm", "-lead", "a" * 65, "../x"])
def test_invalid_names_rejected(bad: str) -> None:
    with pytest.raises(CredentialError):
        env_var_prefix(bad)


def test_repr_and_str_never_show_secrets() -> None:
    cred = load_credential("fw-edge", ENV)
    for text in (repr(cred), str(cred), f"{cred}", f"{cred!r}"):
        assert "fake-password-not-real" not in text
        assert "audit-user" not in text


def test_credential_cannot_be_pickled() -> None:
    with pytest.raises(TypeError):
        pickle.dumps(Credential(name="a", password="fake"))  # noqa: S106


BOTH = {
    "TERMINUS_CRED_DEV_USERNAME": "audit-user",
    "TERMINUS_CRED_DEV_PASSWORD": "fake-password-not-real",
    "TERMINUS_CRED_DEV_API_KEY": "fake-api-key-not-real",
}


def test_without_a_kind_the_api_key_wins() -> None:
    cred = load_credential("dev", BOTH)
    assert cred.api_key == "fake-api-key-not-real"
    assert cred.username == ""


def test_the_password_kind_ignores_an_api_key() -> None:
    cred = load_credential("dev", BOTH, kind="password")
    assert (cred.username, cred.password) == ("audit-user", "fake-password-not-real")
    assert cred.api_key == ""


def test_the_api_key_kind_ignores_a_password() -> None:
    cred = load_credential("dev", BOTH, kind="api_key")
    assert cred.api_key == "fake-api-key-not-real"
    assert cred.password == ""


def test_the_api_key_kind_does_not_fall_back_to_a_password() -> None:
    env = {k: v for k, v in BOTH.items() if not k.endswith("API_KEY")}
    with pytest.raises(CredentialError, match="TERMINUS_CRED_DEV_API_KEY") as info:
        load_credential("dev", env, kind="api_key")
    assert "fake-password-not-real" not in str(info.value)


def test_the_password_kind_does_not_use_an_api_key_alone() -> None:
    env = {"TERMINUS_CRED_DEV_API_KEY": "fake-api-key-not-real"}
    with pytest.raises(CredentialError) as info:
        load_credential("dev", env, kind="password")
    assert str(info.value) == "missing environment variable TERMINUS_CRED_DEV_USERNAME"
