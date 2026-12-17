"""Copied OpenBao connection-resolution rules and lookup behavior (adapted from ppzxc/vulnerability)."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from ansible_collections.ppzxc.configuration_backup.plugins.lookup.openbao_connection import (
    LookupModule as ConnectionLookup,
)
from ansible_collections.ppzxc.configuration_backup.plugins.lookup.openbao_doc import (
    LookupModule as DocLookup,
)
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.openbao_connection import (
    ConnectionResolutionError,
    connection_summary,
    preference_list,
    resolve,
)

from tests.openbao_fake import FakeOpenBao, default_store


@pytest.fixture
def store() -> dict[str, Any]:
    return default_store()


def reader(store: dict[str, Any]) -> Callable[[str, bool], Any]:
    def read(doc: str, required: bool = True) -> Any:
        if doc in store:
            return copy.deepcopy(store[doc])
        if required:
            raise ConnectionResolutionError(f"필수 문서가 없습니다: {doc}")
        return {}

    return read


def test_cisco_preference_uses_first_registered_endpoint_only(store: dict[str, Any]) -> None:
    out = resolve(reader(store), "sw-demo-1", ["ssh", "telnet"])
    assert (out["endpoint"], out["protocol"], out["port"]) == ("ssh", "ssh", 2222)
    out = resolve(reader(store), "sw-demo-1", ["https", "telnet", "ssh"])
    assert out["endpoint"] == "telnet"


def test_cisco_enable_uses_enable_credential_and_falls_back_to_login_password(store: dict[str, Any]) -> None:
    out = resolve(reader(store), "sw-demo-1", ["ssh"])
    assert out["become"] == {"method": "enable", "password": "fake-pw-enable-0011"}
    store["inventory/assets/sw-demo-1/endpoints"]["ssh"].pop("become")
    out = resolve(reader(store), "sw-demo-1", ["ssh"])
    assert out["become"] == {}


def test_cisco_via_chain_is_resolved_and_secret_free_summary_hides_secrets(store: dict[str, Any]) -> None:
    store["inventory/assets/sw-demo-1/endpoints"]["ssh"]["via"] = "fw-demo-1/https"
    out = resolve(reader(store), "sw-demo-1", ["ssh"])
    assert [(h["asset"], h["endpoint"]) for h in out["via"]] == [("fw-demo-1", "https")]
    summary = repr(connection_summary(out))
    for secret in ("fake-pw", "fake-api"):
        assert secret not in summary


def test_fortigate_resolves_https_api_token(store: dict[str, Any]) -> None:
    out = resolve(reader(store), "fw-demo-1", ["https"])
    assert out["protocol"] == "https" and out["login"] == {"mode": "token", "token": "fake-api-0012"}
    assert out["via"] == []


def test_lookup_openbao_connection_and_doc_against_fake_openbao(
    fake_openbao: FakeOpenBao, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VAULT_ROLE_ID", "fake-role")
    monkeypatch.setenv("VAULT_SECRET_ID", "fake-secret")
    monkeypatch.setenv("VAULT_ADDR", fake_openbao.url)
    for key in ("VAULT_TOKEN", "VAULT_SKIP_VERIFY", "VAULT_CACERT"):
        monkeypatch.delenv(key, raising=False)
    lookup = ConnectionLookup()
    out = lookup.run(["sw-demo-1"], {}, config={}, preference=["ssh", "telnet"])
    assert out[0]["endpoint"] == "ssh"
    assert out[0]["become"]["password"] == "fake-pw-enable-0011"

    doc = DocLookup()
    assert doc.run(["@alert"], {}, config={})[0]["url"] == "https://hooks.example.com/fake-notify-0019"
    assert doc.run(["@token"], {}, config={})[0] == "approle-issued"
    assert len(fake_openbao.logins()) == 1


def test_preference_string_and_bad_values() -> None:
    assert preference_list("ssh, telnet") == ["ssh", "telnet"]
    assert preference_list(["ssh"]) == ["ssh"]
    bad_values: tuple[object, ...] = ("", ",", [], {"a": 1}, 7, None)
    for bad in bad_values:
        with pytest.raises(ConnectionResolutionError, match="preference"):
            preference_list(bad)
