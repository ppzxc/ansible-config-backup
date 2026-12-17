"""Copied OpenBao reader boundary tests (adapted from ppzxc/vulnerability)."""

from __future__ import annotations

import http.server
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import openbao, openbao_http
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.openbao import (
    DEFAULT_DOCS,
    LOGIN_MARGIN,
    LOGIN_TTL,
    OpenBaoError,
    Reader,
    doc_path,
)

from tests.openbao_fake import APPROLE_TOKEN, ROLE_ID, SECRET_ID, FakeOpenBao

ENV = {"VAULT_ROLE_ID": ROLE_ID, "VAULT_SECRET_ID": SECRET_ID}


def _reader(fake: FakeOpenBao, token: str = "", env: dict[str, str] | None = None, **cfg: Any) -> Reader:
    return Reader(fake.config(**cfg), token=token, env=ENV if env is None else env)


def test_reads_send_namespace_and_kv2_data_path(fake_openbao: FakeOpenBao) -> None:
    doc = _reader(fake_openbao).read("inventory/assets/sw-demo-1/endpoints")
    assert doc["ssh"]["address"] == "192.0.2.13"
    (read,) = fake_openbao.reads()
    assert (read.namespace, read.mount, read.doc) == ("infra", "inventory", "assets/sw-demo-1/endpoints")
    assert read.path == "/v1/inventory/data/assets/sw-demo-1/endpoints"


def test_missing_document_fails_unless_optional_and_denied_always_fails(fake_openbao: FakeOpenBao) -> None:
    reader = _reader(fake_openbao)
    with pytest.raises(OpenBaoError, match="inventory/assets/missing/endpoints"):
        reader.read("inventory/assets/missing/endpoints")
    assert reader.read("inventory/assets/missing/endpoints", required=False) == {}
    fake_openbao.deny("secrets", "services/rustfs/config_backup")
    with pytest.raises(OpenBaoError) as err:
        _reader(fake_openbao).read("secrets/services/rustfs/config_backup", required=False)
    assert "403" in str(err.value) and "permission denied" not in str(err.value)


def test_unknown_mount_refused_before_request(fake_openbao: FakeOpenBao) -> None:
    with pytest.raises(OpenBaoError, match="마운트"):
        _reader(fake_openbao).read("secret/hosts/a")
    assert fake_openbao.requests == []


def test_reader_is_memoized_and_returns_copies(fake_openbao: FakeOpenBao) -> None:
    reader = _reader(fake_openbao)
    first = reader.read("inventory/assets/sw-demo-1/endpoints")
    first["ssh"]["address"] = "mutated"
    assert reader.read("inventory/assets/sw-demo-1/endpoints")["ssh"]["address"] == "192.0.2.13"
    assert [r.doc for r in fake_openbao.reads()] == ["assets/sw-demo-1/endpoints"]


def test_approle_credentials_come_only_from_environment(fake_openbao: FakeOpenBao) -> None:
    with pytest.raises(OpenBaoError, match="VAULT_ROLE_ID"):
        Reader(fake_openbao.config(), env={}).read("inventory/assets/sw-demo-1/endpoints")
    assert fake_openbao.requests == []


@pytest.mark.parametrize("key", ["role_id", "secret_id", "token", "vault_role_id", "vault_secret_id", "vault_token"])
def test_credentials_in_config_block_are_refused_without_echo(key: str) -> None:
    with pytest.raises(OpenBaoError, match="환경 변수") as err:
        Reader({"addr": "http://127.0.0.1:1", key: "leaky-value-123"}, env=ENV)
    assert "leaky-value-123" not in str(err.value)


def test_no_default_address_and_plain_vault_token_is_not_a_way_in(fake_openbao: FakeOpenBao) -> None:
    with pytest.raises(OpenBaoError, match="VAULT_ADDR"):
        Reader({}, env=ENV)
    with pytest.raises(OpenBaoError, match="AppRole"):
        Reader(fake_openbao.config(), env={"VAULT_TOKEN": "operator-token"}).read(
            "inventory/assets/sw-demo-1/endpoints"
        )


def test_login_sends_namespace_and_body_never_appears_in_errors(fake_openbao: FakeOpenBao) -> None:
    _reader(fake_openbao).token()
    (login,) = fake_openbao.logins()
    assert login.namespace == "infra" and login.body == {"role_id": ROLE_ID, "secret_id": SECRET_ID}
    with pytest.raises(OpenBaoError) as err:
        Reader(fake_openbao.config(), env={"VAULT_ROLE_ID": "wrong", "VAULT_SECRET_ID": "wrong-secret"}).token()
    assert "400" in str(err.value) and "wrong-secret" not in str(err.value)


def test_expired_shared_token_is_renewed_once(fake_openbao: FakeOpenBao) -> None:
    reader = _reader(fake_openbao, token="expired-token")
    assert reader.read("inventory/assets/sw-demo-1/endpoints")["ssh"]["port"] == 2222
    reader.read("inventory/assets/fw-demo-1/endpoints")
    assert len(fake_openbao.logins()) == 1
    assert [r.token for r in fake_openbao.reads()] == ["expired-token", APPROLE_TOKEN, APPROLE_TOKEN]


def test_policy_denial_is_not_hidden_by_retry(fake_openbao: FakeOpenBao) -> None:
    fake_openbao.deny("secrets", "services/rustfs/config_backup")
    with pytest.raises(OpenBaoError, match=r"secrets/services/rustfs/config_backup.*403"):
        _reader(fake_openbao, token=APPROLE_TOKEN).read("secrets/services/rustfs/config_backup")
    assert len(fake_openbao.logins()) == 1


def test_cached_login_older_than_ttl_minus_margin_is_dropped(
    fake_openbao: FakeOpenBao, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr(openbao, "_now", lambda: clock[0])
    _reader(fake_openbao).token()
    clock[0] += LOGIN_TTL - LOGIN_MARGIN - 1
    _reader(fake_openbao).token()
    assert len(fake_openbao.logins()) == 1
    clock[0] += 2
    _reader(fake_openbao).read("inventory/assets/sw-demo-1/endpoints")
    assert len(fake_openbao.logins()) == 2


def test_https_verification_defaults_on_and_can_be_turned_off() -> None:
    addr = {"addr": "https://127.0.0.1:1"}
    assert Reader(addr, env={}).verify is True
    assert Reader({**addr, "validate_certs": False}, env={}).verify is False
    assert Reader({**addr, "validate_certs": "false"}, env={}).verify is False
    assert Reader(addr, env={"VAULT_SKIP_VERIFY": "true"}).verify is False
    assert Reader({**addr, "cacert": "/etc/pki/ca.pem"}, env={}).cacert == "/etc/pki/ca.pem"


def test_unreadable_ca_file_is_openbao_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    with pytest.raises(OpenBaoError, match=r"bad\.pem"):
        Reader({"addr": "https://127.0.0.1:1", "cacert": str(bad)}, env=ENV).read(
            "inventory/assets/sw-demo-1/endpoints"
        )


def test_alert_document_path_and_override() -> None:
    assert doc_path({}, "alert") == DEFAULT_DOCS["alert"] == "secrets/services/alert/notify"
    assert doc_path({"docs": {"alert": "secrets/services/alert/other"}}, "alert") == "secrets/services/alert/other"
    with pytest.raises(OpenBaoError, match="nope"):
        doc_path({}, "nope")


class _Server:
    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        self.srv = HTTPServer(("127.0.0.1", 0), handler)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class _RetryHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a: Any) -> None:
        pass

    def do_GET(self) -> None:
        srv: Any = self.server
        srv.hits += 1
        if srv.hits <= srv.fail_times:
            self.send_response(429)
            if srv.retry_after is not None:
                self.send_header("Retry-After", srv.retry_after)
            self.end_headers()
            return
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def retry_server() -> Iterator[Any]:
    srv: Any = http.server.HTTPServer(("127.0.0.1", 0), _RetryHandler)
    srv.hits, srv.fail_times, srv.retry_after = 0, 0, "0"
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _url(srv: Any) -> str:
    return f"http://127.0.0.1:{srv.server_address[1]}/v1/x"


def test_429_is_retried_until_success(retry_server: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(openbao_http, "_sleep", waits.append)
    retry_server.fail_times = 3
    with openbao_http.open_request(urllib.request.Request(_url(retry_server))) as r:
        assert r.status == 200
    assert retry_server.hits == 4 and len(waits) == 3


def test_retry_wait_follows_retry_after_but_is_capped(retry_server: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(openbao_http, "_sleep", waits.append)
    retry_server.fail_times, retry_server.retry_after = 1, "999"
    with openbao_http.open_request(urllib.request.Request(_url(retry_server))):
        pass
    assert waits == [openbao_http.MAX_WAIT_429]


def test_gives_up_after_limit_and_other_errors_are_not_retried(
    retry_server: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(openbao_http, "_sleep", lambda s: None)
    retry_server.fail_times = 10**6
    with pytest.raises(urllib.error.HTTPError) as exc:
        openbao_http.open_request(urllib.request.Request(_url(retry_server)))
    assert exc.value.code == 429 and retry_server.hits == openbao_http.RETRIES_429 + 1
    monkeypatch.setattr(openbao_http, "_sleep", lambda s: pytest.fail("must not retry"))
    with pytest.raises(urllib.error.HTTPError) as exc:
        openbao_http.open_request(urllib.request.Request(_url(retry_server), method="DELETE"))
    assert exc.value.code == 501


@pytest.fixture
def redirect_pair() -> Iterator[tuple[_Server, list[dict[str, Any]]]]:
    seen: list[dict[str, Any]] = []

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _rec(self) -> None:
            seen.append({"path": self.path, "token": self.headers.get("X-Vault-Token")})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        do_GET = do_POST = _rec

    b = _Server(Target)

    class Source(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _redir(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(307)
            self.send_header("Location", b.url + self.path)
            self.end_headers()

        do_GET = do_POST = _redir

    a = _Server(Source)
    yield a, seen
    a.close()
    b.close()


def test_reader_never_follows_redirect_with_token_or_approle_body(
    redirect_pair: tuple[_Server, list[dict[str, Any]]],
) -> None:
    a, seen = redirect_pair
    with pytest.raises(OpenBaoError, match="307"):
        Reader({"addr": a.url}, env=ENV).read("inventory/assets/sw-demo-1/endpoints")
    with pytest.raises(OpenBaoError, match="활성 노드"):
        Reader({"addr": a.url}, token="tok-xyz", env={}).read("inventory/assets/sw-demo-1/endpoints")
    assert seen == []
