"""가짜 OpenBao HTTP 서버와 가명 문서 트리 (ref infra-automation tests/openbao_fake.py를 읽기 전용 부분만 옮겼다).

KV v2 읽기(``GET /v1/<마운트>/data/<문서 경로>``)·목록(``GET /v1/<마운트>/metadata/<접두어>?list=true``)과 AppRole
로그인(``POST /v1/auth/approle/login``)만 흉내 낸다. 목록은 실제 KV v2처럼 문서가 있는 이름은 ``이름``, 하위 문서가 있는
이름은 ``이름/``로 돌려주고(둘 다 있으면 둘 다), 하위 문서가 하나도 없으면 404다. ``deny_list``한 접두어는 403이다.

- 문서는 ``set(mount, doc, data)``로 싣는다. 싣지 않은 문서는 404, ``deny``한 문서는 403이다.
- ``namespace``를 주면 ``X-Vault-Namespace``가 다른 요청은 403이다. ``approle=True``면 로그인으로 받은 토큰
  (``APPROLE_TOKEN``, ``token``을 주면 그 값)이 있어야 읽는다. 로그인 본문의 role_id·secret_id도 확인한다.
- 받은 요청은 ``requests``에 쌓인다(``reads()``·``logins()``). ``raw``는 임의 경로의 응답을 등록한다.
- ``with_schemas()``는 tests/fixtures/openbao/schemas/index.yml 패턴 밖의 읽기를 ``violations``에 남기고,
  싣는 문서를 그 스키마로 검사한다(가명 문서가 실제 문서 계약을 지키는지).
"""

from __future__ import annotations

import copy
import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "openbao"
DOCS = FIXTURES / "docs"
SCHEMAS = FIXTURES / "schemas"
APPROLE_TOKEN = "approle-issued"
ROLE_ID = "fake-role"
SECRET_ID = "fake-secret"
NAMESPACE = "infra"
# 목록 읽기가 허용된 접두어(정책 ``inventory/metadata/assets`` list). 그 밖의 목록은 ``violations``에 남는다.
LIST_PREFIXES = frozenset({("inventory", "assets")})


def load_tree(root: Path = DOCS) -> dict[str, Any]:
    """``root`` 아래 ``<마운트>/<경로>.yml``을 ``{문서 경로: 데이터}``로 읽는다."""
    return {
        f.relative_to(root).with_suffix("").as_posix(): yaml.safe_load(f.read_text(encoding="utf-8"))
        for f in sorted(root.rglob("*.yml"))
    }


def default_store() -> dict[str, Any]:
    return copy.deepcopy(load_tree(DOCS))


def _index() -> list[tuple[str, str]]:
    data = yaml.safe_load((SCHEMAS / "index.yml").read_text(encoding="utf-8"))
    return list(data.items())


def _matches(pattern: str, doc_path: str) -> bool:
    pat, doc = pattern.split("/"), doc_path.split("/")
    return len(pat) == len(doc) and all((p == "+" and d != "") or p == d for p, d in zip(pat, doc, strict=True))


def resolve_schema(doc_path: str) -> str | None:
    hits = [rel for pattern, rel in _index() if _matches(pattern, doc_path)]
    return hits[0] if hits else None


def schema_errors(doc_path: str, data: Any) -> list[str]:
    import jsonschema

    rel = resolve_schema(doc_path)
    if rel is None:
        return [f"{doc_path}: no schema"]
    schema = json.loads((SCHEMAS / rel).read_text(encoding="utf-8"))
    return [f"{doc_path}: {e.validator}" for e in jsonschema.Draft202012Validator(schema).iter_errors(data)]


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    mount: str | None
    doc: str | None
    token: str | None
    namespace: str | None
    body: dict[str, Any] | None = None


def _split(path: str) -> tuple[str | None, str | None]:
    parts = path.split("?", maxsplit=1)[0].split("/")
    if len(parts) >= 5 and parts[1] == "v1" and parts[3] == "data":
        return parts[2], "/".join(parts[4:])
    return None, None


def _split_list(path: str) -> tuple[str, str] | None:
    """``/v1/<마운트>/metadata/<접두어>?list=true`` → (마운트, 접두어). 목록 요청이 아니면 None."""
    base, _, query = path.partition("?")
    parts = base.split("/")
    if len(parts) >= 5 and parts[1] == "v1" and parts[3] == "metadata" and "list=true" in query.split("&"):
        return parts[2], "/".join(parts[4:]).strip("/")
    return None


class FakeOpenBao:
    def __init__(self, *, namespace: str | None = None, token: str | None = None, approle: bool = False) -> None:
        self.namespace = namespace
        self.token = token
        self.approle = approle
        self.check_index = False
        self.check_schema = False
        self.requests: list[Request] = []
        self.violations: list[str] = []
        self._docs: dict[tuple[str, str], tuple[int, dict[str, Any]]] = {}
        self._raw: dict[tuple[str, str], tuple[int, dict[str, Any]]] = {}
        self._list_denied: set[tuple[str, str]] = set()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _reply(self, code: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _denied(self, token: str | None, ns: str | None) -> bool:
                want = outer.token or (APPROLE_TOKEN if outer.approle else None)
                return (outer.namespace is not None and ns != outer.namespace) or (want is not None and token != want)

            def do_POST(self) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                try:
                    body = json.loads(raw) if raw else None
                except ValueError:
                    body = None
                ns = self.headers.get("X-Vault-Namespace")
                outer.requests.append(
                    Request("POST", self.path, None, None, self.headers.get("X-Vault-Token"), ns, body)
                )
                key = ("POST", self.path.split("?")[0][len("/v1/") :].strip("/"))
                if key in outer._raw:
                    return self._reply(*outer._raw[key])
                if outer.approle and self.path == "/v1/auth/approle/login":
                    if outer.namespace is not None and ns != outer.namespace:
                        return self._reply(403, {"errors": ["permission denied"]})
                    if (body or {}).get("role_id") != ROLE_ID or (body or {}).get("secret_id") != SECRET_ID:
                        return self._reply(400, {"errors": ["invalid role or secret ID"]})
                    return self._reply(200, {"auth": {"client_token": outer.token or APPROLE_TOKEN}})
                return self._reply(404, {"errors": []})

            def _list(self, mount: str, prefix: str, token: str | None, ns: str | None) -> None:
                if outer.check_index and (mount, prefix) not in LIST_PREFIXES:
                    outer.violations.append(f"{mount}/metadata/{prefix} (list)")
                if self._denied(token, ns) or (mount, prefix) in outer._list_denied:
                    return self._reply(403, {"errors": ["permission denied"]})
                keys: set[str] = set()
                for m, doc in outer._docs:
                    if m != mount or not doc.startswith(prefix + "/") or outer._docs[(m, doc)][0] != 200:
                        continue
                    head, sep, _ = doc[len(prefix) + 1 :].partition("/")
                    keys.add(head + sep)
                if not keys:
                    return self._reply(404, {"errors": []})
                return self._reply(200, {"data": {"keys": sorted(keys)}})

            def do_GET(self) -> None:
                listing = _split_list(self.path)
                if listing is not None:
                    token, ns = self.headers.get("X-Vault-Token"), self.headers.get("X-Vault-Namespace")
                    outer.requests.append(Request("GET", self.path, listing[0], None, token, ns))
                    return self._list(*listing, token, ns)
                mount, doc = _split(self.path)
                token, ns = self.headers.get("X-Vault-Token"), self.headers.get("X-Vault-Namespace")
                outer.requests.append(Request("GET", self.path, mount, doc, token, ns))
                key = ("GET", self.path.split("?")[0][len("/v1/") :].strip("/"))
                if key in outer._raw:
                    return self._reply(*outer._raw[key])
                if mount is not None and outer.check_index and resolve_schema(f"{mount}/{doc}") is None:
                    outer.violations.append(f"{mount}/{doc}")
                if self._denied(token, ns):
                    return self._reply(403, {"errors": ["permission denied"]})
                if mount is None or doc is None:
                    return self._reply(404, {"errors": []})
                status, body = outer._docs.get((mount, doc), (404, {"errors": []}))
                return self._reply(status, body)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    @classmethod
    def with_schemas(cls, store: dict[str, Any] | None = None, **kwargs: Any) -> FakeOpenBao:
        fake = cls(**kwargs)
        fake.check_index = fake.check_schema = True
        for path, data in (default_store() if store is None else store).items():
            mount, _, doc = path.partition("/")
            fake.set(mount, doc, data)
        return fake

    def set(self, mount: str, doc: str, data: dict[str, Any]) -> FakeOpenBao:
        if self.check_schema:
            errors = schema_errors(f"{mount}/{doc}", data)
            assert not errors, f"fixture가 스키마를 어긴다: {errors}"
        self._docs[(mount, doc)] = (200, {"data": {"data": copy.deepcopy(data), "metadata": {"version": 1}}})
        return self

    def get(self, mount: str, doc: str) -> dict[str, Any]:
        return copy.deepcopy(self._docs[(mount, doc)][1]["data"]["data"])

    def deny(self, mount: str, doc: str) -> FakeOpenBao:
        self._docs[(mount, doc)] = (403, {"errors": ["permission denied"]})
        return self

    def deny_list(self, mount: str, prefix: str) -> FakeOpenBao:
        self._list_denied.add((mount, prefix.strip("/")))
        return self

    def remove(self, mount: str, doc: str) -> FakeOpenBao:
        self._docs.pop((mount, doc), None)
        return self

    def raw(self, method: str, path: str, body: dict[str, Any], status: int = 200) -> FakeOpenBao:
        self._raw[(method, path.strip("/").removeprefix("v1/"))] = (status, body)
        return self

    def reads(self) -> list[Request]:
        return [r for r in self.requests if r.method == "GET" and _split_list(r.path) is None]

    def lists(self) -> list[Request]:
        return [r for r in self.requests if r.method == "GET" and _split_list(r.path) is not None]

    def logins(self) -> list[Request]:
        return [r for r in self.requests if r.method == "POST" and r.path == "/v1/auth/approle/login"]

    def approle_env(self) -> dict[str, str]:
        """플레이북이 쓰는 환경 변수(AppRole 인증 값은 환경 변수로만 준다)."""
        return {"VAULT_ROLE_ID": ROLE_ID, "VAULT_SECRET_ID": SECRET_ID}

    def config(self, **extra: Any) -> dict[str, Any]:
        """``vulnerability_openbao`` 설정 블록(비밀 없음)."""
        out: dict[str, Any] = {"addr": self.url}
        if self.namespace is not None:
            out["namespace"] = self.namespace
        return {**out, **extra}

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def __enter__(self) -> FakeOpenBao:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
