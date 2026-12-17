"""공용 OpenBao 읽기 지점 (ref infra-automation lookup_plugins/_openbao_reader.py를 줄였다).

읽기 전용이고 인증 값은 환경 변수로만 받는다.

lookup ``ppzxc.configuration_backup.openbao_doc``·``openbao_connection``이 이 모듈 하나를 쓴다(로그인 캐시가 프로세스
안에서 하나다).

* 설정은 인벤토리 변수 ``configuration_backup_openbao`` 블록이다(비밀 없음): ``addr``(없으면 환경 변수 ``VAULT_ADDR``,
  기본값 없음),
  ``namespace``(기본 ``infra``), ``validate_certs``(기본 true, 환경 변수 ``VAULT_SKIP_VERIFY``), ``cacert``(또는
  ``VAULT_CACERT``), ``endpoint_preference``(기본 [ssh]), ``docs``(다른 티켓이 읽는 문서 경로 덮어쓰기).
* 인증은 AppRole뿐이고 인증 값은 환경 변수 ``VAULT_ROLE_ID``·``VAULT_SECRET_ID``로만 받는다. 블록에
  role_id·secret_id·token
  같은 키가 있으면 값을 밝히지 않고 거부한다. 평문 토큰(``VAULT_TOKEN``) 경로는 없다.
* 플레이당 한 번 로그인한 토큰을 ``token``으로 넘기면 그것을 쓴다. 그 토큰이 403이면 AppRole로 한 번 다시 로그인해 같은
  읽기를 되풀이한다(정책 거부는 같은 403으로 끝난다). 프로세스 안 로그인 캐시는 TTL-여유가 지나면 버린다.
* 마운트는 ``inventory``·``secrets`` 둘(KV v2). 없는 문서(404)는 실패, ``required=False``만 ``{}``. 403·연결 오류는
  항상 실패.
* 오류 메시지에는 문서 경로와 HTTP 상태·예외 종류만 넣는다(응답 본문·인증 값 없음).
* 한 Reader가 읽은 문서는 다시 HTTP로 읽지 않는다(복사본을 돌려준다).
"""

from __future__ import annotations

import copy
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import openbao_http

DEFAULT_NAMESPACE = "infra"
MOUNTS = ("inventory", "secrets")
TIMEOUT = 5
LOGIN_TTL = 1800  # AppRole 로그인 토큰 TTL(30분)
LOGIN_MARGIN = 300  # 캐시 토큰은 TTL에서 이 여유를 뺀 시간이 지나면 버린다
ROLE_ENV, SECRET_ENV = "VAULT_ROLE_ID", "VAULT_SECRET_ID"
CONFIG_KEYS = frozenset({"addr", "namespace", "validate_certs", "cacert", "endpoint_preference", "docs"})
CREDENTIAL_KEYS = frozenset({"role_id", "secret_id", "token", "vault_role_id", "vault_secret_id", "vault_token"})

# 다른 단계가 읽는 문서(블록 docs.<이름>으로 바꿀 수 있다).
DEFAULT_DOCS = {
    "alert": "secrets/services/alert/notify",  # url, 선택 token·auth_header
}
# 알림 문서에 auth_header가 없을 때 token을 실을 중립 기본 헤더 이름.
DEFAULT_ALERT_AUTH_HEADER = "X-NANOIT-ACCESS"

_LOGIN_CACHE: dict[tuple[str, str, str, str], tuple[str, float]] = {}


def _now() -> float:
    return time.monotonic()


class OpenBaoError(Exception):
    """OpenBao 읽기 실패. 메시지에는 문서 경로·상태만 있다."""

    def __init__(self, msg: str, status: int | None = None) -> None:
        super().__init__(msg)
        self.status = status


class _NotFound(Exception):
    pass


def _truthy(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "on")


def _check_config(config: Any) -> Mapping[str, Any]:
    if config is None:
        return {}
    if not isinstance(config, Mapping):
        raise OpenBaoError("configuration_backup_openbao는 설정 맵이어야 합니다(addr, namespace …)")
    leaked = sorted(k for k in config if str(k).lower() in CREDENTIAL_KEYS)
    if leaked:
        raise OpenBaoError(
            f"configuration_backup_openbao에 인증 값 키 {leaked}를 둘 수 없습니다. AppRole 인증 값은 환경 변수"
            f" {ROLE_ENV}·{SECRET_ENV}로만 받습니다"
        )
    unknown = sorted(str(k) for k in config if k not in CONFIG_KEYS)
    if unknown:
        raise OpenBaoError(
            f"configuration_backup_openbao의 알 수 없는 키: {unknown} (쓸 수 있는 키: {sorted(CONFIG_KEYS)})"
        )
    return config


def doc_path(config: Mapping[str, Any] | None, name: str) -> str:
    """다른 단계가 읽는 문서 이름(alert)의 경로. 블록 ``docs.<이름>``이 있으면 그 값."""
    if name not in DEFAULT_DOCS:
        raise OpenBaoError(f"알 수 없는 문서 이름입니다: {name} (있는 이름: {sorted(DEFAULT_DOCS)})")
    docs = (config or {}).get("docs") or {}
    return str(docs.get(name) or DEFAULT_DOCS[name])


def _cached_token(key: tuple[str, str, str, str]) -> str | None:
    entry = _LOGIN_CACHE.get(key)
    if entry is None:
        return None
    token, at = entry
    if _now() - at >= LOGIN_TTL - LOGIN_MARGIN:
        _LOGIN_CACHE.pop(key, None)
        return None
    return token


class Reader:
    """한 번의 lookup 호출이 쓰는 읽기 객체."""

    def __init__(self, config: Mapping[str, Any] | None, token: str = "", env: Mapping[str, str] | None = None) -> None:
        cfg = _check_config(config)
        self.env: Mapping[str, str] = os.environ if env is None else env
        addr = str(cfg.get("addr") or self.env.get("VAULT_ADDR") or "").rstrip("/")
        if not addr:
            raise OpenBaoError("OpenBao 주소가 없습니다(configuration_backup_openbao.addr 또는 환경 변수 VAULT_ADDR)")
        self.addr = addr
        self.namespace = str(cfg.get("namespace") or DEFAULT_NAMESPACE)
        validate = cfg.get("validate_certs")
        self.verify = (
            (not _truthy(self.env.get("VAULT_SKIP_VERIFY", ""))) if validate in (None, "") else _truthy(validate)
        )
        self.cacert = str(cfg.get("cacert") or self.env.get("VAULT_CACERT") or "")
        self._shared = str(token or "")
        self._memo: dict[str, Any] = {}
        self._origin = ""  # shared | cache | login
        self._renewed = ""
        self._ctx: ssl.SSLContext | None = None
        self._ctx_ready = False

    # --- 인증 --------------------------------------------------------------
    def _approle(self) -> tuple[str, str]:
        return self.env.get(ROLE_ENV, ""), self.env.get(SECRET_ENV, "")

    def _key(self, role: str, secret: str) -> tuple[str, str, str, str]:
        return (self.addr, self.namespace, role, secret)

    def token(self) -> str:
        if self._renewed:
            return self._renewed
        role, secret = self._approle()
        cached = _cached_token(self._key(role, secret)) if (role and secret) else None
        if cached:
            self._origin = "cache"
            return cached
        if self._shared:
            self._origin = "shared"
            return self._shared
        if role and secret:
            self._origin = "login"
            return self._login(role, secret)
        raise OpenBaoError(f"OpenBao 인증 정보가 없습니다(AppRole: 환경 변수 {ROLE_ENV}와 {SECRET_ENV})")

    def _renew(self) -> str | None:
        """공유 토큰이 403이면 AppRole로 새로 로그인한 토큰.

        다시 로그인할 수 없으면 None(정책 거부는 되풀이하지 않는다).
        """
        role, secret = self._approle()
        if self._origin != "shared" or not (role and secret):
            return None
        _LOGIN_CACHE.pop(self._key(role, secret), None)
        self._renewed = self._login(role, secret)
        self._origin = "login"
        return self._renewed

    def _login(self, role: str, secret: str) -> str:
        key = self._key(role, secret)
        if _cached_token(key) is None:
            body = json.dumps({"role_id": role, "secret_id": secret}).encode()
            req = urllib.request.Request(
                self.addr + "/v1/auth/approle/login",
                data=body,
                method="POST",
                headers={"X-Vault-Namespace": self.namespace, "Content-Type": "application/json"},
            )
            try:
                data = self._send(req, "AppRole 로그인")
            except _NotFound:
                raise OpenBaoError("AppRole 로그인 경로가 없습니다(HTTP 404)", 404) from None
            tok = (data.get("auth") or {}).get("client_token")
            if not tok:
                raise OpenBaoError("AppRole 로그인 응답에 토큰이 없습니다")
            _LOGIN_CACHE[key] = (str(tok), _now())
        return _LOGIN_CACHE[key][0]

    # --- 읽기 --------------------------------------------------------------
    def read(self, doc: str, required: bool = True) -> Any:
        mount, _sep, rest = doc.partition("/")
        if mount not in MOUNTS or not rest:
            raise OpenBaoError(f"알 수 없는 문서 경로입니다: {doc} (마운트는 {', '.join(MOUNTS)})")
        if doc in self._memo:
            return copy.deepcopy(self._memo[doc])
        try:
            data = self._get(f"{self.addr}/v1/{mount}/data/{rest}", doc)
        except _NotFound:
            if required:
                raise OpenBaoError(f"필수 문서가 없습니다: {doc}", 404) from None
            return {}
        out = (data.get("data") or {}).get("data") or {}
        self._memo[doc] = copy.deepcopy(out)
        return out

    def list_names(self, prefix: str) -> list[str]:
        """``<마운트>/<접두어>`` 아래 이름 목록(KV v2 metadata list). 폴더 표시(``/``)는 떼고 중복 없이 이름순.

        문서와 하위 문서를 함께 가진 이름은 한 번만 나온다. 접두어 아래에 아무것도 없으면(404) 빈 목록이다.
        오류 규칙은 ``read``와 같다(403 재로그인, 메시지에 경로와 상태만).
        """
        mount, _sep, rest = prefix.strip("/").partition("/")
        if mount not in MOUNTS or not rest:
            raise OpenBaoError(f"알 수 없는 문서 경로입니다: {prefix} (마운트는 {', '.join(MOUNTS)})")
        try:
            data = self._get(f"{self.addr}/v1/{mount}/metadata/{rest}?list=true", f"{prefix} 목록")
        except _NotFound:
            return []
        keys = (data.get("data") or {}).get("keys") or []
        return sorted({str(k).rstrip("/") for k in keys if str(k).rstrip("/")})

    def _get(self, url: str, what: str) -> Any:
        """토큰으로 GET. 403이면 공유 토큰을 AppRole 로그인으로 한 번 바꿔 되풀이한다(정책 거부는 그대로 실패)."""

        def attempt() -> Any:
            req = urllib.request.Request(
                url, headers={"X-Vault-Token": self.token(), "X-Vault-Namespace": self.namespace}
            )
            return self._send(req, what)

        try:
            return attempt()
        except OpenBaoError as exc:
            if exc.status != 403:
                raise
            try:
                renewed = self._renew()
            except OpenBaoError:
                raise exc from None  # 다시 로그인하지 못했다: 막힌 문서를 알 수 있게 원래 403을 낸다
            if renewed is None:
                raise
            return attempt()

    def _context(self) -> ssl.SSLContext | None:
        if not self.addr.startswith("https"):
            return None
        if not self._ctx_ready:
            ctx = None
            if not self.verify:
                ctx = ssl._create_unverified_context()
            elif self.cacert:
                try:
                    ctx = ssl.create_default_context(cafile=self.cacert)
                except (OSError, ssl.SSLError) as exc:
                    raise OpenBaoError(
                        f"OpenBao CA 파일을 읽을 수 없습니다: {self.cacert} ({type(exc).__name__})"
                    ) from None
            self._ctx, self._ctx_ready = ctx, True
        return self._ctx

    def _send(self, req: urllib.request.Request, what: str) -> Any:
        ctx = self._context()
        try:
            with openbao_http.open_request(req, timeout=TIMEOUT, context=ctx) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise _NotFound() from None
            hint = ""
            if 300 <= exc.code < 400:
                hint = " — 리다이렉트는 따르지 않습니다(토큰 재전송 방지). 주소를 활성 노드로 지정하세요"
            raise OpenBaoError(f"OpenBao 조회 실패: {what} (HTTP {exc.code}){hint}", exc.code) from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise OpenBaoError(f"OpenBao 접속 실패: {what} ({type(exc).__name__})") from None
