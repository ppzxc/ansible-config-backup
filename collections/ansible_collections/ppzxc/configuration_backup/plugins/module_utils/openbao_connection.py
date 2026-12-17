"""OpenBao 접속 해석(읽기 전용) — Endpoint 선택, 로그인·승격 규칙, via 경유 체인, ssh ProxyCommand.

ref infra-automation lookup_plugins/openbao_connection.py의 ``resolve``와 filter_plugins/openbao_ssh.py를 옮겼다.
계정 공개키 배포(admin_accounts), 부트스트랩, 삭제 계정 처리(host_connections)는 옮기지 않았다(이 프로젝트는 접속 정보를
바꾸지 않는다). 결정은 ``resolve(read, asset, preference, credential=None)`` 순수 함수에 있다. ``read(doc,
required=True)``는
``<마운트>/<문서 경로>`` 문서를 돌려주는 함수다(실행 때는 openbao.Reader.read).

* 선호 순서 목록에서 Asset에 등록된 첫 Endpoint를 고른다. 접속 성공 여부는 보지 않는다(다른 Endpoint로 넘어가지 않음).
* 로그인: Endpoint에 ``identity: automation``이 있고 Credential을 바꾸지 않았으면 Automation Identity 키
  (``secrets/automation/ssh``)로 로그인하고 Credential ``password``는 승격에만 쓴다. 아니면 Credential 자신의
  비밀로 로그인한다.
* ``via: <asset>/<endpoint>``는 여러 단을 따라가며 경유지 Endpoint의 기본 Credential·identity를 쓴다. 순환·없는
  참조는 실패다.
* ``become.method``는 sudo·su·enable. 비밀번호는 ``become.credential``의 password, 없으면 로그인 Credential의
  password다.
* 결과는 비밀을 담는다(호출 태스크는 no_log). ``connection_summary``는 비밀 없는 요약이다. 오류 메시지에는 문서
  경로·키 이름만 있다.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable, Mapping, Sequence
from typing import Any

Read = Callable[..., Any]

# 경유지마다 붙는 고정 ssh 옵션. ConnectTimeout: 응답 없는 경유지에서 시스템 기본(약 2분)씩 멈추지 않게 한다.
SSH_FIXED_OPTIONS = (
    "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes",
)  # fmt: skip
# 비밀번호 경유지는 -i 대신 SSH_ASKPASS 헬퍼(0700)가 0600 비밀번호 파일을 읽어 답한다. 명령행·환경에 비밀번호가 없다.
# BatchMode=yes는 비밀번호·askpass 질의를 막으므로 이 옵션에는 없다.
SSH_PASSWORD_OPTIONS = (
    "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
    "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no",
    "-o", "NumberOfPasswordPrompts=1",
)  # fmt: skip
# ssh-rsa만 내는 구형 경유지(legacy_ssh_hosts에 든 자산)에 붙인다. 대상 자신의 옵션은 롤(BAO-017)이 따로 정한다.
SSH_LEGACY_OPTIONS = ("-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa")
ASKPASS_SUFFIX = ".askpass"
KEY_LOGIN_MODES = ("identity", "key")
HOP_LOGIN_MODES = ("identity", "key", "password")
SERVER_LOGIN_MODES = ("identity", "key", "password")


class ConnectionResolutionError(Exception):
    """접속 해석 실패. 메시지에는 문서 경로·키 이름만 있고 값(비밀)은 없다."""


def preference_list(value: Any) -> list[str]:
    """선호 순서 입력을 목록으로. 쉼표 문자열도 받는다."""
    if isinstance(value, str):
        value = [v.strip() for v in value.split(",")]
    if not isinstance(value, list | tuple):
        raise ConnectionResolutionError("preference는 Endpoint 이름 목록이어야 합니다")
    names = [str(v) for v in value if str(v)]
    if not names:
        raise ConnectionResolutionError("preference(Endpoint 선호 순서 목록)가 비어 있습니다")
    return names


def _need(doc: Mapping[str, Any], key: str, where: str) -> Any:
    if doc.get(key) in (None, ""):
        raise ConnectionResolutionError(f"{where}에 {key}가 없습니다")
    return doc[key]


def _endpoint_fields(ep: Mapping[str, Any], where: str) -> dict[str, Any]:
    return {k: _need(ep, k, where) for k in ("protocol", "address", "port")}


def _endpoints(read: Read, asset: str) -> dict[str, Any]:
    out = read(f"inventory/assets/{asset}/endpoints")
    return dict(out) if isinstance(out, Mapping) else {}


def _select_endpoint(endpoints: Mapping[str, Any], asset: str, preference: Sequence[str]) -> tuple[str, Any]:
    name = next((p for p in preference if p in endpoints), None)
    if name is None:
        raise ConnectionResolutionError(
            f"{asset}에 선호 순서 {list(preference)}의 Endpoint가 하나도 등록돼 있지 않습니다"
        )
    return name, endpoints[name]


def _credential(read: Read, asset: str, name: str) -> Any:
    return read(f"secrets/assets/{asset}/credentials/{name}")


def _login(read: Read, asset: str, endpoint: Mapping[str, Any], credential: str, overridden: bool) -> dict[str, Any]:
    where = f"Credential {asset}/{credential}"
    doc = _credential(read, asset, credential)
    kind = doc.get("type")
    out: dict[str, Any]
    if endpoint.get("identity") and not overridden:
        username = _need(doc, "username", where)
        key = read("secrets/automation/ssh")
        out = {
            "mode": "identity",
            "username": username,
            "private_key": _need(key, "private_key", "secrets/automation/ssh"),
        }
        if key.get("passphrase"):
            out["passphrase"] = key["passphrase"]
        return out
    if kind == "password":
        out = {"mode": "password", "password": _need(doc, "password", where)}
        if doc.get("username"):
            out["username"] = doc["username"]
    elif kind == "ssh_key":
        out = {
            "mode": "key",
            "username": _need(doc, "username", where),
            "private_key": _need(doc, "private_key", where),
        }
        if doc.get("passphrase"):
            out["passphrase"] = doc["passphrase"]
    elif kind == "api_token":
        out = {"mode": "token", "token": _need(doc, "token", where)}
    else:
        raise ConnectionResolutionError(f"{where}의 type을 알 수 없습니다")
    if endpoint["protocol"] == "ssh":
        _need(out, "username", where + "(ssh 로그인)")  # 계정 없이 접속하면 컨트롤러 사용자로 시도하게 된다
    return out


def _become(read: Read, asset: str, endpoint: Mapping[str, Any], login_credential: str) -> dict[str, Any]:
    spec = endpoint.get("become")
    if not spec:
        return {}
    name = spec.get("credential") or login_credential
    password = _credential(read, asset, name).get("password")
    _need(spec, "method", f"{asset}/{login_credential}의 become")
    if spec["method"] == "su" and not password:
        raise ConnectionResolutionError(f"su 승격에는 비밀번호가 필요합니다({asset}/{name})")
    return {"method": spec["method"], "password": password}


def _via_chain(read: Read, via: str | None) -> list[dict[str, Any]]:
    hops: list[dict[str, Any]] = []
    seen: set[str] = set()
    while via:
        if via in seen:
            raise ConnectionResolutionError(f"via 순환입니다: {via}")
        seen.add(via)
        asset, _sep, name = via.partition("/")
        endpoints = _endpoints(read, asset) if asset else {}
        if name not in endpoints:
            raise ConnectionResolutionError(f"via 대상 Endpoint가 없습니다: {via}")
        ep = endpoints[name]
        where = f"{asset}/endpoints의 {name}"
        cred = _need(ep, "credential", where)
        hops.append(
            {
                "asset": asset,
                "endpoint": name,
                **_endpoint_fields(ep, where),
                "credential": cred,
                "login": _login(read, asset, ep, cred, False),
            }
        )
        via = ep.get("via")
    hops.reverse()  # 컨트롤러에서 가까운 경유지가 먼저
    return hops


def resolve(read: Read, asset: str, preference: Sequence[str], credential: str | None = None) -> dict[str, Any]:
    """Asset 하나의 접속(주소·포트·로그인·승격·경유). 결과는 비밀을 담는다."""
    name, ep = _select_endpoint(_endpoints(read, asset), asset, preference)
    where = f"{asset}/endpoints의 {name}"
    default_cred = _need(ep, "credential", where)
    cred = credential or default_cred
    overridden = cred != default_cred
    login = _login(read, asset, ep, cred, overridden)
    return {
        "asset": asset,
        "endpoint": name,
        **_endpoint_fields(ep, where),
        "credential": cred,
        "login": login,
        "become": _become(read, asset, ep, cred),
        # 비밀번호 접속 예외: identity 없는 ssh Endpoint를 Credential 자신의 비밀번호로 로그인할 때만이다.
        "password_auth_exception": ep["protocol"] == "ssh" and not ep.get("identity") and login["mode"] == "password",
        "via": _via_chain(read, ep.get("via")),
    }


def connection_summary(conn: Mapping[str, Any]) -> dict[str, Any]:
    """``resolve`` 결과에서 비밀을 뺀 요약(로그·팩트로 공개해도 되는 값만)."""
    login = conn["login"]
    return {
        "asset": conn["asset"],
        "endpoint": conn["endpoint"],
        "protocol": conn["protocol"],
        "address": conn["address"],
        "port": conn["port"],
        "credential": conn["credential"],
        "login_mode": login["mode"],
        "username": login.get("username", ""),
        "become_method": (conn.get("become") or {}).get("method", ""),
        "password_auth_exception": conn["password_auth_exception"],
        "via": [
            dict(
                {k: hop[k] for k in ("asset", "endpoint", "protocol", "address", "port", "credential")},
                login_mode=hop["login"]["mode"],
            )
            for hop in conn["via"]
        ],
    }


def server_connection_problems(conn: Mapping[str, Any]) -> list[str]:
    """ssh raw 연결이 이 연결을 쓸 수 없는 이유 목록(비밀 없음). 쓸 수 있으면 빈 목록."""
    out: list[str] = []
    if conn["protocol"] != "ssh":
        out.append(f"{conn['asset']}/{conn['endpoint']}: ssh 연결은 ssh Endpoint만 씁니다(protocol {conn['protocol']})")
    mode = conn["login"]["mode"]
    if mode not in SERVER_LOGIN_MODES:
        out.append(f"{conn['asset']}/{conn['endpoint']}: 연결에 쓸 수 없는 로그인 방식입니다({mode})")
    for hop in conn["via"]:
        if hop["login"]["mode"] not in HOP_LOGIN_MODES:
            out.append(
                f"경유지 {hop['asset']}/{hop['endpoint']}는 키·비밀번호 로그인만 지원합니다({hop['login']['mode']})"
            )
    return out


def ssh_proxy_command(
    hops: Sequence[Mapping[str, Any]],
    key_files: Sequence[str],
    host: str,
    port: Any,
    legacy_assets: Sequence[str] = (),
) -> str:
    """via 체인을 ssh ProxyCommand로. ``key_files``는 hop과 같은 순서의 임시 파일 경로(밑 경로)다.

    키 로그인 경유지는 그 경로가 개인키 파일이고, 비밀번호 경유지는 ``<경로>.askpass``(SSH_ASKPASS 헬퍼)가 있다.
    ``legacy_assets``에 든 자산의 경유지에는 ``ssh-rsa`` 호스트 키·서명 허용 옵션을 붙인다(그 경유지에만).
    """
    if not hops:
        raise ConnectionResolutionError(
            "ProxyCommand에는 경유지가 하나 이상 필요합니다(경유지 없는 연결은 직접 접속입니다)"
        )
    if len(hops) != len(key_files):
        raise ConnectionResolutionError("경유지 수와 키 파일 수가 다릅니다")

    def reach(n: int, target_host: str, target_port: Any) -> str:
        hop, key = hops[n - 1], key_files[n - 1]
        login = hop["login"]
        mode = login.get("mode")
        where = f"경유지 {hop['asset']}/{hop['endpoint']}"
        if mode not in HOP_LOGIN_MODES:
            raise ConnectionResolutionError(f"{where}는 키·비밀번호 로그인만 지원합니다({mode})")
        if mode == "password":
            if not key:
                raise ConnectionResolutionError(f"{where}의 비밀번호 파일 경로가 없습니다")
            parts = ["env", f"SSH_ASKPASS={key}{ASKPASS_SUFFIX}", "SSH_ASKPASS_REQUIRE=force", "DISPLAY=none"]
            parts += ["ssh", "-W", f"{target_host}:{target_port}", *SSH_PASSWORD_OPTIONS]
            parts += ["-p", str(hop["port"]), f"{login['username']}@{hop['address']}"]
        else:
            if not key:
                raise ConnectionResolutionError(f"{where}의 개인키 파일 경로가 없습니다")
            parts = ["ssh", "-W", f"{target_host}:{target_port}", *SSH_FIXED_OPTIONS]
            parts += ["-i", key, "-p", str(hop["port"]), f"{login['username']}@{hop['address']}"]
        if hop["asset"] in legacy_assets:
            parts += list(SSH_LEGACY_OPTIONS)
        if n > 1:
            parts += ["-o", "ProxyCommand=" + reach(n - 1, hop["address"], hop["port"])]
        return shlex.join(parts)

    return reach(len(hops), host, port)


def ssh_common_args(
    hops: Sequence[Mapping[str, Any]],
    key_files: Sequence[str],
    host: str,
    port: Any,
    legacy_assets: Sequence[str] = (),
) -> str:
    """``ansible_ssh_common_args`` 값. 경유지가 없으면 빈 문자열."""
    if not hops:
        return ""
    return "-o " + shlex.quote("ProxyCommand=" + ssh_proxy_command(hops, key_files, host, port, legacy_assets))
