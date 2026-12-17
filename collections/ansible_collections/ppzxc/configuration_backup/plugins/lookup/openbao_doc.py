# Copyright: Contributors to ppzxc/ansible-config-backup
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)

"""공용 OpenBao 읽기 지점 lookup — 규칙과 구현은 plugins/module_utils/openbao.py에 있다(이 파일은 얇은 어댑터)."""

DOCUMENTATION = r"""
name: openbao_doc
author: ppzxc (@ppzxc)
short_description: 공용 OpenBao 읽기 지점(KV v2, 읽기 전용)
description:
  - C(<마운트>/<문서 경로>) 문서를 읽어 데이터 맵을 돌려준다. 마운트는 C(inventory)·C(secrets)뿐이다.
  - C(@alert)는 알림 문서(블록 C(docs)로 바꿀 수 있다)다.
  - C(@token)은 AppRole로 로그인한 토큰이다(플레이당 한 번 받아 C(token=)으로 넘긴다). 결과는 비밀일 수 있어 호출
    태스크는 no_log여야 한다.
  - AppRole 인증 값은 환경 변수 C(VAULT_ROLE_ID)·C(VAULT_SECRET_ID)로만 받는다. 자세한 규칙은 docs/spec/openbao.md.
options:
  _terms:
    description: 문서 경로, C(@alert) 또는 C(@token).
    required: true
  config:
    description: C(configuration_backup_openbao) 설정 블록(비밀 없음).
    type: dict
    required: true
  token:
    description: 플레이 첫머리에서 받은 토큰(선택). 만료돼 403이면 AppRole로 한 번 다시 로그인한다.
    type: str
  required:
    description: false면 없는 문서(404)를 빈 맵으로 돌려준다.
    type: bool
    default: true
  quiet:
    description: errors='ignore'로 실패를 직접 다루는 호출은 true로 표시 수준을 ERROR에서 -vv로 낮춘다.
    type: bool
    default: false
"""

from typing import Any

from ansible.errors import AnsibleLookupError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.openbao import (
    DEFAULT_DOCS,
    OpenBaoError,
    Reader,
    doc_path,
)

display = Display()


def show_failure(msg: str, quiet: bool) -> None:
    """실패 사유(문서 경로·상태, 비밀 없음)를 no_log와 무관한 표시 채널로 낸다. quiet면 -vv에서만."""
    if quiet:
        display.vv(msg)
    else:
        display.error(msg)


class LookupModule(LookupBase):  # type: ignore[misc]
    def run(self, terms: list[Any], variables: dict[str, Any] | None = None, **kwargs: Any) -> list[Any]:
        quiet = bool(kwargs.get("quiet", False))
        required = bool(kwargs.get("required", True))
        if "config" not in kwargs:
            raise AnsibleLookupError("openbao_doc에는 config=configuration_backup_openbao가 필요합니다")
        config = kwargs.get("config")
        try:
            reader = Reader(config, token=str(kwargs.get("token") or ""))
            out: list[Any] = []
            for term in terms:
                name = str(term)
                if name == "@token":
                    out.append(reader.token())
                else:
                    path = doc_path(config, name[1:]) if name.startswith("@") and name[1:] in DEFAULT_DOCS else name
                    out.append(reader.read(path, required))
            return out
        except OpenBaoError as exc:
            show_failure(str(exc), quiet)
            raise AnsibleLookupError(str(exc)) from None
