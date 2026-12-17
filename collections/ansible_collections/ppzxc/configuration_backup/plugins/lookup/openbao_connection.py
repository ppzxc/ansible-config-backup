# Copyright: Contributors to ppzxc/ansible-config-backup
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)

"""Asset 접속 해석 lookup — 결정은 plugins/module_utils/openbao_connection.py의 resolve(순수 함수)에 있다."""

DOCUMENTATION = r"""
name: openbao_connection
author: ppzxc (@ppzxc)
short_description: OpenBao 문서로 Asset 접속 해석(Endpoint 선택, 로그인, 승격, via 체인) — 읽기 전용
description:
  - 결과 맵은 비밀을 담는다. 호출 태스크는 no_log여야 한다. 실패 사유(문서 경로·키 이름)는 표시 채널로 따로 낸다.
options:
  _terms:
    description: Asset 이름(인벤토리 호스트명).
    required: true
  config:
    description: C(configuration_backup_openbao) 설정 블록.
    type: dict
    required: true
  token:
    description: 플레이 첫머리에서 받은 토큰(선택).
    type: str
  preference:
    description: Endpoint 이름 선호 순서. 없으면 블록의 C(endpoint_preference), 그것도 없으면 C([ssh]).
    type: list
    elements: str
"""

from typing import Any

from ansible.errors import AnsibleLookupError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.openbao import OpenBaoError, Reader
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.openbao_connection import (
    ConnectionResolutionError,
    preference_list,
    resolve,
)

display = Display()


class LookupModule(LookupBase):  # type: ignore[misc]
    def run(self, terms: list[Any], variables: dict[str, Any] | None = None, **kwargs: Any) -> list[Any]:
        if "config" not in kwargs:
            raise AnsibleLookupError("openbao_connection에는 config=configuration_backup_openbao가 필요합니다")
        config = kwargs.get("config") or {}
        try:
            reader = Reader(config, token=str(kwargs.get("token") or ""))
            pref = kwargs.get("preference") or (config.get("endpoint_preference") if hasattr(config, "get") else None)
            names = preference_list(pref or ["ssh"])
            return [resolve(reader.read, str(t), names) for t in terms]
        except (OpenBaoError, ConnectionResolutionError) as exc:
            display.error(str(exc))  # no_log 태스크에서도 실패 사유가 보인다(비밀 없음)
            raise AnsibleLookupError(str(exc)) from None
