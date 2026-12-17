# Copyright: Contributors to ppzxc/ansible-config-backup
# GNU General Public License v3.0+ (see https://www.gnu.org/licenses/gpl-3.0.txt)

"""Resolve all backup settings from ENV > OpenBao > inventory > default."""

DOCUMENTATION = r"""
name: config_settings
author: ppzxc (@ppzxc)
short_description: Resolve backup storage settings from ENV, OpenBao, inventory and defaults
description:
  - Returns C({values, sources}) for the backup settings. The lookup returns a dict with secret-bearing values, so the
    calling task must set C(no_log true). Log only C(sources).
options:
  config:
    description: C(configuration_backup_openbao) OpenBao config block (no credentials).
    type: dict
  token:
    description: OpenBao token obtained once per play.
    type: str
"""

import os
from collections.abc import Mapping
from typing import Any

from ansible.errors import AnsibleLookupError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.openbao import (
    OpenBaoError,
    Reader,
)
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.settings import (
    OPENBAO_DOCS,
    SettingsError,
    describe_sources,
    resolve_settings,
    values_only,
)

display = Display()


class LookupModule(LookupBase):  # type: ignore[misc]
    def run(self, terms: list[Any], variables: dict[str, Any] | None = None, **kwargs: Any) -> list[Any]:
        config = kwargs.get("config") or {}
        token = str(kwargs.get("token") or "")
        docs: dict[str, Mapping[str, Any]] = {}
        try:
            reader = Reader(config, token=token)
            for doc in OPENBAO_DOCS:
                docs[doc] = reader.read(doc, required=False)
            variables = variables or {}
            env = os.environ
            inventory = {k: v for k, v in variables.items() if str(k).startswith("config_backup_")}
            resolved = resolve_settings(env=env, inventory=inventory, openbao_docs=docs)
        except (OpenBaoError, SettingsError) as exc:
            display.error(str(exc))
            raise AnsibleLookupError(str(exc)) from None
        values = values_only(resolved)
        sources = describe_sources(resolved)
        return [{"resolved": values, "sources": sources}]
