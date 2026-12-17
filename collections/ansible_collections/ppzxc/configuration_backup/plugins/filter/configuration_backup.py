"""Thin Ansible filter adapter over pure module_utils functions."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from ansible.errors import AnsibleFilterError
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import fortigate_config_drift, storage


def normalize_member(raw: Any) -> str:
    try:
        return storage.normalize_member(raw)
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def fortigate_object_key(device: Any, member: Any, timestamp: Any) -> str:
    try:
        return storage.fortigate_object_key(device, member, timestamp)
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def cisco_object_key(device: Any, timestamp: Any, prefix: Any = "cisco/") -> str:
    try:
        return storage.cisco_object_key(device, timestamp, prefix)
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def object_timestamp(key: Any) -> str:
    try:
        return storage.object_timestamp(key)
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def previous_object_key(keys: Sequence[str], current: Any, device: str, kind: str = "fortigate") -> str:
    try:
        return storage.previous_key(list(keys), current, device=device, kind=kind)
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def expired_object_keys(
    keys: Sequence[str],
    current_timestamp: Any,
    retention_days: Any,
    device: str,
    kind: str = "fortigate",
    prefix: str = "",
) -> list[str]:
    try:
        return storage.expired_keys(
            list(keys),
            current_timestamp=current_timestamp,
            retention_days=int(retention_days),
            device=device,
            kind=kind,
            prefix=prefix,
        )
    except (storage.StorageError, TypeError, ValueError) as exc:
        raise AnsibleFilterError(str(exc)) from exc


def object_member(key: Any) -> str:
    try:
        return str(storage.parse_object_basename(key).get("member", ""))
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def fortigate_config_changes(current: Any, previous: Any, member_changed: bool = False) -> list[str]:
    return fortigate_config_drift.fortigate_config_changes(current, previous, bool(member_changed))


def fortigate_alert_text(
    device: str,
    member: str,
    previous_member: str,
    member_changed: bool,
    previous_key: str,
    changes: Sequence[str],
    runbook_url: str,
    max_items: int = 20,
    discovered_at: str = "",
) -> str:
    return fortigate_config_drift.fortigate_alert_text(
        device=device,
        member=member,
        previous_member=previous_member,
        member_changed=bool(member_changed),
        previous_key=previous_key,
        changes=list(changes),
        runbook_url=runbook_url,
        max_items=int(max_items),
        discovered_at=discovered_at,
    )


class FilterModule:
    def filters(self) -> dict[str, Any]:
        return {
            "normalize_member": normalize_member,
            "fortigate_object_key": fortigate_object_key,
            "cisco_object_key": cisco_object_key,
            "object_timestamp": object_timestamp,
            "previous_object_key": previous_object_key,
            "expired_object_keys": expired_object_keys,
            "object_member": object_member,
            "fortigate_config_changes": fortigate_config_changes,
            "fortigate_alert_text": fortigate_alert_text,
        }
