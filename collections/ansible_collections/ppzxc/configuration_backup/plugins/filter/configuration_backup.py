"""Thin Ansible filter adapter over pure module_utils functions."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from ansible.errors import AnsibleFilterError
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import storage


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


def migration_items(paths: Sequence[str], cisco_prefix: Any = "cisco/") -> list[dict[str, str]]:
    try:
        return storage.migration_items(list(paths), cisco_prefix)
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def migration_plan(
    items: Sequence[dict[str, Any]],
    stat_results: Sequence[dict[str, Any]],
    remote_keys: Sequence[str],
    read_results: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    local_checksums: dict[str, str] = {}
    for result in stat_results:
        raw_path = result.get("item")
        path = raw_path.get("path") if isinstance(raw_path, dict) else raw_path
        stat = result.get("stat") or {}
        if isinstance(path, str) and stat.get("checksum"):
            local_checksums[path] = str(stat["checksum"])
    remote_contents: dict[str, str] = {}
    for result in read_results:
        raw_key = result.get("item")
        key = raw_key.get("target_key") if isinstance(raw_key, dict) else raw_key
        if isinstance(key, str):
            remote_contents[key] = str(result.get("contents", ""))
    try:
        return storage.migration_plan(
            [dict(item) for item in items],
            local_checksums=local_checksums,
            remote_keys=[str(k) for k in remote_keys],
            remote_contents=remote_contents,
        )
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def migration_verify_failures(
    uploads: Sequence[dict[str, Any]],
    stat_results: Sequence[dict[str, Any]],
    read_results: Sequence[dict[str, Any]],
) -> list[str]:
    local_checksums: dict[str, str] = {}
    for result in stat_results:
        raw_path = result.get("item")
        path = raw_path.get("path") if isinstance(raw_path, dict) else raw_path
        stat = result.get("stat") or {}
        if isinstance(path, str) and stat.get("checksum"):
            local_checksums[path] = str(stat["checksum"])
    remote_contents: dict[str, str] = {}
    for result in read_results:
        raw_key = result.get("item")
        key = raw_key.get("target_key") if isinstance(raw_key, dict) else raw_key
        if isinstance(key, str):
            remote_contents[key] = str(result.get("contents", ""))
    try:
        return storage.migration_verify_failures(
            [dict(item) for item in uploads],
            local_checksums=local_checksums,
            remote_contents=remote_contents,
        )
    except storage.StorageError as exc:
        raise AnsibleFilterError(str(exc)) from exc


def sha256_text(value: Any) -> str:
    return storage.sha256_text(value)


class FilterModule:
    def filters(self) -> dict[str, Any]:
        return {
            "normalize_member": normalize_member,
            "fortigate_object_key": fortigate_object_key,
            "cisco_object_key": cisco_object_key,
            "object_timestamp": object_timestamp,
            "previous_object_key": previous_object_key,
            "expired_object_keys": expired_object_keys,
            "migration_items": migration_items,
            "migration_plan": migration_plan,
            "migration_verify_failures": migration_verify_failures,
            "sha256_text": sha256_text,
        }
