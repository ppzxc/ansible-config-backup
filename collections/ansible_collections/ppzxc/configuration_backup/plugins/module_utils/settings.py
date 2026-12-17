"""Backup settings resolution (pure Python, standard library only).

Every non-connection backup setting is resolved in this order:
    ENV > OPENBAO > INVENTORY > default
An empty string counts as absent. Secret values may come only from ENV or OpenBao; an inventory
value for a secret is rejected without echoing the value. Callers log only the source label.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


class SettingsError(ValueError):
    """A setting cannot be resolved. The message names the setting or variable, never its value."""


@dataclass(frozen=True)
class SettingSpec:
    env: str
    openbao_doc: tuple[str, str]
    openbao_key: str
    inventory: str
    default: str | None = None
    secret: bool = False


@dataclass(frozen=True)
class Resolved:
    value: str = field(repr=False)
    source: str  # env | openbao | inventory | default


SETTINGS: dict[str, SettingSpec] = {
    "rustfs_url": SettingSpec(
        "CONFIG_BACKUP_RUSTFS_URL",
        ("inventory", "services/rustfs"),
        "url",
        "config_backup_rustfs_url",
    ),
    "rustfs_region": SettingSpec(
        "CONFIG_BACKUP_RUSTFS_REGION",
        ("inventory", "services/rustfs"),
        "region",
        "config_backup_rustfs_region",
        default="us-east-1",
    ),
    "rustfs_ca_file": SettingSpec(
        "CONFIG_BACKUP_RUSTFS_CA_FILE",
        ("inventory", "services/rustfs"),
        "ca_file",
        "config_backup_rustfs_ca_file",
        default="",
    ),
    "bucket": SettingSpec(
        "CONFIG_BACKUP_BUCKET",
        ("inventory", "config/config_backup"),
        "bucket",
        "config_backup_bucket",
    ),
    "cisco_prefix": SettingSpec(
        "CONFIG_BACKUP_CISCO_PREFIX",
        ("inventory", "config/config_backup"),
        "cisco_prefix",
        "config_backup_cisco_prefix",
        default="cisco/",
    ),
    "retention_days": SettingSpec(
        "CONFIG_BACKUP_RETENTION_DAYS",
        ("inventory", "config/config_backup"),
        "retention_days",
        "config_backup_retention_days",
        default="90",
    ),
    "rustfs_access_key": SettingSpec(
        "CONFIG_BACKUP_RUSTFS_ACCESS_KEY",
        ("secrets", "services/rustfs/config_backup"),
        "access_key",
        "config_backup_rustfs_access_key",
        secret=True,
    ),
    "rustfs_secret_key": SettingSpec(
        "CONFIG_BACKUP_RUSTFS_SECRET_KEY",
        ("secrets", "services/rustfs/config_backup"),
        "secret_key",
        "config_backup_rustfs_secret_key",
        secret=True,
    ),
}

OPENBAO_DOCS: tuple[str, ...] = tuple(
    sorted({f"{spec.openbao_doc[0]}/{spec.openbao_doc[1]}" for spec in SETTINGS.values()})
)


def doc_key(doc: tuple[str, str]) -> str:
    return f"{doc[0]}/{doc[1]}"


def _present(value: object) -> bool:
    return value not in (None, "")


def resolve_setting(
    name: str,
    *,
    env: Mapping[str, str],
    inventory: Mapping[str, object],
    openbao_docs: Mapping[str, Mapping[str, Any]],
) -> Resolved:
    """Resolve one setting from the first layer that has a value."""
    spec = SETTINGS[name]
    if spec.secret and _present(inventory.get(spec.inventory)):
        raise SettingsError(f"secret setting cannot be set in inventory: {spec.inventory}")

    layers: list[tuple[str, object]] = [("env", env.get(spec.env))]
    doc = openbao_docs.get(doc_key(spec.openbao_doc)) or {}
    layers.append(("openbao", doc.get(spec.openbao_key)))
    if not spec.secret:
        layers.append(("inventory", inventory.get(spec.inventory)))
    for source, value in layers:
        if _present(value):
            return Resolved(str(value), source)
    if spec.default is not None:
        return Resolved(spec.default, "default")
    raise SettingsError(f"required backup setting is missing: {name}")


def resolve_settings(
    *,
    env: Mapping[str, str],
    inventory: Mapping[str, object],
    openbao_docs: Mapping[str, Mapping[str, Any]],
) -> dict[str, Resolved]:
    return {name: resolve_setting(name, env=env, inventory=inventory, openbao_docs=openbao_docs) for name in SETTINGS}


def describe_sources(settings: Mapping[str, Resolved]) -> dict[str, str]:
    """Log-safe view: sources only, never values."""
    return {name: resolved.source for name, resolved in settings.items()}


def values_only(settings: Mapping[str, Resolved]) -> dict[str, str]:
    """Internal values map. Treat as secret-bearing because it contains S3 credentials."""
    return {name: resolved.value for name, resolved in settings.items()}
