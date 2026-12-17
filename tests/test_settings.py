"""Settings resolution order: ENV > OPENBAO > INVENTORY > default."""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.settings import (
    SettingsError,
    describe_sources,
    resolve_setting,
    resolve_settings,
)


@pytest.mark.spec("STO-003")
@pytest.mark.parametrize(
    ("env", "openbao", "inventory", "value", "source"),
    [
        ({"CONFIG_BACKUP_BUCKET": "env-b"}, {"bucket": "bao-b"}, {"config_backup_bucket": "inv-b"}, "env-b", "env"),
        ({}, {"bucket": "bao-b"}, {"config_backup_bucket": "inv-b"}, "bao-b", "openbao"),
        ({"CONFIG_BACKUP_BUCKET": ""}, {"bucket": "bao-b"}, {"config_backup_bucket": "inv-b"}, "bao-b", "openbao"),
        ({}, {}, {"config_backup_bucket": "inv-b"}, "inv-b", "inventory"),
        ({"CONFIG_BACKUP_BUCKET": ""}, {"bucket": ""}, {"config_backup_bucket": ""}, None, None),
    ],
)
def test_bucket_uses_env_then_openbao_then_inventory_then_fails_when_required(
    env: dict[str, str], openbao: dict[str, str], inventory: dict[str, str], value: str | None, source: str | None
) -> None:
    docs = {"inventory/config/config_backup": openbao}
    if value is None:
        with pytest.raises(SettingsError, match="bucket"):
            resolve_setting("bucket", env=env, inventory=inventory, openbao_docs=docs)
    else:
        got = resolve_setting("bucket", env=env, inventory=inventory, openbao_docs=docs)
        assert (got.value, got.source) == (value, source)


@pytest.mark.spec("STO-003")
def test_defaults_are_last() -> None:
    got = resolve_setting("cisco_prefix", env={}, inventory={}, openbao_docs={})
    assert (got.value, got.source) == ("cisco/", "default")
    got = resolve_setting("retention_days", env={}, inventory={}, openbao_docs={})
    assert (got.value, got.source) == ("90", "default")


@pytest.mark.spec("STO-003")
@pytest.mark.parametrize("key", ["rustfs_access_key", "rustfs_secret_key"])
def test_secret_in_inventory_is_rejected_without_echoing_the_value(key: str) -> None:
    inventory = {f"config_backup_{key}": "SUPERSECRET-VALUE"}
    with pytest.raises(SettingsError) as err:
        resolve_setting(
            key,
            env={},
            inventory=inventory,
            openbao_docs={"secrets/services/rustfs/config_backup": {key.removeprefix("rustfs_"): "bao"}},
        )
    assert "SUPERSECRET-VALUE" not in str(err.value)
    assert f"config_backup_{key}" in str(err.value)


@pytest.mark.spec("STO-003")
def test_secrets_use_env_then_openbao_and_repr_hides_values() -> None:
    docs = {"secrets/services/rustfs/config_backup": {"secret_key": "BAO-SECRET"}}
    env = {"CONFIG_BACKUP_RUSTFS_SECRET_KEY": "ENV-SECRET"}
    got = resolve_setting("rustfs_secret_key", env=env, inventory={}, openbao_docs=docs)
    assert (got.value, got.source) == ("ENV-SECRET", "env")
    assert "ENV-SECRET" not in repr(got)
    got = resolve_setting("rustfs_secret_key", env={}, inventory={}, openbao_docs=docs)
    assert (got.value, got.source) == ("BAO-SECRET", "openbao")
    assert "BAO-SECRET" not in repr(got)


@pytest.mark.spec("STO-003")
def test_sources_describe_only_labels_and_never_values() -> None:
    docs = {
        "inventory/services/rustfs": {"url": "https://s3.example.com"},
        "inventory/config/config_backup": {"bucket": "config-backup-test"},
        "secrets/services/rustfs/config_backup": {"access_key": "AK-FAKE", "secret_key": "SK-FAKE"},
    }
    got = resolve_settings(env={}, inventory={}, openbao_docs=docs)
    text = repr(describe_sources(got))
    for value in ("https://s3.example.com", "config-backup-test", "AK-FAKE", "SK-FAKE"):
        assert value not in text
    assert describe_sources(got)["bucket"] == "openbao"
    assert describe_sources(got)["cisco_prefix"] == "default"
