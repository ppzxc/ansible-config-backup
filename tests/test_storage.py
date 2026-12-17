"""Object key rules, timestamps and retention selection."""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.storage import (
    StorageError,
    cisco_object_key,
    expired_keys,
    fortigate_object_key,
    normalize_member,
    object_timestamp,
    parse_object_basename,
    previous_key,
)


@pytest.mark.spec("STO-001")
def test_fortigate_and_cisco_object_keys_have_date_folder_from_timestamp() -> None:
    assert fortigate_object_key("fw-demo-1", "fw primary!", "20261217T031500") == (
        "fw-demo-1/20261217/fw-demo-1_fw-primary_20261217T031500.conf"
    )
    assert cisco_object_key("sw-demo-1", "20261217T030000") == (
        "cisco/sw-demo-1/20261217/sw-demo-1_20261217T030000.txt"
    )
    assert cisco_object_key("sw-demo-1", "20261217T030000", prefix="") == (
        "sw-demo-1/20261217/sw-demo-1_20261217T030000.txt"
    )
    assert cis_object_key_with_words() == "team-backup/cisco/sw-demo-1/20261217/sw-demo-1_20261217T030000.txt"


def cis_object_key_with_words() -> str:
    return cisco_object_key("sw-demo-1", "20261217T030000", prefix="team-backup/cisco/")


@pytest.mark.spec("STO-001")
def test_member_normalization_and_invalid_inputs() -> None:
    assert normalize_member("fw_primary!") == "fw-primary"
    with pytest.raises(StorageError):
        normalize_member("___")
    with pytest.raises(StorageError, match="device"):
        fortigate_object_key("bad_device", "fw", "20261217T031500")
    with pytest.raises(StorageError, match="timestamp"):
        cisco_object_key("sw-demo-1", "20261399T999999")
    with pytest.raises(StorageError):
        from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.storage import normalize_prefix

        normalize_prefix("../escape")


@pytest.mark.spec("STO-002")
def test_previous_object_uses_basename_timestamp_and_ignores_member_order() -> None:
    keys = [
        "fw-demo-1/20260103/fw-demo-1_mm-member_20260103T000000.conf",
        "fw-demo-1/20260101/fw-demo-1_zz-member_20260101T000000.conf",
        "fw-demo-1/20260102/fw-demo-1_aa-member_20260102T000000.conf",
        "fw-demo-2/20260102/fw-demo-2_aa-member_20260102T120000.conf",
        "cisco/fw-demo-1/20260102/fw-demo-1_20260102T000000.txt",
    ]
    current = "fw-demo-1/20260103/fw-demo-1_mm-member_20260103T000000.conf"
    assert previous_key(keys, current, device="fw-demo-1") == (
        "fw-demo-1/20260102/fw-demo-1_aa-member_20260102T000000.conf"
    )
    assert previous_key(keys, current, device="fw-demo-1", kind="cisco") == ""


@pytest.mark.spec("STO-002")
def test_retention_uses_object_name_timestamp_and_same_device_only() -> None:
    keys = [
        "fw-demo-1/20200101/fw-demo-1_fw-old_20200101T000000.conf",
        "fw-demo-1/20990101/fw-demo-1_fw-new_20990101T000000.conf",
        "fw-demo-2/20200101/fw-demo-2_fw-old_20200101T000000.conf",
        "cisco/fw-demo-1/20200101/fw-demo-1_20200101T000000.txt",
    ]
    gone = expired_keys(
        keys,
        current_timestamp="20261217T031500",
        retention_days=90,
        device="fw-demo-1",
    )
    assert gone == ["fw-demo-1/20200101/fw-demo-1_fw-old_20200101T000000.conf"]


@pytest.mark.spec("STO-001")
def test_timestamp_parser_accepts_both_backup_names() -> None:
    assert object_timestamp("fw-demo-1/20261217/fw-demo-1_fw-a_20261217T031500.conf") == "20261217T031500"
    assert parse_object_basename("sw-demo-1_20261217T030000.txt") == {
        "device": "sw-demo-1",
        "member": "",
        "ts": "20261217T030000",
        "kind": "cisco",
    }


@pytest.mark.spec("STO-004")
def test_amazon_aws_collection_is_pinned_for_s3_access() -> None:
    from pathlib import Path

    req = Path(__file__).resolve().parent.parent / "collections" / "requirements.yml"
    text = req.read_text(encoding="utf-8")
    assert "name: amazon.aws" in text and "version: 12.2.0" in text
