"""Existing backup file migration: pure mapping/conflict tests and fake-server E2E."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import storage

from tests.fake_s3 import BUCKET, FakeS3
from tests.openbao_fake import FakeOpenBao

ROOT_DIR = Path(__file__).resolve().parent.parent
PLAYBOOK = ROOT_DIR / "playbooks" / "migrate_backup_files.yml"
ACCESS_KEY = "fake-access-key-0001"
SECRET_KEY = "fake-secret-key-0002"
CFG_FW = "#config-version=FGT-TEST\nconfig system global\n    set hostname fw-demo-1\nend\n"
CFG_SW = "Building configuration...\nversion 15.0\nhostname sw-demo-1\nend\n"
FW_NAME = "fw-demo-1_fw-primary_20261217T031500.conf"
SW_NAME = "sw-demo-1_20261217T030000.txt"
FW_KEY = "fw-demo-1/20261217/fw-demo-1_fw-primary_20261217T031500.conf"
SW_KEY = "cisco/sw-demo-1/20261217/sw-demo-1_20261217T030000.txt"

_BAOS: list[FakeOpenBao] = []


@pytest.fixture(autouse=True)
def _close_baos() -> Any:
    yield
    while _BAOS:
        _BAOS.pop().close()


@pytest.fixture
def s3() -> Any:
    fake = FakeS3(BUCKET)
    yield fake
    fake.close()


def _store(
    s3: FakeS3, *, bucket: str | None = BUCKET, access_key: str | None = ACCESS_KEY, secret_key: str | None = SECRET_KEY
) -> dict[str, Any]:
    store: dict[str, Any] = {"inventory/services/rustfs": {"url": s3.url, "region": "us-east-1"}}
    if bucket is not None:
        store["inventory/config/config_backup"] = {"bucket": bucket, "cisco_prefix": "cisco/", "retention_days": 90}
    if access_key is not None or secret_key is not None:
        secret: dict[str, Any] = {}
        if access_key is not None:
            secret["access_key"] = access_key
        if secret_key is not None:
            secret["secret_key"] = secret_key
        store["secrets/services/rustfs/config_backup"] = secret
    return store


def _run(
    tmp_path: Path,
    s3: FakeS3,
    *,
    source_dirs: list[Path] | None = None,
    dry_run: bool = False,
    extra: dict[str, Any] | None = None,
    store_kwargs: dict[str, Any] | None = None,
    report: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    if shutil.which("ansible-playbook", path=str(ROOT_DIR / ".venv" / "bin")) is None:
        pytest.skip("ansible-playbook not installed")
    bao = FakeOpenBao.with_schemas(
        _store(s3, **(store_kwargs or {})), namespace="infra", token="bao-test-token", approle=True
    )
    _BAOS.append(bao)
    ansible_cfg = tmp_path / "ansible.cfg"
    ansible_cfg.write_text(
        "[defaults]\n"
        f"collections_path = {ROOT_DIR / 'collections'}\n"
        "retry_files_enabled = False\n"
        "stdout_callback = ansible.builtin.default\n",
        encoding="utf-8",
    )
    inv_file = tmp_path / "inv.yml"
    inv_file.write_text(
        yaml.safe_dump({"all": {"hosts": {"localhost": {"ansible_connection": "local"}}}}), encoding="utf-8"
    )
    ev: dict[str, Any] = {"migration_dry_run": dry_run}
    if source_dirs is not None:
        ev["migration_source_dirs"] = [str(p) for p in source_dirs]
    if report is not None:
        ev["migration_report_path"] = str(report)
    ev.update(extra or {})
    ev_file = tmp_path / "ev.yml"
    ev_file.write_text(yaml.safe_dump(ev), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "OPENBAO_", "CONFIG_BACKUP_"))}
    env.update(ANSIBLE_CONFIG=str(ansible_cfg), VAULT_ADDR=bao.url)
    env.update(bao.approle_env())
    res = subprocess.run(
        [
            str(ROOT_DIR / ".venv" / "bin" / "ansible-playbook"),
            "-i",
            str(inv_file),
            str(PLAYBOOK),
            "-e",
            f"@{ev_file}",
        ],
        check=False,
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
    )
    res.out = res.stdout + res.stderr  # type: ignore[attr-defined]
    return res


def _out(res: subprocess.CompletedProcess[str]) -> str:
    return str(getattr(res, "out", ""))


def _source(tmp_path: Path, name: str = "source") -> Path:
    d = tmp_path / name
    d.mkdir()
    (d / FW_NAME).write_text(CFG_FW, encoding="utf-8")
    (d / SW_NAME).write_text(CFG_SW, encoding="utf-8")
    return d


def _report(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


# --------------------------------------------------------------------------
# Pure mapping, conflict and verification rules
# --------------------------------------------------------------------------
@pytest.mark.spec("STO-005")
def test_source_filenames_map_to_final_keys_with_timestamp_date_folder() -> None:
    assert storage.migration_target_key(FW_NAME) == FW_KEY
    assert storage.migration_target_key(SW_NAME) == SW_KEY
    assert (
        storage.migration_target_key(SW_NAME, "team/cisco/")
        == "team/cisco/sw-demo-1/20261217/sw-demo-1_20261217T030000.txt"
    )
    with pytest.raises(storage.StorageError):
        storage.migration_target_key("not-a-backup.txt")


@pytest.mark.spec("STO-005")
def test_migration_items_parse_member_presence_and_keep_paths() -> None:
    items = storage.migration_items(["/src/" + SW_NAME, "/src/" + FW_NAME], "cisco/")
    assert [i["kind"] for i in items] == ["fortigate", "cisco"]
    assert items[0]["target_key"] == FW_KEY and items[0]["member"] == "fw-primary"
    assert items[1]["target_key"] == SW_KEY and items[1]["member"] == ""


@pytest.mark.spec("STO-005")
def test_plan_splits_upload_skip_and_conflict_without_exposing_content() -> None:
    items = storage.migration_items(["/a/" + FW_NAME, "/a/" + SW_NAME], "cisco/")
    local = {"/a/" + FW_NAME: storage.sha256_text(CFG_FW), "/a/" + SW_NAME: storage.sha256_text(CFG_SW)}
    # FW is new, SW exists with different content.
    plan = storage.migration_plan(
        items,
        local_checksums=local,
        remote_keys=[SW_KEY],
        remote_contents={SW_KEY: "different"},
    )
    assert (plan["source_count"], plan["upload_count"], plan["skipped_count"], plan["conflict_count"]) == (2, 1, 0, 1)
    assert [i["target_key"] for i in plan["uploads"]] == [FW_KEY]
    assert [i["target_key"] for i in plan["conflicts"]] == [SW_KEY]
    assert "different" not in repr(plan)
    # Same content skips.
    plan = storage.migration_plan(
        items,
        local_checksums=local,
        remote_keys=[FW_KEY, SW_KEY],
        remote_contents={FW_KEY: CFG_FW, SW_KEY: CFG_SW},
    )
    assert (plan["upload_count"], plan["skipped_count"], plan["conflict_count"]) == (0, 2, 0)


@pytest.mark.spec("STO-005")
def test_plan_marks_duplicate_target_keys_as_conflicts() -> None:
    items = storage.migration_items(["/a/" + FW_NAME, "/b/" + FW_NAME], "cisco/")
    local = {"/a/" + FW_NAME: storage.sha256_text(CFG_FW), "/b/" + FW_NAME: storage.sha256_text(CFG_FW)}
    plan = storage.migration_plan(items, local_checksums=local, remote_keys=[], remote_contents={})
    assert plan["duplicates"] == [FW_KEY]
    assert plan["upload_count"] == 0 and plan["conflict_count"] == 2


@pytest.mark.spec("STO-005")
def test_verify_detects_content_mismatch_and_missing_remote_content() -> None:
    uploads = [{"path": "/src/" + FW_NAME, "target_key": FW_KEY}]
    local = {"/src/" + FW_NAME: storage.sha256_text(CFG_FW)}
    assert storage.migration_verify_failures(uploads, local_checksums=local, remote_contents={FW_KEY: CFG_FW}) == []
    assert storage.migration_verify_failures(uploads, local_checksums=local, remote_contents={FW_KEY: "changed"}) == [
        FW_KEY
    ]
    assert storage.migration_verify_failures(uploads, local_checksums=local, remote_contents={}) == [FW_KEY]


# --------------------------------------------------------------------------
# E2E
# --------------------------------------------------------------------------
@pytest.mark.slow
@pytest.mark.spec("STO-005")
def test_dry_run_lists_targets_and_does_not_upload(tmp_path: Path, s3: FakeS3) -> None:
    source = _source(tmp_path)
    report_path = tmp_path / "report.json"
    before = {p.name: p.read_bytes() for p in source.iterdir()}
    res = _run(tmp_path, s3, source_dirs=[source], dry_run=True, report=report_path)
    assert res.returncode == 0, _out(res)
    report = _report(report_path)
    assert report["dry_run"] is True
    assert (report["source_count"], report["upload_count"], report["skipped_count"], report["conflict_count"]) == (
        2,
        2,
        0,
        0,
    )
    assert sorted(report["upload_keys"]) == [SW_KEY, FW_KEY]
    assert s3.objects == {}
    assert {p.name: p.read_bytes() for p in source.iterdir()} == before
    text = _out(res) + report_path.read_text(encoding="utf-8")
    for secret in (CFG_FW.strip(), CFG_SW.strip(), ACCESS_KEY, SECRET_KEY, s3.url):
        assert secret not in text, secret


@pytest.mark.slow
@pytest.mark.spec("STO-005")
def test_migration_uploads_both_layouts_and_rerun_is_idempotent(tmp_path: Path, s3: FakeS3) -> None:
    source = _source(tmp_path)
    source_before = {p.name: p.read_bytes() for p in source.iterdir()}
    report_path = tmp_path / "report.json"
    res = _run(tmp_path, s3, source_dirs=[source], report=report_path)
    assert res.returncode == 0, _out(res)
    assert s3.objects == {FW_KEY: CFG_FW.encode(), SW_KEY: CFG_SW.encode()}
    assert sorted(s3.puts()) == sorted([FW_KEY, SW_KEY])
    assert {p.name: p.read_bytes() for p in source.iterdir()} == source_before
    assert "upload_count" in _report(report_path)
    assert CFG_FW.strip() not in _out(res) and CFG_SW.strip() not in _out(res)

    puts_before = len(s3.puts())
    res = _run(tmp_path, s3, source_dirs=[source], report=report_path)
    assert res.returncode == 0, _out(res)
    report = _report(report_path)
    assert (report["upload_count"], report["skipped_count"], report["conflict_count"]) == (0, 2, 0)
    assert sorted(report["skipped_keys"]) == sorted([FW_KEY, SW_KEY])
    assert len(s3.puts()) == puts_before
    assert s3.objects == {FW_KEY: CFG_FW.encode(), SW_KEY: CFG_SW.encode()}


@pytest.mark.slow
@pytest.mark.spec("STO-005")
def test_conflict_aborts_without_overwriting_and_dry_run_reports_conflict(tmp_path: Path, s3: FakeS3) -> None:
    source = _source(tmp_path)
    s3.objects[FW_KEY] = b"PREVIOUS DIFFERENT"
    report_path = tmp_path / "report.json"
    res = _run(tmp_path, s3, source_dirs=[source], dry_run=True, report=report_path)
    assert res.returncode == 0, _out(res)
    report = _report(report_path)
    assert report["conflict_count"] == 1 and report["conflict_keys"] == [FW_KEY]
    assert report["upload_count"] == 1 and report["upload_keys"] == [SW_KEY]

    res = _run(tmp_path, s3, source_dirs=[source], dry_run=False, report=report_path)
    assert res.returncode != 0 and "CONFIG-BACKUP-MIGRATION" in _out(res)
    assert s3.objects == {FW_KEY: b"PREVIOUS DIFFERENT"}
    assert s3.puts() == []


@pytest.mark.slow
@pytest.mark.spec("STO-005")
def test_uploaded_content_verification_failure_is_detected(tmp_path: Path, s3: FakeS3) -> None:
    source = _source(tmp_path)
    s3.put_override[FW_KEY] = b"CORRUPTED REMOTE CONTENT"
    res = _run(tmp_path, s3, source_dirs=[source])
    assert res.returncode != 0 and "CONFIG-BACKUP-MIGRATION" in _out(res)
    text = _out(res)
    for secret in (CFG_FW.strip(), CFG_SW.strip(), "CORRUPTED REMOTE CONTENT", ACCESS_KEY, SECRET_KEY, s3.url):
        assert secret not in text, secret


@pytest.mark.slow
@pytest.mark.spec("STO-005")
def test_relative_or_missing_source_dir_fails_before_upload(tmp_path: Path, s3: FakeS3) -> None:
    res = _run(tmp_path, s3, source_dirs=[])
    assert res.returncode != 0 and "CONFIG-BACKUP-MIGRATION" in _out(res)
    assert s3.puts() == []
    res = _run(tmp_path, s3, extra={"migration_source_dir": "relative/dir"})
    assert res.returncode != 0 and "CONFIG-BACKUP-MIGRATION" in _out(res)
    assert s3.puts() == []
    res = _run(tmp_path, s3, source_dirs=[tmp_path / "does-not-exist"])
    assert res.returncode != 0 and "CONFIG-BACKUP-MIGRATION" in _out(res)
    assert s3.puts() == []


@pytest.mark.slow
@pytest.mark.spec("STO-005")
def test_missing_storage_settings_fail_before_upload(tmp_path: Path, s3: FakeS3) -> None:
    source = _source(tmp_path)
    res = _run(tmp_path, s3, source_dirs=[source], store_kwargs={"bucket": None})
    assert res.returncode != 0 and "CONFIG-BACKUP-STORAGE" in _out(res)
    assert s3.puts() == []
