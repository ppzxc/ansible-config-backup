"""FortiGate backup role: static structure, pure helpers and real ansible-playbook E2E.

E2E uses only a fake OpenBao, a fake RustFS/S3 server and local fake FortiGate HTTP servers.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.fake_s3 import BUCKET, FakeS3
from tests.openbao_fake import FakeOpenBao

ROOT_DIR = Path(__file__).resolve().parent.parent
COLLECTION_DIR = ROOT_DIR / "collections" / "ansible_collections" / "ppzxc" / "configuration_backup"
ROLE_DIR = COLLECTION_DIR / "roles" / "fortigate_backup"
PLAYBOOK = ROOT_DIR / "playbooks" / "backup_fortigate.yml"
SECRET_TOKEN = "unit-test-token-0123456789"
ACCESS_KEY = "fake-access-key-0001"
SECRET_KEY = "fake-secret-key-0002"
CONFIG_BODY = "#config-version=FGT-TEST:opmode=0\nconfig system global\n    set hostname fw-demo-1\nend\n"
FILE_RE = re.compile(
    r"^(?P<device>[A-Za-z0-9-]+)/(?P<day>\d{8})/(?P=device)_(?P<member>[A-Za-z0-9-]+)_(?P<ts>\d{8}T\d{6})\.conf$"
)

_BAOS: list[FakeOpenBao] = []
_DEVICES: list[_Device] = []


class _Device:
    def __init__(self) -> None:
        self.mode = "ok"
        self.config = CONFIG_BODY
        self.hostname = "fw-primary"
        self.serial = "FGTSERIAL000001"
        self.requests: list[tuple[str, str | None]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                outer.requests.append((self.path, self.headers.get("Authorization")))
                if self.headers.get("Authorization") != f"Bearer {SECRET_TOKEN}":
                    code, body = 401, "unauthorized"
                elif self.path.startswith("/api/v2/monitor/system/status"):
                    if outer.mode == "status_error":
                        code, body = 500, "boom"
                    else:
                        code, body = (
                            200,
                            json.dumps(
                                {
                                    "http_status": 200,
                                    "serial": outer.serial,
                                    "results": {"hostname": outer.hostname},
                                }
                            ),
                        )
                elif outer.mode == "empty":
                    code, body = 200, ""
                elif outer.mode == "html":
                    code, body = 200, "<html>login</html>"
                elif outer.mode == "error":
                    code, body = 500, "boom"
                else:
                    code, body = 200, outer.config
                raw = body.encode()
                self.send_response(code)
                if self.path.startswith("/api/v2/monitor/system/status") and code == 200:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        _DEVICES.append(self)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(autouse=True)
def _cleanup_servers() -> Any:
    yield
    while _BAOS:
        _BAOS.pop().close()
    while _DEVICES:
        _DEVICES.pop().close()


@pytest.fixture
def device() -> _Device:
    return _Device()


@pytest.fixture
def s3() -> Any:
    fake = FakeS3(BUCKET)
    yield fake
    fake.close()


def _store(
    *,
    device: _Device | None,
    s3: FakeS3,
    targets: tuple[str, ...],
    token: str | None = SECRET_TOKEN,
    address: str = "127.0.0.1",
    via: str | None = None,
    device_ports: dict[str, int] | None = None,
    bucket: str | None = BUCKET,
    rustfs_url: str | None = None,
    access_key: str | None = ACCESS_KEY,
    secret_key: str | None = SECRET_KEY,
    retention_days: int | None = 90,
    hook_url: str | None = None,
    notify_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    store: dict[str, Any] = {
        "inventory/services/rustfs": {"url": rustfs_url or s3.url, "region": "us-east-1"},
    }
    if hook_url is not None:
        store["secrets/services/alert/notify"] = {"url": hook_url, **(notify_extra or {})}
    if bucket is not None:
        cfg: dict[str, Any] = {"bucket": bucket, "cisco_prefix": "cisco/"}
        if retention_days is not None:
            cfg["retention_days"] = retention_days
        store["inventory/config/config_backup"] = cfg
    if access_key is not None or secret_key is not None:
        secret: dict[str, Any] = {}
        if access_key is not None:
            secret["access_key"] = access_key
        if secret_key is not None:
            secret["secret_key"] = secret_key
        store["secrets/services/rustfs/config_backup"] = secret
    for ns in targets:
        store[f"inventory/assets/{ns}"] = {"description": "Fake firewall", "type": "firewall"}
        port = (device_ports or {}).get(ns, device.port if device is not None else 0)
        ep: dict[str, Any] = {"protocol": "https", "address": address, "port": port, "credential": "api"}
        if via and ns == targets[0]:
            ep["via"] = via
        store[f"inventory/assets/{ns}/endpoints"] = {"https": ep}
        if token is not None:
            store[f"secrets/assets/{ns}/credentials/api"] = {"type": "api_token", "token": token}
    return store


def _bao(store: dict[str, Any]) -> FakeOpenBao:
    b = FakeOpenBao.with_schemas(store, namespace="infra", token="bao-test-token", approle=True)
    _BAOS.append(b)
    return b


def _run(
    tmp_path: Path,
    *,
    device: _Device | None,
    s3: FakeS3,
    targets: tuple[str, ...] = ("fw-demo-1",),
    extra: dict[str, Any] | None = None,
    env_extra: dict[str, str] | None = None,
    bao: FakeOpenBao | None = None,
    store_kwargs: dict[str, Any] | None = None,
    limit: str | None = None,
) -> subprocess.CompletedProcess[str]:
    if shutil.which("ansible-playbook", path=str(ROOT_DIR / ".venv" / "bin")) is None:
        pytest.skip("ansible-playbook not installed")
    tmp_path.mkdir(parents=True, exist_ok=True)
    store = _store(device=device, s3=s3, targets=targets, **(store_kwargs or {}))
    bao = bao or _bao(store)
    (tmp_path / "ansible.cfg").write_text(
        "[defaults]\n"
        f"collections_path = {ROOT_DIR / 'collections'}\n"
        "retry_files_enabled = False\n"
        "stdout_callback = ansible.builtin.default\n",
        encoding="utf-8",
    )
    (tmp_path / "inv.yml").write_text(
        yaml.safe_dump({"all": {"children": {"fortigate_firewalls": {"hosts": {t: {} for t in targets}}}}}),
        encoding="utf-8",
    )
    ev: dict[str, Any] = {
        "fortigate_backup_scheme": "http",
        "fortigate_backup_timeout": 5,
        "fortigate_backup_timestamp": "20261217T031500",
    }
    ev.update(extra or {})
    (tmp_path / "ev.yml").write_text(yaml.safe_dump(ev), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "OPENBAO_", "CONFIG_BACKUP_"))}
    env["ANSIBLE_CONFIG"] = str(tmp_path / "ansible.cfg")
    env["VAULT_ADDR"] = bao.url
    env.update(bao.approle_env())
    env.update(env_extra or {})
    cmd = [
        str(ROOT_DIR / ".venv" / "bin" / "ansible-playbook"),
        "-i",
        str(tmp_path / "inv.yml"),
        str(PLAYBOOK),
        "-e",
        f"@{tmp_path / 'ev.yml'}",
    ]
    if limit:
        cmd += ["--limit", limit]
    res = subprocess.run(cmd, check=False, capture_output=True, text=True, env=env, cwd=tmp_path)
    res.bao = bao  # type: ignore[attr-defined]
    res.out = res.stdout + res.stderr  # type: ignore[attr-defined]
    return res


def _out(res: subprocess.CompletedProcess[str]) -> str:
    return str(getattr(res, "out", ""))


class _Hook:
    def __init__(self) -> None:
        self.posts: list[tuple[str, dict[str, str], str]] = []
        self.content_types: list[str] = []
        self.status = 200
        self.attempts = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", 0))
                outer.attempts += 1
                outer.content_types.append(self.headers.get("Content-Type", ""))
                outer.posts.append(
                    (self.path, {k.lower(): v for k, v in self.headers.items()}, self.rfile.read(n).decode())
                )
                self.send_response(outer.status)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def texts(self) -> list[str]:
        return [body for _, _, body in self.posts]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def hook() -> Any:
    h = _Hook()
    yield h
    h.close()


# --------------------------------------------------------------------------
# Static structure and 3-Way Spec
# --------------------------------------------------------------------------
def _tasks_by_id() -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}

    def walk(items: list[dict[str, Any]]) -> None:
        for task in items:
            m = re.match(r"\[(FGBK-\d{3})\]", task.get("name", ""))
            if m:
                found[m.group(1)] = task
            for key in ("block", "rescue", "always"):
                walk(task.get(key) or [])

    walk(yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8")))
    return found


def test_role_and_playbook_structure() -> None:
    for name in ("main.yml", "argument_specs.yml"):
        assert (ROLE_DIR / "meta" / name).exists()
    assert (ROLE_DIR / "tasks" / "main.yml").exists()
    assert (ROLE_DIR / "defaults" / "main.yml").exists()
    play = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))[0]
    assert play["hosts"] == "fortigate_firewalls"
    assert play["gather_facts"] is False
    assert play["connection"] == "local"
    roles = [r if isinstance(r, str) else r.get("role") for r in play["roles"]]
    assert "ppzxc.configuration_backup.fortigate_backup" in roles


def test_defaults_have_no_storage_values_token_or_local_directory() -> None:
    defaults = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert defaults["fortigate_backup_validate_certs"] is True
    assert defaults["fortigate_backup_s3_validate_certs"] is True
    assert defaults["fortigate_backup_endpoint_preference"] == ["https"]
    text = (ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8")
    for forbidden in ("fortigate_backup_dir", "bucket", "token", "access_key", "secret_key", "retention_days"):
        assert forbidden not in text


def test_spec_ids_match_docs_one_to_one() -> None:
    tasks = (ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8")
    doc = (ROOT_DIR / "docs" / "fortigate_backup.md").read_text(encoding="utf-8")
    in_tasks = set(re.findall(r"\[(FGBK-\d{3})\]", tasks))
    in_doc = set(re.findall(r"\|\s*`(FGBK-\d{3})`", doc))
    assert in_tasks and in_tasks == in_doc


def test_secret_tasks_are_no_log_and_s3_writes_never_overwrite() -> None:
    by_id = _tasks_by_id()
    for tid in (
        "FGBK-002",
        "FGBK-005",
        "FGBK-006",
        "FGBK-008",
        "FGBK-011",
        "FGBK-013",
        "FGBK-014",
        "FGBK-016",
        "FGBK-017",
        "FGBK-019",
        "FGBK-021",
    ):
        assert by_id[tid].get("no_log") is True, tid
    for tid in ("FGBK-003", "FGBK-007", "FGBK-009", "FGBK-012", "FGBK-020", "FGBK-022"):
        fail_msg = by_id[tid]["ansible.builtin.assert"]["fail_msg"]
        assert "{{" not in fail_msg.replace("{{ inventory_hostname }}", "").replace("{{ fortigate_device }}", ""), tid
    put = by_id["FGBK-013"]["amazon.aws.s3_object"]
    assert put["mode"] == "put" and put["overwrite"] == "never"
    assert by_id["FGBK-014"]["amazon.aws.s3_object"]["mode"] == "delobj"
    assert "amazon.aws.s3_object_info" in by_id["FGBK-005"]
    assert "bucket" not in (ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8")


def test_docs_record_naming_layout_rustfs_and_no_molecule() -> None:
    doc = (ROOT_DIR / "docs" / "fortigate_backup.md").read_text(encoding="utf-8")
    for needle in (
        "<관리번호>/<YYYYMMDD>/<관리번호>_<멤버>_YYYYMMDDTHHMMSS.conf",
        "RustFS",
        "molecule",
        "pytest",
        "overwrite: never",
        "FORTIGATE-ALERT",
        "fortigate-config-change",
    ):
        assert needle in doc, needle


@pytest.mark.spec("FGBK-001")
@pytest.mark.spec("FGBK-002")
@pytest.mark.spec("FGBK-003")
@pytest.mark.spec("FGBK-004")
@pytest.mark.spec("FGBK-005")
@pytest.mark.spec("FGBK-006")
@pytest.mark.spec("FGBK-007")
@pytest.mark.spec("FGBK-008")
@pytest.mark.spec("FGBK-009")
@pytest.mark.spec("FGBK-010")
@pytest.mark.spec("FGBK-011")
@pytest.mark.spec("FGBK-012")
@pytest.mark.spec("FGBK-013")
@pytest.mark.spec("FGBK-014")
@pytest.mark.spec("FGBK-015")
@pytest.mark.spec("FGBK-016")
@pytest.mark.spec("FGBK-017")
@pytest.mark.spec("FGBK-018")
@pytest.mark.spec("FGBK-019")
@pytest.mark.spec("FGBK-020")
@pytest.mark.spec("FGBK-021")
@pytest.mark.spec("FGBK-022")
def test_spec_table_is_consistent() -> None:
    assert len(_tasks_by_id()) == 22


# --------------------------------------------------------------------------
# E2E
# --------------------------------------------------------------------------
@pytest.mark.slow
def test_saved_per_target_with_responding_member(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    res = _run(tmp_path, device=device, s3=s3, targets=("fw-demo-1", "fw-demo-2"))
    assert res.returncode == 0, _out(res)
    assert set(s3.objects) == {
        "fw-demo-1/20261217/fw-demo-1_fw-primary_20261217T031500.conf",
        "fw-demo-2/20261217/fw-demo-2_fw-primary_20261217T031500.conf",
    }
    for body in s3.objects.values():
        assert body.decode() == CONFIG_BODY
    assert all(a == f"Bearer {SECRET_TOKEN}" for _, a in device.requests)
    assert not list(tmp_path.glob("backups"))
    assert SECRET_TOKEN not in _out(res) and "config system global" not in _out(res)
    assert SECRET_KEY not in _out(res) and s3.url not in _out(res)


@pytest.mark.slow
def test_failover_changes_member_in_object_key_but_not_target(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    assert _run(tmp_path, device=device, s3=s3).returncode == 0
    device.hostname = "fw-secondary"
    res = _run(tmp_path, device=device, s3=s3, extra={"fortigate_backup_timestamp": "20261218T031500"})
    assert res.returncode == 0, _out(res)
    parsed = [FILE_RE.match(k) for k in s3.objects]
    assert [m["device"] for m in parsed if m is not None] == ["fw-demo-1", "fw-demo-1"]
    members = {m["member"] for k in s3.objects if (m := FILE_RE.match(k)) is not None}
    assert members == {"fw-primary", "fw-secondary"}


@pytest.mark.slow
@pytest.mark.parametrize(
    ("case", "source", "raw", "expected"),
    [
        ("hostname", "hostname", "weird_name!x", "weird-name-x"),
        ("serial", "serial", "FGTSERIAL000001", "FGTSERIAL000001"),
    ],
)
def test_member_name_is_sanitized_and_serial_source_works(
    tmp_path: Path, device: _Device, s3: FakeS3, case: str, source: str, raw: str, expected: str
) -> None:
    if case == "hostname":
        device.hostname = raw
    res = _run(tmp_path, device=device, s3=s3, extra={"fortigate_backup_member_source": source})
    assert res.returncode == 0, _out(res)
    (key,) = s3.objects
    match = FILE_RE.match(key)
    assert match is not None and match["member"] == expected


@pytest.mark.slow
@pytest.mark.parametrize("mode", ["empty", "html", "error"])
def test_bad_response_saves_nothing_and_fails(tmp_path: Path, device: _Device, s3: FakeS3, mode: str) -> None:
    device.mode = mode
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode != 0
    assert s3.objects == {}
    assert "FORTIGATE-RESPONSE" in _out(res)


@pytest.mark.slow
def test_status_failure_saves_nothing_and_fails(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    device.mode = "status_error"
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode != 0
    assert s3.objects == {}
    assert "FORTIGATE-STATUS" in _out(res)


@pytest.mark.slow
def test_bad_response_does_not_overwrite_previous_object(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    assert _run(tmp_path, device=device, s3=s3).returncode == 0
    before = dict(s3.objects)
    device.mode = "empty"
    res = _run(tmp_path, device=device, s3=s3, extra={"fortigate_backup_timestamp": "20261218T031500"})
    assert res.returncode != 0
    assert s3.objects == before


@pytest.mark.slow
def test_same_key_is_not_overwritten(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    key = "fw-demo-1/20261217/fw-demo-1_fw-primary_20261217T031500.conf"
    s3.objects[key] = b"PREVIOUS OBJECT"
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode == 0, _out(res)
    assert s3.objects[key] == b"PREVIOUS OBJECT"
    assert key not in s3.puts()


@pytest.mark.slow
def test_wrong_or_missing_token_fails_and_never_calls_device_for_missing(
    tmp_path: Path, device: _Device, s3: FakeS3
) -> None:
    res = _run(tmp_path, device=device, s3=s3, store_kwargs={"token": "wrong"})
    assert res.returncode != 0 and "FORTIGATE-STATUS" in _out(res) and s3.objects == {}
    device.requests.clear()
    res = _run(tmp_path / "missing", device=device, s3=s3, store_kwargs={"token": None})
    assert res.returncode != 0 and "secrets/assets/fw-demo-1/credentials/api" in _out(res)
    assert device.requests == []


@pytest.mark.slow
def test_token_and_body_never_printed(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    for mode in ("ok", "error", "status_error"):
        device.mode = mode
        res = _run(tmp_path / mode, device=device, s3=s3, targets=("fw-demo-1",))
        text = _out(res)
        assert SECRET_TOKEN not in text
        assert "config system global" not in text


@pytest.mark.slow
def test_retention_uses_object_name_timestamp_and_same_target_only(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    expired = "fw-demo-1/20200101/fw-demo-1_fw-old_20200101T000000.conf"
    other_target = "fw-demo-2/20200101/fw-demo-2_fw-old_20200101T000000.conf"
    recent = "fw-demo-1/20990101/fw-demo-1_fw-new_20990101T000000.conf"
    for key in (expired, other_target, recent):
        s3.objects[key] = b"old"
        s3.modified[key] = "2099-01-01T00:00:00.000Z"  # LastModified must not drive retention
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode == 0, _out(res)
    assert expired not in s3.objects
    assert other_target in s3.objects and recent in s3.objects
    assert expired in s3.deletes()


@pytest.mark.slow
def test_retention_days_is_adjustable_from_env(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    old = "fw-demo-1/20261210/fw-demo-1_fw-old_20261210T000000.conf"
    s3.objects[old] = b"old"
    assert _run(tmp_path, device=device, s3=s3).returncode == 0
    assert old in s3.objects  # default 90 days
    res = _run(tmp_path, device=device, s3=s3, env_extra={"CONFIG_BACKUP_RETENTION_DAYS": "5"})
    assert res.returncode == 0, _out(res)
    assert old not in s3.objects


@pytest.mark.slow
def test_failed_backup_does_not_purge(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    old = "fw-demo-1/20200101/fw-demo-1_fw-old_20200101T000000.conf"
    s3.objects[old] = b"old"
    device.mode = "empty"
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode != 0
    assert old in s3.objects


@pytest.mark.slow
def test_underscore_device_rejected_before_device_call(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    res = _run(tmp_path, device=device, s3=s3, extra={"fortigate_device": "bad_name"})
    assert res.returncode != 0 and "FORTIGATE-TARGET" in _out(res)
    assert device.requests == []


@pytest.mark.slow
@pytest.mark.parametrize(
    ("store_kwargs", "code"),
    [
        ({"bucket": None}, "CONFIG-BACKUP-STORAGE"),
        ({"access_key": None, "secret_key": None}, "CONFIG-BACKUP-STORAGE"),
        ({"rustfs_url": "not-a-url"}, "CONFIG-BACKUP-STORAGE"),
    ],
)
def test_missing_or_invalid_storage_settings_fail_before_device(
    tmp_path: Path, device: _Device, s3: FakeS3, store_kwargs: dict[str, Any], code: str
) -> None:
    res = _run(tmp_path, device=device, s3=s3, store_kwargs=store_kwargs)
    assert res.returncode != 0 and code in _out(res)
    assert device.requests == []


@pytest.mark.slow
def test_missing_bucket_in_rustfs_fails_before_device(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    s3.exists = False
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode != 0
    assert device.requests == []


@pytest.mark.slow
def test_via_endpoint_refused_before_device_call(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    res = _run(
        tmp_path,
        device=device,
        s3=s3,
        targets=("fw-demo-1", "fw-demo-2"),
        store_kwargs={"via": "fw-demo-2/https"},
        extra={},
        limit="fw-demo-1",
    )
    assert res.returncode != 0 and "FORTIGATE-VIA" in _out(res)
    assert SECRET_TOKEN not in _out(res)
    assert device.requests == []


@pytest.mark.slow
def test_openbao_documents_are_the_declared_ones(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    res = _run(tmp_path, device=device, s3=s3)
    assert res.returncode == 0, _out(res)
    bao: FakeOpenBao = res.bao  # type: ignore[attr-defined]
    docs = {f"{r.mount}/{r.doc}" for r in bao.reads()}
    assert {
        "inventory/assets/fw-demo-1/endpoints",
        "secrets/assets/fw-demo-1/credentials/api",
        "inventory/services/rustfs",
        "inventory/config/config_backup",
        "secrets/services/rustfs/config_backup",
    } <= docs
    assert bao.violations == []
    assert "127.0.0.1" not in _out(res) and str(device.port) not in _out(res)


@pytest.mark.slow
def test_failure_is_isolated_and_run_fails_when_any_target_fails(tmp_path: Path, s3: FakeS3) -> None:
    bad, good = _Device(), _Device()
    bad.mode = "status_error"
    store = _store(
        device=None,
        s3=s3,
        targets=("fw-demo-1", "fw-demo-2"),
        device_ports={"fw-demo-1": bad.port, "fw-demo-2": good.port},
    )
    res = _run(tmp_path, device=None, s3=s3, targets=("fw-demo-1", "fw-demo-2"), bao=_bao(store))
    assert res.returncode != 0
    assert set(s3.objects) == {"fw-demo-2/20261217/fw-demo-2_fw-primary_20261217T031500.conf"}
    assert good.requests and bad.requests
    assert "FORTIGATE-STATUS" in _out(res)


@pytest.mark.slow
def test_limit_runs_only_one_target(tmp_path: Path, device: _Device, s3: FakeS3) -> None:
    res = _run(tmp_path, device=device, s3=s3, targets=("fw-demo-1", "fw-demo-2"), limit="fw-demo-1")
    assert res.returncode == 0, _out(res)
    assert set(s3.objects) == {"fw-demo-1/20261217/fw-demo-1_fw-primary_20261217T031500.conf"}


# --------------------------------------------------------------------------
# Change detection and alert E2E
# --------------------------------------------------------------------------
HASH = "SH2xYz9SECRETADMINHASHvalue"
PSK = "ENC SECRETPSKvalue123456"
ALERT_TOKEN = "ALERT-TOKEN-FAKE-4242"


def _cfg(
    version: str = "FGT-vA-build1:opmode=0:vdom=0:user=admin",
    hostname: str = "fw-primary",
    extra: str = "",
) -> str:
    return (
        f"#config-version={version}\n#conf_file_ver=123\n#buildno=1\n"
        f'config system global\n    set hostname "{hostname}"\n    set admintimeout 5\nend\n'
        f'config system admin\n    edit "admin"\n        set password ENC {HASH}\n    next\nend\n'
        f'config vpn ipsec phase1-interface\n    edit "site-a"\n        set psksecret {PSK}\n'
        f"    next\nend\n" + extra
    )


def _run_hook(
    tmp_path: Path,
    *,
    device: _Device,
    s3: FakeS3,
    hook: _Hook,
    targets: tuple[str, ...] = ("fw-demo-1",),
    extra: dict[str, Any] | None = None,
    store_kwargs: dict[str, Any] | None = None,
    notify_extra: dict[str, Any] | None = None,
    bao: FakeOpenBao | None = None,
    limit: str | None = None,
) -> subprocess.CompletedProcess[str]:
    sk: dict[str, Any] = {"hook_url": hook.url}
    if notify_extra:
        sk["notify_extra"] = notify_extra
    if store_kwargs:
        sk.update(store_kwargs)
    ex: dict[str, Any] = {"fortigate_backup_alert_retry_delay": 0}
    if extra:
        ex.update(extra)
    return _run(tmp_path, device=device, s3=s3, targets=targets, extra=ex, bao=bao, store_kwargs=sk, limit=limit)


def _two_hook_runs(
    tmp_path: Path,
    device: _Device,
    s3: FakeS3,
    hook: _Hook,
    first: str,
    second: str,
    *,
    extra: dict[str, Any] | None = None,
    **kwargs: Any,
) -> tuple[subprocess.CompletedProcess[str], subprocess.CompletedProcess[str]]:
    def merged(timestamp: str) -> dict[str, Any]:
        out = {"fortigate_backup_timestamp": timestamp}
        out.update(extra or {})
        return out

    device.config = first
    r1 = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra=merged("20261217T031500"), **kwargs)
    assert r1.returncode == 0, _out(r1)
    device.config = second
    r2 = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra=merged("20261218T031500"), **kwargs)
    return r1, r2


@pytest.mark.slow
@pytest.mark.spec("FGBK-015")
@pytest.mark.spec("FGBK-019")
def test_first_backup_has_no_alert_and_does_not_read_webhook(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    device.config = _cfg()
    res = _run_hook(tmp_path, device=device, s3=s3, hook=hook)
    assert res.returncode == 0, _out(res)
    assert hook.posts == []
    docs = {f"{r.mount}/{r.doc}" for r in res.bao.reads()}  # type: ignore[attr-defined]
    assert "secrets/services/alert/notify" not in docs


@pytest.mark.slow
@pytest.mark.spec("FGBK-016")
@pytest.mark.spec("FGBK-017")
@pytest.mark.spec("FGBK-018")
@pytest.mark.spec("FGBK-019")
@pytest.mark.spec("FGBK-020")
@pytest.mark.spec("FGBK-021")
@pytest.mark.spec("FGBK-022")
def test_change_alerts_once_without_values_and_does_not_realert(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    changed = _cfg().replace("admintimeout 5", "admintimeout 480")
    changed = changed.replace(
        "config system admin",
        'config firewall policy\n    edit 7\n        set name "allow-all"\n    next\nend\nconfig system admin',
    )
    r1, r2 = _two_hook_runs(tmp_path, device, s3, hook, _cfg(), changed)
    assert r2.returncode == 0, _out(r2)
    assert len(hook.posts) == 1
    assert hook.content_types == ["text/plain; charset=utf-8"]
    body = hook.texts()[0]
    for needle in (
        "🟠 [P2 경고]",
        "■ 무슨 일",
        "■ 왜 중요",
        "■ 대상",
        "■ 조치",
        "▶ 런북",
        "#fortigate-config-change",
        "fw-demo-1",
        "fw-primary",
        "config firewall policy",
        "config system global",
        "📋 규칙: fortigate-config-change",
    ):
        assert needle in body, needle
    assert "x-nanoit-access" not in hook.posts[0][1]
    assert not body.rstrip().endswith('"content"')

    # The next unchanged run does not alert again.
    device.config = changed
    r3 = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261219T031500"})
    assert r3.returncode == 0, _out(r3)
    assert len(hook.posts) == 1

    everything = body + _out(r1) + _out(r2) + _out(r3)
    for secret in (HASH, "SECRETPSKvalue123456", hook.url, "allow-all", "480"):
        assert secret not in everything, secret


@pytest.mark.slow
def test_alert_token_is_sent_in_header_only(tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook) -> None:
    r1, r2 = _two_hook_runs(
        tmp_path,
        device,
        s3,
        hook,
        _cfg(),
        _cfg().replace("admintimeout 5", "admintimeout 9"),
        notify_extra={"token": ALERT_TOKEN},
    )
    assert r2.returncode == 0, _out(r2)
    headers = hook.posts[0][1]
    assert headers.get("x-nanoit-access") == ALERT_TOKEN
    assert ALERT_TOKEN not in hook.texts()[0] + _out(r1) + _out(r2)


@pytest.mark.slow
def test_alert_custom_auth_header(tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook) -> None:
    _, r2 = _two_hook_runs(
        tmp_path,
        device,
        s3,
        hook,
        _cfg(),
        _cfg().replace("admintimeout 5", "admintimeout 9"),
        notify_extra={"token": ALERT_TOKEN, "auth_header": "X-Alert-Auth"},
    )
    assert r2.returncode == 0, _out(r2)
    assert hook.posts[0][1].get("x-alert-auth") == ALERT_TOKEN
    assert "x-nanoit-access" not in hook.posts[0][1]


@pytest.mark.slow
def test_header_only_and_volatile_encrypted_values_do_not_alert(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    acme_a = (
        "config system acme\n    set store-passphrase ENC AAAA\nend\n"
        "config system ha\n    set password ENC BBBB\n    set priority 100\nend\n"
    )
    acme_b = (
        "config system acme\n    set store-passphrase ENC CCCC\nend\n"
        "config system ha\n    set password ENC DDDD\n    set priority 100\nend\n"
    )
    first = _cfg() + acme_a
    second = _cfg(version="FGT-vB-build9:opmode=0:vdom=0:user=other") + acme_b
    _r1, r2 = _two_hook_runs(tmp_path, device, s3, hook, first, second)
    assert r2.returncode == 0, _out(r2)
    assert hook.posts == []
    assert len(s3.objects) == 2


@pytest.mark.slow
@pytest.mark.spec("FGBK-015")
@pytest.mark.spec("FGBK-017")
@pytest.mark.spec("FGBK-021")
def test_member_failover_ignores_member_specific_lines_and_marks_member_change(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    device.config = _cfg()
    base = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261217T031500"})
    assert base.returncode == 0, _out(base)

    device.hostname = "fw-secondary"
    device.config = _cfg(hostname="fw-secondary")
    r2 = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261218T031500"})
    assert r2.returncode == 0, _out(r2)
    assert hook.posts == []

    device.config = _cfg(hostname="fw-secondary").replace("admintimeout 5", "admintimeout 9")
    r3 = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261219T031500"})
    assert r3.returncode == 0, _out(r3)
    assert len(hook.posts) == 1
    assert "멤버 고유" not in hook.texts()[0]

    device.hostname = "fw-primary"
    device.config = _cfg(hostname="fw-primary").replace("admintimeout 5", "admintimeout 11")
    r4 = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261220T031500"})
    assert r4.returncode == 0, _out(r4)
    assert len(hook.posts) == 2
    assert "fw-secondary" in hook.texts()[1] and "fw-primary" in hook.texts()[1]
    assert "멤버 고유" in hook.texts()[1]


@pytest.mark.slow
@pytest.mark.spec("FGBK-020")
def test_missing_webhook_fails_before_saving_and_next_run_alerts(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    device.config = _cfg()
    assert _run_hook(tmp_path, device=device, s3=s3, hook=hook).returncode == 0
    before = dict(s3.objects)
    device.config = _cfg().replace("admintimeout 5", "admintimeout 9")
    res = _run(
        tmp_path,
        device=device,
        s3=s3,
        extra={"fortigate_backup_timestamp": "20261218T031500", "fortigate_backup_alert_retry_delay": 0},
    )
    assert res.returncode != 0 and "FORTIGATE-ALERT" in _out(res)
    assert s3.objects == before

    res = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261219T031500"})
    assert res.returncode == 0, _out(res)
    assert len(hook.posts) == 1
    assert len(s3.objects) == len(before) + 1


@pytest.mark.slow
@pytest.mark.spec("FGBK-019")
def test_webhook_read_failure_does_not_save_and_next_run_alerts(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    device.config = _cfg()
    first = _run_hook(tmp_path, device=device, s3=s3, hook=hook)
    assert first.returncode == 0, _out(first)
    bao: FakeOpenBao = first.bao  # type: ignore[attr-defined]
    before = dict(s3.objects)
    bao.deny("secrets", "services/alert/notify")
    device.config = _cfg().replace("admintimeout 5", "admintimeout 9")
    res = _run_hook(
        tmp_path,
        device=device,
        s3=s3,
        hook=hook,
        bao=bao,
        extra={"fortigate_backup_timestamp": "20261218T031500"},
    )
    assert res.returncode != 0 and "FORTIGATE-ALERT" in _out(res)
    assert s3.objects == before

    bao.set("secrets", "services/alert/notify", {"url": hook.url})
    res = _run_hook(
        tmp_path,
        device=device,
        s3=s3,
        hook=hook,
        bao=bao,
        extra={"fortigate_backup_timestamp": "20261219T031500"},
    )
    assert res.returncode == 0, _out(res)
    assert len(hook.posts) == 1 and len(s3.objects) == len(before) + 1


@pytest.mark.slow
@pytest.mark.spec("FGBK-022")
def test_alert_delivery_failure_fails_target_after_three_tries_but_still_purges(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    device.config = _cfg()
    assert _run_hook(tmp_path, device=device, s3=s3, hook=hook).returncode == 0
    expired = "fw-demo-1/20200101/fw-demo-1_fw-old_20200101T000000.conf"
    s3.objects[expired] = b"old"
    hook.status = 500
    device.config = _cfg().replace("admintimeout 5", "admintimeout 9")
    res = _run_hook(tmp_path, device=device, s3=s3, hook=hook, extra={"fortigate_backup_timestamp": "20261218T031500"})
    assert res.returncode != 0 and "FORTIGATE-ALERT" in _out(res)
    assert hook.attempts == 3
    assert expired not in s3.objects
    assert "fw-demo-1/20261218/fw-demo-1_fw-primary_20261218T031500.conf" in s3.objects


@pytest.mark.slow
def test_alert_items_are_limited_to_twenty_and_show_the_count(
    tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook
) -> None:
    extra = "".join(f"config firewall section-{i:03d}-" + "x" * 60 + "\n    set a 1\nend\n" for i in range(60))
    _r1, r2 = _two_hook_runs(tmp_path, device, s3, hook, _cfg(), _cfg(extra=extra))
    assert r2.returncode == 0, _out(r2)
    body = hook.texts()[0]
    assert "외 40건" in body
    assert "section-000-" in body
    assert "section-020-" not in body


@pytest.mark.slow
def test_long_alert_is_delivered_whole_as_plain_text(tmp_path: Path, device: _Device, s3: FakeS3, hook: _Hook) -> None:
    extra = "".join(f"config firewall section-{i:03d}-" + "x" * 60 + "\n    set a 1\nend\n" for i in range(60))
    _r1, r2 = _two_hook_runs(
        tmp_path,
        device,
        s3,
        hook,
        _cfg(),
        _cfg(extra=extra),
        extra={"fortigate_backup_alert_max_items": 200},
    )
    assert r2.returncode == 0, _out(r2)
    body = hook.texts()[0]
    assert len(body) > 2000
    assert "section-000-" in body and "section-059-" in body and "외 " not in body
    assert body.rstrip().endswith("fortigate-config-change")
