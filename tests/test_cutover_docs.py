"""Transition docs, example inventory and example-inventory E2E checks."""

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
from urllib.parse import urlsplit

import pytest
import yaml

from tests.fake_s3 import BUCKET, FakeS3
from tests.openbao_fake import FakeOpenBao

ROOT = Path(__file__).resolve().parent.parent
DOCS = [
    ROOT / "README.md",
    ROOT / "docs" / "fortigate_backup.md",
    ROOT / "docs" / "cisco_backup.md",
    ROOT / "docs" / "spec" / "storage.md",
    ROOT / "docs" / "semaphore-setup.md",
    ROOT / "docs" / "runbooks" / "alerts.md",
]
EXAMPLE_INVENTORY = ROOT / "inventory" / "hosts.yml.example"
FG_CONFIG = "#config-version=FGT-TEST\nconfig system global\n    set hostname fw-demo-1\nend\n"
CS_CONFIG = "Building configuration...\nversion 15.0\nhostname sw-demo-1\nend\n"
SECRET_TOKEN = "unit-test-token-0123456789"


def _doc_text() -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in DOCS)


def test_readme_and_local_doc_links_exist() -> None:
    for doc in DOCS:
        text = doc.read_text(encoding="utf-8")
        for target in re.findall(r"\]\(([^)]+)\)", text):
            if target.startswith(("http://", "https://", "#")):
                continue
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            assert (doc.parent / path_part).resolve().exists(), (doc, target)


def test_example_inventory_has_only_pseudonymous_groups_and_hosts() -> None:
    data = yaml.safe_load(EXAMPLE_INVENTORY.read_text(encoding="utf-8"))
    children = data["all"]["children"]
    assert set(children) == {"cisco_switches", "fortigate_firewalls"}
    for group in ("cisco_switches", "fortigate_firewalls"):
        hosts = children[group]["hosts"]
        assert hosts
        for name, vars_ in hosts.items():
            assert re.fullmatch(r"(sw|fw)-demo-\d+", name), name
            assert not (vars_ or {}), (group, name, vars_)


def test_semaphore_setup_covers_required_cutover_checklist() -> None:
    text = (ROOT / "docs" / "semaphore-setup.md").read_text(encoding="utf-8")
    for needle in (
        "playbooks/backup_cisco.yml",
        "playbooks/backup_fortigate.yml",
        "playbooks/migrate_backup_files.yml",
        "network_backup",
        "VAULT_ADDR",
        "VAULT_ROLE_ID",
        "새 AppRole은 만들지 않는다",
        "static",
        "cisco_switches",
        "fortigate_firewalls",
        "inventory/config/config_backup",
        "secrets/services/rustfs/config_backup",
        "inventory/services/rustfs",
        "secrets/services/alert/notify",
        "CONFIG_BACKUP_BUCKET",
        "CONFIG_BACKUP_RUSTFS_ACCESS_KEY",
        "migration_dry_run=true",
        "migration_report_path",
        "restic",
        "backup_extra_paths",
        "병행 대조",
        "의도된 이탈",
        "03:00",
        "03:30",
        "FortiGate",
        "Host Audit",
        "vulnerability#88",
        "molecule",
        "pytest",
        "삭제 순서",
    ):
        assert needle in text, needle


def test_docs_avoid_operational_hostnames_and_management_numbers() -> None:
    for path in DOCS:
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"\bns\d{4}\b", text), path
        for url in re.findall(r"https?://[^\s)\]>\"']+", text):
            host = urlsplit(url).hostname or ""
            assert host in {"github.com", "example.com", "example.net", "example.org"}, (path, url, host)


@pytest.mark.slow
def test_example_inventory_runs_both_playbooks_against_fake_servers(tmp_path: Path) -> None:
    if shutil.which("ansible-playbook", path=str(ROOT / ".venv" / "bin")) is None:
        pytest.skip("ansible-playbook not installed")
    requests: list[tuple[str, str | None]] = []

    class DeviceHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

        def do_GET(self) -> None:
            auth = self.headers.get("Authorization")
            requests.append((self.path, auth))
            if self.path.startswith("/api/v2/monitor/system/status"):
                code, body = (
                    200,
                    json.dumps(
                        {"http_status": 200, "serial": "FGTSERIAL000001", "results": {"hostname": "fw-primary"}}
                    ),
                )
            elif self.path.startswith("/api/v2/monitor/system/config/backup"):
                code, body = 200, FG_CONFIG
            else:
                code, body = 401, "unauthorized"
            raw = body.encode()
            self.send_response(code)
            if self.path.startswith("/api/v2/monitor/system/status") and code == 200:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    device = HTTPServer(("127.0.0.1", 0), DeviceHandler)
    threading.Thread(target=device.serve_forever, daemon=True).start()
    port = device.server_address[1]
    s3 = FakeS3(BUCKET)
    try:
        store: dict[str, Any] = {
            "inventory/services/rustfs": {"url": s3.url, "region": "us-east-1"},
            "inventory/config/config_backup": {"bucket": BUCKET, "cisco_prefix": "cisco/", "retention_days": 90},
            "secrets/services/rustfs/config_backup": {
                "access_key": "fake-access-key-0001",
                "secret_key": "fake-secret-key-0002",
            },
        }
        for fw in ("fw-demo-1", "fw-demo-2"):
            store[f"inventory/assets/{fw}"] = {"description": "Fake firewall", "type": "firewall"}
            store[f"inventory/assets/{fw}/endpoints"] = {
                "https": {"protocol": "https", "address": "127.0.0.1", "port": port, "credential": "api"}
            }
            store[f"secrets/assets/{fw}/credentials/api"] = {"type": "api_token", "token": SECRET_TOKEN}
        for sw in ("sw-demo-1", "sw-demo-2"):
            store[f"inventory/assets/{sw}"] = {"description": "Fake switch", "type": "switch"}
            store[f"inventory/assets/{sw}/endpoints"] = {
                "ssh": {"protocol": "ssh", "address": "192.0.2.13", "port": 2222, "credential": "netadmin"}
            }
            store[f"secrets/assets/{sw}/credentials/netadmin"] = {
                "type": "password",
                "username": "netadmin",
                "password": "fake-pw-net-0010",
            }
        bao = FakeOpenBao.with_schemas(store, namespace="infra", token="bao-test-token", approle=True)
        try:
            (tmp_path / "ansible.cfg").write_text(
                "[defaults]\n"
                f"collections_path = {ROOT / 'collections'}\n"
                "retry_files_enabled = False\n"
                "stdout_callback = ansible.builtin.default\n",
                encoding="utf-8",
            )
            inv = tmp_path / "hosts.yml"
            inv.write_text(EXAMPLE_INVENTORY.read_text(encoding="utf-8"), encoding="utf-8")
            stub = tmp_path / "collector.py"
            stub.write_text(f"import sys\nsys.stdout.write({CS_CONFIG!r})\n", encoding="utf-8")
            (tmp_path / "fg.yml").write_text(
                yaml.safe_dump(
                    {
                        "fortigate_backup_scheme": "http",
                        "fortigate_backup_timeout": 5,
                        "fortigate_backup_timestamp": "20261217T033000",
                    }
                ),
                encoding="utf-8",
            )
            (tmp_path / "cs.yml").write_text(
                yaml.safe_dump(
                    {
                        "cisco_backup_collector": str(stub),
                        "cisco_backup_timestamp": "20261217T030000",
                    }
                ),
                encoding="utf-8",
            )
            env = {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "OPENBAO_", "CONFIG_BACKUP_"))}
            env.update(ANSIBLE_CONFIG=str(tmp_path / "ansible.cfg"), VAULT_ADDR=bao.url)
            env.update(bao.approle_env())
            playbooks = [
                "playbooks/backup_fortigate.yml",
                "playbooks/backup_cisco.yml",
                "playbooks/migrate_backup_files.yml",
            ]
            for pb in playbooks:
                syn = subprocess.run(
                    [
                        str(ROOT / ".venv" / "bin" / "ansible-playbook"),
                        "-i",
                        str(inv),
                        str(ROOT / pb),
                        "--syntax-check",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                    cwd=tmp_path,
                )
                assert syn.returncode == 0, syn.stdout + syn.stderr
            for pb, ev in (("playbooks/backup_fortigate.yml", "fg.yml"), ("playbooks/backup_cisco.yml", "cs.yml")):
                res = subprocess.run(
                    [
                        str(ROOT / ".venv" / "bin" / "ansible-playbook"),
                        "-i",
                        str(inv),
                        str(ROOT / pb),
                        "-e",
                        f"@{tmp_path / ev}",
                    ],
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                    cwd=tmp_path,
                )
                assert res.returncode == 0, res.stdout + res.stderr
            assert set(s3.objects) == {
                "fw-demo-1/20261217/fw-demo-1_fw-primary_20261217T033000.conf",
                "fw-demo-2/20261217/fw-demo-2_fw-primary_20261217T033000.conf",
                "cisco/sw-demo-1/20261217/sw-demo-1_20261217T030000.txt",
                "cisco/sw-demo-2/20261217/sw-demo-2_20261217T030000.txt",
            }
            assert all(auth == f"Bearer {SECRET_TOKEN}" for _, auth in requests)
            assert bao.violations == []
            assert not (tmp_path / "backups").exists()
        finally:
            bao.close()
    finally:
        s3.close()
        device.shutdown()
        device.server_close()
