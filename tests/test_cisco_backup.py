"""Cisco backup role: static structure, pure checks and real ansible-playbook E2E.

E2E injects a stub collector and uses only fake OpenBao and fake RustFS/S3 servers.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.fake_s3 import BUCKET, FakeS3
from tests.openbao_fake import FakeOpenBao, _matches, resolve_schema

ROOT_DIR = Path(__file__).resolve().parent.parent
COLLECTION_DIR = ROOT_DIR / "collections" / "ansible_collections" / "ppzxc" / "configuration_backup"
ROLE_DIR = COLLECTION_DIR / "roles" / "cisco_backup"
PLAYBOOK = ROOT_DIR / "playbooks" / "backup_cisco.yml"
SCHEMA_DIR = ROOT_DIR / "tests" / "fixtures" / "openbao" / "schemas"
FAKE_CONFIG = "Building configuration...\nCurrent configuration : 100 bytes\nversion 15.0\nhostname fake\nend\n"
ACCESS_KEY = "fake-access-key-0001"
SECRET_KEY = "fake-secret-key-0002"
DEVICE = "sw-demo-1"
KEY_RE = re.compile(r"^(?P<prefix>.*?)(?P<device>[A-Za-z0-9-]+)/(?P<day>\d{8})/(?P=device)_(?P<ts>\d{8}T\d{6})\.txt$")


def _args(rec: dict[str, Any], flag: str) -> str:
    argv: list[str] = rec["argv"]
    return str(argv[argv.index(flag) + 1])


# --------------------------------------------------------------------------
# Fixtures and harness
# --------------------------------------------------------------------------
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
    s3: FakeS3,
    endpoints: dict[str, dict[str, Any]],
    credentials: dict[tuple[str, str], dict[str, Any]],
    *,
    bucket: str | None = BUCKET,
    access_key: str | None = ACCESS_KEY,
    secret_key: str | None = SECRET_KEY,
    rustfs_url: str | None = None,
    cisco_prefix: str = "cisco/",
    retention_days: int | None = 90,
) -> dict[str, Any]:
    store: dict[str, Any] = {
        "inventory/services/rustfs": {"url": rustfs_url or s3.url, "region": "us-east-1"},
    }
    if bucket is not None:
        cfg: dict[str, Any] = {"bucket": bucket, "cisco_prefix": cisco_prefix}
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
    for ns, eps in endpoints.items():
        store[f"inventory/assets/{ns}"] = {"description": "Fake switch", "type": "switch"}
        store[f"inventory/assets/{ns}/endpoints"] = eps
    for (ns, name), doc in credentials.items():
        store[f"secrets/assets/{ns}/credentials/{name}"] = doc
    return store


@pytest.fixture
def run_role(tmp_path: Path, s3: FakeS3) -> Any:
    if shutil.which("ansible-playbook", path=str(ROOT_DIR / ".venv" / "bin")) is None:
        pytest.skip("ansible-playbook not installed")
    (tmp_path / "ansible.cfg").write_text(
        "[defaults]\n"
        f"collections_path = {ROOT_DIR / 'collections'}\n"
        "retry_files_enabled = False\n"
        "stdout_callback = ansible.builtin.default\n",
        encoding="utf-8",
    )
    counter = {"n": 0}

    def run(
        store: dict[str, Any],
        extra: dict[str, Any] | None = None,
        *,
        targets: tuple[str, ...] = (DEVICE,),
        output: str = FAKE_CONFIG,
        exit_code: int = 0,
        verbose: bool = False,
        limit: str | None = None,
        env_extra: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        counter["n"] += 1
        n = counter["n"]
        bao = FakeOpenBao.with_schemas(store, namespace="infra", token="bao-test-token", approle=True)
        _BAOS.append(bao)
        stub = tmp_path / f"collector-{n}.py"
        stub.write_text(
            "import json, os, sys\n"
            "rec = {'argv': sys.argv[1:], 'stdin': json.loads(sys.stdin.read() or '{}')}\n"
            "open(os.environ['STUB_RECORD'], 'a').write(json.dumps(rec) + '\\n')\n"
            + (f"sys.stderr.write({output!r})\n" if exit_code else f"sys.stdout.write({output!r})\n")
            + f"sys.exit({exit_code})\n",
            encoding="utf-8",
        )
        inv_file = tmp_path / f"inv-{n}.yml"
        inv_file.write_text(
            yaml.safe_dump({"all": {"children": {"cisco_switches": {"hosts": {t: {} for t in targets}}}}}),
            encoding="utf-8",
        )
        ev: dict[str, Any] = {
            "cisco_backup_collector": str(stub),
            "cisco_backup_timestamp": "20261217T031500",
        }
        ev.update(extra or {})
        ev_file = tmp_path / f"ev-{n}.yml"
        ev_file.write_text(yaml.safe_dump(ev), encoding="utf-8")
        record = tmp_path / f"record-{n}.jsonl"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("VAULT_", "OPENBAO_", "CONFIG_BACKUP_"))}
        env.update(
            ANSIBLE_CONFIG=str(tmp_path / "ansible.cfg"),
            STUB_RECORD=str(record),
            VAULT_ADDR=bao.url,
        )
        env.update(bao.approle_env())
        env.update(env_extra or {})
        cmd = [
            str(ROOT_DIR / ".venv" / "bin" / "ansible-playbook"),
            "-i",
            str(inv_file),
            str(PLAYBOOK),
            "-e",
            f"@{ev_file}",
        ]
        if limit:
            cmd += ["--limit", limit]
        if verbose:
            cmd.append("-v")
        res = subprocess.run(cmd, check=False, capture_output=True, text=True, env=env, cwd=tmp_path)
        res.bao = bao  # type: ignore[attr-defined]
        res.records = [json.loads(line) for line in record.read_text().splitlines()] if record.exists() else []  # type: ignore[attr-defined]
        res.out = res.stdout + res.stderr  # type: ignore[attr-defined]
        return res

    return run


SSH_EP = {
    "protocol": "ssh",
    "address": "192.0.2.13",
    "port": 2222,
    "credential": "netadmin",
    "become": {"method": "enable", "credential": "enable"},
}
TELNET_EP = {"protocol": "telnet", "address": "192.0.2.13", "port": 23, "credential": "netadmin"}
SWITCH_CREDS = {
    (DEVICE, "netadmin"): {"type": "password", "username": "netadmin", "password": "fake-pw-net-0010"},
    (DEVICE, "enable"): {"type": "password", "password": "fake-pw-enable-0011"},
}
BASTION_EP = {"protocol": "ssh", "address": "192.0.2.11", "port": 22, "credential": "bastion"}
BASTION_CRED = {("jump-demo", "bastion"): {"type": "password", "username": "jumpuser", "password": "fake-pw-jump-0013"}}


def _out(res: subprocess.CompletedProcess[str]) -> str:
    return str(getattr(res, "out", ""))


def _records(res: subprocess.CompletedProcess[str]) -> list[dict[str, Any]]:
    return list(getattr(res, "records", []))


# --------------------------------------------------------------------------
# Static structure and 3-Way Spec
# --------------------------------------------------------------------------
def _task_maps() -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    raw = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8"))
    found: dict[str, dict[str, Any]] = {}

    def walk(items: list[dict[str, Any]]) -> None:
        for task in items:
            m = re.match(r"\[(CISCO-\d{3})\]", task.get("name", ""))
            if m:
                found[m.group(1)] = task
            for key in ("block", "rescue", "always"):
                walk(task.get(key) or [])

    walk(raw)
    resolved = yaml.safe_load((ROLE_DIR / "tasks" / "resolve.yml").read_text(encoding="utf-8"))
    walk(resolved)
    return found, raw


def test_role_and_playbook_structure() -> None:
    for name in ("main.yml", "argument_specs.yml"):
        assert (ROLE_DIR / "meta" / name).exists()
    assert (ROLE_DIR / "tasks" / "main.yml").exists()
    assert (ROLE_DIR / "tasks" / "resolve.yml").exists()
    assert (ROLE_DIR / "defaults" / "main.yml").exists()
    assert (ROLE_DIR / "vars" / "main.yml").exists()
    playbook_file = PLAYBOOK
    play = yaml.safe_load(playbook_file.read_text(encoding="utf-8"))[0]
    assert play.get("hosts") == "cisco_switches"
    assert play.get("gather_facts") is False
    assert play.get("connection") == "local"
    roles = [r if isinstance(r, str) else r.get("role") for r in play.get("roles", [])]
    assert "ppzxc.configuration_backup.cisco_backup" in roles
    text = playbook_file.read_text(encoding="utf-8")
    assert "vars_files" not in play
    for old in ("cisco_openbao", "OPENBAO_CISCO_PREFIX", "ansible.builtin.uri", "ansible_host"):
        assert old not in text, old


def test_requirements_use_amazon_aws_not_cisco_ios() -> None:
    req = yaml.safe_load((ROOT_DIR / "collections" / "requirements.yml").read_text(encoding="utf-8"))
    names = [col.get("name") for col in req.get("collections", []) if isinstance(col, dict)]
    assert "amazon.aws" in names and "cisco.ios" not in names


def test_cisco_backup_collector_no_log_is_inventory_configurable() -> None:
    defaults = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8"))
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8"))
    collector_tasks = [
        task
        for task in tasks
        if task.get("register")
        in {"cisco_config_direct_output", "cisco_config_telnet_output", "cisco_config_jump_output"}
    ]
    assert defaults["cisco_backup_no_log"] is True
    assert len(collector_tasks) == 3
    assert all(task["no_log"] == "{{ cisco_backup_no_log }}" for task in collector_tasks)


def test_support_check_is_visible_and_connection_is_resolved_once() -> None:
    raw = (ROLE_DIR / "tasks" / "resolve.yml").read_text(encoding="utf-8")
    tasks = {
        t["name"].split("]")[0].lstrip("["): t for t in yaml.safe_load(raw) if t.get("name", "").startswith("[CISCO-")
    }
    assert not tasks["CISCO-009"].get("no_log") and tasks["CISCO-008"]["no_log"] is True
    fail_msg = tasks["CISCO-009"]["ansible.builtin.assert"]["fail_msg"]
    assert "{{" not in fail_msg.replace("{{ inventory_hostname }}", "")
    assert raw.count("lookup('ppzxc.configuration_backup.openbao_connection'") == 1


def test_connection_defaults_and_tuning_live_in_role_defaults() -> None:
    assert not (ROOT_DIR / "inventory" / "group_vars" / "cisco_switches.yml").exists()
    defaults = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert defaults["cisco_backup_endpoint_preference"] == ["ssh", "telnet"]
    assert "diffie-hellman-group1-sha1" in defaults["cisco_backup_ssh_kex_algorithms"]
    assert "ssh-rsa" in defaults["cisco_backup_ssh_host_key_algorithms"]
    assert "aes128-cbc" in defaults["cisco_backup_ssh_ciphers"]
    assert defaults["cisco_backup_timeout"] == 60
    assert defaults["cisco_backup_s3_validate_certs"] is True
    text = (ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8")
    for forbidden in (
        "cisco_backup_dir",
        "cisco_backup_filename_format",
        "bucket",
        "openbao_prefix",
        "OPENBAO_",
        "VAULT_",
    ):
        assert forbidden not in text, forbidden


def test_inventory_example_documents_group_without_connection_vars() -> None:
    inv = yaml.safe_load((ROOT_DIR / "inventory" / "hosts.yml.example").read_text(encoding="utf-8"))
    hosts = inv["all"]["children"]["cisco_switches"]["hosts"]
    assert hosts
    for vars_ in hosts.values():
        assert not (vars_ or {})


def test_spec_ids_in_tasks_and_docs_match_one_to_one() -> None:
    tasks_content = "".join(f.read_text(encoding="utf-8") for f in sorted((ROLE_DIR / "tasks").glob("*.yml")))
    doc_content = (ROOT_DIR / "docs" / "cisco_backup.md").read_text(encoding="utf-8")
    in_tasks = set(re.findall(r"\[(CISCO-\d{3})\]", tasks_content))
    in_doc = set(re.findall(r"\|\s*`(CISCO-\d{3})`", doc_content))
    assert in_tasks == in_doc == {f"CISCO-{n:03d}" for n in range(1, 10)}


def test_secret_tasks_are_no_log_and_s3_writes_never_overwrite() -> None:
    by_id, _ = _task_maps()
    assert by_id["CISCO-001"].get("no_log") is True
    assert by_id["CISCO-003"].get("no_log") is True
    assert by_id["CISCO-005"].get("no_log") is True
    assert by_id["CISCO-008"].get("no_log") is True
    put = by_id["CISCO-003"]["amazon.aws.s3_object"]
    assert put["mode"] == "put" and put["overwrite"] == "never"
    assert by_id["CISCO-005"]["amazon.aws.s3_object"]["mode"] == "delobj"
    assert "amazon.aws.s3_object_info" in by_id["CISCO-001"]
    assert "CISCO-009" in by_id and "CISCO-004" in by_id


def test_docs_record_rustfs_keys_and_no_molecule() -> None:
    doc = (ROOT_DIR / "docs" / "cisco_backup.md").read_text(encoding="utf-8")
    for needle in (
        "<cisco_prefix>/<관리번호>/<YYYYMMDD>/<관리번호>_YYYYMMDDTHHMMSS.txt",
        "RustFS",
        "molecule",
        "pytest",
        "CISCO-VIA",
        "CISCO-RESPONSE",
        "로컬 백업 디렉터리를 만들지 않는다",
    ):
        assert needle in doc, needle


@pytest.mark.spec("CISCO-001")
@pytest.mark.spec("CISCO-002")
@pytest.mark.spec("CISCO-003")
@pytest.mark.spec("CISCO-004")
@pytest.mark.spec("CISCO-005")
@pytest.mark.spec("CISCO-006")
@pytest.mark.spec("CISCO-007")
@pytest.mark.spec("CISCO-008")
@pytest.mark.spec("CISCO-009")
def test_spec_table_is_consistent() -> None:
    by_id, _ = _task_maps()
    assert set(by_id) == {f"CISCO-{n:03d}" for n in range(1, 10)}


# --------------------------------------------------------------------------
# E2E
# --------------------------------------------------------------------------
@pytest.mark.slow
@pytest.mark.spec("CISCO-001")
@pytest.mark.spec("CISCO-002")
@pytest.mark.spec("CISCO-003")
def test_ssh_is_preferred_and_login_enable_and_rustfs_key_come_from_credentials(
    run_role: Any, s3: FakeS3, tmp_path: Path
) -> None:
    store = _store(s3, {DEVICE: {"ssh": SSH_EP, "telnet": TELNET_EP}}, SWITCH_CREDS)
    res = run_role(store)
    assert res.returncode == 0, _out(res)
    (rec,) = _records(res)
    assert _args(rec, "--mode") == "direct_ssh" and _args(rec, "--host") == "192.0.2.13"
    assert _args(rec, "--port") == "2222" and _args(rec, "--user") == "netadmin"
    assert rec["stdin"] == {"password": "fake-pw-net-0010", "enable_password": "fake-pw-enable-0011"}
    assert "fake-pw" not in " ".join(rec["argv"])
    key = f"cisco/{DEVICE}/20261217/{DEVICE}_20261217T031500.txt"
    assert set(s3.objects) == {key}
    assert s3.objects[key].decode().strip() == FAKE_CONFIG.strip()
    assert SECRET_KEY not in _out(res) and ACCESS_KEY not in _out(res) and s3.url not in _out(res)
    assert "fake-pw" not in _out(res) and "192.0.2.13" not in _out(res) and FAKE_CONFIG.strip() not in _out(res)
    assert not list(tmp_path.glob("backups"))


@pytest.mark.slow
def test_enable_password_falls_back_to_the_login_password_without_become(run_role: Any, s3: FakeS3) -> None:
    ep = {k: v for k, v in SSH_EP.items() if k != "become"}
    res = run_role(_store(s3, {DEVICE: {"ssh": ep}}, SWITCH_CREDS))
    assert res.returncode == 0, _out(res)
    assert _records(res)[0]["stdin"]["enable_password"] == "fake-pw-net-0010"


@pytest.mark.slow
@pytest.mark.spec("CISCO-006")
def test_telnet_is_used_when_only_telnet_is_registered(run_role: Any, s3: FakeS3) -> None:
    res = run_role(_store(s3, {DEVICE: {"telnet": TELNET_EP}}, SWITCH_CREDS))
    assert res.returncode == 0, _out(res)
    (rec,) = _records(res)
    assert _args(rec, "--mode") == "telnet" and _args(rec, "--port") == "23"
    assert list(s3.objects) == [f"cisco/{DEVICE}/20261217/{DEVICE}_20261217T031500.txt"]


@pytest.mark.slow
def test_ssh_failure_does_not_fall_back_to_telnet(run_role: Any, s3: FakeS3) -> None:
    store = _store(s3, {DEVICE: {"ssh": SSH_EP, "telnet": TELNET_EP}}, SWITCH_CREDS)
    res = run_role(store, exit_code=3)
    assert res.returncode != 0 and s3.objects == {}


@pytest.mark.slow
def test_no_registered_preferred_endpoint_fails_with_reason(run_role: Any, s3: FakeS3) -> None:
    https = {"protocol": "https", "address": "192.0.2.13", "port": 443, "credential": "netadmin"}
    res = run_role(_store(s3, {DEVICE: {"https": https}}, SWITCH_CREDS))
    assert res.returncode != 0 and _records(res) == [] and s3.objects == {}
    assert "선호 순서" in _out(res)


@pytest.mark.slow
@pytest.mark.spec("CISCO-007")
def test_password_bastion_hop_uses_jump_mode_with_hop_credentials(run_role: Any, s3: FakeS3) -> None:
    eps = {DEVICE: {"ssh": {**SSH_EP, "via": "jump-demo/ssh"}}, "jump-demo": {"ssh": BASTION_EP}}
    creds = {**SWITCH_CREDS, **BASTION_CRED}
    res = run_role(
        _store(s3, eps, creds),
        targets=(DEVICE,),
    )
    assert res.returncode == 0, _out(res)
    (rec,) = _records(res)
    assert _args(rec, "--mode") == "jump_ssh"
    assert (_args(rec, "--bastion-host"), _args(rec, "--bastion-port"), _args(rec, "--bastion-user")) == (
        "192.0.2.11",
        "22",
        "jumpuser",
    )
    assert _args(rec, "--host") == "192.0.2.13"
    assert rec["stdin"]["bastion_password"] == "fake-pw-jump-0013"
    assert "fake-pw" not in " ".join(rec["argv"])


@pytest.mark.slow
@pytest.mark.spec("CISCO-009")
def test_key_login_hops_and_multi_hop_chains_are_refused_before_collection(run_role: Any, s3: FakeS3) -> None:
    eps = {DEVICE: {"ssh": {**SSH_EP, "via": "jump-demo/ssh"}}, "jump-demo": {"ssh": {**BASTION_EP, "credential": "k"}}}
    creds = {**SWITCH_CREDS, ("jump-demo", "k"): {"type": "ssh_key", "username": "jumpuser", "private_key": "fake-key"}}
    res = run_role(_store(s3, eps, creds))
    assert res.returncode != 0 and _records(res) == [] and s3.objects == {} and "CISCO-VIA" in _out(res)
    for secret in ("fake-pw", "fake-key"):
        assert secret not in _out(res)
    eps = {
        DEVICE: {"ssh": {**SSH_EP, "via": "jump-demo/ssh"}},
        "jump-demo": {"ssh": {**BASTION_EP, "via": "jump-demo-2/ssh"}},
        "jump-demo-2": {"ssh": BASTION_EP},
    }
    creds = {
        **SWITCH_CREDS,
        **BASTION_CRED,
        ("jump-demo-2", "bastion"): BASTION_CRED[("jump-demo", "bastion")],
    }
    res = run_role(_store(s3, eps, creds))
    assert res.returncode != 0 and _records(res) == [] and s3.objects == {} and "CISCO-VIA" in _out(res)


@pytest.mark.slow
def test_secrets_never_reach_log_and_missing_documents_name_path(run_role: Any, s3: FakeS3) -> None:
    res = run_role(_store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS))
    for secret in (
        "fake-pw-net-0010",
        "fake-pw-enable-0011",
        "192.0.2.13",
        "Building configuration",
        ACCESS_KEY,
        SECRET_KEY,
        s3.url,
    ):
        assert secret not in _out(res), secret
    store = _store(s3, {DEVICE: {"ssh": SSH_EP}}, {k: v for k, v in SWITCH_CREDS.items() if k[1] != "netadmin"})
    res = run_role(store)
    assert res.returncode != 0 and f"secrets/assets/{DEVICE}/credentials/netadmin" in _out(res)


@pytest.mark.slow
@pytest.mark.spec("CISCO-009")
def test_non_enable_become_and_non_ssh_hop_are_refused_before_collection(run_role: Any, s3: FakeS3) -> None:
    sudo = {**SSH_EP, "become": {"method": "sudo", "credential": "enable"}}
    res = run_role(_store(s3, {DEVICE: {"ssh": sudo}}, SWITCH_CREDS))
    assert res.returncode != 0 and _records(res) == [] and s3.objects == {} and "CISCO-VIA" in _out(res)
    eps = {
        DEVICE: {"ssh": {**SSH_EP, "via": "jump-demo/telnet"}},
        "jump-demo": {"telnet": {**BASTION_EP, "protocol": "telnet"}},
    }
    res = run_role(_store(s3, eps, {**SWITCH_CREDS, **BASTION_CRED}))
    assert res.returncode != 0 and _records(res) == [] and s3.objects == {} and "CISCO-VIA" in _out(res)


@pytest.mark.slow
def test_username_with_spaces_stays_one_argument(run_role: Any, s3: FakeS3) -> None:
    creds = {
        **SWITCH_CREDS,
        (DEVICE, "netadmin"): {"type": "password", "username": "dom ain", "password": "fake-pw-net-0010"},
    }
    res = run_role(_store(s3, {DEVICE: {"ssh": SSH_EP}}, creds))
    assert res.returncode == 0, _out(res)
    assert _args(_records(res)[0], "--user") == "dom ain"


def _required() -> dict[str, list[str]]:
    data: dict[str, Any] = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text(encoding="utf-8"))
    result: dict[str, list[str]] = data["cisco_backup_openbao_required"]
    return result


@pytest.mark.slow
def test_every_read_document_is_inside_declared_patterns(run_role: Any, s3: FakeS3) -> None:
    eps = {DEVICE: {"ssh": {**SSH_EP, "via": "jump-demo/ssh"}}, "jump-demo": {"ssh": BASTION_EP}}
    res = run_role(_store(s3, eps, {**SWITCH_CREDS, **BASTION_CRED}))
    assert res.returncode == 0, _out(res)
    bao: FakeOpenBao = res.bao
    docs = {f"{r.mount}/{r.doc}" for r in bao.reads()}
    assert docs and all(any(_matches(p, d) for p in _required()) for d in docs), docs
    assert bao.violations == []


def test_declared_required_keys_match_the_schema_and_assert_uses_them() -> None:
    for pattern, keys in _required().items():
        mount, _, doc = pattern.partition("/")
        rel = resolve_schema(f"{mount}/{doc.replace('+', 'x')}")
        assert rel is not None, pattern
        schema = json.loads((SCHEMA_DIR / rel).read_text(encoding="utf-8"))
        if "oneOf" in schema:
            schema = next(b for b in schema["oneOf"] if b["properties"]["type"]["const"] == "password")
        assert set(keys) <= set(schema.get("required", [])), pattern
    assert "cisco_backup_openbao_required" in (ROLE_DIR / "tasks" / "resolve.yml").read_text(encoding="utf-8")


@pytest.mark.slow
@pytest.mark.spec("CISCO-003")
def test_same_key_is_not_overwritten_and_prefix_is_configurable(run_role: Any, s3: FakeS3) -> None:
    store = _store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS, cisco_prefix="team/cisco/")
    key = f"team/cisco/{DEVICE}/20261217/{DEVICE}_20261217T031500.txt"
    s3.objects[key] = b"PREVIOUS"
    res = run_role(store)
    assert res.returncode == 0, _out(res)
    assert s3.objects[key] == b"PREVIOUS"
    assert key not in s3.puts()

    store2 = _store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS)
    res = run_role(store2)
    assert res.returncode == 0, _out(res)
    assert f"cisco/{DEVICE}/20261217/{DEVICE}_20261217T031500.txt" in s3.objects


@pytest.mark.slow
@pytest.mark.spec("CISCO-004")
@pytest.mark.parametrize(
    "output",
    [
        "% Invalid input detected at '^' marker.\n",
        "not a configuration output\n",
        "",
    ],
)
def test_invalid_output_is_not_saved_and_fails_the_device(run_role: Any, s3: FakeS3, output: str) -> None:
    res = run_role(_store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS), output=output)
    assert res.returncode != 0 and s3.objects == {}
    assert "CISCO-RESPONSE" in _out(res)


@pytest.mark.slow
@pytest.mark.parametrize(
    "kwargs",
    [
        {"bucket": None},
        {"access_key": None, "secret_key": None},
        {"rustfs_url": "not-a-url"},
    ],
)
def test_missing_or_invalid_storage_settings_fail_before_collection(
    run_role: Any, s3: FakeS3, kwargs: dict[str, Any]
) -> None:
    store = _store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS, **kwargs)
    res = run_role(store)
    assert res.returncode != 0 and "CONFIG-BACKUP-STORAGE" in _out(res)
    assert _records(res) == [] and s3.objects == {}


@pytest.mark.slow
def test_missing_bucket_in_rustfs_fails_before_collection(run_role: Any, s3: FakeS3) -> None:
    s3.exists = False
    res = run_role(_store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS))
    assert res.returncode != 0 and _records(res) == [] and s3.objects == {}


@pytest.mark.slow
@pytest.mark.spec("CISCO-005")
def test_retention_uses_object_name_timestamp_and_same_target_only(run_role: Any, s3: FakeS3) -> None:
    expired = f"cisco/{DEVICE}/20200101/{DEVICE}_20200101T000000.txt"
    other = "cisco/sw-demo-2/20200101/sw-demo-2_20200101T000000.txt"
    recent = f"cisco/{DEVICE}/20990101/{DEVICE}_20990101T000000.txt"
    for key in (expired, other, recent):
        s3.objects[key] = b"old"
        s3.modified[key] = "2099-01-01T00:00:00.000Z"
    res = run_role(_store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS))
    assert res.returncode == 0, _out(res)
    assert expired not in s3.objects
    assert other in s3.objects and recent in s3.objects
    assert expired in s3.deletes()


@pytest.mark.slow
def test_retention_days_is_adjustable_from_env(run_role: Any, s3: FakeS3) -> None:
    old = f"cisco/{DEVICE}/20261210/{DEVICE}_20261210T000000.txt"
    s3.objects[old] = b"old"
    store = _store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS)
    assert run_role(store).returncode == 0
    assert old in s3.objects
    res = run_role(store, env_extra={"CONFIG_BACKUP_RETENTION_DAYS": "5"})
    assert res.returncode == 0, _out(res)
    assert old not in s3.objects


@pytest.mark.slow
def test_failure_is_isolated_and_run_fails_when_any_target_fails(run_role: Any, s3: FakeS3) -> None:
    other = "sw-demo-2"
    endpoints = {DEVICE: {"ssh": SSH_EP}, other: {"ssh": {**SSH_EP, "address": "192.0.2.14"}}}
    # sw-demo-1 lacks its credential document; sw-demo-2 is complete.
    creds = {
        (other, "netadmin"): {"type": "password", "username": "netadmin", "password": "fake-pw-net-0020"},
        (other, "enable"): {"type": "password", "password": "fake-pw-enable-0021"},
    }
    res = run_role(_store(s3, endpoints, creds), targets=(DEVICE, other))
    assert res.returncode != 0
    assert set(s3.objects) == {f"cisco/{other}/20261217/{other}_20261217T031500.txt"}
    assert len(_records(res)) == 1
    assert f"secrets/assets/{DEVICE}/credentials/netadmin" in _out(res)


@pytest.mark.slow
def test_limit_runs_only_one_target(run_role: Any, s3: FakeS3) -> None:
    other = "sw-demo-2"
    endpoints = {DEVICE: {"ssh": SSH_EP}, other: {"ssh": {**SSH_EP, "address": "192.0.2.14"}}}
    creds = {
        **SWITCH_CREDS,
        (other, "netadmin"): {"type": "password", "username": "netadmin", "password": "fake-pw-net-0020"},
        (other, "enable"): {"type": "password", "password": "fake-pw-enable-0021"},
    }
    res = run_role(_store(s3, endpoints, creds), targets=(DEVICE, other), limit=DEVICE)
    assert res.returncode == 0, _out(res)
    assert set(s3.objects) == {f"cisco/{DEVICE}/20261217/{DEVICE}_20261217T031500.txt"}


@pytest.mark.slow
def test_per_host_no_log_release_and_legacy_ssh_overrides_reach_the_collector(run_role: Any, s3: FakeS3) -> None:
    store = _store(s3, {DEVICE: {"ssh": SSH_EP}}, SWITCH_CREDS)
    res = run_role(
        store,
        extra={
            "cisco_backup_no_log": False,
            "cisco_backup_ssh_kex_algorithms": ["diffie-hellman-group14-sha1"],
            "cisco_backup_ssh_host_key_algorithms": ["ssh-rsa"],
            "cisco_backup_ssh_ciphers": ["aes128-cbc"],
        },
        verbose=True,
    )
    assert res.returncode == 0, _out(res)
    (rec,) = _records(res)
    assert _args(rec, "--kex") == "diffie-hellman-group14-sha1"
    assert _args(rec, "--host-key-algorithms") == "ssh-rsa"
    assert _args(rec, "--ciphers") == "aes128-cbc"
    assert "hostname fake" in _out(res)
