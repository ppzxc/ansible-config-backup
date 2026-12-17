"""Backup-mode collector allowlist and session-preparation tests."""

from __future__ import annotations

import inspect
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
COLLECTOR = (
    ROOT_DIR
    / "collections"
    / "ansible_collections"
    / "ppzxc"
    / "configuration_backup"
    / "roles"
    / "cisco_backup"
    / "files"
    / "cisco_cli_collector.py"
)
sys.path.insert(0, str(COLLECTOR.parent))
import cisco_cli_collector as c  # noqa: E402

CONFIG = "Building configuration...\n\nCurrent configuration : 100 bytes\n!\nversion 15.0\nhostname sw\n!\nend\n"


class FakeDevice:
    def __init__(self, start: bytes = b"sw>") -> None:
        self.sent: list[bytes] = []
        self.queue: list[bytes] = []
        self.start = start
        self.awaiting_enable_pw = False

    def send(self, data: bytes) -> None:
        self.sent.append(data)
        line = data.decode().strip("\r\n")
        if data == b"\n":
            self.queue.append(self.start)
        elif line == "enable":
            self.awaiting_enable_pw = True
            self.queue.append(b"Password:")
        elif self.awaiting_enable_pw:
            self.awaiting_enable_pw = False
            self.queue.append(b"\r\nsw#")
        elif line == "terminal length 0":
            self.queue.append(b"\r\nsw#")
        elif line == "show running-config":
            self.queue.append(b"show running-config\r\n" + CONFIG.replace("\n", "\r\n").encode() + b"sw#")
        else:
            self.queue.append(b"% Invalid input\r\nsw#")

    def recv(self, timeout: float = 0.0) -> bytes:
        return self.queue.pop(0) if self.queue else b""

    @property
    def commands(self) -> list[str]:
        return [d.decode().rstrip("\n") for d in self.sent]


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(c.time, "sleep", lambda _s: None)


def _run(dev: FakeDevice, **kw: object) -> str:
    return str(c.run_cisco_session(dev.send, dev.recv, enable_pass="enable-pw", timeout=2, **kw))


@pytest.mark.parametrize(
    "cmd",
    [
        "show startup-config",
        "show run",
        "show running-config all",
        "show version",
        "SHOW VERSION",
        " show running-config",
        "show running-config ",
        "show running-config\nreload",
        "reload",
        "write memory",
        "terminal length 0",
        "enable",
        "",
    ],
)
def test_command_outside_the_allowlist_is_rejected_and_nothing_is_sent(cmd: str) -> None:
    dev = FakeDevice()
    with pytest.raises(c.CommandNotAllowed):
        c.run_cisco_commands(dev.send, dev.recv, [cmd], enable_pass="x", timeout=1)
    assert dev.sent == []


def test_one_bad_command_in_a_list_blocks_the_whole_list_before_any_send() -> None:
    dev = FakeDevice()
    with pytest.raises(c.CommandNotAllowed):
        c.run_cisco_commands(
            dev.send, dev.recv, ["show running-config", "show startup-config"], enable_pass="x", timeout=1
        )
    assert dev.sent == []


@pytest.mark.parametrize(
    "cmd",
    [
        "configure terminal",
        "conf t",
        "config term",
        "CONFIGURE terminal",
        "Conf T",
        "  conf t  ",
        "\tconfigure\tterminal",
        "conf",
        "confi t",
        "configure",
        "configure memory",
        "configure  terminal\r",
        "con t",
        "show running-config\r\nconf t",
        "show running-config;conf t",
    ],
)
def test_config_mode_entry_is_rejected_in_every_variant(cmd: str) -> None:
    dev = FakeDevice()
    with pytest.raises(c.ConfigModeRejected):
        c.run_cisco_commands(dev.send, dev.recv, [cmd], enable_pass="x", timeout=1)
    assert dev.sent == []
    assert issubclass(c.ConfigModeRejected, c.CommandNotAllowed)


def test_the_check_guards_the_send_point_itself_not_only_the_entry() -> None:
    sent: list[bytes] = []
    with pytest.raises(c.CommandNotAllowed):
        c._send_checked(sent.append, "conf t")
    assert sent == []
    c._send_checked(sent.append, "show running-config")
    assert sent == [b"show running-config\n"]


def test_session_prep_is_a_fixed_internal_list_callers_cannot_extend() -> None:
    assert c.SESSION_PREP_COMMANDS == ("terminal length 0",)
    sent: list[bytes] = []
    with pytest.raises(ValueError):
        c._send_prep(sent.append, "show running-config")
    with pytest.raises(ValueError):
        c._send_prep(sent.append, "configure terminal")
    assert sent == []
    for fn in (c.run_cisco_session, c.run_cisco_commands):
        assert not any("prep" in p for p in inspect.signature(fn).parameters)


def test_backup_run_sends_exactly_prep_then_show_running_config() -> None:
    dev = FakeDevice()
    out = _run(dev)
    assert isinstance(out, str) and out.startswith("Building configuration") and out.endswith("end")
    assert dev.commands == ["", "enable", "enable-pw", "terminal length 0", "show running-config"]


def test_privileged_start_skips_enable_but_still_sends_only_allowed_commands() -> None:
    dev = FakeDevice(start=b"sw#")
    _run(dev)
    assert dev.commands == ["", "terminal length 0", "show running-config"]


def test_login_prompt_shown_again_stops_before_any_command_is_sent() -> None:
    dev = FakeDevice()
    dev.start = b"\r\nPassword: "
    with pytest.raises(RuntimeError, match="login failed"):
        c.run_cisco_commands(dev.send, dev.recv, ["show running-config"], enable_pass="x", timeout=1)
    assert dev.commands == [""]


def _fake_paramiko(error: Exception, connect_ok: bool = False) -> type:
    class SSHException(Exception):
        pass

    class AuthenticationException(SSHException):
        pass

    class FakeParamiko:
        pass

    FakeParamiko.SSHException = SSHException  # type: ignore[attr-defined]
    FakeParamiko.AuthenticationException = AuthenticationException  # type: ignore[attr-defined]

    class SSHClient:
        def set_missing_host_key_policy(self, _p: object) -> None:
            pass

        def connect(self, **k: object) -> None:
            if not connect_ok:
                raise error

        def invoke_shell(self) -> None:
            raise error

        def close(self) -> None:
            pass

    FakeParamiko.SSHClient = SSHClient  # type: ignore[attr-defined]
    FakeParamiko.AutoAddPolicy = type("AutoAddPolicy", (), {})  # type: ignore[attr-defined]
    FakeParamiko.Transport = type("T", (), {})  # type: ignore[attr-defined]
    return FakeParamiko


def test_paramiko_failure_falls_back_to_openssh_once(monkeypatch: pytest.MonkeyPatch) -> None:
    openssh: list[int] = []
    monkeypatch.setattr(c, "paramiko", _fake_paramiko(c.InnerLoginFailed("not retried")))
    with pytest.raises(c.InnerLoginFailed):
        c.collect_direct_ssh("192.0.2.10", 22, "u", "p")
    assert openssh == []

    monkeypatch.setattr(c, "paramiko", _fake_paramiko(KeyError("diffie-hellman-group1-sha1")))

    def fake_openssh(*a: object, **k: object) -> str:
        openssh.append(1)
        return CONFIG.strip()

    monkeypatch.setattr(c, "collect_openssh_pty", fake_openssh)
    assert c.collect_direct_ssh("192.0.2.10", 22, "u", "p") == CONFIG.strip()
    assert openssh == [1]


def test_main_prints_plain_config_and_failure_exits_3(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(c, "collect_direct_ssh", lambda **k: CONFIG.strip())
    monkeypatch.setattr(c, "read_passwords_from_stdin", lambda: {"password": "p"})
    monkeypatch.setattr(sys, "argv", ["x", "--mode", "direct_ssh", "--host", "h", "--user", "u"])
    with pytest.raises(SystemExit) as e:
        c.main()
    assert e.value.code == 0
    assert capsys.readouterr().out == CONFIG.strip()

    def fail(**k: object) -> str:
        raise RuntimeError("down")

    monkeypatch.setattr(c, "collect_direct_ssh", fail)
    with pytest.raises(SystemExit) as e:
        c.main()
    assert e.value.code == 3
    assert capsys.readouterr().out == ""


def test_audit_cli_option_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["x", "--mode", "direct_ssh", "--host", "h", "--user", "u", "--audit"])
    with pytest.raises(SystemExit) as e:
        c.main()
    assert e.value.code == 2


def test_collector_source_and_cli_have_no_audit_or_version_command_path() -> None:
    text = COLLECTOR.read_text(encoding="utf-8")
    for forbidden in ("--audit", "show version", "VERSION_COMMAND", "extract_version_output"):
        assert forbidden not in text, forbidden
    assert c.READ_ONLY_COMMANDS == ("show running-config",)
