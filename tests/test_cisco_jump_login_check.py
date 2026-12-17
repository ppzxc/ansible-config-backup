"""#648: jump collection only returns config after an actual inner login."""

from __future__ import annotations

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


class Device:
    def __init__(self, wake: bytes, hostname: str) -> None:
        self.wake, self.hostname = wake, hostname
        self.sent: list[bytes] = []
        self.queue: list[bytes] = []
        self.config = f"Building configuration...\n!\nhostname {hostname}\n!\nend\n"

    def send(self, data: bytes) -> None:
        self.sent.append(data)
        line = data.decode().strip("\r\n")
        prompt = f"{self.hostname}#".encode()
        if data == b"\n":
            self.queue.append(self.wake)
        elif line in ("enable", "terminal length 0"):
            self.queue.append(b"\r\n" + prompt)
        elif line == "show running-config":
            self.queue.append(b"show running-config\r\n" + self.config.replace("\n", "\r\n").encode() + prompt)
        else:
            self.queue.append(b"% Invalid input\r\n" + prompt)

    def recv(self, timeout: float = 0.0) -> bytes:
        return self.queue.pop(0) if self.queue else b""

    def commands_after_wake(self) -> list[str]:
        return [d.decode().rstrip("\n") for d in self.sent if d != b"\n"]


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(c.time, "sleep", lambda _s: None)
    monkeypatch.setattr(c, "INNER_LOGIN_WAIT", 0.3)


def _run(dev: Device, **kw: object) -> str:
    return str(c.run_cisco_session(dev.send, dev.recv, enable_pass="pw", timeout=2, **kw))


def test_inner_login_refused_stops_before_any_command_is_sent() -> None:
    dev = Device(b"% Connection refused by remote host\r\n\r\njump-sw#", "jump-sw")
    with pytest.raises(c.InnerLoginFailed, match="Connection refused"):
        _run(dev, bastion_prompt="jump-sw#")
    assert dev.commands_after_wake() == []


def test_inner_login_success_collects_the_target_config() -> None:
    dev = Device(b"\r\ntarget-sw#", "target-sw")
    out = _run(dev, bastion_prompt="jump-sw#")
    assert "hostname target-sw" in out


def test_same_hostname_counts_as_the_bastion_even_when_the_privilege_marker_differs() -> None:
    dev = Device(b"% Connection refused by remote host\r\n\r\njump-sw#", "jump-sw")
    with pytest.raises(RuntimeError, match="no command was sent"):
        _run(dev, bastion_prompt="jump-sw>")
    assert dev.commands_after_wake() == []


def test_no_prompt_at_all_after_the_inner_ssh_is_a_failure_and_nothing_is_sent() -> None:
    dev = Device(b"", "target-sw")
    with pytest.raises(c.InnerLoginFailed, match="no prompt"):
        _run(dev, bastion_prompt="jump-sw#")
    assert dev.commands_after_wake() == []


def test_inner_login_failure_is_not_retried_by_a_second_login() -> None:
    assert issubclass(c.InnerLoginFailed, RuntimeError)
    assert c.InnerLoginFailed in c.NO_RETRY_LOGIN_ERRORS
