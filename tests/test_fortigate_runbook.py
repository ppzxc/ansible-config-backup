"""Runbook checks for the FortiGate configuration change alert."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "docs" / "runbooks" / "alerts.md"
DEFAULTS = (
    ROOT
    / "collections"
    / "ansible_collections"
    / "ppzxc"
    / "configuration_backup"
    / "roles"
    / "fortigate_backup"
    / "defaults"
    / "main.yml"
)


def test_runbook_covers_condition_check_response_and_alert_failures() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    for needle in (
        "fortigate-config-change",
        "조건",
        "왜 중요한가",
        "확인",
        "대응",
        "FORTIGATE-ALERT",
        "secrets/services/alert/notify",
        "X-NANOIT-ACCESS",
        "3회",
        "멤버 변경 비교",
    ):
        assert needle in text, needle


def test_defaults_link_points_to_this_repository_runbook_anchor() -> None:
    text = DEFAULTS.read_text(encoding="utf-8")
    assert (
        "https://github.com/ppzxc/ansible-config-backup/blob/main/docs/runbooks/alerts.md#fortigate-config-change"
        in text
    )
    assert '<a id="fortigate-config-change"></a>' in RUNBOOK.read_text(encoding="utf-8")


def test_runbook_has_no_ip_or_device_commands() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
    assert not re.search(r"^\s*(config|set|end|edit|diagnose|execute)\s", text, re.M)
