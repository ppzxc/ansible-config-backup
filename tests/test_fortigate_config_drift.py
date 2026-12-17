"""Pure FortiGate config drift and alert-body tests."""

from __future__ import annotations

import pytest
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils.fortigate_config_drift import (
    fortigate_alert_text,
    fortigate_config_changes,
    normalize_member,
    previous_backup_key,
    previous_member,
)

HASH = "SH2xYz9SECRETADMINHASH"
PSK = "ENC SECRETPSKvalue123456"


def _cfg(
    version: str = "FGT-vA-build1:opmode=0:vdom=0:user=admin", hostname: str = "fw-primary", extra: str = ""
) -> str:
    return (
        f"#config-version={version}\n#conf_file_ver=123\n#buildno=1\n"
        f'config system global\n    set hostname "{hostname}"\n    set admintimeout 5\nend\n'
        f'config system admin\n    edit "admin"\n        set password ENC {HASH}\n    next\nend\n'
        f'config vpn ipsec phase1-interface\n    edit "site-a"\n        set psksecret {PSK}\n'
        f"    next\nend\n" + extra
    )


@pytest.mark.spec("FGBK-015")
def test_previous_object_uses_trailing_timestamp_not_member_or_other_device() -> None:
    names = [
        "fw-demo-1/20260103/fw-demo-1_mm-member_20260103T000000.conf",
        "fw-demo-1/20260101/fw-demo-1_zz-member_20260101T000000.conf",
        "fw-demo-1/20260102/fw-demo-1_aa-member_20260102T000000.conf",
        "fw-demo-2/20260102/fw-demo-2_aa-member_20260102T120000.conf",
    ]
    current = "fw-demo-1/20260103/fw-demo-1_mm-member_20260103T000000.conf"
    assert previous_backup_key(names, current, "fw-demo-1") == (
        "fw-demo-1/20260102/fw-demo-1_aa-member_20260102T000000.conf"
    )
    assert previous_backup_key(["fw-demo-1/20260101/fw-demo-1_a_20260101T000000.conf"], current, "fw-demo-1") == (
        "fw-demo-1/20260101/fw-demo-1_a_20260101T000000.conf"
    )
    assert previous_member("fw-demo-1/20260102/fw-demo-1_aa-member_20260102T000000.conf") == "aa-member"


@pytest.mark.spec("FGBK-015")
def test_member_normalization() -> None:
    assert normalize_member("fw_primary.local!") == "fw-primary-local"


@pytest.mark.spec("FGBK-017")
def test_changes_report_names_only_and_ignore_comment_lines() -> None:
    a = _cfg()
    assert fortigate_config_changes(a, _cfg(version="other"), False) == []
    got = fortigate_config_changes(_cfg().replace(HASH, "NEWHASH"), a, False)
    assert got == ['config system admin > edit "admin" (변경: password)']
    assert "NEWHASH" not in " ".join(got) and HASH not in " ".join(got)


@pytest.mark.spec("FGBK-017")
def test_volatile_keys_change_ignored_but_add_remove_detected() -> None:
    acme = (
        "config system acme\n    set store-passphrase ENC {}\nend\n"
        "config system ha\n    set password ENC {}\n    set priority 100\nend\n"
    )
    a, b = _cfg() + acme.format("AAAA", "BBBB"), _cfg() + acme.format("CCCC", "DDDD")
    assert fortigate_config_changes(b, a, False) == []
    assert fortigate_config_changes(b.replace("priority 100", "priority 50"), a, False) == [
        "config system ha (변경: priority)"
    ]
    no_pw = _cfg() + acme.format("AAAA", "BBBB").replace("    set password ENC BBBB\n", "")
    assert fortigate_config_changes(no_pw, a, False) == ["config system ha (변경: password)"]


@pytest.mark.spec("FGBK-017")
def test_member_change_ignores_member_specific_keys_and_invalid_baseline() -> None:
    assert fortigate_config_changes(_cfg(), "x", False) == []
    assert fortigate_config_changes(_cfg(), "", False) == []
    assert fortigate_config_changes(_cfg(hostname="fw-secondary"), _cfg(), True) == []
    ha_a = _cfg() + "config system ha\n    set priority 100\nend\n"
    ha_b = _cfg() + "config system ha\n    set priority 50\nend\n"
    assert fortigate_config_changes(ha_b, ha_a, True) == []
    assert fortigate_config_changes(ha_b, ha_a, False) == ["config system ha (변경: priority)"]


@pytest.mark.spec("FGBK-017")
def test_multiline_values_do_not_break_parsing() -> None:
    cert = (
        'config vpn certificate local\n    edit "c"\n        set certificate "-----BEGIN CERTIFICATE-----\n'
        'AAAA\nend\n-----END CERTIFICATE-----\n"\n    next\nend\n'
    )
    assert fortigate_config_changes(_cfg() + cert, _cfg() + cert, False) == []
    assert len(fortigate_config_changes(_cfg() + cert.replace("AAAA", "BBBB"), _cfg() + cert, False)) == 1


@pytest.mark.spec("FGBK-021")
def test_alert_text_has_required_format_and_no_values() -> None:
    text = fortigate_alert_text(
        device="fw-demo-1",
        member="fw-primary",
        previous_member="fw-secondary",
        member_changed=True,
        previous_key="fw-demo-1/20261217/fw-demo-1_fw-secondary_20261217T031500.conf",
        changes=[f"config firewall section-{i} (변경: name)" for i in range(25)],
        runbook_url="https://example.com/runbooks/alerts.md#fortigate-config-change",
        max_items=20,
        discovered_at="2026-12-17 12:15:00",
    )
    for needle in (
        "🟠 [P2 경고]",
        "■ 무슨 일",
        "■ 왜 중요",
        "■ 대상: fw-demo-1 (멤버 fw-primary)",
        "멤버 고유 설정은 제외",
        "■ 변경 항목(이름만, 값은 표시하지 않음):",
        "config firewall section-0 (변경: name)",
        "외 5건",
        "■ 조치",
        "▶ 런북: https://example.com/runbooks/alerts.md#fortigate-config-change",
        "⏱ 발견: 2026-12-17 12:15:00 KST",
        "📋 규칙: fortigate-config-change",
    ):
        assert needle in text, needle
    assert "section-24" not in text
    assert HASH not in text and PSK not in text


@pytest.mark.spec("FGBK-021")
def test_alert_text_omits_member_note_when_unchanged() -> None:
    text = fortigate_alert_text(
        device="fw-demo-1",
        member="fw-primary",
        previous_member="",
        member_changed=False,
        previous_key="fw-demo-1/20261217/x.conf",
        changes=["config system global (변경: admintimeout)"],
        runbook_url="https://example.com/r",
        max_items=20,
        discovered_at="2026-12-17 12:15:00",
    )
    assert "멤버 고유" not in text and "외 " not in text
