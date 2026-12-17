"""FortiGate configuration drift detection and alert text (pure Python, standard library only).

Results carry only section, item and setting key names; configuration values are never included.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import (
    storage,
)

_SET_WORDS = ("set", "unset", "append", "select", "unselect")
_MEMBER_SPECIFIC = {("config system global", "hostname"), ("config system ha", "priority")}
_VOLATILE = {("config system acme", "store-passphrase"), ("config system ha", "password")}


def _clean(text: object) -> str:
    return re.sub(r"[^\x20-\x7e]", "", str(text))[:60]


def _unbalanced(line: str) -> bool:
    return len(re.findall(r'(?<!\\)"', line)) % 2 == 1


def _parse(content: object) -> dict[tuple[str, ...], dict[str, str]]:
    """Return {path tuple: {key: value}}. Comment lines are skipped; quoted multi-line values are joined."""
    out: dict[tuple[str, ...], dict[str, str]] = {}
    stack: list[str] = []
    key: str | None = None
    open_quote = False
    for raw in str(content).splitlines():
        line = raw.strip()
        if open_quote:
            if key is not None and tuple(stack) in out:
                out[tuple(stack)][key] += "\n" + line
            open_quote = not _unbalanced(line)
            continue
        if not line or line.startswith("#"):
            continue
        word = line.split(None, 1)[0]
        if word in ("config", "edit"):
            stack.append(line)
        elif line in ("next", "end"):
            if stack:
                stack.pop()
        elif word in _SET_WORDS:
            parts = line.split(None, 2)
            name = parts[1] if len(parts) > 1 else ""
            key = name if word == "set" else f"{word} {name}"
            out.setdefault(tuple(stack), {})[key] = parts[2] if len(parts) > 2 else ""
            open_quote = _unbalanced(line)
    return out


def _label(path: tuple[str, ...]) -> str:
    """Use the path up to the first edit as the item label."""
    seg: list[str] = []
    for part in path:
        seg.append(part)
        if part.startswith("edit "):
            break
    return " > ".join(_clean(s) for s in seg)


def fortigate_config_changes(current: object, previous: object, member_changed: bool = False) -> list[str]:
    if not str(previous).startswith("#config-version="):
        return []
    cur, prev = _parse(current), _parse(previous)
    found: dict[str, set[str]] = {}
    for path in set(cur) | set(prev):
        c, p = cur.get(path, {}), prev.get(path, {})
        section = path[0] if path else ""
        keys = {
            k
            for k in set(c) | set(p)
            if c.get(k) != p.get(k)
            and not (member_changed and (section, k) in _MEMBER_SPECIFIC)
            and not ((section, k) in _VOLATILE and k in c and k in p)
        }
        if keys:
            found.setdefault(_label(path), set()).update(keys)
    labels_cur = {_label(p) for p in cur}
    labels_prev = {_label(p) for p in prev}
    result: list[str] = []
    for label in sorted(found):
        if label not in labels_prev:
            state = "추가"
        elif label not in labels_cur:
            state = "삭제"
        else:
            state = "변경: " + ", ".join(_clean(k) for k in sorted(found[label])[:5])
        result.append(f"{label} ({state})")
    return result


def previous_backup_key(keys: Sequence[str], current: object, device: str) -> str:
    return storage.previous_key(list(keys), current, device=device, kind="fortigate")


def previous_member(key: object) -> str:
    if not str(key or ""):
        return ""
    try:
        return storage.parse_object_basename(key)["member"]
    except storage.StorageError:
        return ""


def normalize_member(raw: object) -> str:
    return storage.normalize_member(raw)


def fortigate_alert_text(
    *,
    device: str,
    member: str,
    previous_member: str,
    member_changed: bool,
    previous_key: str,
    changes: Sequence[str],
    runbook_url: str,
    max_items: int = 20,
    discovered_at: str = "",
) -> str:
    """Build the P2 text/plain webhook body containing only names, never values."""
    items = "\n".join(f"  - {item}" for item in list(changes)[:max_items])
    more = ""
    if len(changes) > max_items:
        more = f"\n  - 외 {len(changes) - max_items}건"
    member_note = ""
    if member_changed:
        member_note = f" (응답 멤버가 {previous_member}에서 {member}로 바뀐 비교: 멤버 고유 설정은 제외)"
    return (
        "🟠 [P2 경고] 포티게이트 설정 변경 감지\n"
        "\n"
        "■ 무슨 일: 방화벽 설정이 직전 백업과 달라졌습니다.\n"
        "■ 왜 중요: 승인되지 않은 설정 변경이면 접근 통제 약화나 침해의 시작일 수 있습니다. "
        "변경 이력은 ISMS 변경 관리 증적입니다.\n"
        f"■ 대상: {device} (멤버 {member}){member_note}\n"
        "■ 변경 항목(이름만, 값은 표시하지 않음):\n"
        f"{items}{more}\n"
        "■ 조치: ① 변경 시각 전후 작업 요청·변경 기록과 대조 ② 승인된 작업이 아니면 "
        "장비 관리자 계정·접속 경로를 점검하고 "
        f"직전 백업({previous_key})과 비교해 되돌리기 ③ 승인된 작업이면 변경 기록에 남기기\n"
        "\n"
        f"▶ 런북: {runbook_url}\n"
        f"⏱ 발견: {discovered_at} KST\n"
        "📋 규칙: fortigate-config-change"
    )
