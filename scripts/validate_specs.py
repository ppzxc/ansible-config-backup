#!/usr/bin/env python3
"""3-Way Spec 검증기 (ref infra-automation scripts/validate-ansible-specs.py를 옮겨 고쳤다).

세 곳이 1:1로 맞는지 본다. 하나라도 어긋나면 실패한다(ref와 달리 검증 테스트가 없는 것도 오류다).
  1. 스펙 표   docs/spec/*.md, docs/cisco_backup.md, docs/fortigate_backup.md 의 표 행  | `ABC-001` | `Task name` | ...
  2. 태스크    collections/.../ppzxc/configuration_backup/roles/*/tasks/**/*.yml 의 name: "[ABC-001] Task name"
     (태스크가 없는 규칙은 둘째 칸이 설명인 "규칙 행"으로 적고, 태스크 대신 검증만 요구한다)
  3. 검증      molecule/*/verify.yml 의 [VERIFY-ABC-001]  또는  tests/**/*.py 의 @pytest.mark.spec("ABC-001")

Spec ID 형식: 대문자로 시작하는 영역 접두어 + '-' + 숫자 세 자리(예: RUN-001, IDN-010, KIS-101).

    uv run python scripts/validate_specs.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

SPEC_ID = r"[A-Z][A-Z0-9]*-\d{3}"
DOC_ROW = re.compile(rf"^\|\s*`({SPEC_ID})`\s*\|\s*`([^`]+)`\s*\|")
# 태스크가 없는 순수 규칙·플러그인 행: 둘째 칸이 백틱 없는 설명. 태스크 이름이 없으므로 검증 테스트만 1:1로 요구한다.
RULE_ROW = re.compile(rf"^\|\s*`({SPEC_ID})`\s*\|\s*([^`|\s][^|]*?)\s*\|")
TASK_NAME = re.compile(rf"""^\s*-?\s*name:\s*["']?\[({SPEC_ID})\]\s*(.+?)["']?\s*$""")
VERIFY_MOLECULE = re.compile(rf"\[VERIFY-({SPEC_ID})\]")
VERIFY_PYTEST = re.compile(rf"""spec\(\s*["']({SPEC_ID})["']\s*\)""")
ROLES_GLOB = "collections/ansible_collections/ppzxc/configuration_backup/roles/*/tasks/**/*.yml"


def _collect(pattern: re.Pattern[str], files: list[Path], kind: str) -> tuple[dict[str, tuple[str, Path]], list[str]]:
    found: dict[str, tuple[str, Path]] = {}
    errors: list[str] = []
    for path in files:
        for line in path.read_text(encoding="utf-8").splitlines():
            m = pattern.search(line)
            if not m:
                continue
            spec_id, name = m.group(1), m.group(2).strip()
            if spec_id in found:
                errors.append(f"[DUPLICATE {kind}] {spec_id}: {found[spec_id][1].name} and {path.name}")
            else:
                found[spec_id] = (name, path)
    return found, errors


def _verify_ids(root: Path) -> set[str]:
    ids: set[str] = set()
    for path in sorted(root.glob("molecule/*/verify.yml")):
        ids |= set(VERIFY_MOLECULE.findall(path.read_text(encoding="utf-8")))
    for path in sorted(root.glob("tests/**/*.py")):
        ids |= set(VERIFY_PYTEST.findall(path.read_text(encoding="utf-8")))
    return ids


def _doc_files(root: Path) -> list[Path]:
    files = sorted(root.glob("docs/spec/*.md"))
    for name in ("cisco_backup.md", "fortigate_backup.md"):
        path = root / "docs" / name
        if path.exists():
            files.append(path)
    return files


def validate(root: Path) -> list[str]:
    docs, errors = _collect(DOC_ROW, _doc_files(root), "DOC")
    code, code_errors = _collect(TASK_NAME, sorted(root.glob(ROLES_GLOB)), "CODE")
    errors += code_errors
    rules, rule_errors = _collect(RULE_ROW, _doc_files(root), "RULE")
    errors += rule_errors
    verified = _verify_ids(root)
    for spec_id in sorted(set(rules) & (set(docs) | set(code))):
        errors.append(
            f"[RULE HAS TASK] {spec_id} is a rule row in {rules[spec_id][1].name} but also a task row or task"
        )
    for spec_id in sorted(rules):
        if spec_id not in verified:
            errors.append(f'[NO VERIFY] {spec_id} has no [VERIFY-{spec_id}] in molecule or spec("{spec_id}") in tests')
    for spec_id in sorted(set(docs) | set(code)):
        if spec_id not in code:
            errors.append(f"[MISSING IN CODE] {spec_id} ({docs[spec_id][0]}) is in {docs[spec_id][1].name} only")
        elif spec_id not in docs:
            errors.append(f"[MISSING IN DOCS] {spec_id} ({code[spec_id][0]}) is in {code[spec_id][1]} only")
        elif docs[spec_id][0] != code[spec_id][0]:
            errors.append(f"[NAME MISMATCH] {spec_id}: docs '{docs[spec_id][0]}' != task '{code[spec_id][0]}'")
        if spec_id not in verified:
            errors.append(f'[NO VERIFY] {spec_id} has no [VERIFY-{spec_id}] in molecule or spec("{spec_id}") in tests')
    for spec_id in sorted(verified - set(docs) - set(code) - set(rules)):
        errors.append(f"[UNKNOWN VERIFY] {spec_id} is verified but not in the spec table or tasks")
    return errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors = validate(root)
    if errors:
        print("3-Way Spec validation FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1
    print("3-Way Spec validation passed (docs/spec ↔ task names ↔ verify tests).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
