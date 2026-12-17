#!/usr/bin/env python3
"""공개 저장소 인프라 상세 검사: 실제처럼 보이는 IP·내부 호스트명·메일 주소가 커밋되지 않게 막는다.

    uv run python scripts/check_infra_details.py            # 스테이징된 변경의 추가된 줄만(커밋 hook)
    uv run python scripts/check_infra_details.py --all      # 추적 중인 모든 파일(CI)
    uv run python scripts/check_infra_details.py FILE ...   # 지정한 파일

허용(가명): RFC 5737 문서용 IPv4(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), loopback, 0.0.0.0, 넷마스크,
IPv6 문서용(2001:db8::/32)·loopback·link-local, example.com/.net/.org·.example·.test·.invalid 메일.
막음: 그 밖의 IPv4/IPv6 리터럴, 내부용 TLD(.local·.internal·.lan·.corp·.intranet·.home.arpa) 호스트명,
허용 도메인 밖의 메일 주소, 로컬 금지 목록(.infra-denylist 또는 $VULN_INFRA_DENYLIST, 한 줄에 정규식 하나,
저장소에 커밋하지 않음)에 맞는 문자열.
예외: 줄에 ``infra-check: allow``를 적거나, .infra-check-ignore에 경로 glob을 적는다.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOW_MARKER = "infra-check: allow"

IPV4 = re.compile(r"(?<![\w.\-])(\d{1,3}(?:\.\d{1,3}){3})(?![\w\-]|\.\d)")
IPV6 = re.compile(r"(?<![\w:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![\w:])")
EMAIL = re.compile(r"[\w.+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")
INTERNAL_HOST = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:local|internal|lan|corp|intranet|intra|home\.arpa)\b(?![\w-])", re.IGNORECASE
)

ALLOWED_V4 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8")]
ALLOWED_V6 = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "::1/128", "fe80::/10", "::/128")]
ALLOWED_MAIL_DOMAINS = ("example.com", "example.net", "example.org", "anthropic.com", "users.noreply.github.com")
ALLOWED_MAIL_TLDS = (".example", ".test", ".invalid", ".localhost")


def _v4_allowed(text: str) -> bool:
    octets = [int(o) for o in text.split(".")]
    if any(o > 255 for o in octets):
        return True  # 버전 문자열 등 IP가 아닌 것
    if text == "0.0.0.0" or octets[0] == 255:  # 와일드카드·넷마스크
        return True
    ip = ipaddress.ip_address(text)
    return any(ip in net for net in ALLOWED_V4)


def _v6_allowed(text: str) -> bool:
    if not re.search(r"[0-9A-Fa-f]{3,4}", text):
        return True  # 'a::b' 같은 짧은 조각(슬라이스·시각)은 주소로 보지 않는다
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True
    return any(ip in net for net in ALLOWED_V6)


def _mail_allowed(domain: str) -> bool:
    domain = domain.lower()
    return any(domain == d or domain.endswith("." + d) for d in ALLOWED_MAIL_DOMAINS) or domain.endswith(
        ALLOWED_MAIL_TLDS
    )


def scan_text(text: str, path: str, denylist: Sequence[str] = ()) -> list[str]:
    """``<경로>:<줄>: <이유>: <값>`` 목록."""
    deny = [re.compile(p) for p in denylist]
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARKER in line:
            continue
        hits: list[tuple[str, str]] = []
        hits += [("IPv4", m) for m in IPV4.findall(line) if not _v4_allowed(m)]
        hits += [("IPv6", m) for m in IPV6.findall(line) if not _v6_allowed(m)]
        hits += [("mail", m.group(0)) for m in EMAIL.finditer(line) if not _mail_allowed(m.group(1))]
        hits += [("internal host", m.group(0)) for m in INTERNAL_HOST.finditer(line)]
        hits += [("denylist", m.group(0)) for d in deny for m in d.finditer(line)]
        findings += [f"{path}:{lineno}: {kind}: {value}" for kind, value in hits]
    return findings


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def _ignored(path: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) for p in patterns)


def _patterns(name: str) -> list[str]:
    file = ROOT / name
    if not file.exists():
        return []
    lines = (ln.strip() for ln in file.read_text(encoding="utf-8").splitlines())
    return [ln for ln in lines if ln and not ln.startswith("#")]


def _denylist() -> list[str]:
    env = os.environ.get("VULN_INFRA_DENYLIST")
    if env and Path(env).exists():
        lines = (ln.strip() for ln in Path(env).read_text(encoding="utf-8").splitlines())
        return [ln for ln in lines if ln and not ln.startswith("#")]
    return _patterns(".infra-denylist")


def _staged_added_lines() -> dict[str, str]:
    diff = _git("diff", "--cached", "-U0", "--no-color", "--diff-filter=ACMR")
    added: dict[str, list[str]] = {}
    current = ""
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("+") and current:
            added.setdefault(current, []).append(line[1:])
    return {p: "\n".join(lines) for p, lines in added.items()}


def _read(path: str) -> str | None:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
        return None


def main(argv: Sequence[str]) -> int:
    ignore = _patterns(".infra-check-ignore")
    deny = _denylist()
    if argv and argv[0] == "--all":
        texts = {p: _read(p) for p in _git("ls-files").splitlines()}
    elif argv:
        texts = {p: _read(p) for p in argv}
    else:
        texts = dict(_staged_added_lines())
    findings: list[str] = []
    for path, text in sorted(texts.items()):
        if text is None or _ignored(path, ignore):
            continue
        findings += scan_text(text, path, deny)
    if findings:
        print("인프라 상세로 보이는 값이 있습니다(공개 저장소). 가명(RFC 5737, example.com)으로 바꾸세요:")
        for f in findings:
            print(f"  {f}")
        print(f"정말 공개 값이면 그 줄에 '{ALLOW_MARKER}'를 적습니다.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
