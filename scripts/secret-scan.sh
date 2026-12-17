#!/usr/bin/env bash
# ==============================================================================
# 시크릿 검사: gitleaks(PATH 또는 .bin/)로 스테이징된 변경을 본다. gitleaks가 없으면 정규식 대체 검사를 한다
# (ref infra-automation lefthook의 gitleaks 단계와 scripts/pre-commit.sh의 시크릿 패턴을 옮겼다).
#   bash scripts/secret-scan.sh          # 스테이징된 변경(커밋 hook)
#   bash scripts/secret-scan.sh --all    # 저장소 전체(CI)
# ==============================================================================
set -eo pipefail
ROOT="$(git rev-parse --show-toplevel)"
cd "${ROOT}"

bash scripts/ensure-gitleaks.sh || true
GL=""
if command -v gitleaks >/dev/null 2>&1; then GL="gitleaks"; elif [ -x .bin/gitleaks ]; then GL=".bin/gitleaks"; fi

if [ -n "${GL}" ]; then
    if [ "${1:-}" = "--all" ]; then
        exec "${GL}" detect --source . --redact --no-banner -c .gitleaks.toml
    fi
    exec "${GL}" protect --staged --redact --no-banner -c .gitleaks.toml
fi

echo "[i] gitleaks 없음 — 정규식 대체 검사"
PATTERNS=(
    "-----BEGIN (RSA|EC|DSA|OPENSSH|PGP) PRIVATE KEY-----"
    "AKIA[0-9A-Z]{16}"
    "(s3_secret_key|aws_secret_access_key|secret_key|bao_token|vault_token|secret_id|smtp_password)[\"']?\s*[:=]\s*['\"][^'\"{}]{8,}['\"]"
    "password\s*[:=]\s*['\"][a-zA-Z0-9!@#$%^&*()_+]{8,}['\"]"
    "gh[pousr]_[A-Za-z0-9]{36}"
    "glpat-[A-Za-z0-9_-]{20}"
    "hvs\.[A-Za-z0-9_-]{20,}"
)
if [ "${1:-}" = "--all" ]; then
    CONTENT="$(git ls-files -z | xargs -0 grep -I -H -n -E "$(IFS='|'; echo "${PATTERNS[*]}")" 2>/dev/null || true)"
else
    CONTENT="$(git diff --cached -U0 --no-color | grep -E '^\+' | grep -v '^+++' | grep -E "$(IFS='|'; echo "${PATTERNS[*]}")" || true)"
fi
if [ -n "${CONTENT}" ]; then
    echo "[!] 시크릿으로 보이는 값:"
    echo "${CONTENT}" | sed 's/\(.\{12\}\).*/\1… (가림)/'
    echo "시크릿은 환경 변수로만 받습니다. 값을 지우고 다시 커밋하세요."
    exit 1
fi
echo "[✓] 시크릿 없음"
