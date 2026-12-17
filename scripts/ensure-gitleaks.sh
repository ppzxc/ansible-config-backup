#!/usr/bin/env bash
# ==============================================================================
# gitleaks 준비 (ref infra-automation scripts/ensure-gitleaks.sh를 옮겼다)
# PATH에 없으면 .bin/gitleaks(gitignore)로 버전·SHA256 고정 바이너리를 내려받는다.
# 내려받지 못하면(오프라인 등) 조용히 끝나고, 호출 쪽이 scripts/secret-scan.sh(정규식 대체 검사)로 넘어간다.
# ==============================================================================
set -eo pipefail

GITLEAKS_VERSION="8.24.0"
PROJECT_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
LOCAL_BIN="${PROJECT_ROOT}/.bin"
LOCAL_GITLEAKS="${LOCAL_BIN}/gitleaks"

if command -v gitleaks >/dev/null 2>&1 || [ -x "${LOCAL_GITLEAKS}" ]; then
    exit 0
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
    x86_64|amd64) ARCH="x64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "[!] gitleaks 자동 설치 미지원 아키텍처: $(uname -m) — 정규식 대체 검사로 진행"; exit 0 ;;
esac

ARCHIVE="gitleaks_${GITLEAKS_VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

echo "[i] gitleaks v${GITLEAKS_VERSION} 내려받는 중 (.bin/gitleaks)"
if ! curl -fsSL --max-time 60 -o "${TMP}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}" \
   || ! curl -fsSL --max-time 60 -o "${TMP}/checksums.txt" "${BASE_URL}/gitleaks_${GITLEAKS_VERSION}_checksums.txt"; then
    echo "[!] gitleaks를 내려받지 못함 — 정규식 대체 검사로 진행"
    exit 0
fi
if ! (cd "${TMP}" && grep " ${ARCHIVE}\$" checksums.txt | sha256sum -c - >/dev/null); then
    echo "[!] gitleaks 체크섬 불일치 — 설치하지 않음"
    exit 0
fi
mkdir -p "${LOCAL_BIN}"
tar -xzf "${TMP}/${ARCHIVE}" -C "${LOCAL_BIN}" gitleaks
chmod 0755 "${LOCAL_GITLEAKS}"
echo "[✓] gitleaks v${GITLEAKS_VERSION} 설치: .bin/gitleaks"
