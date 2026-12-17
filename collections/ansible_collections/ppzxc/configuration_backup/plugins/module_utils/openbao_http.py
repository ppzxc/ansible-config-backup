"""OpenBao HTTP 호출의 공용 보호 (ref infra-automation lookup_plugins/_bao_http.py).

표준 urllib 요청은 리다이렉트를 따라가며 ``X-Vault-Token`` 헤더와 AppRole 로그인 본문을 다른 호스트로
다시 보낼 수 있다. 이 모듈의 ``open_request``는 리다이렉트를 따르지 않는다(3xx는 HTTPError로 올라온다).
HTTP 429(요청 제한)는
Retry-After만큼
기다렸다 최대 ``RETRIES_429``번 다시 보낸다(서버가 처리 전에 거절하므로 안전하다). 토큰을 싣는 호출(OpenBao, 인증
헤더가 있는
알림 webhook)은 모두 이 함수를 쓴다.
"""

from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request
from typing import Any

DEFAULT_TIMEOUT = 30
RETRIES_429 = 8
MAX_WAIT_429 = 30.0
_sleep = time.sleep  # 테스트가 바꿔 끼운다


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """리다이렉트를 따르지 않는다(토큰 헤더가 다른 호스트로 넘어가지 않게)."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _wait_429(error: urllib.error.HTTPError, attempt: int) -> float:
    try:
        wait = float(error.headers.get("Retry-After") or "")
    except (TypeError, ValueError, AttributeError):
        wait = 0.5 * (2**attempt)
    return min(max(wait, 0.1), MAX_WAIT_429)


def open_request(
    req: urllib.request.Request, timeout: float = DEFAULT_TIMEOUT, context: ssl.SSLContext | None = None
) -> Any:
    """Request opener compatible with urllib Request. No redirects; retry 429 after Retry-After."""
    handlers: list[urllib.request.BaseHandler] = [NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    for attempt in range(RETRIES_429 + 1):
        try:
            return opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code != 429 or attempt == RETRIES_429:
                raise
            exc.close()
            _sleep(_wait_429(exc, attempt))
    raise AssertionError("unreachable")  # pragma: no cover
