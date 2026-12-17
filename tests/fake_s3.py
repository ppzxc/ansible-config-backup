"""로컬 가짜 S3(경로 방식) — ref tests/test_host_audit_log_review_sign.py의 ``_S3``를 옮기고 목록 조회를 더했다.

- PUT: ``x-amz-content-sha256``과 본문 SHA-256이 같을 때만 200(아니면 400). ``put_errors[key]``면 그 상태 코드.
- GET 객체: 있으면 200, 없으면 404. ``errors[key]``면 그 상태 코드.
- GET 버킷(``?list-type=2``): ListObjectsV2 XML. ``prefix``, ``max-keys``, ``continuation-token``을 따른다.
- 서명이 없는 요청(Authorization 없음)은 403.
테스트는 ``requests``(메서드, 키)와 ``objects``(키 → 바이트), ``headers``(키 → 마지막 요청 헤더)를 본다.
"""

from __future__ import annotations

import hashlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

BUCKET = "vulnerability"
DEFAULT_MODIFIED = "2026-10-01T00:00:00.000Z"


class FakeS3:
    def __init__(self, bucket: str = BUCKET) -> None:
        self.bucket = bucket
        self.objects: dict[str, bytes] = {}
        self.requests: list[tuple[str, str]] = []
        self.headers: dict[str, dict[str, str]] = {}
        self.errors: dict[str, int] = {}
        self.put_errors: dict[str, int] = {}
        self.modified: dict[str, str] = {}  # 키 → 목록의 LastModified(없으면 DEFAULT_MODIFIED)
        s3 = self

        class Handler(BaseHTTPRequestHandler):
            def _split(self) -> tuple[str, dict[str, list[str]]]:
                parts = urlsplit(self.path)
                path = unquote(parts.path)
                root = f"/{s3.bucket}"
                key = path[len(root) + 1 :] if path.startswith(root + "/") else ("" if path == root else path)
                return key, parse_qs(parts.query, keep_blank_values=True)

            def _send(self, status: int, body: bytes = b"") -> None:
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _signed(self, key: str, method: str) -> bool:
                s3.requests.append((method, key))
                s3.headers[key] = {k.lower(): v for k, v in self.headers.items()}
                if not (self.headers.get("Authorization") or "").startswith("AWS4-HMAC-SHA256 Credential="):
                    self._send(403, b"<Error><Code>AccessDenied</Code></Error>")
                    return False
                return True

            def do_GET(self) -> None:
                key, query = self._split()
                if not self._signed(key, "GET"):
                    return
                if key == "" and query.get("list-type") == ["2"]:
                    self._send(200, s3.list_xml(query))
                    return
                if key in s3.errors:
                    self._send(s3.errors[key], b"<Error/>")
                    return
                body = s3.objects.get(key)
                self._send(200 if body is not None else 404, body or b"")

            def do_PUT(self) -> None:
                key, _ = self._split()
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if not self._signed(key, "PUT"):
                    return
                if key in s3.put_errors:
                    self._send(s3.put_errors[key], b"<Error/>")
                    return
                if hashlib.sha256(body).hexdigest() != self.headers.get("x-amz-content-sha256"):
                    self._send(400, b"XAmzContentSHA256Mismatch")
                    return
                s3.objects[key] = body
                self._send(200)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def list_xml(self, query: dict[str, list[str]]) -> bytes:
        prefix = (query.get("prefix") or [""])[0]
        limit = int((query.get("max-keys") or ["1000"])[0])
        start = (query.get("continuation-token") or [""])[0]
        keys = sorted(k for k in self.objects if k.startswith(prefix) and k > start)
        page, rest = keys[:limit], keys[limit:]
        contents = "".join(
            f"<Contents><Key>{escape(k)}</Key>"
            f"<LastModified>{self.modified.get(k, DEFAULT_MODIFIED)}</LastModified></Contents>"
            for k in page
        )
        tail = (
            f"<IsTruncated>true</IsTruncated><NextContinuationToken>{escape(page[-1])}</NextContinuationToken>"
            if rest
            else "<IsTruncated>false</IsTruncated>"
        )
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>{self.bucket}</Name>'
            f"{tail}{contents}</ListBucketResult>"
        ).encode()

    def puts(self) -> list[str]:
        return [k for m, k in self.requests if m == "PUT"]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
