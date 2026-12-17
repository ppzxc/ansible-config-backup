"""Local fake path-style S3 server for tests.

Supports the operations used by ``amazon.aws.s3_object`` / ``s3_object_info``:
PUT/GET/DELETE/HEAD objects, HEAD bucket, list-objects-v2 with continuation, bucket location and
ownership controls, empty object tagging. Requests without an AWS4-HMAC-SHA256 Authorization
header are rejected with 403. PUT bodies must match ``x-amz-content-sha256``.
"""

from __future__ import annotations

import hashlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

BUCKET = "config-backup-test"
DEFAULT_MODIFIED = "2026-10-01T00:00:00.000Z"


class FakeS3:
    def __init__(self, bucket: str = BUCKET) -> None:
        self.bucket = bucket
        self.exists = True
        self.objects: dict[str, bytes] = {}
        self.requests: list[tuple[str, str]] = []
        self.headers: list[dict[str, str]] = []
        self.errors: dict[str, int] = {}
        self.put_errors: dict[str, int] = {}
        self.put_override: dict[str, bytes] = {}
        self.modified: dict[str, str] = {}
        s3 = self

        class Handler(BaseHTTPRequestHandler):
            def _split(self) -> tuple[str, dict[str, list[str]]]:
                parts = urlsplit(self.path)
                path = unquote(parts.path)
                root = f"/{s3.bucket}"
                if path == root:
                    key = ""
                elif path.startswith(root + "/"):
                    key = path[len(root) + 1 :]
                else:
                    key = path.lstrip("/")
                return key, parse_qs(parts.query, keep_blank_values=True)

            def _send(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                out = dict(headers or {})
                out.setdefault("Content-Length", str(len(body)))
                for name, value in out.items():
                    self.send_header(name, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _xml(self, status: int, body: bytes) -> None:
                self._send(status, body, {"Content-Type": "application/xml"})

            def _signed(self, key: str, method: str) -> bool:
                s3.requests.append((method, key))
                s3.headers.append({k.lower(): v for k, v in self.headers.items()})
                if not (self.headers.get("Authorization") or "").startswith("AWS4-HMAC-SHA256 Credential="):
                    self._xml(403, b"<Error><Code>AccessDenied</Code></Error>")
                    return False
                return True

            def _bucket_ok(self) -> bool:
                if s3.exists:
                    return True
                self._xml(404, b"<Error><Code>NoSuchBucket</Code></Error>")
                return False

            def do_HEAD(self) -> None:
                key, _ = self._split()
                if not self._signed(key, "HEAD"):
                    return
                if key == "":
                    if self._bucket_ok():
                        self._send(200)
                    return
                body = s3.objects.get(key)
                if body is None:
                    self._xml(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return
                self._send(
                    200,
                    headers={
                        "Content-Length": str(len(body)),
                        "ETag": f'"{hashlib.md5(body, usedforsecurity=False).hexdigest()}"',
                    },
                )

            def do_DELETE(self) -> None:
                key, _ = self._split()
                if not self._signed(key, "DELETE"):
                    return
                if not self._bucket_ok():
                    return
                if key in s3.errors:
                    self._xml(s3.errors[key], b"<Error/>")
                    return
                s3.objects.pop(key, None)
                self._send(204)

            def do_GET(self) -> None:
                key, query = self._split()
                if not self._signed(key, "GET"):
                    return
                if not self._bucket_ok():
                    return
                if key == "" and query.get("list-type") == ["2"]:
                    self._xml(200, s3.list_xml(query))
                    return
                if key == "" and query.get("location") is not None:
                    self._xml(
                        200, b'<?xml version="1.0" encoding="UTF-8"?><LocationConstraint>us-east-1</LocationConstraint>'
                    )
                    return
                if key == "" and query.get("ownershipControls") is not None:
                    self._xml(
                        200,
                        b'<?xml version="1.0" encoding="UTF-8"?><OwnershipControls xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                        b"<Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>",
                    )
                    return
                if "tagging" in query:
                    if key not in s3.objects:
                        self._xml(404, b"<Error><Code>NoSuchKey</Code></Error>")
                        return
                    self._xml(
                        200,
                        b'<?xml version="1.0" encoding="UTF-8"?><Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet/></Tagging>',
                    )
                    return
                if key in s3.errors:
                    self._xml(s3.errors[key], b"<Error/>")
                    return
                body = s3.objects.get(key)
                if body is None:
                    self._xml(404, b"<Error><Code>NoSuchKey</Code></Error>")
                    return
                self._send(
                    200,
                    body,
                    {
                        "ETag": f'"{hashlib.md5(body, usedforsecurity=False).hexdigest()}"',
                        "Content-Type": "application/octet-stream",
                    },
                )

            def do_PUT(self) -> None:
                key, query = self._split()
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if not self._signed(key, "PUT"):
                    return
                if not self._bucket_ok():
                    return
                if "tagging" in query:
                    self._send(200)
                    return
                if key in s3.put_errors:
                    self._xml(s3.put_errors[key], b"<Error/>")
                    return
                digest = self.headers.get("x-amz-content-sha256")
                if digest and digest != "UNSIGNED-PAYLOAD" and hashlib.sha256(body).hexdigest() != digest:
                    self._xml(400, b"XAmzContentSHA256Mismatch")
                    return
                s3.objects[key] = s3.put_override.get(key, body)
                self._send(
                    200,
                    headers={"ETag": f'"{hashlib.md5(body, usedforsecurity=False).hexdigest()}"'},
                )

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
            f"<Contents><Key>{escape(k)}</Key><LastModified>{self.modified.get(k, DEFAULT_MODIFIED)}</LastModified>"
            f"<Size>{len(self.objects[k])}</Size></Contents>"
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
            f"<KeyCount>{len(page)}</KeyCount>{tail}{contents}</ListBucketResult>"
        ).encode()

    def puts(self) -> list[str]:
        return [k for m, k in self.requests if m == "PUT"]

    def deletes(self) -> list[str]:
        return [k for m, k in self.requests if m == "DELETE"]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
