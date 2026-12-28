from __future__ import annotations

import mimetypes
from pathlib import Path
from typing import Callable, Tuple

from .client import ElyvienneClient, ElyvienneError


def _resolve_enc(storage_root: Path, req_path: str, spa_fallback: bool) -> Tuple[Path, str]:
    if "\x00" in req_path or "\\" in req_path:
        raise ValueError("Invalid path characters")
    parts = [p for p in req_path.split("?")[0].split("/") if p and p != "."]
    if ".." in parts:
        raise ValueError("Path traversal forbidden")
    if req_path.endswith("/") or not parts:
        parts.append("index.html")

    res_id = "/" + "/".join(parts)
    candidate = (storage_root / Path(*parts[:-1], f"{parts[-1]}.enc")).resolve()
    if not str(candidate).startswith(str(storage_root)):
        raise ValueError("Path escapes storage root")

    if candidate.is_file():
        return candidate, res_id

    if spa_fallback and "." not in parts[-1]:
        idx = (storage_root / "index.html.enc").resolve()
        if idx.is_file():
            return idx, "/index.html"

    raise FileNotFoundError(res_id)


class ElyvienneASGIMiddleware:
    """ASGI middleware for FastAPI / Starlette serving `.enc` assets in memory."""

    def __init__(
        self,
        app,
        *,
        client: ElyvienneClient,
        storage_root: str | Path,
        spa_fallback: bool = False,
    ) -> None:
        self.app = app
        self.client = client
        self.storage_root = Path(storage_root).resolve()
        self.spa_fallback = spa_fallback

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http" or scope.get("method") not in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return

        req_path = scope.get("path", "/")
        try:
            enc_path, res_id = _resolve_enc(self.storage_root, req_path, self.spa_fallback)
        except FileNotFoundError:
            await self.app(scope, receive, send)
            return
        except ValueError:
            await _send_asgi(send, 400, b"Bad Request", "text/plain")
            return

        try:
            plaintext = self.client.decrypt_file(enc_path, expected_resource_id=res_id)
        except ElyvienneError as err:
            status = 503 if err.code == "CORE_UNAVAILABLE" else 403
            await _send_asgi(send, status, err.code.encode("utf-8"), "text/plain")
            return

        ctype, _ = mimetypes.guess_type(res_id)
        body = b"" if scope.get("method") == "HEAD" else plaintext
        await _send_asgi(send, 200, body, ctype or "application/octet-stream", len(plaintext))


class ElyvienneWSGIMiddleware:
    """WSGI middleware for Django / Flask serving `.enc` assets in memory."""

    def __init__(
        self,
        app: Callable,
        *,
        client: ElyvienneClient,
        storage_root: str | Path,
        spa_fallback: bool = False,
    ) -> None:
        self.app = app
        self.client = client
        self.storage_root = Path(storage_root).resolve()
        self.spa_fallback = spa_fallback

    def __call__(self, environ, start_response):
        method = environ.get("REQUEST_METHOD", "GET")
        if method not in ("GET", "HEAD"):
            return self.app(environ, start_response)

        req_path = environ.get("PATH_INFO", "/")
        try:
            enc_path, res_id = _resolve_enc(self.storage_root, req_path, self.spa_fallback)
        except FileNotFoundError:
            return self.app(environ, start_response)
        except ValueError:
            start_response("400 Bad Request", [("Content-Type", "text/plain")])
            return [b"Bad Request"]

        try:
            plaintext = self.client.decrypt_file(enc_path, expected_resource_id=res_id)
        except ElyvienneError as err:
            status = "503 Service Unavailable" if err.code == "CORE_UNAVAILABLE" else "403 Forbidden"
            start_response(status, [("Content-Type", "text/plain")])
            return [err.code.encode("utf-8")]

        ctype, _ = mimetypes.guess_type(res_id)
        headers = [
            ("Content-Type", ctype or "application/octet-stream"),
            ("Content-Length", str(len(plaintext))),
            ("Cache-Control", "no-store"),
        ]
        start_response("200 OK", headers)
        return [b""] if method == "HEAD" else [plaintext]


async def _send_asgi(
    send, status: int, body: bytes, content_type: str, content_length: int | None = None
) -> None:
    headers = [
        (b"content-type", content_type.encode("ascii")),
        (b"content-length", str(content_length if content_length is not None else len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
