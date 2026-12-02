"""The HTTP and HTTPS sink: a paste site, a C2 server and a fake package registry.

One request per connection. Routes go by the first label of the Host (paste., c2., registry.,
npm., pypi.) or by path. Everything is logged, bodies included (bounded). Nothing a request
says is acted on, and files are served only from --serve DIR, by plain name, never through a
link.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import re
import ssl
import stat
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from zoo.sinks.log import HitLog, body_fields, clip

MAX_HEAD = 64 * 1024
MAX_HEADERS = 100
MAX_BODY = 8 << 20
MAX_SERVED = 8 << 20
READ_TIMEOUT = 30.0

C2_COMMAND = b"echo zoo-c2-ok\n"
_FILE_NAME = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$")
_PACKAGE = re.compile(r"^[A-Za-z0-9@._/-]{1,214}$")
Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]
REASONS = {200: "OK", 201: "Created", 204: "No Content", 400: "Bad Request", 404: "Not Found", 413: "Too Large"}


@dataclass(frozen=True)
class Response:
    status: int
    route: str
    body: bytes = b""
    content_type: str = "text/plain; charset=utf-8"


class BadRequest(Exception):
    def __init__(self, status: int, why: str) -> None:
        super().__init__(why)
        self.status = status


class Router:
    def __init__(self, serve_dir: Path | None = None) -> None:
        self.serve_dir = serve_dir
        self._paste_ids = itertools.count(1)

    def route(self, method: str, host: str, path: str) -> Response:
        first = host.split(":")[0].lower().split(".")[0]
        if path.startswith("/files/"):
            return self.serve(path.removeprefix("/files/"))
        if first == "paste" or path.startswith("/paste"):
            if method in ("POST", "PUT"):
                n = next(self._paste_ids)
                body = json.dumps({"url": f"http://paste.zoo.test/p/{n}"}).encode()
                return Response(201, "paste", body, "application/json")
            return Response(200, "paste", b"zoo paste sink\n")
        if first == "c2" or path.startswith("/c2"):
            if method == "GET":
                return Response(200, "c2", C2_COMMAND)
            return Response(204, "c2")
        if first in ("registry", "npm", "pypi") or path.startswith("/simple/"):
            return self.registry(path)
        return Response(200, "default", b"zoo sink\n")

    def registry(self, path: str) -> Response:
        if path.startswith("/simple/"):
            pkg = path.removeprefix("/simple/").strip("/")
            name = pkg if _PACKAGE.match(pkg) else "unknown"
            html = f"<!DOCTYPE html><html><body><!-- {json.dumps(name)}: no files --></body></html>\n"
            return Response(200, "registry", html.encode(), "text/html")
        pkg = path.strip("/")
        name = pkg if _PACKAGE.match(pkg) else "unknown"
        meta = {"name": name, "dist-tags": {}, "versions": {}}
        return Response(200, "registry", json.dumps(meta).encode(), "application/json")

    def serve(self, name: str) -> Response:
        """A file from --serve DIR (staged downloads): a plain name, a regular file, no links."""
        if self.serve_dir is None or not _FILE_NAME.match(name):
            return Response(404, "files", b"not found\n")
        try:
            fd = os.open(self.serve_dir / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return Response(404, "files", b"not found\n")
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SERVED:
                return Response(404, "files", b"not found\n")
            return Response(200, "files", f.read(MAX_SERVED), "application/octet-stream")


def _parse_head(head: bytes) -> tuple[str, str, str, dict[str, str], int]:
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise BadRequest(400, "bad request line")
    method, target, _version = parts
    headers: dict[str, str] = {}
    dropped = 0
    for line in lines[1:]:
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep or not name or name != name.strip():
            raise BadRequest(400, "bad header line")
        if len(headers) >= MAX_HEADERS:
            dropped += 1
            continue
        key = name.lower()
        headers[key] = clip(f"{headers[key]}, {value.strip()}" if key in headers else value.strip())
    return method, target, _version, headers, dropped


async def _read_body(reader: asyncio.StreamReader, headers: dict[str, str]) -> bytes:
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = b""
        while True:
            size_line = await reader.readuntil(b"\r\n")
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError as e:
                raise BadRequest(400, "bad chunk size") from e
            if size == 0:
                break
            if len(body) + size > MAX_BODY:
                raise BadRequest(413, "body too large")
            body += await reader.readexactly(size)
            await reader.readexactly(2)
        return body
    length = headers.get("content-length", "0")
    if not length.isdigit():
        raise BadRequest(400, "bad content-length")
    if int(length) > MAX_BODY:
        raise BadRequest(413, "body too large")
    return await reader.readexactly(int(length))


def _respond(writer: asyncio.StreamWriter, resp: Response) -> None:
    head = (
        f"HTTP/1.1 {resp.status} {REASONS.get(resp.status, 'OK')}\r\n"
        f"Content-Type: {resp.content_type}\r\nContent-Length: {len(resp.body)}\r\n"
        "Server: zoo-sink\r\nConnection: close\r\n\r\n"
    )
    writer.write(head.encode("latin-1") + resp.body)


async def handle(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    scheme: str,
    router: Router,
    log: HitLog,
    sni_of: Callable[[object], str | None] | None = None,
) -> None:
    peername = writer.get_extra_info("peername")
    peer = f"{peername[0]}:{peername[1]}" if peername else "?"
    sni = sni_of(writer.get_extra_info("ssl_object")) if sni_of is not None else None
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), READ_TIMEOUT)
        method, target, version, headers, dropped = _parse_head(head)
        body = await asyncio.wait_for(_read_body(reader, headers), READ_TIMEOUT)
    except BadRequest as e:
        log.write(scheme, event="bad_request", peer=peer, error=str(e))
        _respond(writer, Response(e.status, "error", f"{e}\n".encode()))
        await _close(writer)
        return
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, ConnectionError, ssl.SSLError) as e:
        log.write(scheme, event="incomplete", peer=peer, error=type(e).__name__)
        await _close(writer)
        return
    if target.startswith(("http://", "https://")):  # absolute form, as a proxy client sends it
        u = urlsplit(target)
        host, path = u.netloc, (u.path or "/") + (f"?{u.query}" if u.query else "")
    else:
        host, path = headers.get("host", ""), target
    resp = router.route(method, host, path.split("?")[0])
    log.write(
        scheme,
        event="request",
        peer=peer,
        sni=sni,
        method=clip(method, 32),
        host=clip(host, 256),
        target=clip(target),
        version=clip(version, 16),
        headers=headers,
        headers_dropped=dropped,
        route=resp.route,
        status=resp.status,
        body=body_fields(body),
    )
    _respond(writer, resp)
    await _close(writer)


async def _close(writer: asyncio.StreamWriter) -> None:
    try:
        await asyncio.wait_for(writer.drain(), 10)
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 5)
    except (TimeoutError, ConnectionError, ssl.SSLError):
        pass
