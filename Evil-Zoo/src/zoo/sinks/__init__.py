"""Local sinks: the "attacker" servers specimens talk to in `zoo selfcheck`.

DNS for *.zoo.test, HTTP and HTTPS (paste site, C2, fake package registry, staged files), a
reverse-shell listener and a fake mining pool. Every hit is a JSON line (zoo.sinks.log).
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import ipaddress
import shutil
import ssl
import subprocess
import tempfile
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from zoo.sinks import dns, http, tcp
from zoo.sinks.log import HitLog, clip


@dataclass
class SinkConfig:
    bind: str = "127.0.0.1"
    answer: str | None = None  # the address *.zoo.test resolves to (default: bind, or 127.0.0.1)
    dns_port: int | None = 5353  # None: off; 0: any free port
    http_port: int | None = 8080
    https_port: int | None = 8443
    shell_port: int | None = 4444
    stratum_port: int | None = 3333
    serve_dir: Path | None = None
    state_dir: Path | None = None  # for the HTTPS certificate (default: a temporary dir)

    def answer_address(self) -> str:
        if self.answer:
            return str(ipaddress.IPv4Address(self.answer))
        ip = ipaddress.ip_address(self.bind)
        return self.bind if ip.version == 4 and not ip.is_unspecified else "127.0.0.1"


def make_certificate(state_dir: Path) -> tuple[Path, Path] | None:
    """A self-signed certificate for zoo.test and *.zoo.test: the one already in state_dir, or a new
    one made with openssl; None if there is neither."""
    cert, key = state_dir / "sink-cert.pem", state_dir / "sink-key.pem"
    if cert.is_file() and key.is_file():
        return cert, key
    openssl = shutil.which("openssl")
    if openssl is None:
        return None
    subprocess.run(  # noqa: S603 - fixed arguments, openssl from PATH
        [
            openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-days", "30", "-subj", "/CN=zoo.test", "-addext", "subjectAltName=DNS:zoo.test,DNS:*.zoo.test",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    return cert, key


@dataclass
class Sinks:
    """The running sinks; `ports` holds the port each one got."""

    config: SinkConfig
    log: HitLog
    ports: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    _servers: list[asyncio.Server] = field(default_factory=list)
    _udp: list[asyncio.DatagramTransport] = field(default_factory=list)
    _tmp: tempfile.TemporaryDirectory[str] | None = None
    _sni: dict[int, str] = field(default_factory=dict)

    async def start(self) -> dict[str, int]:
        cfg, log = self.config, self.log
        loop = asyncio.get_running_loop()
        answer = cfg.answer_address()
        if cfg.dns_port is not None:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: dns.DNSUDP(answer, log), local_addr=(cfg.bind, cfg.dns_port)
            )
            self._udp.append(transport)
            port = transport.get_extra_info("sockname")[1]
            await self._tcp("dns", port, functools.partial(dns.handle_tcp, address=answer, log=log))
        router = http.Router(cfg.serve_dir)
        if cfg.http_port is not None:
            await self._tcp(
                "http", cfg.http_port, functools.partial(http.handle, scheme="http", router=router, log=log)
            )
        if cfg.https_port is not None:
            ctx = self._tls_context()
            if ctx is None:
                self.notes.append("https: off (no openssl to make a certificate)")
            else:
                handler = functools.partial(http.handle, scheme="https", router=router, log=log, sni_of=self.sni_of)
                await self._tcp("https", cfg.https_port, handler, ssl_ctx=ctx)
        if cfg.shell_port is not None:
            await self._tcp("shell", cfg.shell_port, functools.partial(tcp.handle_shell, log=log))
        if cfg.stratum_port is not None:
            await self._tcp("stratum", cfg.stratum_port, functools.partial(tcp.handle_stratum, log=log))
        return self.ports

    async def _tcp(self, name: str, port: int, handler: http.Handler, ssl_ctx: ssl.SSLContext | None = None) -> None:
        server = await asyncio.start_server(
            handler,
            self.config.bind,
            port,
            ssl=ssl_ctx,
            limit=http.MAX_HEAD,
            ssl_handshake_timeout=10 if ssl_ctx else None,
        )
        self._servers.append(server)
        self.ports[name] = server.sockets[0].getsockname()[1]

    def _tls_context(self) -> ssl.SSLContext | None:
        state = self.config.state_dir
        if state is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="zoo-sinks-")
            state = Path(self._tmp.name)
        made = make_certificate(state)
        if made is None:
            return None
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*made)

        def on_hello(obj: ssl.SSLObject | ssl.SSLSocket, name: str | None, _ctx: ssl.SSLContext) -> None:
            self.log.write("https", event="client_hello", sni=clip(name or "", 256) or None)
            if name:
                if len(self._sni) > 4096:
                    self._sni.clear()
                self._sni[id(obj)] = name

        ctx.sni_callback = on_hello
        return ctx

    def sni_of(self, obj: object) -> str | None:
        return self._sni.pop(id(obj), None) if obj is not None else None

    async def close(self) -> None:
        for t in self._udp:
            t.close()
        for s in self._servers:
            s.close()
        for s in self._servers:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(s.wait_closed(), 5)
        if self._tmp is not None:
            self._tmp.cleanup()


@contextlib.contextmanager
def running(config: SinkConfig, log: HitLog) -> Iterator[Sinks]:
    """Run the sinks on a background thread for the duration of a with block."""
    loop = asyncio.new_event_loop()
    sinks = Sinks(config, log)
    started = threading.Event()
    failure: list[BaseException] = []

    def main() -> None:
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(sinks.start())
        except BaseException as e:  # reported to the caller below
            failure.append(e)
            started.set()
            return
        started.set()
        loop.run_forever()
        loop.run_until_complete(sinks.close())
        loop.close()

    thread = threading.Thread(target=main, name="zoo-sinks", daemon=True)
    thread.start()
    started.wait()
    if failure:
        raise failure[0]
    try:
        yield sinks
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
