"""`python -m zoo.sinks`: the sinks with nothing but the standard library (no typer, no
pydantic), so `zoo selfcheck` can run them in a stock Python container."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import signal
import sys
from pathlib import Path

from zoo.sinks import SinkConfig, Sinks
from zoo.sinks.log import HitLog


def _port(value: str) -> int | None:
    n = int(value)
    return None if n < 0 else n


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="python -m zoo.sinks", description=__doc__)
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--answer")
    p.add_argument("--dns-port", type=_port, default=5353)
    p.add_argument("--http-port", type=_port, default=8080)
    p.add_argument("--https-port", type=_port, default=8443)
    p.add_argument("--shell-port", type=_port, default=4444)
    p.add_argument("--stratum-port", type=_port, default=3333)
    p.add_argument("--serve", type=Path)
    p.add_argument("--state", type=Path, help="where the HTTPS certificate is (or is made)")
    p.add_argument("--log", type=Path)
    a = p.parse_args(argv)
    cfg = SinkConfig(
        bind=a.bind,
        answer=a.answer,
        dns_port=a.dns_port,
        http_port=a.http_port,
        https_port=a.https_port,
        shell_port=a.shell_port,
        stratum_port=a.stratum_port,
        serve_dir=a.serve,
        state_dir=a.state,
    )
    log = HitLog(a.log)

    async def run() -> None:
        s = Sinks(cfg, log)
        ports = await s.start()
        print(
            json.dumps({"ready": True, "answer": cfg.answer_address(), "ports": ports, "notes": s.notes}),
            file=sys.stderr,
        )
        sys.stderr.flush()
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        await stop.wait()
        await s.close()

    try:
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(run())
    finally:
        log.close()


if __name__ == "__main__":
    main()
