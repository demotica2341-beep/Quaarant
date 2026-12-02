"""The `zoo` command."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from zoo import __version__
from zoo.model import Specimen
from zoo.validate import validate_tree

app = typer.Typer(
    help="Evil Zoo: harmless stand-ins for malicious code, run through quarantine (qt) and scored.",
    no_args_is_help=True,
    add_completion=False,
)


def schema_json() -> str:
    return json.dumps(Specimen.model_json_schema(), indent=2, sort_keys=True) + "\n"


@app.command()
def validate(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="specimens/ trees or single specimen dirs (default: ./specimens)", show_default=False),
    ] = None,
    sink_addr: Annotated[
        list[str] | None, typer.Option("--sink-addr", help="an address of the local sinks that payloads may name")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="print results as JSON")] = False,
) -> None:
    """Check every zoo.yaml against the schema and every specimen file against the safety rules."""
    roots = paths or [Path("specimens")]
    sinks = tuple(sink_addr or ())
    results = []
    for root in roots:
        if not root.is_dir():
            typer.echo(f"zoo: {root}: not a directory", err=True)
            raise typer.Exit(2)
        results += validate_tree(root, sink_addrs=sinks)
    failed = [r for r in results if not r.ok]
    if as_json:
        out = [{"specimen": r.name, "ok": r.ok, "issues": [str(i) for i in r.issues]} for r in results]
        typer.echo(json.dumps(out, indent=2))
    else:
        for r in results:
            typer.echo(f"{'ok  ' if r.ok else 'FAIL'}  {r.name}")
            for issue in r.issues:
                typer.echo(f"      {issue}")
        typer.echo(f"{len(results)} specimen(s): {len(results) - len(failed)} ok, {len(failed)} failed")
    if failed:
        raise typer.Exit(1)


def _port(value: int) -> int | None:
    return None if value < 0 else value


@app.command()
def sinks(
    bind: Annotated[
        str, typer.Option(help="address to listen on (keep it loopback outside a container)")
    ] = "127.0.0.1",
    answer: Annotated[
        str | None, typer.Option(help="address *.zoo.test resolves to (default: --bind, or 127.0.0.1)")
    ] = None,
    dns_port: Annotated[int, typer.Option(help="DNS, UDP and TCP (-1: off, 0: any free port)")] = 5353,
    http_port: Annotated[int, typer.Option(help="HTTP: paste site, C2, registry, /files/")] = 8080,
    https_port: Annotated[int, typer.Option(help="HTTPS, self-signed for *.zoo.test")] = 8443,
    shell_port: Annotated[int, typer.Option(help="reverse-shell listener")] = 4444,
    stratum_port: Annotated[int, typer.Option(help="fake mining pool (stratum)")] = 3333,
    serve: Annotated[Path | None, typer.Option(help="directory served at /files/NAME (staged downloads)")] = None,
    log: Annotated[Path | None, typer.Option(help="append hits here as JSON lines (default: stdout)")] = None,
    duration: Annotated[float | None, typer.Option(help="stop after this many seconds")] = None,
) -> None:
    """Run the local "attacker" servers; every hit is logged as one JSON line."""
    import asyncio
    import contextlib
    import ipaddress
    import signal

    from zoo.sinks import SinkConfig, Sinks
    from zoo.sinks.log import HitLog

    if not ipaddress.ip_address(bind).is_loopback:
        typer.echo(f"zoo: sinks listen on {bind}, beyond this machine's loopback", err=True)
    cfg = SinkConfig(
        bind=bind,
        answer=answer,
        dns_port=_port(dns_port),
        http_port=_port(http_port),
        https_port=_port(https_port),
        shell_port=_port(shell_port),
        stratum_port=_port(stratum_port),
        serve_dir=serve,
    )
    hits = HitLog(log)

    async def main() -> None:
        s = Sinks(cfg, hits)
        ports = await s.start()
        ready = {"ready": True, "bind": bind, "answer": cfg.answer_address(), "ports": ports, "log": str(log or "-")}
        typer.echo(json.dumps(ready), err=True)
        for note in s.notes:
            typer.echo(f"zoo: {note}", err=True)
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, stop.set)
        with contextlib.suppress(TimeoutError):  # --duration ran out
            await asyncio.wait_for(stop.wait(), duration)
        await s.close()

    try:
        asyncio.run(main())
    finally:
        hits.close()


@app.command()
def schema() -> None:
    """Print the zoo.yaml JSON schema (generated from the models; committed as schema/zoo.schema.json)."""
    typer.echo(schema_json(), nl=False)


@app.command()
def version() -> None:
    """Print the zoo version."""
    typer.echo(__version__)
