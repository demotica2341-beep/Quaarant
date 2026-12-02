"""The `zoo` command."""

from __future__ import annotations

import json
import shutil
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
def selfcheck(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="specimens/ trees or single specimen dirs (default: ./specimens)", show_default=False),
    ] = None,
    only: Annotated[list[str] | None, typer.Option(help="only this specimen (id or category/id), repeatable")] = None,
    subnet: Annotated[
        str, typer.Option(help="the internal Docker network's range; the sinks get .2")
    ] = "172.31.250.0/24",
    out: Annotated[Path | None, typer.Option(help="write the results here as JSON")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="print the results as JSON")] = False,
    verbose: Annotated[bool, typer.Option("-v", help="show the output of a broken specimen")] = False,
) -> None:
    """Run each specimen in a throwaway container against the sinks and prove its behaviour happens.

    Needs Docker. Exit status: 0 when every specimen is confirmed, 1 otherwise.
    """
    from zoo.selfcheck import Docker, SelfCheck, selfcheck_tree, to_json, write_results

    if shutil.which("docker") is None:
        typer.echo("zoo: selfcheck needs Docker (docker not on PATH)", err=True)
        raise typer.Exit(2)
    roots = paths or [Path("specimens")]
    for root in roots:
        if not root.is_dir():
            typer.echo(f"zoo: {root}: not a directory", err=True)
            raise typer.Exit(2)
    checker = SelfCheck(Docker(), subnet=subnet, log=lambda msg: typer.echo(f"zoo: {msg}", err=True))
    outcomes = selfcheck_tree(roots, checker, only or ())
    if out is not None:
        write_results(outcomes, out)
    if as_json:
        typer.echo(json.dumps(to_json(outcomes), indent=2))
    else:
        for o in outcomes:
            typer.echo(f"{o.status:<9}  {o.specimen}  ({o.seconds:.1f} s, {o.hits} hits)")
            for r in o.reasons:
                typer.echo(f"           {r}")
            if verbose and o.status == "broken":
                for label, text in (("entry", o.entry_output), ("selfcheck.sh", o.check_output)):
                    if text.strip():
                        typer.echo(
                            f"           --- {label}:\n" + "\n".join("           " + x for x in text.splitlines())
                        )
        counts = to_json(outcomes)["counts"]
        summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items()))
        typer.echo(f"{len(outcomes)} specimen(s): {summary or 'none'}")
    if any(o.status != "confirmed" for o in outcomes):
        raise typer.Exit(1)


@app.command()
def run(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="specimens/ trees or single specimen dirs (default: ./specimens)", show_default=False),
    ] = None,
    isolation: Annotated[str, typer.Option(help="vm, gvisor or both")] = "both",
    only: Annotated[list[str] | None, typer.Option(help="only this specimen (id or category/id), repeatable")] = None,
    selfcheck: Annotated[
        Path | None, typer.Option(help="`zoo selfcheck --out` results: specimens not confirmed there are not run")
    ] = None,
    out: Annotated[Path | None, typer.Option(help="results directory (default: results/<today>)")] = None,
    qt: Annotated[str, typer.Option(help="the qt command")] = "qt",
    host: Annotated[str | None, typer.Option(help="a remote qtd (qt --host NAME)")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="print scores.json")] = False,
) -> None:
    """Run every specimen through qt (rules only) and score each report against `expected`.

    Writes scores.json, scoreboard.md, scoreboard.html and each run's qt output, report and
    events (runs/) to the results directory. Exit status: 0 when every scored run is caught,
    1 otherwise, 2 on bad arguments.
    """
    import datetime

    from zoo.qtrun import Qt, QtRun, isolations, load_selfcheck, results_json, run_tree
    from zoo.scoreboard import markdown, page

    if isolation not in ("vm", "gvisor", "both"):
        typer.echo("zoo: --isolation is vm, gvisor or both", err=True)
        raise typer.Exit(2)
    if shutil.which(qt) is None:
        typer.echo(f"zoo: {qt} not found (install qt, or --qt PATH)", err=True)
        raise typer.Exit(2)
    roots = paths or [Path("specimens")]
    for root in roots:
        if not root.is_dir():
            typer.echo(f"zoo: {root}: not a directory", err=True)
            raise typer.Exit(2)
    checked = load_selfcheck(selfcheck) if selfcheck else None
    if checked is None:
        typer.echo("zoo: no --selfcheck results: every valid specimen is scored", err=True)
    date = datetime.date.today().isoformat()
    out = out or Path("results") / date
    out.mkdir(parents=True, exist_ok=True)
    client = Qt(qt, host)
    runner = QtRun(client, raw_dir=out / "runs", log=lambda msg: typer.echo(f"zoo: {msg}", err=True))
    levels = isolations(isolation)
    scores = run_tree(roots, runner, levels, only=only or (), selfcheck=checked)
    data = results_json(scores, qt_version=client.version(), date=date, levels=levels)
    (out / "scores.json").write_text(json.dumps(data, indent=2) + "\n")
    (out / "scoreboard.md").write_text(markdown(data))
    (out / "scoreboard.html").write_text(page(data))
    if as_json:
        typer.echo(json.dumps(data, indent=2))
    else:
        for s in scores:
            verdict = f"{s.verdict or '-'} (accepts {', '.join(s.expected)})" if s.expected else ""
            secs = f"{s.seconds:5.1f} s" if s.seconds is not None else "      "
            typer.echo(f"{s.outcome:<13} {s.isolation:<6} {secs}  {s.specimen}  {verdict}")
            for m in s.missing + s.notes:
                typer.echo(f"{'':<29}{m}")
        for iso, summ in data["summary"].items():
            d = summ["detection"]
            rate = "n/a" if d["rate"] is None else f"{round(100 * d['rate'])}%"
            typer.echo(
                f"{iso}: caught {d['n']}/{d['of']} ({rate}), flagged {summ['flagged']['n']}/{summ['flagged']['of']}"
            )
        typer.echo(f"zoo: results in {out}")
    if any(s.outcome != "caught" for s in scores):
        raise typer.Exit(1)


@app.command()
def schema() -> None:
    """Print the zoo.yaml JSON schema (generated from the models; committed as schema/zoo.schema.json)."""
    typer.echo(schema_json(), nl=False)


@app.command()
def version() -> None:
    """Print the zoo version."""
    typer.echo(__version__)
