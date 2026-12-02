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


@app.command()
def schema() -> None:
    """Print the zoo.yaml JSON schema (generated from the models; committed as schema/zoo.schema.json)."""
    typer.echo(schema_json(), nl=False)


@app.command()
def version() -> None:
    """Print the zoo version."""
    typer.echo(__version__)
