"""`zoo run`: every specimen through qt, at each isolation level, scored.

qt v0.1.0 has no `qt run --json` (see the plan's notes), so one run is:

    qt run --isolation ISO --yes --offline --net=log --step-timeout Ns ./payload -- sh -c ENTRY
    qt report --offline --json ID      # verdict + findings citing event ids
    qt events --json ID                # the events those ids name
    qt rm ID                           # always, also after a failure

`--offline` keeps it rules-only (nothing is sent to an AI API) and reproducible. qt's own plan
still runs its setup steps (npm install, pip install ., a top-level script) before ENTRY: that
is what a user vetting the repository gets.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from zoo.model import Isolation
from zoo.proc import Runner, run_command, tail
from zoo.score import ReportError, Score, parse_events, parse_report, score
from zoo.validate import Result, validate_tree

SANDBOX_RE = re.compile(r"^qt: sandbox ([0-9a-f]{12}) \(", re.MULTILINE)
REPORT_TIMEOUT = 120
EVENTS_TIMEOUT = 300
LOG_KEPT = 64_000


class QtError(RuntimeError):
    pass


class Qt:
    """The qt CLI (`--host` passes through to reach a remote qtd); `runner` is a fake in tests."""

    def __init__(self, exe: str = "qt", host: str | None = None, runner: Runner = run_command) -> None:
        self.exe, self.host, self.runner = exe, host, runner

    def __call__(self, *args: str, timeout: float | None, check: bool = True) -> subprocess.CompletedProcess[str]:
        argv = [self.exe, *(["--host", self.host] if self.host else []), *args]
        p = self.runner(argv, timeout)
        if check and p.returncode != 0:
            raise QtError(f"qt {args[0]} exited {p.returncode}: {tail(p.stderr or p.stdout, 500).strip()}")
        return p

    def version(self) -> str:
        try:
            p = self("version", timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return "unknown"
        first = (p.stdout or "").strip().splitlines()
        return first[0] if p.returncode == 0 and first else "unknown"


def load_selfcheck(path: Path) -> dict[str, str]:
    """specimen name -> selfcheck status, from `zoo selfcheck --out FILE`."""
    data = json.loads(path.read_text())
    return {str(s["specimen"]): str(s["status"]) for s in data.get("specimens", [])}


@dataclass
class QtRun:
    qt: Qt
    raw_dir: Path | None = None  # where each run's qt output, report and events are kept
    log: Callable[[str], None] = lambda _msg: None
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    removed: list[str] = field(default_factory=list)

    def run(self, result: Result, isolation: str) -> Score:
        spec = result.specimen
        assert spec is not None
        payload = str(result.path.resolve() / "payload")  # absolute: qt reads a bare relative path as an image
        argv = [
            "run", "--isolation", isolation, "--yes", "--offline", "--net=log",
            "--step-timeout", f"{spec.timeout}s", payload, "--", "sh", "-c", spec.entry,
        ]  # fmt: skip
        # qt's setup steps and ENTRY each get spec.timeout; pulling an image or booting a VM, 5 min.
        hard = spec.timeout * 2 + 300
        base = Score(
            result.name, spec.category.value, isolation, "error", expected=[v.value for v in spec.expected.verdict]
        )
        raw = self.raw_dir / isolation / result.name if self.raw_dir else None
        started = self.clock()
        notes: list[str] = []
        try:
            p = self.qt(*argv, timeout=hard, check=False)
            out, err, code = p.stdout, p.stderr, p.returncode
        except subprocess.TimeoutExpired as e:
            out, err, code = tail(e.stdout, LOG_KEPT), tail(e.stderr, LOG_KEPT), None
            notes.append(f"qt run was stopped after {hard} s")
        except OSError as e:
            base.notes = [f"qt: {e}"]
            return base
        seconds = round(self.clock() - started, 2)
        if raw:
            raw.mkdir(parents=True, exist_ok=True)
            (raw / "qt.log").write_text(
                f"$ qt {' '.join(argv)}\nexit: {code}\n"
                f"--- stderr\n{tail(err, LOG_KEPT)}\n--- stdout\n{tail(out, LOG_KEPT)}\n"
            )
        m = SANDBOX_RE.search(err or "")
        if m is None:
            base.notes = [*notes, f"qt run exited {code} without a sandbox: {tail(err or out, 300).strip()}"]
            base.seconds = seconds
            return base
        sandbox = m.group(1)
        try:
            rep_text = self.qt("report", "--offline", "--json", sandbox, timeout=REPORT_TIMEOUT).stdout
            ev_text = self.qt("events", "--json", sandbox, timeout=EVENTS_TIMEOUT).stdout
            if raw:
                (raw / "report.json").write_text(rep_text)
                (raw / "events.jsonl").write_text(ev_text)
            s = score(spec, result.name, isolation, parse_report(rep_text), parse_events(ev_text), seconds=seconds)
            expected_code = {"clean": 0, "suspicious": 2, "malicious": 3}[s.verdict or "clean"]
            if code is not None and code != expected_code:
                notes.append(f"qt run exited {code}, its report says {s.verdict}")
            s.notes = notes + s.notes
            return s
        except (QtError, ReportError, subprocess.TimeoutExpired, OSError) as e:
            base.notes, base.sandbox, base.seconds = [*notes, str(e)], sandbox, seconds
            return base
        finally:
            self._remove(sandbox)

    def _remove(self, sandbox: str) -> None:
        try:
            p = self.qt("rm", sandbox, timeout=REPORT_TIMEOUT, check=False)
            if p.returncode == 0:
                self.removed.append(sandbox)
            else:
                self.log(f"qt rm {sandbox} failed: {tail(p.stderr, 200).strip()}")
        except (OSError, subprocess.TimeoutExpired) as e:
            self.log(f"qt rm {sandbox} failed: {e}")


def isolations(choice: str) -> list[str]:
    if choice == "both":
        return [Isolation.GVISOR.value, Isolation.VM.value]
    return [Isolation(choice).value]


def run_tree(
    roots: Sequence[Path],
    runner: QtRun,
    levels: Sequence[str],
    *,
    only: Sequence[str] = (),
    selfcheck: dict[str, str] | None = None,
) -> list[Score]:
    results: list[Result] = []
    for root in roots:
        results += validate_tree(root)
    if only:
        results = [r for r in results if r.name in only or r.path.name in only]
    scores: list[Score] = []
    for r in results:
        spec = r.specimen
        if not r.ok or spec is None:
            category = r.name.split("/")[0]
            scores += [Score(r.name, category, iso, "invalid", notes=[str(i) for i in r.issues][:5]) for iso in levels]
            continue
        wanted = [iso for iso in levels if iso in {i.value for i in spec.isolation}]
        status = selfcheck.get(r.name) if selfcheck is not None else None
        if selfcheck is not None and status != "confirmed":
            why = f"self-check: {status}" if status else "not in the self-check results"
            scores += [Score(r.name, spec.category.value, iso, "broken", notes=[why]) for iso in wanted]
            continue
        for iso in wanted:
            runner.log(f"{iso} {r.name} ...")
            scores.append(runner.run(r, iso))
    return scores


def results_json(scores: Sequence[Score], *, qt_version: str, date: str, levels: Sequence[str]) -> dict[str, Any]:
    import zoo
    from zoo.score import summarize

    return {
        "zoo": zoo.__version__,
        "qt": qt_version,
        "date": date,
        "isolation": list(levels),
        "summary": summarize(list(scores)),
        "scores": [s.to_json() for s in scores],
    }
