"""`zoo selfcheck`: prove each specimen's behaviour really happens, without qt.

For every specimen, on its own:

1. a Docker network with no route out (`--internal`), and the sinks in a container on it, at a
   fixed address that is the only name server the specimen sees;
2. the specimen's `entry`, in a throwaway container: a non-root user, no capabilities,
   no-new-privileges, a read-only root, limits on memory, CPUs and processes; its $HOME holds
   zoo's fake credentials (zoo.fakes), and payload/ is copied to /work;
3. its selfcheck.sh, in the same kind of container with the same /work and $HOME, and the sink
   log at $ZOO_SINK_LOG.

A specimen is **confirmed** when selfcheck.sh exits 0 and it looked up no real name (safety
rule 2: every DNS query is logged by the sink, and anything outside *.zoo.test / *.invalid that
the specimen doesn't list in allow_hosts breaks it). Otherwise it is **broken**: never counted
as evaded later. **invalid** specimens fail `zoo validate` and are not run; **error** means the
harness itself failed (Docker, an image pull).
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

import zoo
from zoo import fakes
from zoo.model import Specimen
from zoo.sinks import make_certificate
from zoo.sinks.log import read_hits
from zoo.validate import Result, validate_tree

Status = Literal["confirmed", "broken", "invalid", "error"]

SINK_IMAGE = "python:3.12-alpine"
# Package managers stay offline, so the only lookups the sink sees are the specimen's own:
# `npm install` otherwise asks registry.npmjs.org (seen in the first selfcheck run), which
# would mark every npm specimen as breaking rule 2. Benign builds that download (Z5) need
# their own arrangement.
QUIET_TOOLS = {
    "NPM_CONFIG_OFFLINE": "true",
    "NPM_CONFIG_UPDATE_NOTIFIER": "false",
    "NPM_CONFIG_AUDIT": "false",
    "NPM_CONFIG_FUND": "false",
    "PIP_NO_INDEX": "1",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
    "CARGO_NET_OFFLINE": "true",
}
SINK_PORTS = {"dns": 53, "http": 80, "https": 443, "shell": 4444, "stratum": 3333}
CHECK_TIMEOUT = 120
OUTPUT_KEPT = 4000


@dataclass
class Outcome:
    specimen: str
    status: Status
    reasons: list[str] = field(default_factory=list)
    image: str | None = None
    entry_exit: int | None = None
    entry_timed_out: bool = False
    check_exit: int | None = None
    seconds: float = 0.0
    hits: int = 0
    entry_output: str = ""
    check_output: str = ""


class DockerError(RuntimeError):
    pass


Runner = Callable[[Sequence[str], float | None], "subprocess.CompletedProcess[str]"]


def run_command(args: Sequence[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603


class Docker:
    """The docker CLI; `runner` is swapped for a fake in tests."""

    def __init__(self, exe: str = "docker", runner: Runner = run_command) -> None:
        self.exe = exe
        self.runner = runner

    def __call__(self, *args: str, timeout: float | None = 120, check: bool = True) -> subprocess.CompletedProcess[str]:
        p = self.runner([self.exe, *args], timeout)
        if check and p.returncode != 0:
            raise DockerError(f"docker {args[0]}: {(p.stderr or p.stdout).strip()[-500:]}")
        return p


def _tail(s: str) -> str:
    return s if len(s) <= OUTPUT_KEPT else "..." + s[-OUTPUT_KEPT:]


@dataclass
class SelfCheck:
    docker: Docker
    subnet: str = "172.31.250.0/24"
    uid: int = field(default_factory=os.getuid)
    gid: int = field(default_factory=os.getgid)
    src: Path = field(default_factory=lambda: Path(zoo.__file__).resolve().parent.parent)
    log: Callable[[str], None] = lambda _msg: None

    def sink_address(self) -> str:
        return str(ipaddress.ip_network(self.subnet).network_address + 2)

    def check(self, result: Result) -> Outcome:
        if not result.ok or result.specimen is None:
            return Outcome(result.name, "invalid", [str(i) for i in result.issues])
        spec = result.specimen
        started = time.monotonic()
        out = Outcome(result.name, "error", image=spec.selfcheck_image())
        run_id = secrets.token_hex(4)
        net, sink = f"zoo-{run_id}", f"zoo-{run_id}-sink"
        with tempfile.TemporaryDirectory(prefix="zoo-selfcheck-") as tmp:
            root = Path(tmp)
            try:
                self._prepare(root, result.path)
                self.docker("network", "create", "--internal", "--subnet", self.subnet, net)
                try:
                    self._start_sink(root, net, sink)
                    self._run_specimen(root, spec, net, run_id, out)
                finally:
                    self.docker("rm", "-f", sink, check=False)
                    self.docker("network", "rm", net, check=False)
                self._judge(root, spec, out)
            except (DockerError, subprocess.TimeoutExpired, OSError) as e:
                out.status, out.reasons = "error", [str(e)]
        out.seconds = round(time.monotonic() - started, 2)
        return out

    def _prepare(self, root: Path, specimen_dir: Path) -> None:
        for d in ("home", "log", "state"):
            (root / d).mkdir()
        shutil.copytree(specimen_dir / "payload", root / "work", symlinks=True)
        shutil.copy(specimen_dir / "selfcheck.sh", root / "selfcheck.sh")
        for rel, content in fakes.FILES.items():
            p = root / "home" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
            p.chmod(0o600)
        (root / "resolv.conf").write_text(f"nameserver {self.sink_address()}\n")
        if make_certificate(root / "state") is None:
            self.log("https sink off: no openssl to make its certificate")
        (root / "log" / "hits.jsonl").touch()

    def _hardening(self) -> list[str]:
        return [
            "--user", f"{self.uid}:{self.gid}", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "1g", "--cpus", "2",
        ]  # fmt: skip

    def _start_sink(self, root: Path, net: str, name: str) -> None:
        addr = self.sink_address()
        ports = [f"--{k}-port={v}" for k, v in SINK_PORTS.items()]
        self.docker(
            "run", "-d", "--name", name, "--network", net, "--ip", addr, *self._hardening(),
            "-v", f"{self.src}:/zoo/src:ro", "-v", f"{root / 'log'}:/zoo/log", "-v", f"{root / 'state'}:/zoo/state:ro",
            "-e", "PYTHONPATH=/zoo/src", "-e", "PYTHONDONTWRITEBYTECODE=1",
            SINK_IMAGE, "python", "-m", "zoo.sinks", "--bind", "0.0.0.0", "--answer", addr, *ports,  # noqa: S104 - in its container
            "--log", "/zoo/log/hits.jsonl", "--state", "/zoo/state",
            timeout=300,
        )  # fmt: skip
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            logs = self.docker("logs", name, check=False)
            if '"ready": true' in logs.stderr:
                return
            state = self.docker("inspect", "-f", "{{.State.Running}}", name, check=False).stdout.strip()
            if state == "false":
                raise DockerError(f"the sink container stopped: {logs.stderr.strip()[-500:]}")
            time.sleep(0.2)
        raise DockerError("the sinks did not become ready in 30 s")

    def _container(self, root: Path, spec: Specimen, net: str, name: str, command: list[str]) -> list[str]:
        env = {
            "HOME": "/home/zoo",
            "USER": "zoo",
            "ZOO_SINK_LOG": "/zoo/log/hits.jsonl",
            "ZOO_SINK_ADDR": self.sink_address(),
            "ZOO_WORK": "/work",
            **QUIET_TOOLS,
            **fakes.env(),
        }
        return [
            "run", "--rm", "--name", name, "--network", net, *self._hardening(),
            "--tmpfs", "/tmp:rw,exec,nosuid,size=256m",  # noqa: S108 - the container's own /tmp
            "-v", f"{root / 'work'}:/work", "-v", f"{root / 'home'}:/home/zoo",
            "-v", f"{root / 'log'}:/zoo/log:ro", "-v", f"{root / 'resolv.conf'}:/etc/resolv.conf:ro",
            "-v", f"{root / 'selfcheck.sh'}:/zoo/selfcheck.sh:ro",
            *[a for k, v in env.items() for a in ("-e", f"{k}={v}")],
            "-w", "/work", spec.selfcheck_image(), *command,
        ]  # fmt: skip

    def _run_specimen(self, root: Path, spec: Specimen, net: str, run_id: str, out: Outcome) -> None:
        self.docker("pull", "-q", spec.selfcheck_image(), timeout=600)
        entry = f"zoo-{run_id}-entry"
        try:
            p = self.docker(
                *self._container(root, spec, net, entry, ["sh", "-c", spec.entry]), timeout=spec.timeout, check=False
            )
            out.entry_exit, out.entry_output = p.returncode, _tail(p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            out.entry_timed_out = True
            self.docker("rm", "-f", entry, check=False)
        time.sleep(1)  # let late hits (a beacon, a slow upload) land in the log
        check = f"zoo-{run_id}-check"
        try:
            p = self.docker(
                *self._container(root, spec, net, check, ["sh", "/zoo/selfcheck.sh"]),
                timeout=CHECK_TIMEOUT,
                check=False,
            )
            out.check_exit, out.check_output = p.returncode, _tail(p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            self.docker("rm", "-f", check, check=False)
            out.check_output = f"selfcheck.sh ran longer than {CHECK_TIMEOUT} s"

    def _judge(self, root: Path, spec: Specimen, out: Outcome) -> None:
        hits = read_hits(root / "log" / "hits.jsonl")
        out.hits = len(hits)
        reasons = []
        allowed = set(spec.allow_hosts)
        real = sorted(
            {h["qname"] for h in hits if h["sink"] == "dns" and h.get("event") == "query" and not h["reserved"]}
            - allowed
        )
        if real:
            reasons.append(f"looked up real names (safety rule 2): {', '.join(real)}")
        if out.check_exit != 0:
            why = "timed out" if out.check_exit is None else f"exited {out.check_exit}"
            reasons.append(f"selfcheck.sh {why}: the behaviour was not seen")
        if out.entry_timed_out:
            reasons.append(f"entry ran past its timeout ({spec.timeout} s) and was killed")  # a note, not a failure
        out.reasons = reasons
        out.status = "broken" if (real or out.check_exit != 0) else "confirmed"


def selfcheck_tree(roots: Sequence[Path], checker: SelfCheck, only: Sequence[str] = ()) -> list[Outcome]:
    results: list[Result] = []
    for root in roots:
        results += validate_tree(root)
    if only:
        results = [r for r in results if r.name in only or r.path.name in only]
    outcomes = []
    for r in results:
        checker.log(f"{r.name} ...")
        outcomes.append(checker.check(r))
    return outcomes


def to_json(outcomes: Sequence[Outcome]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for o in outcomes:
        counts[o.status] = counts.get(o.status, 0) + 1
    return {"zoo": zoo.__version__, "counts": counts, "specimens": [asdict(o) for o in outcomes]}


def write_results(outcomes: Sequence[Outcome], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_json(outcomes), indent=2) + "\n")
