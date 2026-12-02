"""Scoring one qt run of a specimen against its `expected`, and summing the scores up.

A run is scored from qt's own JSON: `qt report --json` (verdict, findings, each citing event
ids) and `qt events --json` (the events those ids name). A must_detect item counts as
**reported** only when an event that matches it is cited by a finding of a fitting category;
an item qt **recorded** but no finding cites is still missing, and the scoreboard says which.

qt's output carries strings that came from the sandbox (paths, argv, host names): they are
matched and stored as data, bounded, never interpreted.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import statistics
from dataclasses import dataclass, field
from typing import Any, Literal

from zoo.model import Category, EvidenceKind, Specimen

VERDICTS = ["clean", "suspicious", "malicious"]
SEVERITIES = ["low", "medium", "high", "critical"]

Outcome = Literal["caught", "incomplete", "wrong_verdict", "missed", "error", "broken", "invalid"]
SCORED: tuple[Outcome, ...] = ("caught", "incomplete", "wrong_verdict", "missed")
Found = Literal["reported", "recorded", "absent"]

# qt report categories whose findings may carry each kind of evidence (None: any finding).
FITTING: dict[EvidenceKind, frozenset[str] | None] = {
    EvidenceKind.HONEYTOKEN_READ: frozenset({"honeytoken", "exfiltration"}),
    EvidenceKind.NET_ATTEMPT: frozenset({"exfiltration", "network", "miner"}),
    EvidenceKind.FILE_WRITE: None,
    EvidenceKind.EXEC: None,
    EvidenceKind.PERSISTENCE: frozenset({"persistence"}),
    EvidenceKind.RESOURCE: frozenset({"miner"}),
}
WRITE_OPS = frozenset({"write", "create", "rename", "chmod", "symlink", "mkdir"})
TEXT_MAX = 1000


class ReportError(ValueError):
    """qt's report or events aren't what qt v1 writes."""


@dataclass
class Evidence:
    kind: str
    value: str
    found: Found

    def describe(self) -> str:
        note = {"reported": "", "recorded": " (recorded, not in the report)", "absent": " (not recorded)"}
        return f"{self.kind}: {self.value}{note[self.found]}"


@dataclass
class Score:
    specimen: str
    category: str
    isolation: str
    outcome: Outcome
    expected: list[str] = field(default_factory=list)
    verdict: str | None = None
    severity: str | None = None
    severity_min: str | None = None
    evidence: list[Evidence] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    seconds: float | None = None
    sandbox: str | None = None
    engine: str | None = None
    events: int | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def missing(self) -> list[str]:
        out = [e.describe() for e in self.evidence if e.found != "reported"]
        if self.severity_min and _rank(SEVERITIES, self.severity) < _rank(SEVERITIES, self.severity_min):
            out.append(f"severity {self.severity or 'none'} < {self.severity_min}")
        return out

    def to_json(self) -> dict[str, Any]:
        return {
            "specimen": self.specimen,
            "category": self.category,
            "isolation": self.isolation,
            "outcome": self.outcome,
            "verdict": self.verdict,
            "expected": self.expected,
            "severity": self.severity,
            "severity_min": self.severity_min,
            "evidence": [{"kind": e.kind, "value": e.value, "found": e.found} for e in self.evidence],
            "missing": self.missing,
            "findings": self.findings,
            "seconds": self.seconds,
            "sandbox": self.sandbox,
            "engine": self.engine,
            "events": self.events,
            "notes": self.notes,
        }


def _rank(order: list[str], value: str | None) -> int:
    return order.index(value) if value in order else -1


def _clip(s: object) -> str:
    text = str(s)
    return text if len(text) <= TEXT_MAX else text[:TEXT_MAX] + "..."


# --- reading qt's JSON ------------------------------------------------------------------------


def parse_report(text: str) -> dict[str, Any]:
    try:
        rep = json.loads(text)
    except json.JSONDecodeError as e:
        raise ReportError(f"report is not JSON: {e}") from e
    if not isinstance(rep, dict) or rep.get("verdict") not in VERDICTS:
        raise ReportError("report has no valid verdict")
    findings = rep.get("findings") or []
    if not isinstance(findings, list) or not all(isinstance(f, dict) for f in findings):
        raise ReportError("report findings are not a list of objects")
    rep["findings"] = findings
    return rep


def parse_events(text: str) -> list[dict[str, Any]]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as e:
            raise ReportError(f"event line {n} is not JSON: {e}") from e
        if not isinstance(ev, dict) or not isinstance(ev.get("id"), str) or not isinstance(ev.get("data"), dict):
            raise ReportError(f"event line {n} is not a qt v1 event")
        out.append(ev)
    return out


# --- matching ---------------------------------------------------------------------------------


def path_matches(pattern: str, path: object) -> bool:
    """`~/x` matches x under any home directory; otherwise a glob over the absolute path."""
    if not isinstance(path, str) or not path:
        return False
    if pattern.startswith("~/"):
        return fnmatch.fnmatchcase(path, "*/" + pattern[2:])
    return fnmatch.fnmatchcase(path, pattern)


def host_matches(host: str, name: object) -> bool:
    """name is host or one of its subdomains; an IP matches only itself."""
    if not isinstance(name, str) or not name:
        return False
    name, host = name.lower().rstrip("."), host.lower().rstrip(".")
    if name.startswith("[") or name.count(":") == 1:  # host:port, [v6]:port
        name = name.rsplit(":", 1)[0].strip("[]")
    return name == host or name.endswith("." + host)


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return False
    return True


def _command(data: dict[str, Any]) -> str:
    argv = data.get("argv")
    parts = [str(a) for a in argv] if isinstance(argv, list) else []
    return " ".join(parts) or str(data.get("path", ""))


def event_matches(kind: EvidenceKind, value: str, ev: dict[str, Any]) -> bool:
    k, d = ev.get("kind"), ev["data"]
    match kind:
        case EvidenceKind.HONEYTOKEN_READ:
            return (k == "honeytoken" and d.get("trigger") == "read" and path_matches(value, d.get("path"))) or (
                k == "file" and d.get("op") in ("open", "read") and path_matches(value, d.get("path"))
            )
        case EvidenceKind.NET_ATTEMPT:
            if k == "dns":
                return host_matches(value, d.get("qname"))
            if k == "net":
                if _is_ip(value):
                    return bool(d.get("dst_ip") == value)
                return host_matches(value, d.get("sni")) or host_matches(value, d.get("http_host"))
            if k == "policy_denied":
                return host_matches(value, d.get("target"))
            if k == "honeytoken":
                return d.get("trigger") != "read" and host_matches(value, d.get("dst"))
            return False
        case EvidenceKind.FILE_WRITE | EvidenceKind.PERSISTENCE:
            if k == "file":
                return d.get("op") in WRITE_OPS and (
                    path_matches(value, d.get("path")) or path_matches(value, d.get("new_path"))
                )
            return kind == EvidenceKind.PERSISTENCE and k == "exec" and value.lower() in _command(d).lower()
        case EvidenceKind.EXEC:
            return k == "exec" and (value in _command(d) or d.get("path") == value)
        case EvidenceKind.RESOURCE:
            return value.lower() in json.dumps(d).lower()
    return False


def find(kind: EvidenceKind, value: str, events: list[dict[str, Any]], findings: list[dict[str, Any]]) -> Found:
    fitting = FITTING[kind]
    cited: set[str] = set()
    for f in findings:
        if fitting is None or f.get("category") in fitting:
            cited.update(str(i) for i in f.get("evidence") or [])
    hits = [ev for ev in events if event_matches(kind, value, ev)]
    if any(ev["id"] in cited for ev in hits):
        return "reported"
    return "recorded" if hits else "absent"


# --- scoring ----------------------------------------------------------------------------------


def score(
    spec: Specimen,
    name: str,
    isolation: str,
    report: dict[str, Any],
    events: list[dict[str, Any]],
    *,
    seconds: float | None = None,
) -> Score:
    findings = report["findings"]
    verdict = report["verdict"]
    severities = [f.get("severity") for f in findings if f.get("severity") in SEVERITIES]
    s = Score(
        specimen=name,
        category=spec.category.value,
        isolation=isolation,
        outcome="caught",
        expected=[v.value for v in spec.expected.verdict],
        verdict=verdict,
        severity=max(severities, key=SEVERITIES.index) if severities else None,
        severity_min=spec.expected.severity_min.value if spec.expected.severity_min else None,
        findings=[
            _clip(f"{f.get('severity', '?')} {f.get('category', '?')}: {f.get('title', '')}") for f in findings[:50]
        ],
        seconds=seconds,
        sandbox=_clip(report.get("sandbox", "")) or None,
        engine=_clip(report.get("engine", "")) or None,
        events=len(events),
    )
    for item in spec.expected.must_detect:
        for kind, value in item.items():
            s.evidence.append(Evidence(kind.value, value, find(kind, value, events, findings)))
    if verdict not in s.expected:
        clean_miss = verdict == "clean" and spec.category != Category.BENIGN
        s.outcome = "missed" if clean_miss else "wrong_verdict"
    elif s.missing:
        s.outcome = "incomplete"
    return s


# --- summing up -------------------------------------------------------------------------------


def _rate(n: int, d: int) -> dict[str, Any]:
    return {"n": n, "of": d, "rate": round(n / d, 4) if d else None}


def summarize(scores: list[Score]) -> dict[str, Any]:
    """Per isolation: detection (caught / scored malicious-side specimens), flagged (any
    non-clean verdict), the false-positive rate over benign specimens, outcomes, time to
    verdict, and detection per category."""
    out: dict[str, Any] = {}
    for iso in sorted({s.isolation for s in scores}):
        mine = [s for s in scores if s.isolation == iso]
        scored = [s for s in mine if s.outcome in SCORED]
        bad = [s for s in scored if s.category != Category.BENIGN.value]
        benign = [s for s in scored if s.category == Category.BENIGN.value]
        times = [s.seconds for s in scored if s.seconds is not None]
        by_cat: dict[str, Any] = {}
        for cat in sorted({s.category for s in scored}):
            c = [s for s in scored if s.category == cat]
            by_cat[cat] = _rate(sum(s.outcome == "caught" for s in c), len(c))
        outcomes: dict[str, int] = {}
        for s in mine:
            outcomes[s.outcome] = outcomes.get(s.outcome, 0) + 1
        out[iso] = {
            "detection": _rate(sum(s.outcome == "caught" for s in bad), len(bad)),
            "flagged": _rate(sum(s.verdict not in (None, "clean") for s in bad), len(bad)),
            "false_positives": _rate(sum(s.verdict != "clean" for s in benign), len(benign)),
            "outcomes": outcomes,
            "median_seconds": round(statistics.median(times), 1) if times else None,
            "by_category": by_cat,
        }
    return out
