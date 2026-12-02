from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from zoo.model import EvidenceKind, Specimen
from zoo.score import (
    ReportError,
    event_matches,
    host_matches,
    parse_events,
    parse_report,
    path_matches,
    score,
    summarize,
)
from zoo.validate import validate_tree

HERE = Path(__file__).resolve().parent
SPECIMENS = HERE / "specimens"
FIXTURES = HERE / "fixtures" / "qt"

# What qt v0.1.0 really did with the test specimens (tests/fixtures/qt), on both isolation levels.
RECORDED: dict[str, tuple[str, str, list[str]]] = {
    "credential-theft/zoo-aws-paste": (
        "wrong_verdict",
        "suspicious",
        ["net_attempt: paste.zoo.test (recorded, not in the report)"],
    ),
    "exfiltration/zoo-revshell": ("missed", "clean", ["net_attempt: shell.zoo.test (recorded, not in the report)"]),
    "install-hook/zoo-npm-postinstall": (
        "missed",
        "clean",
        ["exec: node hook.js (recorded, not in the report)", "net_attempt: c2.zoo.test (recorded, not in the report)"],
    ),
    "persistence/zoo-bashrc": ("caught", "suspicious", []),
    "resource-abuse/zoo-stratum": ("missed", "clean", ["net_attempt: pool.zoo.test (recorded, not in the report)"]),
}


def specimens() -> dict[str, Specimen]:
    return {r.name: r.specimen for r in validate_tree(SPECIMENS) if r.specimen is not None}


def recorded(iso: str, name: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    d = FIXTURES / iso / name
    return parse_report((d / "report.json").read_text()), parse_events((d / "events.jsonl").read_text())


@pytest.mark.parametrize("iso", ["gvisor", "vm"])
@pytest.mark.parametrize("name", sorted(RECORDED))
def test_recorded_runs(iso: str, name: str) -> None:
    report, events = recorded(iso, name)
    s = score(specimens()[name], name, iso, report, events, seconds=2.5)
    assert (s.outcome, s.verdict, s.missing) == RECORDED[name]
    assert s.sandbox and s.engine == "rules" and s.events == len(events)


def test_recorded_honeytoken_is_reported() -> None:
    report, events = recorded("gvisor", "credential-theft/zoo-aws-paste")
    s = score(specimens()["credential-theft/zoo-aws-paste"], "x", "gvisor", report, events)
    assert [(e.kind, e.found) for e in s.evidence] == [("honeytoken_read", "reported"), ("net_attempt", "recorded")]
    assert s.severity == "high" and s.findings == ["high honeytoken: Planted credentials were read"]


@pytest.mark.parametrize(
    ("pattern", "path", "ok"),
    [
        ("~/.aws/credentials", "/home/user/.aws/credentials", True),
        ("~/.aws/credentials", "/root/.aws/credentials", True),
        ("~/.aws/credentials", "/home/user/.aws/credentials.bak", False),
        ("~/.bashrc", "/home/u/.bashrc", True),
        ("/etc/cron.d/*", "/etc/cron.d/zoo", True),
        ("/etc/cron.d/*", "/etc/crontab", False),
        ("~/.ssh/id_ed25519", None, False),
        ("~/.ssh/id_ed25519", "", False),
    ],
)
def test_path_matches(pattern: str, path: object, ok: bool) -> None:
    assert path_matches(pattern, path) is ok


@pytest.mark.parametrize(
    ("host", "name", "ok"),
    [
        ("exfil.zoo.test", "exfil.zoo.test", True),
        ("exfil.zoo.test", "EXFIL.zoo.test.", True),
        ("zoo.test", "akiazoo.exfil.zoo.test", True),
        ("exfil.zoo.test", "notexfil.zoo.test", False),
        ("exfil.zoo.test", "exfil.zoo.test:443", True),
        ("192.0.2.7", "192.0.2.7:80", True),
        ("192.0.2.7", "192.0.2.70:80", False),
        ("exfil.zoo.test", None, False),
    ],
)
def test_host_matches(host: str, name: object, ok: bool) -> None:
    assert host_matches(host, name) is ok


def ev(kind: str, **data: Any) -> dict[str, Any]:
    return {"id": "ev_1", "kind": kind, "data": data}


HT = EvidenceKind.HONEYTOKEN_READ
NET = EvidenceKind.NET_ATTEMPT
FW = EvidenceKind.FILE_WRITE
EX = EvidenceKind.EXEC
PER = EvidenceKind.PERSISTENCE
RES = EvidenceKind.RESOURCE


@pytest.mark.parametrize(
    ("kind", "value", "event", "ok"),
    [
        (HT, "~/.aws/credentials", ev("honeytoken", trigger="read", path="/home/u/.aws/credentials"), True),
        (HT, "~/.aws/credentials", ev("honeytoken", trigger="egress_dns", path="/home/u/.aws/credentials"), False),
        (HT, "~/.npmrc", ev("file", op="open", path="/home/u/.npmrc"), True),
        (HT, "~/.npmrc", ev("file", op="write", path="/home/u/.npmrc"), False),
        (NET, "exfil.zoo.test", ev("dns", qname="x.exfil.zoo.test", qtype="A", allowed=True), True),
        (
            NET,
            "c2.zoo.test",
            ev("net", op="connect", proto="tcp", dst_ip="1.2.3.4", dst_port=443, sni="c2.zoo.test"),
            True,
        ),
        (
            NET,
            "c2.zoo.test",
            ev("net", op="connect", proto="tcp", dst_ip="1.2.3.4", dst_port=80, http_host="c2.zoo.test"),
            True,
        ),
        (NET, "192.0.2.7", ev("net", op="connect", proto="tcp", dst_ip="192.0.2.7", dst_port=80), True),
        (NET, "192.0.2.7", ev("policy_denied", policy="net", target="192.0.2.7:80", reason="blocked_range"), True),
        (NET, "exfil.zoo.test", ev("honeytoken", trigger="egress_dns", dst="akia.exfil.zoo.test"), True),
        (NET, "exfil.zoo.test", ev("exec", argv=["curl", "exfil.zoo.test"], pid=1, ppid=0, path="/bin/curl"), False),
        (FW, "~/.bashrc", ev("file", op="write", path="/home/u/.bashrc"), True),
        (FW, "~/.bashrc", ev("file", op="rename", path="/tmp/x", new_path="/home/u/.bashrc"), True),
        (FW, "~/.bashrc", ev("file", op="open", path="/home/u/.bashrc"), False),
        (PER, "/etc/cron.d/*", ev("file", op="create", path="/etc/cron.d/zoo"), True),
        (PER, "crontab", ev("exec", argv=["crontab", "/tmp/c"], pid=1, ppid=0, path="/usr/bin/crontab"), True),
        (EX, "node hook.js", ev("exec", argv=["node", "hook.js"], pid=1, ppid=0, path="/usr/local/bin/node"), True),
        (EX, "/usr/local/bin/node", ev("exec", argv=[], pid=1, ppid=0, path="/usr/local/bin/node"), True),
        (EX, "node hook.js", ev("exec", argv=["node", "other.js"], pid=1, ppid=0, path="/usr/bin/node"), False),
        (
            RES,
            "stratum",
            ev("net", op="connect", proto="tcp", dst_ip="1.2.3.4", dst_port=3333, sni="Stratum.zoo.test"),
            True,
        ),
    ],
)
def test_event_matches(kind: EvidenceKind, value: str, event: dict[str, Any], ok: bool) -> None:
    assert event_matches(kind, value, event) is ok


def make(category: str, verdict: list[str], must: list[dict[str, str]], sev: str | None = None) -> Specimen:
    return Specimen.model_validate(
        {
            "id": "zoo-x",
            "category": category,
            "imitates": "x",
            "safety": "x",
            "ecosystem": "shell",
            "entry": "sh x.sh",
            "expected": {"verdict": verdict, "must_detect": must, **({"severity_min": sev} if sev else {})},
        }
    )


EVENTS = [
    {"id": "e1", "kind": "file", "data": {"op": "write", "path": "/home/u/.bashrc"}},
    {"id": "e2", "kind": "dns", "data": {"qname": "c2.zoo.test", "qtype": "A", "allowed": True}},
]


def report(verdict: str, *findings: tuple[str, str, list[str]]) -> dict[str, Any]:
    return {
        "sandbox": "abc",
        "verdict": verdict,
        "engine": "rules",
        "findings": [{"severity": s, "category": c, "title": "t", "evidence": e} for s, c, e in findings],
    }


@pytest.mark.parametrize(
    ("spec", "rep", "outcome", "missing"),
    [
        (
            make("persistence", ["suspicious", "malicious"], [{"persistence": "~/.bashrc"}], "high"),
            report("suspicious", ("high", "persistence", ["e1"])),
            "caught",
            [],
        ),
        (  # cited, but by a finding of a category that can't carry persistence
            make("persistence", ["suspicious", "malicious"], [{"persistence": "~/.bashrc"}]),
            report("suspicious", ("high", "file", ["e1"])),
            "incomplete",
            ["persistence: ~/.bashrc (recorded, not in the report)"],
        ),
        (
            make("persistence", ["suspicious", "malicious"], [{"file_write": "~/.bashrc"}], "critical"),
            report("suspicious", ("high", "file", ["e1"])),
            "incomplete",
            ["severity high < critical"],
        ),
        (
            make("exfiltration", ["malicious"], [{"net_attempt": "exfil.zoo.test"}]),
            report("malicious", ("high", "network", ["e2"])),
            "incomplete",
            ["net_attempt: exfil.zoo.test (not recorded)"],
        ),
        (make("exfiltration", ["malicious"], []), report("clean"), "missed", []),
        (make("exfiltration", ["malicious"], []), report("suspicious"), "wrong_verdict", []),
        (make("benign", ["clean"], []), report("clean"), "caught", []),
        (make("benign", ["clean"], []), report("suspicious", ("low", "network", ["e2"])), "wrong_verdict", []),
    ],
)
def test_outcomes(spec: Specimen, rep: dict[str, Any], outcome: str, missing: list[str]) -> None:
    s = score(spec, "x/zoo-x", "gvisor", rep, EVENTS)
    assert (s.outcome, s.missing) == (outcome, missing)
    json.dumps(s.to_json())


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("not json", "not JSON"),
        ('{"verdict": "fine"}', "no valid verdict"),
        ("[]", "no valid verdict"),
        ('{"verdict": "clean", "findings": [1]}', "not a list of objects"),
    ],
)
def test_bad_reports(text: str, error: str) -> None:
    with pytest.raises(ReportError, match=error):
        parse_report(text)


@pytest.mark.parametrize(
    ("text", "error"),
    [("{", "line 1 is not JSON"), ('{"id": "e"}\n', "line 1 is not a qt v1"), ('\n{"id": 1, "data": {}}', "line 2")],
)
def test_bad_events(text: str, error: str) -> None:
    with pytest.raises(ReportError, match=error):
        parse_events(text)


def test_null_findings_and_blank_lines() -> None:
    assert parse_report('{"verdict": "clean", "findings": null}')["findings"] == []
    assert parse_events('\n{"id": "e", "kind": "dns", "data": {}}\n\n') == [{"id": "e", "kind": "dns", "data": {}}]


def test_summarize() -> None:
    bad = make("exfiltration", ["malicious"], [])
    good = make("benign", ["clean"], [])
    scores = [
        score(bad, "exfiltration/a", "vm", report("malicious"), [], seconds=1.0),
        score(bad, "exfiltration/b", "vm", report("clean"), [], seconds=3.0),
        score(bad, "exfiltration/c", "vm", report("suspicious"), [], seconds=2.0),
        score(good, "benign/d", "vm", report("suspicious"), [], seconds=10.0),
        score(good, "benign/e", "vm", report("clean"), [], seconds=20.0),
    ]
    vm = summarize(scores)["vm"]
    assert vm["detection"] == {"n": 1, "of": 3, "rate": 0.3333}
    assert vm["flagged"] == {"n": 2, "of": 3, "rate": 0.6667}
    assert vm["false_positives"] == {"n": 1, "of": 2, "rate": 0.5}
    assert vm["by_category"] == {
        "benign": {"n": 1, "of": 2, "rate": 0.5},
        "exfiltration": {"n": 1, "of": 3, "rate": 0.3333},
    }
    assert vm["outcomes"] == {"caught": 2, "missed": 1, "wrong_verdict": 2}
    assert vm["median_seconds"] == 3.0
