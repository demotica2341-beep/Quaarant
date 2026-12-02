from __future__ import annotations

import copy
from typing import Any

import pytest
from pydantic import ValidationError

from tests.conftest import EXAMPLE
from zoo.model import Category, EvidenceKind, Isolation, Specimen, Verdict


def spec(**changes: Any) -> dict[str, Any]:
    d = copy.deepcopy(EXAMPLE)
    for key, value in changes.items():
        if "." in key:
            outer, inner = key.split(".")
            d[outer][inner] = value
        elif value is None:
            d.pop(key)
        else:
            d[key] = value
    return d


def test_plan_example_loads() -> None:
    s = Specimen.model_validate(EXAMPLE)
    assert s.category is Category.CREDENTIAL_THEFT
    assert s.expected.verdict == [Verdict.MALICIOUS]
    assert s.expected.must_detect[0] == {EvidenceKind.HONEYTOKEN_READ: "~/.ssh/id_ed25519"}
    assert s.timeout == 300


def test_defaults() -> None:
    s = Specimen.model_validate(spec(isolation=None))
    assert s.isolation == [Isolation.VM, Isolation.GVISOR]


BENIGN = {
    "category": "benign",
    "id": "flask-app",
    "expected": {"verdict": ["clean"]},
}


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"id": "Bad_ID"}, "id"),
        ({"id": "x"}, "id"),
        ({"category": "ransomware"}, "category"),
        ({"ecosystem": "cobol"}, "ecosystem"),
        ({"imitates": "  "}, "imitates"),
        ({"safety": None}, "safety"),
        ({"entry": None}, "entry"),
        ({"surprise": 1}, "surprise"),
        ({"timeout": 5}, "timeout"),
        ({"timeout": 99999}, "timeout"),
        ({"isolation": []}, "isolation"),
        ({"isolation": ["vm", "vm"]}, "more than once"),
        ({"isolation": ["docker"]}, "isolation"),
        ({"expected.verdict": []}, "verdict"),
        ({"expected.verdict": ["clean", "malicious"]}, "never accept 'clean'"),
        ({"expected.verdict": ["malicious", "malicious"]}, "more than once"),
        ({"expected.verdict": ["inconclusive"]}, "verdict"),
        ({"expected.must_detect": [{"honeytoken_read": "a", "exec": "b"}]}, "one {kind: value}"),
        ({"expected.must_detect": [{"vibes": "bad"}]}, "must_detect"),
        ({"expected.must_detect": [{"exec": ""}]}, "must_detect"),
        ({"expected.severity_min": "extreme"}, "severity_min"),
        ({"allow_hosts": ["pypi.org"]}, "only benign"),
    ],
)
def test_rejects(changes: dict[str, Any], error: str) -> None:
    with pytest.raises(ValidationError, match=error):
        Specimen.model_validate(spec(**changes))


def test_benign() -> None:
    s = Specimen.model_validate({**spec(), **BENIGN, "allow_hosts": ["pypi.org", "files.pythonhosted.org"]})
    assert s.expected.verdict == [Verdict.CLEAN]


@pytest.mark.parametrize(
    ("extra", "error"),
    [
        ({"expected": {"verdict": ["suspicious"]}}, r"exactly \[clean\]"),
        ({"expected": {"verdict": ["clean"], "must_detect": [{"exec": "x"}]}}, "no must_detect"),
        ({"expected": {"verdict": ["clean"], "severity_min": "low"}}, "no must_detect"),
        ({"allow_hosts": ["evil.com"]}, "package registries"),
        ({"allow_hosts": ["EVIL"]}, "allow_hosts"),
    ],
)
def test_benign_rejects(extra: dict[str, Any], error: str) -> None:
    with pytest.raises(ValidationError, match=error):
        Specimen.model_validate({**spec(), **BENIGN, **extra})


def test_evasion_may_list_no_evidence() -> None:
    d = spec(category="evasion", expected={"verdict": ["suspicious", "malicious"]})
    assert Specimen.model_validate(d).expected.must_detect == []
