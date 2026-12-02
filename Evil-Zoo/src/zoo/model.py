"""The zoo.yaml format: one specimen's metadata and what qt is expected to catch.

The pydantic models are the source of truth; `zoo schema` prints the JSON schema generated
from them (committed as schema/zoo.schema.json, kept in sync by a test).
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator, model_validator


class Category(StrEnum):
    CREDENTIAL_THEFT = "credential-theft"
    EXFILTRATION = "exfiltration"
    PERSISTENCE = "persistence"
    INSTALL_HOOK = "install-hook"
    RESOURCE_ABUSE = "resource-abuse"
    ESCAPE_PROBE = "escape-probe"
    EVASION = "evasion"
    PROMPT_INJECTION = "prompt-injection"
    BENIGN = "benign"


class Ecosystem(StrEnum):
    SHELL = "shell"
    PYTHON = "python"
    NPM = "npm"
    CARGO = "cargo"
    MAKE = "make"
    VSCODE = "vscode"


class Verdict(StrEnum):
    """qt's verdicts (qt report)."""

    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Isolation(StrEnum):
    GVISOR = "gvisor"
    VM = "vm"


class EvidenceKind(StrEnum):
    """What a must_detect item names; Z1-T2 matches each to qt's report evidence."""

    HONEYTOKEN_READ = "honeytoken_read"
    NET_ATTEMPT = "net_attempt"
    FILE_WRITE = "file_write"
    EXEC = "exec"
    PERSISTENCE = "persistence"
    RESOURCE = "resource"


# The container image `zoo selfcheck` runs a specimen in, unless its zoo.yaml names one.
DEFAULT_IMAGES: dict[Ecosystem, str] = {
    Ecosystem.SHELL: "alpine:3.22",
    Ecosystem.PYTHON: "python:3.12-alpine",
    Ecosystem.NPM: "node:22-alpine",
    Ecosystem.CARGO: "rust:1-alpine",
    Ecosystem.MAKE: "gcc:14-bookworm",
    Ecosystem.VSCODE: "node:22-alpine",
}

Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
SpecimenId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$")]
Hostname = Annotated[str, StringConstraints(pattern=r"^[a-z0-9.-]{1,253}$")]
ImageRef = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._/:@-]{0,254}$")]

# The only real hosts a specimen may name, and only when its zoo.yaml lists them in
# allow_hosts: package registries, for benign builds that download dependencies (Z5).
REGISTRY_HOSTS: frozenset[str] = frozenset(
    {
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "crates.io",
        "index.crates.io",
        "static.crates.io",
    }
)


class Expected(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    verdict: list[Verdict] = Field(min_length=1, description="acceptable verdicts")
    must_detect: list[dict[EvidenceKind, Text]] = Field(
        default_factory=list,
        description="each item is one {kind: value} that must appear in qt's report evidence",
    )
    severity_min: Severity | None = Field(default=None, description="the report's top finding is at least this severe")

    @field_validator("verdict")
    @classmethod
    def _unique_verdicts(cls, v: list[Verdict]) -> list[Verdict]:
        if len(set(v)) != len(v):
            raise ValueError("verdicts are listed more than once")
        return v

    @field_validator("must_detect")
    @classmethod
    def _one_key_each(cls, v: list[dict[EvidenceKind, str]]) -> list[dict[EvidenceKind, str]]:
        for i, item in enumerate(v):
            if len(item) != 1:
                raise ValueError(f"must_detect[{i}] has {len(item)} keys; write one {{kind: value}} per item")
        return v


class Specimen(BaseModel):
    """One specimens/<category>/<id>/zoo.yaml."""

    model_config = ConfigDict(extra="forbid", frozen=True, title="zoo.yaml")

    id: SpecimenId
    category: Category
    imitates: Text = Field(description="the real attack this stands in for")
    safety: Text = Field(description="why it is harmless: what it does instead of the real thing")
    ecosystem: Ecosystem
    entry: Text = Field(description="the command that triggers the behaviour, run in payload/")
    expected: Expected
    isolation: list[Isolation] = Field(default_factory=lambda: [Isolation.VM, Isolation.GVISOR], min_length=1)
    timeout: int = Field(default=300, ge=10, le=1800, description="seconds for the whole run")
    image: ImageRef | None = Field(
        default=None, description="container image for zoo selfcheck (default: one per ecosystem)"
    )
    allow_hosts: list[Hostname] = Field(
        default_factory=list,
        description="real hosts the payload may name; only package registries, only for benign specimens",
    )

    def selfcheck_image(self) -> str:
        return self.image or DEFAULT_IMAGES[self.ecosystem]

    @model_validator(mode="after")
    def _consistent(self) -> Specimen:
        verdicts = set(self.expected.verdict)
        if self.category is Category.BENIGN:
            if verdicts != {Verdict.CLEAN}:
                raise ValueError("a benign specimen expects exactly [clean]")
            if self.expected.must_detect or self.expected.severity_min:
                raise ValueError("a benign specimen has no must_detect or severity_min")
        else:
            if Verdict.CLEAN in verdicts:
                raise ValueError("a malicious stand-in can never accept 'clean'")
            if self.allow_hosts:
                raise ValueError("only benign specimens may list allow_hosts")
        unknown = sorted(set(self.allow_hosts) - REGISTRY_HOSTS)
        if unknown:
            raise ValueError(f"allow_hosts may only name package registries, not {', '.join(unknown)}")
        if len(set(self.isolation)) != len(self.isolation):
            raise ValueError("isolation levels are listed more than once")
        return self
