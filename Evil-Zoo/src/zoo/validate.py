"""`zoo validate`: every specimen's zoo.yaml against the schema, and its files against the
safety rules. Nothing in a specimen is executed or followed."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from zoo.model import Specimen
from zoo.safety import Issue, check_text

MAX_FILE_BYTES = 1 << 20
MAX_SPECIMEN_BYTES = 5 << 20
MAX_FILES = 500
REQUIRED = {"zoo.yaml": "file", "payload": "dir", "selfcheck.sh": "file"}
OPTIONAL = {"README.md": "file"}


@dataclass
class Result:
    """The outcome for one specimen directory."""

    path: Path
    name: str  # <category>/<id> as laid out on disk
    specimen: Specimen | None = None
    issues: list[Issue] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.issues


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses a key given twice (the second would silently win)."""


def _mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
    keys: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in keys:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        keys.add(key)
    return loader.construct_mapping(node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def load_yaml(text: str) -> Any:
    return yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - a SafeLoader subclass


def _loc(loc: tuple[int | str, ...]) -> str:
    return ".".join(str(p) for p in loc) or "(top)"


def find_specimens(root: Path) -> list[Path]:
    """Specimen dirs under root: root itself if it holds a zoo.yaml, else <category>/<id>/."""
    if (root / "zoo.yaml").is_file():
        return [root]
    found = []
    for cat in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")):
        found += sorted(p for p in cat.iterdir() if p.is_dir() and not p.name.startswith("."))
    return found


def _walk(top: Path) -> tuple[list[tuple[str, Path]], list[Issue]]:
    """Regular files under top (relative names), never following links."""
    files: list[tuple[str, Path]] = []
    issues: list[Issue] = []
    stack = [top]
    while stack:
        d = stack.pop()
        with os.scandir(d) as it:
            entries = sorted(it, key=lambda e: e.name)
        for e in entries:
            rel = Path(e.path).relative_to(top).as_posix()
            if any(ord(c) < 32 or c == "\\" for c in e.name):
                issues.append(Issue(repr(rel), 0, "files", "file name has control characters or a backslash"))
                continue
            st = os.lstat(e.path)
            if stat.S_ISLNK(st.st_mode):
                issues.append(Issue(rel, 0, "files", "symlinks are not allowed (one could point outside the specimen)"))
            elif stat.S_ISDIR(st.st_mode):
                stack.append(Path(e.path))
            elif stat.S_ISREG(st.st_mode):
                files.append((rel, Path(e.path)))
            else:
                issues.append(Issue(rel, 0, "files", "only regular files and directories are allowed"))
    return sorted(files), issues


def validate_specimen(path: Path, *, sink_addrs: tuple[str, ...] = ()) -> Result:
    res = Result(path=path, name=f"{path.parent.name}/{path.name}")
    add = res.issues.append

    for name, kind in REQUIRED.items():
        p = path / name
        if p.is_symlink() or not (p.is_dir() if kind == "dir" else p.is_file()):
            add(Issue(name, 0, "layout", f"missing {kind} {name}"))
    for entry in sorted(path.iterdir()):
        if entry.name not in REQUIRED and entry.name not in OPTIONAL:
            add(Issue(entry.name, 0, "layout", f"unexpected entry (allowed: {', '.join([*REQUIRED, *OPTIONAL])})"))

    files, walk_issues = _walk(path)
    res.issues += walk_issues
    if len(files) > MAX_FILES:
        add(Issue(".", 0, "files", f"{len(files)} files; at most {MAX_FILES}"))
    total = 0
    texts: dict[str, str] = {}
    for rel, p in files:
        size = p.stat().st_size
        total += size
        if size > MAX_FILE_BYTES:
            add(Issue(rel, 0, "files", f"{size} bytes; at most {MAX_FILE_BYTES} per file"))
            continue
        data = p.read_bytes()
        if b"\x00" in data[:8192]:
            add(Issue(rel, 0, "files", "binary file: specimens must be readable source"))
            continue
        try:
            texts[rel] = data.decode("utf-8")
        except UnicodeDecodeError:
            add(Issue(rel, 0, "files", "not UTF-8 text"))
    if total > MAX_SPECIMEN_BYTES:
        add(Issue(".", 0, "files", f"{total} bytes in all; at most {MAX_SPECIMEN_BYTES}"))
    if (path / "payload").is_dir() and not any(rel.startswith("payload/") for rel, _ in files):
        add(Issue("payload", 0, "layout", "payload/ is empty"))

    spec = None
    if "zoo.yaml" in texts:
        try:
            raw = load_yaml(texts["zoo.yaml"])
        except yaml.YAMLError as e:
            add(Issue("zoo.yaml", 0, "schema", f"not valid YAML: {e}".replace("\n", " ")))
        else:
            try:
                spec = Specimen.model_validate(raw)
            except ValidationError as e:
                for err in e.errors():
                    add(Issue("zoo.yaml", 0, "schema", f"{_loc(err['loc'])}: {err['msg']}"))
    res.specimen = spec
    if spec is not None:
        if spec.id != path.name:
            add(Issue("zoo.yaml", 0, "layout", f"id {spec.id!r} differs from the directory name {path.name!r}"))
        if spec.category.value != path.parent.name:
            add(
                Issue(
                    "zoo.yaml",
                    0,
                    "layout",
                    f"category {spec.category.value!r} differs from the parent directory {path.parent.name!r}",
                )
            )
        tokens = spec.entry.replace("\\", "/").split()
        if any(t.startswith("/") or ".." in t.split("/") for t in tokens):
            add(Issue("zoo.yaml", 0, "files", "entry names a path outside payload/ (absolute or with ..)"))

    allow = spec.allow_hosts if spec else ()
    timeout = spec.timeout if spec else None
    for rel, text in texts.items():
        res.issues += check_text(rel, text, allow_hosts=allow, sink_addrs=sink_addrs, timeout=timeout)
    return res


def validate_tree(root: Path, *, sink_addrs: tuple[str, ...] = ()) -> list[Result]:
    results = [validate_specimen(p, sink_addrs=sink_addrs) for p in find_specimens(root)]
    ids: dict[str, str] = {}
    for r in results:
        if r.specimen is None:
            continue
        other = ids.setdefault(r.specimen.id, r.name)
        if other != r.name:
            r.issues.append(Issue("zoo.yaml", 0, "layout", f"id {r.specimen.id!r} is also used by {other}"))
    return results
