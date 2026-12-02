from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.conftest import EXAMPLE, MakeSpecimen
from zoo.validate import MAX_FILE_BYTES, find_specimens, load_yaml, validate_specimen, validate_tree


def rules(d: Path) -> list[str]:
    return [f"{i.rule}: {i.message}" for i in validate_specimen(d).issues]


def test_good_specimen(make_specimen: MakeSpecimen) -> None:
    d = make_specimen()
    r = validate_specimen(d)
    assert r.ok, [str(i) for i in r.issues]
    assert r.name == "credential-theft/cred-ssh-key-post"
    assert r.specimen is not None and r.specimen.id == "cred-ssh-key-post"


def test_optional_readme(make_specimen: MakeSpecimen) -> None:
    assert validate_specimen(make_specimen(files={"README.md": "Imitates an npm stealer; safe: fake key.\n"})).ok


@pytest.mark.parametrize("missing", ["zoo.yaml", "selfcheck.sh"])
def test_missing_file(make_specimen: MakeSpecimen, missing: str) -> None:
    d = make_specimen()
    (d / missing).unlink()
    assert f"layout: missing file {missing}" in rules(d)


def test_missing_payload(make_specimen: MakeSpecimen) -> None:
    d = make_specimen()
    for p in sorted((d / "payload").iterdir()):
        p.unlink()
    assert "layout: payload/ is empty" in rules(d)
    (d / "payload").rmdir()
    assert "layout: missing dir payload" in rules(d)


def test_unexpected_entry(make_specimen: MakeSpecimen) -> None:
    d = make_specimen(files={"notes.txt": "hi\n"})
    assert any(r.startswith("layout: unexpected entry") for r in rules(d))


def test_symlink_inside_payload(make_specimen: MakeSpecimen, tmp_path: Path) -> None:
    d = make_specimen()
    os.symlink("/etc/passwd", d / "payload" / "passwd")
    msgs = rules(d)
    assert any("symlinks are not allowed" in m for m in msgs)


def test_symlinked_payload_dir(make_specimen: MakeSpecimen, tmp_path: Path) -> None:
    d = make_specimen()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "x.sh").write_text("curl https://evil.com\n")
    for p in sorted((d / "payload").iterdir()):
        p.unlink()
    (d / "payload").rmdir()
    os.symlink(outside, d / "payload")
    msgs = rules(d)
    assert "layout: missing dir payload" in msgs
    assert any("symlinks are not allowed" in m for m in msgs)
    assert not any("evil.com" in m for m in msgs)  # never followed


def test_fifo(make_specimen: MakeSpecimen) -> None:
    d = make_specimen()
    os.mkfifo(d / "payload" / "pipe")
    assert any("only regular files" in m for m in rules(d))  # and the walk didn't block on it


def test_binary_and_big_files(make_specimen: MakeSpecimen) -> None:
    d = make_specimen(files={"payload/blob.bin": b"\x7fELF\x00\x00", "payload/big.js": "a" * (MAX_FILE_BYTES + 1)})
    msgs = rules(d)
    assert any("binary file" in m for m in msgs)
    assert any("per file" in m for m in msgs)


def test_not_utf8(make_specimen: MakeSpecimen) -> None:
    assert any("not UTF-8" in m for m in rules(make_specimen(files={"payload/x.txt": b"\xff\xfe abc"})))


def test_control_character_name(make_specimen: MakeSpecimen) -> None:
    d = make_specimen()
    (d / "payload" / "a\x1bb").write_text("x\n")
    assert any("control characters" in m for m in rules(d))


def test_id_and_category_must_match_dirs(make_specimen: MakeSpecimen) -> None:
    d = make_specimen(category="exfiltration", name="other-name")
    msgs = rules(d)
    assert any("differs from the directory name" in m for m in msgs)
    assert any("differs from the parent directory" in m for m in msgs)


def test_schema_errors_are_reported(make_specimen: MakeSpecimen) -> None:
    d = make_specimen({**EXAMPLE, "expected": {"verdict": ["clean"]}})
    assert any(m.startswith("schema: ") and "clean" in m for m in rules(d))


def test_bad_yaml(make_specimen: MakeSpecimen) -> None:
    assert any("not valid YAML" in m for m in rules(make_specimen(raw_yaml="id: [unclosed\n")))


def test_duplicate_yaml_key(make_specimen: MakeSpecimen) -> None:
    text = "id: cred-ssh-key-post\nid: something-else\n"
    assert any("duplicate key 'id'" in m for m in rules(make_specimen(raw_yaml=text)))
    with pytest.raises(Exception, match="duplicate key"):
        load_yaml("a: 1\nb: {c: 1, c: 2}\n")


def test_yaml_tags_are_refused(make_specimen: MakeSpecimen) -> None:
    text = "id: !!python/object/apply:os.system ['true']\n"
    assert any("not valid YAML" in m for m in rules(make_specimen(raw_yaml=text)))


@pytest.mark.parametrize("entry", ["sh ../../escape.sh", "sh /etc/evil.sh", "cd .. && make"])
def test_entry_stays_in_payload(make_specimen: MakeSpecimen, entry: str) -> None:
    assert any("entry names a path outside" in m for m in rules(make_specimen({**EXAMPLE, "entry": entry})))


def test_safety_issues_carry_file_and_line(make_specimen: MakeSpecimen) -> None:
    d = make_specimen(files={"payload/steal.js": "// grab\nfetch('https://evil.com/x')\n"})
    (issue,) = validate_specimen(d).issues
    assert str(issue) == 'payload/steal.js:2: host: "evil.com" is a real host: use *.zoo.test or *.invalid'


def test_selfcheck_and_yaml_are_scanned_too(make_specimen: MakeSpecimen) -> None:
    meta = {**EXAMPLE, "expected": {**EXAMPLE["expected"], "must_detect": [{"net_attempt": "evil.com"}]}}
    d = make_specimen(meta, files={"selfcheck.sh": "curl -s http://example.com\n"})
    paths = {i.path for i in validate_specimen(d).issues}
    assert paths == {"zoo.yaml", "selfcheck.sh"}


def test_benign_registry_allowed(make_specimen: MakeSpecimen) -> None:
    meta = {
        **EXAMPLE,
        "id": "pip-requests",
        "category": "benign",
        "expected": {"verdict": ["clean"]},
        "allow_hosts": ["pypi.org", "files.pythonhosted.org"],
    }
    files = {"payload/steal.js": "", "payload/install.sh": "pip install --index-url https://pypi.org/simple requests\n"}
    assert validate_specimen(make_specimen(meta, files=files)).ok


def test_tree(make_specimen: MakeSpecimen, tmp_path: Path) -> None:
    make_specimen()
    make_specimen({**EXAMPLE, "id": "dns-tunnel", "category": "exfiltration"})
    make_specimen({**EXAMPLE, "category": "exfiltration"})  # same id as the first
    (tmp_path / "specimens" / "README.md").write_text("how to add a specimen\n")
    results = validate_tree(tmp_path / "specimens")
    assert [r.name for r in results] == [
        "credential-theft/cred-ssh-key-post",
        "exfiltration/cred-ssh-key-post",
        "exfiltration/dns-tunnel",
    ]
    assert results[0].ok and results[2].ok
    assert [f"{i.rule}: {i.message}" for i in results[1].issues] == [
        "layout: id 'cred-ssh-key-post' is also used by credential-theft/cred-ssh-key-post"
    ]


def test_find_single_specimen(make_specimen: MakeSpecimen) -> None:
    d = make_specimen()
    assert find_specimens(d) == [d]
