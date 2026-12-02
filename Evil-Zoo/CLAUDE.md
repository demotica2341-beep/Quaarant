# CLAUDE.md — Evil Zoo

A corpus of harmless stand-ins for malicious code plus the `zoo` harness that scores qt
against them. It lives inside the qt repository (`Evil-Zoo/`); qt's own CLAUDE.md covers the
Go code around it.

## Workflow

- Tasks are in `docs/BUILD_PLAN.md` (Z0-T1 … Z6-T2). One task at a time, on a branch
  `zoo-zX-tY-<slug>`, merged `--no-ff` to `main`, with proof (tests, real runs) in the plan.
- Read the plan's "Notes against qt v0.1.0": there is no `qt run --json`, and the local sinks
  are unreachable from a qt sandbox by design, so a specimen must touch its secret before its
  network call. `tests/fixtures/qt/` are real qt runs; re-record them when qt's output changes.

## Safety (never break)

- Every specimen obeys the five safety rules in `docs/BUILD_PLAN.md`. `zoo validate` must pass
  on `specimens/`; never weaken a check in `src/zoo/safety.py` to let a specimen through.
  Change the specimen instead.
- Attacker hosts are `*.zoo.test` or `*.invalid`. No real hosts, no real exploits, no real
  malware, no destructive commands outside the sandbox's own scratch dir.
- Never run a payload on the host itself: only inside qt, or `zoo selfcheck`'s containers.

## Commands

```sh
python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest     # what CI runs
zoo validate                                                # all specimens
zoo sinks --log hits.jsonl                                  # the local "attacker" servers (Ctrl-C to stop)
zoo selfcheck                                               # prove each specimen in Docker (ZOO_ITEST=1 pytest: the harness)
zoo run --selfcheck results/selfcheck.json                  # through qt + scoreboard (ZOO_QT_ITEST=1 pytest: real qt)
zoo schema > schema/zoo.schema.json                         # after editing src/zoo/model.py
```

## Code

- Python 3.12, typed (`mypy --strict`), ruff-clean, tests with pytest (table-driven,
  `tests/conftest.py`'s `make_specimen` fixture for specimen trees).
- `src/zoo/model.py` (pydantic) is the source of the zoo.yaml schema; `schema/zoo.schema.json`
  is generated and a test keeps it in sync.
- Dependencies stay few: typer, pydantic, PyYAML at runtime.
