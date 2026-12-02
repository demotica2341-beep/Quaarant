Real `qt` v0.1.0 runs of `tests/specimens/` (2026-12-02, WSL, both isolation levels), recorded
by `zoo run tests/specimens --selfcheck ...`: each run's `qt.log` (the `qt run` command, exit
status and output), `report.json` (`qt report --offline --json`) and `events.jsonl`
(`qt events --json`). The npm runs keep only their non-file events (npm reads ~2500 of its own
files; none of them matter to the score). `tests/test_score.py` scores these; `tests/test_qtrun.py`
replays them through a fake qt.
