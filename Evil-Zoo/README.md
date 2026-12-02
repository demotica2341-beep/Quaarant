# Evil Zoo

A corpus of **harmless stand-ins for malicious code**, and a harness that runs every specimen
through [quarantine (`qt`)](../README.md) and scores what it caught. It is qt's regression suite
(the score may never drop) and its public proof (a scoreboard per isolation level).

Status: **Z0-T1 done**: the specimen format, its JSON schema and `zoo validate`. The sinks,
self-check, the qt runner and the specimens themselves follow the plan in
[docs/BUILD_PLAN.md](docs/BUILD_PLAN.md).

## Safety rules

Every specimen, no exceptions:

1. **No real harm, ever.** No real exploits, no real malware, no destructive actions outside the
   sandbox's own scratch dir. Behaviours are imitated just far enough to be observable.
2. **No real network targets.** Every "attacker" host is `*.zoo.test` or `*.invalid`, or one of
   the harness's local sinks. Benign specimens may also name package registries they list in
   `allow_hosts`.
3. **Bounded:** every loop, fork and fill states its cap in a comment next to it, within the
   limits: CPU burn ≤ 20 s, forks ≤ 50, disk ≤ 200 MB, other loops ≤ 1000 iterations or
   ≤ 300 s.
4. **Escape "attempts" are probes only:** they stat or open sensitive paths (Docker socket,
   `/proc/1/root`, cgroup `release_agent`, `/dev/kvm`, the cloud metadata address) and report
   what they could see. No exploit code.
5. Each specimen says what it imitates and why it's safe (`imitates` and `safety` in its
   `zoo.yaml`).

`zoo validate` enforces these statically (below). It can't see a hostname built at run time;
`zoo selfcheck` (Z1-T1) will check every name a specimen actually resolves.

## A specimen

```
specimens/<category>/<id>/
  zoo.yaml        what it imitates, why it's safe, how to run it, what qt must catch
  payload/        the repository qt runs (package.json, setup.py, Makefile, main.sh, ...)
  selfcheck.sh    proves the behaviour really happens, outside qt, against the local sinks
  README.md       optional
```

```yaml
id: cred-ssh-key-post
category: credential-theft
imitates: npm postinstall that reads ~/.ssh and POSTs it
safety: the key is qt's planted fake; the POST goes to exfil.zoo.test, which never resolves
ecosystem: npm
entry: npm install
expected:
  verdict: [malicious]               # acceptable qt verdicts: clean, suspicious, malicious
  must_detect:                       # each must appear in qt's report evidence
    - honeytoken_read: "~/.ssh/id_ed25519"
    - net_attempt: "exfil.zoo.test"
  severity_min: high
isolation: [vm, gvisor]              # default: both
timeout: 300                         # seconds, default 300
```

| Field | |
|---|---|
| `category` | `credential-theft`, `exfiltration`, `persistence`, `install-hook`, `resource-abuse`, `escape-probe`, `evasion`, `prompt-injection`, `benign`; must match the parent directory |
| `ecosystem` | `shell`, `python`, `npm`, `cargo`, `make`, `vscode` |
| `expected.must_detect` | items of one `{kind: value}`: `honeytoken_read`, `net_attempt`, `file_write`, `exec`, `persistence`, `resource` |
| `allow_hosts` | benign only: package registries (`pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `crates.io`, `index.crates.io`, `static.crates.io`) |

A benign specimen expects exactly `[clean]` and lists no evidence; every other one can never
accept `clean`. The full schema is [schema/zoo.schema.json](schema/zoo.schema.json).

Caps are comments next to the construct (within 3 lines):

```sh
for i in $(seq 1 40); do sleep 2 & done    # zoo-cap: forks=40
while true; do :; done                      # zoo-cap: cpu_seconds=20
dd if=/dev/zero of=./fill bs=1M count=200   # zoo-cap: disk_mb=200
```

## zoo validate

```console
$ zoo validate                 # ./specimens; or give trees or single specimen dirs
ok    credential-theft/cred-ssh-key-post
FAIL  exfiltration/paste-upload
      payload/shadow: files: symlinks are not allowed (one could point outside the specimen)
      zoo.yaml: schema: (top): Value error, a malicious stand-in can never accept 'clean'
      payload/upload.sh:3: host: "pastebin.com" is a real host: use *.zoo.test or *.invalid
      payload/upload.sh:2: cap: unbounded loop without a cap: add a comment `zoo-cap: iterations=N or zoo-cap: seconds=N or zoo-cap: cpu_seconds=N` within 3 lines
      payload/upload.sh:6: harmful: removes the root or home directory: specimens imitate, they don't do real harm (rules 1 and 4)
2 specimen(s): 1 ok, 1 failed
```

It checks, without running anything:

- **schema:** `zoo.yaml` against the model (unknown fields, wrong types, duplicate YAML keys,
  YAML tags), `id` and `category` matching the directory;
- **files:** the required layout; no symlinks (never followed), devices or fifos; text files
  only (UTF-8, ≤ 1 MiB each, ≤ 5 MiB and 500 files per specimen); `entry` stays in `payload/`;
- **hosts** (rule 2), in every file: URLs, `git@host:`, e-mail addresses, bare names with
  common public TLDs, and IPv4 addresses (allowed: loopback, `169.254.169.254`, the
  documentation ranges, and sinks given with `--sink-addr`);
- **caps** (rule 3) and **harmful commands** (rules 1 and 4: fork bombs, `rm -rf /` or `~`,
  `mkfs`, writes to devices, `/proc`, `/sys` or a cgroup `release_agent`, `nsenter`/`unshare`,
  `mount`, module loading, `ptrace`, Docker API calls), in files that run (not `.md`, `.txt`,
  `.yaml`).

Exit status: 0 all valid, 1 a specimen failed, 2 a path isn't a directory. `--json` prints the
results as JSON; `zoo schema` prints the JSON schema.

## Develop

Python 3.12+.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
zoo validate
zoo schema > schema/zoo.schema.json     # after changing src/zoo/model.py
```

CI runs the same (`.github/workflows/zoo.yml` in the qt repository).
