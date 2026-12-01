# quarantine (`qt`)

**Run code you don't trust in a disposable sandbox, see everything it did, and keep only what
you approve.**

qt runs a repository, a package's install script or an AI agent's command inside a gVisor
sandbox or a Firecracker microVM. It records every process, file change, connection and DNS
lookup from the host side, plants fake credentials to catch theft, enforces a network policy,
and gives you a verdict (clean, suspicious or malicious) where every finding points at the
recorded events behind it.

![qt vets a package that steals AWS keys, then an agent forks a VM three ways](docs/demo/demo.svg)

*The demo is a real recording (`scripts/record-demo.py`):*

1. *`qt run` vets a package whose install script uploads `~/.aws/credentials`. The planted fake
   key is caught leaving: **MALICIOUS**.*
2. *An agent tries three fixes in three forks of one microVM, and keeps the one whose tests
   pass.*
3. *Copying the fix out needs a human's `y`.*

## Install

Ubuntu 22.04 or 24.04, on a machine or in WSL2 ([Windows guide](docs/WSL2.md)):

```sh
curl -fsSL https://github.com/demotica2341-beep/Quaarant/releases/latest/download/install.sh | sudo bash
newgrp quarantine        # or log out and back in
```

The installer:

- verifies the release's Sigstore signature and checksums before installing anything;
- installs gVisor from its signed apt repository, plus Firecracker and qt's guest kernel when
  `/dev/kvm` exists;
- starts `qtd` and adds you to the `quarantine` group.

To build from source instead: `make build && sudo make install` (Go 1.26+; `make kernel` for vm
isolation).

## Use it

```sh
qt run alpine -- sh -c 'echo hello'                  # a fresh sandbox: non-root, no network
qt run --isolation vm alpine -- uname -r             # a Firecracker microVM instead of gVisor
qt run --net=allow:pypi.org,files.pythonhosted.org python:3.13-alpine -- pip install requests
qt run https://github.com/owner/repo                 # vet a repository: plan, approve, run, report
qt run ./some-checkout                               # ...or one you already cloned

qt ls                       qt shell <id>             qt exec <id> -- make test
qt cp ./src <id>:/work      qt cp <id>:/work/out .    qt diff <id>
qt events -f <id>           qt report <id>            qt rm <id>
qt snapshot <id>            qt restore <snap>         qt fork <id> 3        qt diff <a> <b>
```

- **`qt report`** applies qt's rules, and with `ANTHROPIC_API_KEY` set, also Claude. Every
  finding cites event ids; findings without evidence are dropped, and the verdict can't fall
  below what the rules found.
- **Network** is `none` by default. `allow:` admits named hosts only, checked by DNS answer,
  TLS SNI and HTTP Host. `log` allows the public internet and records everything. The host,
  the LAN and cloud metadata are never reachable.
- **`qt doctor`** checks the host: kernel, cgroups, runsc, KVM, Firecracker, nftables.

## For AI agents

- **`qt mcp --root DIR`** is an [MCP](https://modelcontextprotocol.io) server. Its tools create
  sandboxes, run commands, move files, fork, diff, report and destroy. For example:

  ```sh
  claude mcp add qt -- qt mcp --root ~/scratch
  ```

  Output from a sandbox reaches the agent marked untrusted. The one tool that writes to your
  machine (`sandbox_export`) asks you first.
- **Python SDK** ([sdk/python](sdk/python)): standard library only.

  ```python
  import quarantine
  with quarantine.Client() as qt:
      sb = qt.create("python:3.13-alpine", isolation="vm", memory="512m")
      forks = sb.fork(3)          # same files and running processes, fresh identities
  ```

- **Example:** [examples/agent/fix_three_ways.py](examples/agent/fix_three_ways.py) is a complete
  agent that tries three fixes in three forks.

## Use it from another machine

```sh
# on the Linux host:   echo 'QTD_FLAGS="--listen :7443"' | sudo tee /etc/default/qtd && sudo systemctl restart qtd
# on your laptop:      qt remote add box 192.168.1.20      (pins the server's key; prints the line to allow you)
# on the Linux host:   sudo qtd remote allow sha256:... --name you@laptop
qt --host box run alpine -- uname -a                  # every command, including qt cp, streams over mutual TLS
```

Windows and macOS builds of `qt` are clients for `--host`; sandboxes run on Linux.

## How well it holds

| | |
|---|---|
| Isolation | gVisor by default; Firecracker microVMs (KVM) with `--isolation vm`. What each stops and doesn't: [SECURITY.md](SECURITY.md) |
| Tested against | Escape canaries (host files and every host address) on both backends and every network mode; a leak test showing nothing is left after `rm`; fuzzing of everything qtd reads from a guest; a red-team corpus of 21 malicious and 10 normal repos |
| Speed (one desktop, WSL2) | Sandbox to first command: gVisor 40 ms, vm 142 ms. vm restore 148 ms, fork ×3 0.7 s. Recording costs +15–23% on an exec-heavy loop. [docs/BENCHMARKS.md](docs/BENCHMARKS.md) |

## Documentation

- [SECURITY.md](SECURITY.md): threat model, what each isolation level and network mode stops,
  and reporting
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how it works, component by component
- [docs/WSL2.md](docs/WSL2.md): Windows with WSL2, including nested virtualization
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): measured latencies and the cost of recording
- [docs/BUILD_PLAN.md](docs/BUILD_PLAN.md): how it was built, task by task, with proof
- [sdk/python](sdk/python): the Python SDK

## Develop

```sh
make build test lint       # unit tests and lint (go vet, golangci-lint, also GOOS=windows)
sudo make itest            # integration tests: real sandboxes (root, runsc; KVM for vm)
make fuzz                  # fuzz the agent protocol
sudo make bench            # docs/BENCHMARKS.md
make check                 # everything CI runs
```
