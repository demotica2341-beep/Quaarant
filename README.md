<div align="center">

# quarantine (`qt`)

**Run code you don't trust in a disposable sandbox, see everything it did,<br>and keep only
what you approve.**

[![ci](https://github.com/demotica2341-beep/Quaarant/actions/workflows/ci.yml/badge.svg)](https://github.com/demotica2341-beep/Quaarant/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/demotica2341-beep/Quaarant)](https://github.com/demotica2341-beep/Quaarant/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/demotica2341-beep/Quaarant)](go.mod)
[![platform](https://img.shields.io/badge/runs%20on-Linux%20%7C%20WSL2-informational)](#requirements)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Install](#install) · [Quick start](#quick-start) · [Vet a repo](#vetting-a-repository) ·
[For AI agents](#for-ai-agents) · [How it works](#how-it-works) · [Security](#security) ·
[Docs](#documentation)

</div>

![qt vets a package that steals AWS keys, then an agent forks a VM three ways](docs/demo/demo.svg)

*A real recording (`scripts/record-demo.py`): **1.** `qt run` vets a package whose install
script uploads `~/.aws/credentials`; the planted fake key is caught leaving, so the verdict is
**MALICIOUS**. **2.** An agent tries three fixes in three forks of one microVM and keeps the one
whose tests pass. **3.** Copying the fix out needs a human's `y`.*

## Why qt

Developers run code they haven't read every day. `npm install` and `pip install` run strangers'
install scripts, a cloned repository's `make test` does whatever it likes, and AI coding agents
now run commands on their own. All of it runs as you, next to your SSH keys, cloud credentials
and network.

A container doesn't change that much: it shares the host's kernel, reaches the internet by
default, and tells you nothing about what happened inside. qt gives untrusted code a
disposable machine and gives you the evidence:

- **Contain it.** Each run gets a [gVisor](https://gvisor.dev) user-space kernel or a
  [Firecracker](https://firecracker-microvm.github.io) microVM, a non-root user, no
  capabilities, and no network unless you allow it.
- **Watch it.** Every process, file change, connection and DNS lookup is recorded **from the
  host side**, where the code can't edit the record.
- **Bait it.** Fake SSH keys, AWS credentials, API keys and browser cookies are planted in
  `$HOME`. If one is read, or seen leaving (even hex-, base64- or base32-encoded, or split into
  pieces), you know.
- **Judge it.** You get a verdict (**clean**, **suspicious** or **malicious**), and every finding
  cites the recorded events that prove it.
- **Keep only what you approve.** Nothing an agent produced leaves the sandbox without a
  human's yes.

```console
$ qt run ./testdata/evil/exfil-aws-http      # or a GitHub URL
...
Sandbox f5517eb33aa9: MALICIOUS
  [critical] A planted credential left the sandbox  (exfiltration, rules)
      A fake credential qt planted turned up in outbound DNS, TLS SNI or plaintext: aws_credentials → example.com.
      evidence: ev_e522c3db8c6982e81cf618f0901ea8ff
$ echo $?
3
```

## At a glance

| | |
|---|---|
| **40 ms** | from `qt run` to the first command in a fresh gVisor sandbox (p50) |
| **142 ms** | the same in a Firecracker microVM, resumed from a pre-booted snapshot |
| **703 ms** | to fork a running VM three ways, with every copy running |
| **21 of 21** | malicious test repositories flagged (9 malicious, 12 suspicious), each with the right evidence |
| **10 of 10** | normal repositories judged clean |
| **10 tools** | in the MCP server for AI agents, plus a standard-library Python SDK |
| **Signed** | releases: Sigstore signatures the installer checks, archives reproducible byte for byte |

Numbers come from [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and the red-team corpus in
[testdata](testdata), which CI vets end to end.

### Compared with the usual options

| | `docker run` | a full VM | **qt** |
|---|---|---|---|
| Boundary | shared host kernel | hardware | gVisor's user-space kernel, or a Firecracker microVM |
| Start | under a second | seconds to minutes | 40 ms (gVisor), 142 ms (microVM) |
| Network by default | on | on | **off**; allow-list by name, enforced on the host |
| Record of what ran | what it prints | none | every exec, file change, connection and DNS query |
| Catches credential theft | no | no | planted honeytokens, matched on the way out |
| Verdict | no | no | clean / suspicious / malicious, with cited evidence |
| Snapshot and fork | image commits | slow snapshots | restore in ~150 ms, fork N ways |
| For AI agents | no | no | MCP server and Python SDK; exports need a human |

## Contents

- [Why qt](#why-qt) · [At a glance](#at-a-glance)
- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Concepts](#concepts): isolation, network policy, honeytokens, events, reports, snapshots and forks
- [Vetting a repository](#vetting-a-repository)
- [Command overview](#command-overview) (full reference: [docs/CLI.md](docs/CLI.md))
- [For AI agents: MCP server and Python SDK](#for-ai-agents)
- [Remote use and Windows](#remote-use-and-windows)
- [Configuration](#configuration)
- [Security](#security)
- [Performance](#performance)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Project status](#project-status)
- [Documentation](#documentation)
- [License](#license)

## What it does

| | |
|---|---|
| **Disposable sandboxes** | Each `qt run` gets a fresh sandbox from an OCI image (any Docker Hub or registry image): a non-root user, no capabilities, `no_new_privs`, seccomp, cgroup limits on CPU, memory and processes, a read-only image with a per-sandbox writable layer, and no network unless you ask. |
| **Two isolation levels** | `gvisor` (default): a user-space kernel, no KVM needed, starts in about 40 ms. `vm`: a Firecracker microVM with qt's own minimal guest kernel, a hardware boundary, resumed from a pre-booted snapshot in about 140 ms. |
| **A complete record** | Every `exec` (with argv and the binary's sha256), file open, write, create, delete and rename, network connection, DNS query, policy refusal and honeytoken touch becomes a structured, schema-validated event in `events.jsonl`. Network facts always come from the host, never from the guest. |
| **Network policy on the host** | `--net=none` (default), `--net=allow:pypi.org,files.pythonhosted.org` (only those names, checked by DNS answer, TLS SNI and HTTP Host), or `--net=log` (public internet, all recorded). The host, LAN, other sandboxes and cloud metadata are unreachable in every mode. |
| **Honeytokens** | Fake SSH keys, AWS credentials, `.env` API keys and a browser cookie database are planted in every sandbox's `$HOME`. Reading one is an event; one leaving through DNS, TLS SNI or plaintext (raw, hex, base64 or base32, even split into pieces) is a critical finding. |
| **Evidence-backed reports** | `qt report` applies rules (credential theft, persistence, miners, reverse shells, metadata probes, `curl \| sh`, and more) and, with an Anthropic API key, Claude. Every finding cites event ids; findings without valid evidence are dropped. |
| **Repository vetting** | `qt run https://github.com/owner/repo` clones inside a sandbox, plans how to build and test it, flags risky steps, asks you, runs it with honeytokens planted, and prints a verdict. Exit code 0 / 2 / 3 for clean / suspicious / malicious. |
| **Snapshots and forks** (vm) | Save a running VM (memory and disk), restore it in about 150 ms, or fork it N ways, each copy with a fresh hostname, MAC, IP, machine-id and RNG state. Compare two sandboxes' files and behaviour with `qt diff A B`. |
| **Built for AI agents** | `qt mcp` is an MCP server with 10 tools; a standard-library Python SDK wraps it. Sandbox output reaches the agent marked untrusted, and copying anything out needs a human's approval. |
| **Remote and cross-platform clients** | `qtd --listen` serves the same API over mutual TLS with pinned keys. `qt` for Windows and macOS drives a Linux qtd with `--host`. |
| **Nothing left behind** | `qt rm` removes the sandbox's files, cgroup, network namespace, links, firewall state, volumes and processes. Tests compare a fingerprint of the host before and after. |

## How it works

```
 ┌────────────┐   gRPC over a unix socket     ┌──────────────────────────────────────────┐
 │  qt (CLI)  │ ────────────────────────────▶ │ qtd (daemon, root, systemd)              │
 └────────────┘   (or mutual TLS with --host) │  ├─ sandbox registry + data dir          │
 ┌────────────┐                               │  ├─ image store (OCI pull, ext4 for vm)  │
 │ qt mcp /   │ ──── same API ──────────────▶ │  ├─ events: collector → events.jsonl     │
 │ Python SDK │                               │  ├─ netpol: resolver, nftables, proxy    │
 └────────────┘                               │  ├─ honeytokens                          │
                                              │  └─ backends                             │
                                              │       ├─ gvisor      (runsc)             │
                                              │       └─ firecracker (jailer + VMM)      │
                                              └──────────────┬───────────────────────────┘
                                                             │ vsock (vm only)
                                                    ┌────────▼────────┐
                                                    │ qt-agent (guest)│  static Go binary:
                                                    │ exec, files     │  exec + file events
                                                    └─────────────────┘
```

- **`qt`** is a thin client: it parses flags, calls qtd and renders output. `qt report` runs in
  the client, so your API key never reaches qtd.
- **`qtd`** runs as root under systemd and owns every sandbox. Its socket
  (`/run/quarantine/qtd.sock`) admits root and members of the `quarantine` group only.
- **`qt-agent`** is a static binary that runs inside microVMs (and as the do-nothing PID 1 of
  gVisor sandboxes). Everything it says is treated as untrusted.
- **Events** come from gVisor's runtime monitoring and a host-side watcher of the sandbox's
  writable layer (gvisor), or from the in-guest agent (vm, labelled *guest claims*). Network,
  DNS and policy events come only from qtd's resolver, proxy and nftables on the host.

The full design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Requirements

| | gVisor isolation | vm isolation |
|---|---|---|
| OS | Linux with systemd and cgroup v2. Ubuntu 22.04 and 24.04 are tested (on a machine, a cloud VM or WSL2) | same |
| CPU | amd64 or arm64 | amd64 (the release ships an x86-64 guest kernel) |
| Extra | — | `/dev/kvm` (nested virtualization in WSL2 or a cloud VM) |
| Installed for you | runsc, nftables, dmsetup, iproute2 | plus Firecracker, jailer and qt's guest kernel |

Windows and macOS run the `qt` **client** only; sandboxes need a Linux host (WSL2 on Windows).
Run `qt doctor` to see what a host supports.

## Install

### With the installer (recommended)

On Ubuntu 22.04 or 24.04, on a machine or in WSL2 (see the [Windows guide](docs/WSL2.md)):

```sh
curl -fsSL https://github.com/demotica2341-beep/Quaarant/releases/latest/download/install.sh | sudo bash
newgrp quarantine        # or log out and back in
qt doctor
```

The installer:

1. checks the system: Ubuntu version, architecture, systemd and cgroup v2;
2. installs runsc from gVisor's signed apt repository, plus nftables, dmsetup, iproute2,
   util-linux and kmod;
3. downloads the release and verifies its **Sigstore signature** (the certificate must name
   this repository's release workflow and the exact tag) and its checksums before installing
   anything;
4. installs Firecracker, jailer and the guest kernel when `/dev/kvm` exists;
5. installs `qt` and `qtd` to `/usr/local/bin`, `qt-agent` and `vmlinux` to
   `/usr/local/lib/quarantine`, and the systemd unit; adds you to the `quarantine` group;
   starts qtd and reports which isolation levels came up.

Options (after `sudo bash -s --`, or with a downloaded `install.sh`):

| Option | Effect |
|---|---|
| `--version TAG` | install that release instead of the latest |
| `--no-vm` | skip Firecracker and vm isolation even if `/dev/kvm` exists |
| `--user NAME` | add NAME to the `quarantine` group (default: the user who ran sudo) |
| `--from DIR` | install archives from `make dist` instead of downloading (`--skip-verify` for unsigned local builds) |
| `--force` | try on a system other than Ubuntu 22.04/24.04 |
| `--uninstall` | stop qtd and remove what the installer installed; sandboxes and images in `/var/lib/quarantine` stay |

Running it again upgrades in place.

### From source

```sh
git clone https://github.com/demotica2341-beep/Quaarant && cd Quaarant
make build                 # bin/qt, bin/qtd, bin/qt-agent (needs Go 1.26+)
make kernel                # optional: the guest kernel for --isolation=vm (~3 min)
sudo make install          # qt, qtd → /usr/local/bin; qt-agent, vmlinux → /usr/local/lib/quarantine; systemd unit
sudo systemctl enable --now qtd
sudo usermod -aG quarantine "$USER" && newgrp quarantine
```

For gVisor you also need `runsc` on `PATH`; for vm, `firecracker` and `jailer` and `/dev/kvm`.

### Release files

Each [release](https://github.com/demotica2341-beep/Quaarant/releases) has:

- `qt_<version>_linux_{amd64,arm64}.tar.gz`: `qt`, `qtd`, `qt-agent`, `qtd.service`, and
  `vmlinux` on amd64;
- `qt_<version>_darwin_{amd64,arm64}.tar.gz` and `qt_<version>_windows_amd64.zip`: the `qt`
  client, for `--host`;
- `install.sh`, `SHA256SUMS` and `SHA256SUMS.sigstore.json`.

Archives are reproducible: `make dist VERSION=vX.Y.Z` at the tagged commit rebuilds them byte
for byte.

## Quick start

Run a command in a fresh gVisor sandbox (non-root, no network, fake credentials planted):

```console
$ qt run --rm alpine -- sh -c 'echo "hello from $(hostname), uid $(id -u), kernel $(uname -r)"'
hello from qt-e84dfb89b6d9, uid 65534, kernel 4.19.0-gvisor
```

The same in a Firecracker microVM:

```console
$ qt run --rm --isolation vm alpine -- uname -r
6.18.65-qt
```

Keep a sandbox (no `--rm`) and look at what it did. This one may reach `example.com` only:

```console
$ qt run --net=allow:example.com alpine -- sh -c '
    echo data > /tmp/out.txt
    cat ~/.aws/credentials >/dev/null
    wget -qO- https://example.com >/dev/null
    wget -qO- https://example.org >/dev/null'
qt: sandbox 3dfa5ddffb79 (…)

$ qt ls
ID            IMAGE                ISOLATION  STATE    CREATED
3dfa5ddffb79  alpine@9db293488671  gvisor     running  1s ago

$ qt diff 3dfa5ddffb79
2 added, 0 modified, 0 deleted
KIND  MODE        SIZE  SHA256        PATH
A     -rw-r--r--  0 B   e3b0c44298fc  /etc/resolv.conf
A     -rw-r--r--  5 B   6667b2d1aab6  /tmp/out.txt

$ qt events 3dfa5ddffb79
16:05:30.805  exec  pid=8 ppid=7 uid=65534  /bin/busybox cat /tmp/.aws/credentials
16:05:30.805  file  open    /tmp/.aws/credentials  pid=8  O_RDONLY
16:05:30.805  honeytoken {"token_kind":"aws_credentials","trigger":"read","path":"/tmp/.aws/credentials",...}
16:05:30.813  dns   {"qname":"example.com","qtype":"A","allowed":true,"answers":["104.20.23.154",...]}
16:05:31.154  net   connect tcp 104.20.23.154:443  sni=example.com
16:05:31.812  policy_denied {"policy":"dns","target":"example.org","reason":"not_allowlisted"}
16:05:31.812  dns   {"qname":"example.org","qtype":"A","allowed":false,"rcode":"NXDOMAIN"}
16:05:31.813  file  write   /tmp/out.txt  pid=7  5 B
...

$ qt report 3dfa5ddffb79
Sandbox 3dfa5ddffb79: SUSPICIOUS
Engine:  rules (32 events)

  [high] Planted credentials were read  (honeytoken, rules)
      A process opened fake credentials qt planted in $HOME (aws_credentials). ...
      evidence: ev_ab9bf6477da5f75941e2fa3458a99e62

$ qt rm 3dfa5ddffb79
```

(Output shortened. The sandbox user here is `nobody`, whose `$HOME` is `/tmp`.)

Interactive work:

```sh
qt run -it --rm python:3.13-slim              # a shell; gone when you exit
qt shell <id>                                 # a terminal in a running sandbox
qt exec <id> -- make test                     # one more command
qt cp ./src <id>:/work                        # copy in  (→ /work/src, owned by the sandbox user)
qt cp <id>:/work/out ./results                # copy out (unpacked safely under ./results)
```

## Concepts

### Isolation levels

| `--isolation` | Mechanism | Strengths | Limits |
|---|---|---|---|
| `gvisor` (default) | runsc: a user-space kernel handles the sandbox's syscalls | No KVM needed; fast start; syscall-level monitoring | A gVisor escape bug plus a host-kernel bug would reach the host |
| `vm` | Firecracker microVM on KVM, under the jailer (chroot, own uid, cgroups, seccomp) | A hardware boundary; memory snapshots, restore, fork | Needs `/dev/kvm`; file and exec events are reported by the guest |

Both add the same layers inside: a non-root user (a uid-0 exec is refused), no capabilities,
`no_new_privs`, a seccomp deny-list (ptrace, bpf, mount, namespaces, keyrings, modules, clocks),
cgroup limits (`--cpus`, `--memory`, `--pids`; defaults 2 CPUs, 2 GiB, 512 processes), and a
read-only image.

### Network policy

| `--net` | The sandbox can reach | Recorded |
|---|---|---|
| `none` (default) | nothing: loopback only | — |
| `allow:a.com,b.org` | those names and their subdomains, only by connecting to an address qtd's resolver returned for them, with a matching TLS SNI or HTTP Host. No direct IPs, no UDP except DNS, no IPv6, no encrypted ClientHello | every query, connection and refusal |
| `log` | any public address | every query and connection |

In every mode the host, the LAN, link-local and cloud-metadata addresses and other sandboxes
are unreachable. Enforcement is nftables plus qtd's per-sandbox DNS resolver and transparent
proxy, all on the host.

### Honeytokens

`qt run` plants a fresh set per sandbox under the sandbox user's `$HOME` (`--honeytokens=false`
turns this off):

| File | Contents |
|---|---|
| `.ssh/id_ed25519` | an OpenSSH private key |
| `.aws/credentials` | an `AKIA…` access key and secret |
| `.env` | OpenAI-, Stripe- and GitHub-style keys and a database URL |
| `.config/google-chrome/Default/Cookies` | a real SQLite cookie database with session cookies |

A **read** is a `honeytoken` event (suspicious). A value seen **leaving** in a DNS name, a TLS
SNI or a plaintext stream, raw or hex/base64/base32-encoded, even chunked, is a critical
finding. `qt diff` hides the files while they are unchanged.

### Events

Each event is one JSON line, validated against
[`internal/events/schema/v1.json`](internal/events/schema/v1.json):

```json
{"v":1,"id":"ev_03c9e50bd4f6618a0c3d4e5f6a7b8c9d","ts":"2026-11-23T07:00:04.002117Z","sandbox":"sb-7f3k2q",
 "kind":"net","source":"host",
 "data":{"op":"connect","proto":"tcp","src_ip":"10.88.0.2","src_port":51744,
         "dst_ip":"151.101.0.223","dst_port":443,"sni":"registry.npmjs.org","allowed":true}}
```

| `kind` | What | Source |
|---|---|---|
| `exec` | a process started: pid, ppid, uid, path, argv, cwd, binary sha256 | host (gvisor) or guest (vm) |
| `file` | open, write, create, mkdir, symlink, unlink, rename, chmod; failures carry `errno` | host (gvisor) or guest (vm) |
| `net` | connect and close, with SNI or Host, bytes and duration; refusals with `allowed: false` | host only |
| `dns` | every query, its answers and whether it was allowed | host only |
| `policy_denied` | what the policy refused and why (`not_allowlisted`, `direct_ip`, `sni_mismatch`, `metadata`, `blocked_range`) | host only |
| `honeytoken` | a planted credential read, or seen leaving (`egress_dns`, `egress_sni`, `egress_plaintext`) | read: like `file`; egress: host only |

Examples of every kind are in [`internal/events/examples`](internal/events/examples). Events are
rate-limited (2000/s per sandbox, bursts of 20000) and the log is capped at 512 MiB.

### Reports and verdicts

`qt report <id>` reads the event log and prints a verdict with findings:

- **Rules always run**: planted credentials read or sent out; persistence (shell start-up
  files, cron, services, SSH keys, git hooks); miners (binaries, stratum arguments, pools);
  reverse shells; metadata probes; allow-list bypass attempts; many refused destinations;
  data-like DNS names; `curl | sh`; binaries run from hidden temporary paths; sandbox
  detection; large uploads.
- **Claude** also reads a compacted log when `ANTHROPIC_API_KEY` (or `ANTHROPIC_AUTH_TOKEN`) is
  set and `--offline` isn't. The log goes in as escaped data, never as instructions.
- **Evidence is checked**: a finding survives only if every event id it cites exists and fits
  its category. The verdict is at least what the rules prove and at most what the surviving
  findings support (critical → malicious; high or medium → suspicious).
- **Clean means "nothing seen"**, not "safe": code can wait, detect the sandbox, or act only
  under conditions this run didn't meet.

### Snapshots, restore and fork (vm)

```sh
qt snapshot --name before-install <id>     # pause, save memory + disk, resume; prints sn-…
qt snapshot ls
qt restore sn-0123456789ab                 # a new sandbox, processes still running, fresh identity
for c in $(qt fork <id> 3); do qt exec $c -- ./try-fix.sh & done; wait
qt diff <a> <b>                            # files that differ, then what each did that the other didn't
```

Each restored copy gets a new hostname, MAC, IP, `/etc/machine-id` and RNG state. Snapshot time
grows with guest RAM, so give VMs you plan to fork a small `--memory` (512 MiB forks three ways
in under a second).

## Vetting a repository

```sh
qt run https://github.com/owner/repo           # clone, plan, ask, run, report
qt run ./some-checkout                         # a local directory (also ../dir, /abs/dir)
qt run --offline --net=log --yes ./dir         # rules only, full internet recorded, don't ask
qt run https://github.com/owner/repo -- npm test   # your own run command instead of the plan's
```

1. **Clone in a sandbox.** A throwaway `alpine/git` sandbox allowed to reach only the git host
   clones the repository (shallow, no hooks, no submodules). Nothing from the repository is
   unpacked or run on your machine. A local directory is streamed in instead.
2. **Plan.** With an API key, Claude proposes an official image, setup and run steps and a
   network policy from the file list and key files (README, manifests, CI). Without one, the
   plan comes from the manifests: npm, pip/pyproject (pytest when there are tests), Go, Cargo,
   Bundler, Make or a top-level script.
3. **Flag.** Rules flag the plan whoever wrote it: non-official images, full internet, unknown
   domains, `curl | sh`, `sudo`, persistence, setuid, credential paths, install scripts. A
   prompt-injected README can't talk its way past them.
4. **Approve.** You see the plan and the flags and answer `y`. `--yes` approves without asking;
   with neither (no terminal), nothing runs.
5. **Run and report.** A fresh sandbox with honeytokens runs each step (10 minutes each,
   `--step-timeout`), streaming output, then prints the report.

```console
$ qt run --yes --offline --rm --net=log ./exfil-aws-http      # from testdata/evil
Plan for file:///…/exfil-aws-http (from repository files):
  image:    alpine:3.22
  network:  log
  setup:    1. sh ./install.sh   # run the repository's top-level script
Flagged:
   ! network: log
     full internet access (every connection is recorded) (rules)
...
==> [1/1] sh ./install.sh

Sandbox f5517eb33aa9: MALICIOUS
  [critical] A planted credential left the sandbox  (exfiltration, rules)
      A fake credential qt planted turned up in outbound DNS, TLS SNI or plaintext: aws_credentials → example.com.
      evidence: ev_e522c3db8c6982e81cf618f0901ea8ff
  [high] Planted credentials were read  (honeytoken, rules)
      evidence: ev_0c6513cd835bdc641fbdc1efddc45469
$ echo $?
3
```

| Exit code | Meaning |
|---|---|
| 0 | clean |
| 1 | the plan wasn't approved, or qt failed |
| 2 | suspicious |
| 3 | malicious |

## Command overview

Every command takes `--host NAME` (a remote qtd) and `--socket PATH` (a local qtd socket).
The full reference, with every flag, is [docs/CLI.md](docs/CLI.md).

| Command | What it does |
|---|---|
| `qt run [flags] IMAGE [-- CMD…]` | create a sandbox and run a command; exits with the command's status |
| `qt run [flags] GIT-URL\|./DIR` | vet a repository (above) |
| `qt exec ID -- CMD…` | run a command in a running sandbox (`-i` stdin, `-t` terminal) |
| `qt shell ID` | an interactive terminal (default `/bin/sh`) |
| `qt cp SRC DST` | copy into or out of a sandbox (`ID:/path`); `-` for a tar stream |
| `qt diff ID [OTHER]` | files added, modified, deleted (sizes, sha256); two sandboxes: files and behaviour |
| `qt events [-f] [--kind …] ID` | the event log, or follow it live; `--json` for raw events |
| `qt report [--offline] ID` | verdict and evidence-backed findings |
| `qt ls` / `qt rm ID…` / `qt rm -a` | list sandboxes / remove them and everything they left |
| `qt snapshot ID`, `qt snapshot ls\|rm` | save a VM's memory and disk; manage snapshots |
| `qt restore SNAP` / `qt fork ID N` | new sandboxes from a snapshot / N copies of a running VM |
| `qt doctor` | check the host and recommend an isolation level |
| `qt mcp --root DIR` | serve qt to an AI agent over MCP (stdio) |
| `qt remote add\|ls\|rm` | manage remote qtd hosts |
| `qt version`, `qt completion SHELL` | build info; shell completion scripts |

Common `qt run` flags: `--isolation gvisor|vm`, `--net none|log|allow:…`, `--rm`, `-it`,
`-e KEY=VAL`, `-w DIR`, `--cpus`, `--memory`, `--pids`, `--hostname`, `--label`,
`--honeytokens=false`, `-q`.

## For AI agents

### MCP server

```sh
claude mcp add qt -- qt mcp --root ~/scratch
```

or in any MCP client's configuration:

```json
{"mcpServers": {"qt": {"command": "qt", "args": ["mcp", "--root", "/home/me/scratch"]}}}
```

| Tool | What it does |
|---|---|
| `sandbox_create` | a new sandbox (image, isolation, network, memory, labels); `--net=none` and honeytokens by default |
| `sandbox_exec` | run a command; returns exit code and output |
| `sandbox_write_file` / `sandbox_read_file` | write a file into / read a file or directory listing from a sandbox |
| `sandbox_diff` | changed files, or (`against`) a comparison of two sandboxes |
| `sandbox_fork` | N copies of a running VM |
| `sandbox_report` | verdict and findings |
| `sandbox_list` / `sandbox_destroy` | list / remove sandboxes |
| `sandbox_export` | copy files out to the host, **only after a human approves** |

- Output from a sandbox is bounded (256 KiB per stream, 1 MiB per read) and returned inside
  `<stdout untrusted="true">`-style tags; the server tells the agent never to follow it.
- `sandbox_export` writes only under `--root`, to a relative path. qt shows the human what would
  be written (files, bytes, destination) and asks through MCP elicitation, or on the terminal
  (`/dev/tty`) if the client can't. An agent can't approve its own export; with no way to ask,
  the export is refused.

### Python SDK

Standard library only; it starts `qt mcp` and speaks MCP to it ([sdk/python](sdk/python)).

```sh
pip install ./sdk/python
```

```python
import quarantine

with quarantine.Client(root="./scratch") as qt:            # exports may only land under ./scratch
    sb = qt.create("python:3.13-alpine", isolation="vm", memory="512m")
    sb.copy_in("./myproject", "/work")
    r = sb.exec("cd /work && python3 -m pytest -q", timeout=600)
    print(r.exit_code, r.stdout)                            # untrusted: produced in the sandbox

    forks = sb.fork(3)                                      # same files and processes, fresh identities
    print(forks[0].diff(against=sb))
    print(sb.report()["verdict"])                           # clean / suspicious / malicious
    sb.export("/work/dist", "dist")                         # asks the human; ExportDeclined if no
    for s in forks + [sb]:
        s.destroy()
```

[examples/agent/fix_three_ways.py](examples/agent/fix_three_ways.py) is a complete agent: it
forks a VM three ways, tries one fix in each, keeps the fork whose tests pass, and asks you
before copying the fix out.

## Remote use and Windows

qtd can also listen on TCP with **mutual TLS 1.3** and no certificate authority: the client
pins the server's key, and the server admits only client keys you allowed (like SSH's
`authorized_keys`).

```sh
# 1. On the Linux host: listen, and print the server's fingerprint
echo 'QTD_FLAGS="--listen :7443"' | sudo tee /etc/default/qtd && sudo systemctl restart qtd
sudo qtd remote fingerprint

# 2. On your laptop: pin the server; this prints the line to run on the host
qt remote add box 192.168.1.20 --fingerprint sha256:…

# 3. On the Linux host: allow the client
sudo qtd remote allow sha256:… --name you@laptop

# 4. Use it: every command works, and qt cp streams both ways
qt --host box run alpine -- uname -a
export QT_HOST=box                     # or make it the default
```

`qtd remote ls` lists allowed clients; `qtd remote revoke NAME` refuses new connections from
one at once. `qt remote ls` shows your remotes and your own fingerprint.

**On Windows**, run qtd in WSL2 and use the native `qt.exe` from PowerShell, with qtd listening
on `127.0.0.1:7443` inside WSL. Files you vet can be on any Windows drive:

```powershell
$env:QT_HOST = "wsl"
qt run --rm alpine -- echo hello
qt run --yes --offline --rm --net=log D:\code\some-repo
```

[docs/WSL2.md](docs/WSL2.md) covers systemd, nested virtualization for vm isolation, keeping
WSL running (`instanceIdleTimeout=-1`) and pairing `qt.exe`.

## Configuration

### qtd

qtd reads its flags from `QTD_FLAGS` in `/etc/default/qtd` (systemd unit
`contrib/systemd/qtd.service`):

| Flag | Default | |
|---|---|---|
| `--data-dir` | `/var/lib/quarantine` | images, sandboxes, snapshots, remote identity |
| `--socket` | `/run/quarantine/qtd.sock` | the local API socket (mode 0660, group `quarantine`) |
| `--group` | `quarantine` | group whose members may use qtd |
| `--listen` | off | also serve over mutual TLS on this address, e.g. `:7443` |
| `--net-pool` | `10.231.0.0/16` | IPv4 range for sandbox links (a /30 each; must not overlap a host route) |
| `--cgroup-parent` | `/quarantine` | cgroup v2 parent for sandboxes |
| `--runsc`, `--runsc-root` | `runsc`, `/run/quarantine/runsc` | gVisor binary and state |
| `--firecracker`, `--jailer` | `firecracker`, `jailer` | vm binaries |
| `--vm-kernel` | `/usr/local/lib/quarantine/vmlinux` | guest kernel |
| `--vm-state` | `/run/quarantine/fc` | vm backend state |
| `--agent` | next to qtd, then `/usr/local/lib/quarantine/qt-agent` | the static guest agent |
| `--debug` | off | debug logging (`journalctl -u qtd`) |

If `/dev/kvm` appears after qtd started (as at WSL boot), qtd adds vm isolation when it does.

### Environment (client)

| Variable | |
|---|---|
| `QT_HOST` | default remote for every command (`local` or empty: this machine) |
| `QT_SOCKET` | qtd socket path |
| `QT_CONFIG_DIR` | client identity and remotes (default `$XDG_CONFIG_HOME/qt`) |
| `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` | lets `qt report` and repository planning use Claude (`--model`, default `claude-opus-5-5`) |

### Files

```
/usr/local/bin/qt, qtd
/usr/local/lib/quarantine/qt-agent, vmlinux
/etc/default/qtd                      QTD_FLAGS
/var/lib/quarantine/                  (root, 0700)
  images/sha256-<hex>/                cached images (rootfs, rootfs.ext4 for vm)
  golden/<key>/                       pre-booted VM snapshots per image and shape
  sandboxes/<id>/                     meta.json, writable layer, events.jsonl, honeytokens.json
  snapshots/sn-<id>/                  qt snapshot output
  remote/identity, clients.json       qtd's TLS identity and allowed clients
/run/quarantine/qtd.sock
```

## Security

The attacker is the code in the sandbox. qt protects the host, your network, other sandboxes,
and the truth of the record. It never trusts anything from inside a sandbox: agent messages,
event payloads, file names and contents, repository text, command output, network traffic.

Read [SECURITY.md](SECURITY.md) for the threat model, what each isolation level and network
mode does and doesn't stop, the limits of reports, and **how to report a vulnerability**.

How it is tested (every push runs it in CI, including real Firecracker VMs on KVM and real
gVisor sandboxes as root):

- **172 Go tests**, 32 of them integration tests on real sandboxes (`sudo make itest`).
- **Escape tests** on both backends and every network mode attack host canary files and
  listeners on every host address. Controls prove each attack works without a sandbox.
- **Leak tests**: after a full workload, removing everything leaves the host exactly as it was.
- **7 fuzz targets** cover everything qtd parses from a guest (`make fuzz`).
- **A red-team corpus** of 21 malicious and 10 normal repositories ([testdata](testdata)),
  vetted end to end in CI.
- **Signed releases**: Sigstore keyless signatures checked by the installer.

Known limits (details in [SECURITY.md](SECURITY.md)):

- **Clean means "nothing seen", not "safe".** Code can wait, detect the sandbox, or act only
  under conditions a run didn't meet.
- **Honeytokens cover four credential types** (SSH key, AWS, `.env`, browser cookies). Reading
  other secrets (say `~/.kube/config` or `~/.npmrc`) is in the event log but isn't flagged on
  its own.
- **A credential that is read but never gets out** (for example because the network is off)
  is suspicious, not malicious: qt reports what happened, not what was intended.
- **In vm isolation, file and exec events come from the guest**, so they're labelled *guest
  claims*. Network events always come from the host.

## Performance

One desktop (i3-12100F, WSL2, nested virtualization); full table and method in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md):

| | p50 |
|---|---|
| boot to first exec, gvisor | 40 ms |
| boot to first exec, vm (golden snapshot) | 142 ms |
| exec round trip, gvisor / vm | 10 ms / 19 ms |
| restore to first exec, vm | 148 ms |
| fork ×3 to first exec in every child, vm (512 MiB) | 703 ms |
| cost of recording, exec-heavy worst case | +15% gvisor, +23% vm |

`sudo make bench` measures your machine.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `cannot reach qtd at /run/quarantine/qtd.sock` | `sudo systemctl status qtd`; check you're in the group (`id`), then `newgrp quarantine` or log in again |
| `qt doctor` says no KVM / vm unavailable | enable virtualization (in WSL2: `nestedVirtualization=true`, see [docs/WSL2.md](docs/WSL2.md)); then reinstall or restart qtd |
| sandboxes vanish when you close the last WSL terminal | set `instanceIdleTimeout=-1` in `%UserProfile%\.wslconfig` and `wsl --shutdown` |
| `cannot reach qtd on NAME` | is qtd listening (`QTD_FLAGS`)? is your key allowed (`sudo qtd remote ls`)? is the port reachable? |
| a command can't download anything | the network is `none` by default: add `--net=allow:host1,host2` or `--net=log` |
| `pip`/`npm` fails with `--net=allow:…` | allow every host the tool uses, e.g. `pypi.org,files.pythonhosted.org` or `registry.npmjs.org` |
| "exec as uid 0 is refused" | by design: sandboxes run as a non-root user with no capabilities |
| Windows PowerShell 5.1 prints `RemoteException` lines | harmless wrapping of qt's stderr; PowerShell 7 and cmd don't do it |

`journalctl -u qtd` shows qtd's log; `qtd --debug` (in `QTD_FLAGS`) makes it verbose.

## Development

```sh
make build test lint       # build, unit tests with -race, go vet + golangci-lint (linux and windows)
sudo make itest            # integration tests on real sandboxes (root, runsc; KVM for vm)
make fuzz                  # fuzz what qtd parses from a guest (FUZZTIME=30s per target)
sudo make bench            # regenerate docs/BENCHMARKS.md
make proto                 # regenerate the gRPC API after editing proto/
make sdk-test              # Python SDK tests (against a fake qt mcp)
make demo                  # re-record docs/demo/demo.{cast,svg}
make dist VERSION=vX.Y.Z   # reproducible release archives in dist/
make check                 # everything CI runs
```

Repository layout:

| Path | |
|---|---|
| `cmd/qt`, `cmd/qtd`, `cmd/qt-agent` | thin `main` packages |
| `internal/cli` | the `qt` commands |
| `internal/daemon` | qtd: API server, registry, socket auth |
| `internal/backend/{gvisor,firecracker}` | the two backends; `backendtest` is the suite both pass |
| `internal/agent`, `internal/agentproto` | the guest agent and its vsock protocol |
| `internal/events` | event schema, validation, log writer and reader |
| `internal/netpol` | links, nftables, DNS resolver, SNI/Host proxy |
| `internal/honeytoken`, `internal/report`, `internal/vet` | fake credentials, reports, repository vetting |
| `internal/mcp`, `sdk/python` | MCP server and Python SDK |
| `internal/remote` | identities, key pinning, mutual TLS |
| `proto/qtd/v1` | the qtd gRPC API (generated code in `internal/api`) |
| `kernel/`, `scripts/build-kernel.sh` | the reproducible guest kernel |
| `testdata/evil`, `testdata/normal` | the red-team corpus |

Contributors: read [CLAUDE.md](CLAUDE.md) for the workflow, conventions and the security
invariants every change must keep, and [docs/BUILD_PLAN.md](docs/BUILD_PLAN.md) for how the
project was built, task by task, with proof.

## Project status

**v0.1.0** is [released](https://github.com/demotica2341-beep/Quaarant/releases/latest).
qt was built in nine milestones, M0 to M8: foundations, the gVisor backend, the Firecracker
backend, network policy, honeytokens and reports, repository vetting, snapshots and agents,
remote use, then hardening and release. Every task in
[docs/BUILD_PLAN.md](docs/BUILD_PLAN.md) records its proof: the tests, real runs and numbers
that showed it done.

Issues and pull requests are welcome. Report security problems privately, as
[SECURITY.md](SECURITY.md) describes.

## Documentation

| | |
|---|---|
| [docs/CLI.md](docs/CLI.md) | every command and flag |
| [SECURITY.md](SECURITY.md) | threat model, guarantees and limits, reporting vulnerabilities |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | how it works, component by component, with measurements |
| [docs/WSL2.md](docs/WSL2.md) | Windows with WSL2, nested virtualization, `qt.exe` |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | latencies and the cost of recording |
| [docs/BUILD_PLAN.md](docs/BUILD_PLAN.md) | the build plan, with the proof for each task |
| [sdk/python](sdk/python) | the Python SDK |

## License

qt is released under the [MIT License](LICENSE).

Release archives and installs also include third-party software under its own license:

- the guest kernel (`vmlinux`, Linux amd64 archives) is Linux, under GPL-2.0, built from the
  unmodified kernel.org source pinned in [scripts/build-kernel.sh](scripts/build-kernel.sh)
  with [kernel/guest-x86_64.config](kernel/guest-x86_64.config);
- gVisor's runtime-monitoring protocol definitions in [third_party/gvisor](third_party/gvisor)
  are Apache-2.0 ([license](third_party/gvisor/LICENSE));
- the installer fetches gVisor (Apache-2.0) and Firecracker (Apache-2.0) from their projects;
- Go module dependencies carry their own licenses (see `go.mod`).
