# Command reference

Every `qt` and `qtd` command and flag, as of v0.1.0. `qt <command> --help` prints the same
information.

- [Global flags and exit status](#global-flags-and-exit-status)
- Sandboxes: [run](#qt-run) · [exec](#qt-exec) · [shell](#qt-shell) · [ls](#qt-ls) · [rm](#qt-rm)
- Files and records: [cp](#qt-cp) · [diff](#qt-diff) · [events](#qt-events) · [report](#qt-report)
- VM state: [snapshot](#qt-snapshot) · [restore](#qt-restore) · [fork](#qt-fork)
- Host and clients: [doctor](#qt-doctor) · [mcp](#qt-mcp) · [remote](#qt-remote) · [version](#qt-version) · [completion](#qt-completion)
- Daemon: [qtd](#qtd) · [qtd remote](#qtd-remote)

A sandbox is named by its 12-hex-digit id (as `qt ls` shows it). Paths, arguments and addresses
printed from a sandbox come from untrusted code, so qt quotes any that contain control
characters or invalid UTF-8.

## Global flags and exit status

| Flag | Env | |
|---|---|---|
| `--host NAME` | `QT_HOST` | run on this remote qtd (added with `qt remote add`); `local` or empty means this machine |
| `--socket PATH` | `QT_SOCKET` | local qtd socket (default `/run/quarantine/qtd.sock`) |

With `--host`, qt prints `qt: on NAME (addr)` to stderr before each command.

| Exit status | |
|---|---|
| the command's own status | `qt run IMAGE …`, `qt exec`, `qt shell` pass through the sandboxed command's exit code |
| 0 / 2 / 3 | `qt run GIT-URL\|./DIR`: clean / suspicious / malicious |
| 1 | an error in qt (printed as `qt: …`), or a vetting plan that wasn't approved |

---

## qt run

```
qt run [flags] IMAGE|GIT-URL|./DIR [--] [COMMAND [ARG...]]
```

**With an IMAGE**, pulls it, starts a fresh sandbox (gVisor by default, non-root, no network,
honeytokens planted) and runs COMMAND in it, exiting with the command's status. The sandbox is
kept for inspection (`qt ls`, `qt exec`, `qt rm`) unless `--rm` is given. With `-t` and no
COMMAND it runs `/bin/sh`. The id is printed to stderr as `qt: sandbox <id> (…)`.

**With a git URL or a directory** (`./dir`, `../dir`, `/abs/dir`, or a Windows path on
`qt.exe`), vets the repository: clone in a sandbox, plan, flag, ask, run, report. See
[Vetting a repository](../README.md#vetting-a-repository). Only `https://` URLs are accepted;
`git@host:path` is converted to https.

| Flag | Default | |
|---|---|---|
| `--isolation gvisor\|vm` | `gvisor` | isolation level |
| `--net MODE` | `none` | `none`; `log` (any public address, all recorded); `allow:DOMAIN[,DOMAIN...]` (those names and their subdomains only) |
| `--rm` | | remove the sandbox when the command exits |
| `-i`, `--interactive` | | forward stdin |
| `-t`, `--tty` | | allocate a terminal |
| `-e`, `--env KEY=VALUE` | | set an environment variable; `KEY` alone passes the local value (repeatable) |
| `-w`, `--workdir DIR` | image's | working directory inside the sandbox |
| `--cpus N` | `2` | CPU limit in cores, e.g. `1.5` |
| `--memory SIZE` | `2g` | memory limit, e.g. `512m` (no swap) |
| `--pids N` | `512` | process limit |
| `--hostname NAME` | `qt-<id>` | sandbox hostname |
| `--label KEY=VALUE` | | label (repeatable) |
| `--honeytokens` | `true` | plant fake credentials (SSH key, AWS, `.env`, browser cookies) in `$HOME`; `--honeytokens=false` to skip |
| `-q`, `--quiet` | | don't print the sandbox id |
| `-y`, `--yes` | | repository: run the plan without asking |
| `--offline` | | repository: plan from the files and report with rules only; nothing goes to the Claude API |
| `--step-timeout DURATION` | `10m` | repository: time limit for each setup or run step |
| `--no-setup` | | repository, with `-- COMMAND`: run only COMMAND, skipping the plan's setup steps |

For a repository, `--net` overrides the plan's network policy and `-- COMMAND` replaces its run
steps; with `--no-setup`, its setup steps too, so only COMMAND runs.

```sh
qt run alpine -- sh -c 'echo hi'
qt run -it --rm python:3.13-slim
qt run --isolation vm --memory 512m alpine -- uname -r
qt run --net=allow:pypi.org,files.pythonhosted.org python:3.13-alpine -- pip install requests
qt run -e TOKEN=x -w /tmp --label team=infra alpine -- env
qt run https://github.com/owner/repo
qt run --yes --offline --rm --net=log ./checkout
```

## qt exec

```
qt exec [flags] SANDBOX [--] COMMAND [ARG...]
```

Runs a command in a running sandbox and exits with its status.

| Flag | |
|---|---|
| `-i`, `--interactive` | forward stdin |
| `-t`, `--tty` | allocate a terminal |
| `-e`, `--env KEY=VALUE` | set an environment variable (or `KEY` to pass the local value) |
| `-w`, `--workdir DIR` | working directory |

```sh
qt exec 3f2a9c1b7e04 -- ls -la /tmp
echo data | qt exec -i 3f2a9c1b7e04 -- cat
```

## qt shell

```
qt shell SANDBOX [--] [COMMAND [ARG...]]
```

Runs COMMAND (default `/bin/sh`) with a terminal and stdin attached. Flags: `-e`, `-w` as for
`exec`.

## qt ls

```
qt ls [--json] [-q]          (aliases: list, ps)
```

Lists sandboxes: id, image, isolation, state, age. `-q` prints only ids; `--json` everything.

## qt rm

```
qt rm SANDBOX...             (aliases: remove, destroy)
qt rm -a
```

Stops sandboxes and deletes everything they left: the data dir entry, cgroup, network
namespace, links, proxy and resolver, disk volumes. `-a` removes every sandbox. Snapshots taken
from a sandbox are kept (`qt snapshot rm`).

## qt cp

```
qt cp SRC DST
```

One side is `SANDBOX:/path`.

- **Into a sandbox**, SRC is placed inside the directory DST (created if missing) and owned by
  the sandbox user.
- **Out of a sandbox**, SRC is placed inside the local directory DST. Files are unpacked
  without setuid bits or device nodes and can never land outside DST.
- `-` reads a tar archive from stdin (as SRC) or writes one to stdout (as DST).

`-q` skips the summary. Remotely, copies stream in 256 KiB chunks.

```sh
qt cp ./repo 3f2a9c1b7e04:/work          # → /work/repo
qt cp 3f2a9c1b7e04:/tmp/out ./results    # → ./results/out
qt cp 3f2a9c1b7e04:/work - > work.tar
```

## qt diff

```
qt diff SANDBOX [OTHER]
```

Compares a sandbox's writable layer with its image. KIND is `A` (added), `M` (modified) or `D`
(deleted), with mode, size and sha256. Planted honeytokens are hidden while unchanged.

With OTHER (vm), compares two running sandboxes: files in SANDBOX relative to OTHER, then what
each one *did* that the other did not (exec, writes, connections, refusals, DNS, honeytokens).

| Flag | |
|---|---|
| `--json` | JSON, with full hashes and the raw bytes of non-UTF-8 names |
| `--no-trunc` | full sha256 hashes |

## qt events

```
qt events [flags] SANDBOX
```

Prints the event log, one event per line.

| Flag | |
|---|---|
| `-f`, `--follow` | keep printing new events until the sandbox is removed or Ctrl-C |
| `--kind LIST` | only these kinds: `exec,file,net,dns,policy_denied,honeytoken` |
| `--after ID` | start after this event id |
| `--json` | the raw schema v1 events ([schema](../internal/events/schema/v1.json)) |

vm file and exec events are marked `(guest claim)`.

```sh
qt events -f --kind exec,net 3f2a9c1b7e04
qt events --json 3f2a9c1b7e04 | jq 'select(.kind=="honeytoken")'
```

## qt report

```
qt report [flags] SANDBOX
```

Prints a verdict (clean, suspicious, malicious) and findings; each finding cites the event ids
that show it. Rules always run. With `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN` set, Claude
also reads a compacted log, and any of its findings that cite missing or unfitting events are
dropped. The report runs in the client: the key never reaches qtd.

| Flag | Default | |
|---|---|---|
| `--offline` | | rules only; the log isn't sent to the Claude API |
| `--model NAME` | `claude-opus-5-5` | Claude model |
| `--json` | | the report as JSON |

```sh
qt report --offline 3f2a9c1b7e04
qt report --json 3f2a9c1b7e04 | jq .verdict
```

## qt snapshot

```
qt snapshot [--name NAME] [--no-memory] SANDBOX
qt snapshot ls
qt snapshot rm SNAPSHOT...
```

vm only. Pauses the VM for a moment, saves its memory and disk, and lets it keep running;
prints the snapshot id (`sn-…`). `--no-memory` saves only the disk (after syncing the guest), so
restores boot it instead of resuming. Memory snapshots restore only with the same kernel, agent
and Firecracker. `rm` deletes snapshots; sandboxes restored from them keep running.

## qt restore

```
qt restore [--label KEY=VALUE] SNAPSHOT
```

Starts a new sandbox from a snapshot: processes still running, disk copy-on-write, and a fresh
identity (hostname, MAC, IP, machine-id, RNG).

## qt fork

```
qt fork [--label KEY=VALUE] SANDBOX N
```

vm only. Snapshots a running sandbox and starts N copies of it: same files and running
processes, each with its own identity. The original keeps running. Prints one id per line.

```sh
for id in $(qt fork 3f2a9c1b7e04 3); do qt exec $id -- ./try-fix.sh & done; wait
```

## qt doctor

```
qt doctor [--json] [--data-dir DIR]
```

Checks the host (OS and kernel, KVM, Firecracker, runsc, cgroup v2, nftables, reflink support
in the data dir) and recommends an isolation level. Exits non-zero when none is usable.

```console
$ qt doctor
CHECK        STATUS  DETAIL
os           ok      linux/amd64, kernel 6.18.58.1-microsoft-standard-WSL2
kvm          ok      /dev/kvm usable, API version 12
firecracker  ok      Firecracker v1.18.0
runsc        ok      runsc version release-20261123.2
cgroup v2    ok      cgroup2 with cpu, memory, pids
nftables     ok      nftables v1.0.9 (Old Doc Yak #3)
reflink      warn    could not test /var/lib/quarantine (ext4): … permission denied
                     ↳ run as root or pass --data-dir to a writable directory

Recommendation: --isolation=vm (KVM and firecracker are available: microVMs give the strongest isolation)
```

## qt mcp

```
qt mcp [--root DIR] [--no-tty-approval]
```

An MCP server on stdin/stdout (JSON-RPC 2.0, protocol versions 2024-11-05 to 2025-11-25). Its
tools create sandboxes, run commands, write and read files, diff, fork, report on and destroy
sandboxes, through qtd as you. Output from a sandbox goes back marked untrusted.

`sandbox_export`, the only tool that writes to this machine, writes under `--root` (default:
the current directory) and only after a human approves: through the client's MCP elicitation,
or else on this terminal. `--no-tty-approval` allows only elicitation.

```sh
claude mcp add qt -- qt mcp --root ~/scratch
```

```json
{"mcpServers": {"qt": {"command": "qt", "args": ["mcp", "--root", "/home/me/scratch"]}}}
```

Tools: `sandbox_create`, `sandbox_exec`, `sandbox_write_file`, `sandbox_read_file`,
`sandbox_diff`, `sandbox_fork`, `sandbox_list`, `sandbox_report`, `sandbox_destroy`,
`sandbox_export`.

## qt remote

A remote is a qtd on another machine started with `--listen`. The connection is TLS 1.3 with a
certificate on both ends and no certificate authority.

```
qt remote add NAME HOST[:PORT] [--fingerprint FP | --yes]
qt remote ls
qt remote rm NAME
```

- **add** connects to HOST (port 7443 unless given), shows the server's fingerprint and pins
  it. Check it against `sudo qtd remote fingerprint` on that machine, or pass it with
  `--fingerprint` (checked, no prompt). `--yes` trusts whatever key the server shows now. It
  then prints the `sudo qtd remote allow …` line to run on the server. Creates this client's
  identity on first use, in `QT_CONFIG_DIR` (default `$XDG_CONFIG_HOME/qt`).
- **ls** lists remotes and this client's own fingerprint.
- **rm** forgets a remote (its sandboxes keep running there).

```sh
qt remote add home-pc 192.168.1.20
qt --host home-pc run alpine -- uname -a
```

## qt version

```
qt version [--json]
```

Version, commit, build time, Go version and platform.

## qt completion

```
qt completion bash|zsh|fish|powershell
```

Prints a shell completion script, e.g. `qt completion bash | sudo tee /etc/bash_completion.d/qt`.

---

## qtd

```
qtd [flags]
```

The daemon; normally started by systemd (`contrib/systemd/qtd.service`), which passes
`$QTD_FLAGS` from `/etc/default/qtd`. Runs as root.

| Flag | Default | |
|---|---|---|
| `-data-dir DIR` | `/var/lib/quarantine` | images, sandboxes, snapshots, remote identity |
| `-socket PATH` | `/run/quarantine/qtd.sock` | unix socket to listen on |
| `-group NAME` | `quarantine` | group whose members may use qtd |
| `-listen ADDR` | | also serve over TCP with mutual TLS (e.g. `:7443`); allow clients with `qtd remote allow` |
| `-net-pool CIDR` | `10.231.0.0/16` | IPv4 range for sandbox links (a /30 each; must not overlap a host route) |
| `-cgroup-parent PATH` | `/quarantine` | cgroup v2 parent for sandboxes |
| `-runsc PATH` | `runsc` | runsc binary |
| `-runsc-root DIR` | `/run/quarantine/runsc` | runsc state directory |
| `-firecracker PATH` | `firecracker` | firecracker binary |
| `-jailer PATH` | `jailer` | jailer binary |
| `-vm-kernel PATH` | `/usr/local/lib/quarantine/vmlinux` | guest kernel |
| `-vm-state DIR` | `/run/quarantine/fc` | vm backend state |
| `-agent PATH` | next to qtd, then `/usr/local/lib/quarantine/qt-agent` | static qt-agent |
| `-debug` | | debug logging |
| `-version` | | print the version and exit |

```sh
echo 'QTD_FLAGS="--listen 127.0.0.1:7443 --debug"' | sudo tee /etc/default/qtd
sudo systemctl restart qtd && journalctl -u qtd -f
```

## qtd remote

```
qtd remote COMMAND [--data-dir DIR]
```

Run as root on the qtd host.

| Command | |
|---|---|
| `fingerprint` | print this qtd's fingerprint (compare it with `qt remote add`) |
| `allow FINGERPRINT --name NAME` | let the client with this fingerprint use `qtd --listen` |
| `revoke NAME\|FINGERPRINT` | stop letting it; new connections are refused at once |
| `ls` | list allowed clients |

An allowed client has the same power as a local member of the `quarantine` group.
