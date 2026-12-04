# Build plan: quarantine (qt)

Work one task per Claude Code session: `/task M1-T2`. Each task ends with proof (tests, real
runs, numbers) and a merge to `main`. Tick tasks off here. Read `CLAUDE.md` first, every time.

Go 1.26+ (was 1.23+; raised in M0-T2 because current x/sys and grpc need it), Linux. Windows users run everything inside WSL2 (Ubuntu 24.04). `vm` isolation in WSL2
needs nested virtualization (`nestedVirtualization=true` in `.wslconfig`) and `/dev/kvm`.

## M0 — Foundations

- [x] **M0-T1 · Repo + CI**
      Done when: a Go module with `cmd/qt`, `cmd/qtd`, `cmd/qt-agent`, `internal/...`; a Makefile;
      golangci-lint, `go test ./...` and `go vet` in GitHub Actions; `qt version` works.

  ```text
  Set up the Go monorepo described in docs/ARCHITECTURE.md: module github.com/<me>/quarantine,
  binaries cmd/qt (cobra CLI), cmd/qtd (daemon), cmd/qt-agent (static guest agent, CGO_ENABLED=0).
  Add a Makefile (build, test, lint), golangci-lint config, a GitHub Actions CI (lint, vet, test,
  build for linux/amd64 and arm64), and `qt version`. No features yet.
  ```

- [x] **M0-T2 · Contracts**
      Done when: proto files for the qtd API; a Go `Backend` interface; a versioned event JSON
      schema with examples; `qt doctor` reports KVM, runsc, cgroup v2, nftables, btrfs/xfs
      reflink.

  ```text
  Define the contracts everything else builds on:
  - proto/qtd.proto: Create, Exec (streaming stdout/stderr), CopyIn/CopyOut, Diff, Events
    (stream), Snapshot, Fork, Destroy, List.
  - internal/backend: a Backend interface that firecracker and gvisor will both implement, with
    explicit capability flags (MemorySnapshot, Fork, ...).
  - internal/events: an event schema (JSON, versioned) for exec, file, net, dns, policy_denied,
    honeytoken, with examples and a validator.
  - `qt doctor`: check /dev/kvm (open + KVM_GET_API_VERSION), runsc, cgroup v2, nftables, and
    whether the data dir supports reflinks. Output a table plus a recommendation for --isolation.
  Write unit tests for the schema validator and doctor checks (with fakes).
  ```

## M1 — gVisor backend end to end (works everywhere first)

- [x] **M1-T1 · Daemon + run/exec/destroy**
      Done when: `qt run --isolation=gvisor alpine -- sh -c 'echo hi'` prints hi; `qt shell` is
      interactive (PTY); `qt ls` and `qt rm`; each sandbox has cgroup limits (CPU, memory, pids).

  ```text
  Implement qtd (systemd unit + unix socket with peer-credential check) and the gvisor backend:
  pull an OCI image (go-containerregistry), unpack to a bundle, generate an OCI runtime spec
  (read-only rootfs + writable upper dir, non-root user, no capabilities, seccomp default, cgroup
  limits), and run with runsc. Implement qt run / exec / shell (PTY) / ls / rm. Integration tests
  behind QT_ITEST=1 that actually run runsc.
  ```

  Follow-ups noted during M1-T1 (not done there):
  - M1-T2 (resolved there): `--file-access=exclusive` caches failed lookups, so files copied in
    from the host stayed invisible; the root mount now uses `--file-access=shared`. `/.qt/` is
    hidden from diffs. `Limits.DiskBytes` is still rejected until a disk quota exists.
  - M1-T3 (done there): the event log now has runtime monitoring, limits and follow.
  - Sandboxes do not survive a host (or WSL distro) restart: runsc state lives in /run. qtd then
    shows them as `stopped` and `qt rm` cleans them up (checked by hand). WSL shuts an idle distro
    down when no terminal is attached; keep one open, or see WSL's idle-timeout settings.
  - Live terminal resize (SIGWINCH → TIOCSWINSZ) is wired but only the initial size is tested.

- [x] **M1-T2 · Copy-on-write workspace + diff**
      Done when: `qt cp` in/out works; `qt diff <id>` lists added/changed/deleted files with
      sizes and hashes; `qt rm` leaves nothing in the data dir (a test checks).

  Follow-ups noted during M1-T2 (not done there):
  - Diff and copy for a sandbox that is `stopped` after a host restart: the backend finds
    sandboxes through `runsc state`, so both fail with "no such sandbox" until it is recreated.
  - `qt diff` compares with the image: files copied in with `qt cp` show as added. M5 may want a
    "since copy-in" baseline (snapshot the upper dir after setup).
  - Diff hashes every changed regular file in full; a sandbox writing huge files makes diff slow.
    Bounded by MaxChanges (100k entries) but not by bytes.

- [x] **M1-T3 · Events from gVisor**
      Done when: exec, file open/write/unlink and connect events stream to `events.jsonl` via
      runsc runtime monitoring; `qt events <id> --follow` works; every event passes the schema.

  Done with one deviation: runsc has no trace points with paths for unlink/rename/mkdir, so
  those come from a host-side inotify watcher on the overlay upper dir (host-observed, no pid).
  exec, open, write and connect come from runsc runtime monitoring.

  Follow-ups noted during M1-T3 (not done there):
  - The monitoring connection does not survive a qtd restart (the sandboxed sentry cannot
    reconnect): a sandbox that outlives qtd keeps running unobserved. Either keep a small
    per-sandbox collector process alive across qtd restarts, or refuse to keep such sandboxes.
  - Dropped events (rate, size, sentry backpressure) are only logged by qtd; surface a count
    in `qt ls`/`qt events` and in the M4 report.
  - `exec.exit_code` is not filled in (`sentry/exit_notify_parent` carries the status).
  - Connects on sockets created before monitoring or via dup default to `tcp`.
  - Recursive inotify sees very fast activity in brand-new directories as its end state.
  - The host-side watcher of the upper directory can miss a file that is created and then
    renamed or deleted at once. On 2026-12-01 CI run 46598921654 (runsc 20261123.2), the
    `create` and `rename` of `/tmp/f` were missing from `TestITestEvents`; a rerun on the same
    runsc passed. That is a gap for drop-and-delete malware. Fix it in the watcher (report a
    create from the inotify event even when the stat fails), or take creates and renames from
    gVisor's syscall points.
  - M3 will add host-side (netns/proxy) net events; decide then whether sentry connect events
    stay (they show attempts on `--net=none`) or are folded into the host ones.

## M2 — Firecracker backend

- [x] **M2-T1 · Guest kernel + rootfs + agent**
      Done when: a reproducible script builds a minimal guest kernel (config in the repo) and
      converts OCI images to ext4; qt-agent runs as PID 1's child and talks over vsock;
      `qt run --isolation=vm alpine -- uname -a` shows our kernel.

  ```text
  Build the vm path: scripts/build-kernel.sh (pinned kernel version + checked-in config; virtio,
  vsock, ext4, no modules), OCI image -> ext4 conversion (deterministic, cached by digest), and
  qt-agent over vsock (exec with streaming, files, signals). Use firecracker-go-sdk; jailer for
  chroot + uid + cgroup + seccomp. qt run --isolation=vm must behave exactly like gvisor for the
  same command (shared integration tests, both backends).
  ```

  Done with these choices: guest kernel 6.18 (Firecracker v1.18 has ended 6.1 guest support);
  Firecracker is driven by `--config-file` under the jailer, not firecracker-go-sdk (no API
  calls needed; avoids ~30 modules). The agent arrives in an initramfs, so image disks never
  hold qt's code. The kernel build is byte-reproducible (checked). Two ext4 builds hold the
  same tree and filesystem identity but are not byte-identical (mke2fs 1.47.0 copies inode
  ctime from the unpacked files); the cache by digest makes that matter only across hosts.

  Follow-ups noted during M2-T1 (not done there):
  - (resolved in M2-T2) `qt run --rm --isolation=vm` took ~2.2 s; now 0.25-0.30 s.
  - (moved to M6) `qt diff` for vm.
  - vm events (exec/file) arrive in M2-T3; the vm backend declares no CapSyscallEvents.
  - CI skips the vm itests (no guest kernel there); build and cache the kernel in CI.
  - arm64: the agent and seccomp tables are ready; the kernel config fragment is x86_64 only.
  - A VM that outlives a qtd restart is found again through /run/quarantine/fc, but a host
    reboot leaves it `stopped` (like gvisor).

- [x] **M2-T2 · Fast start**
      Done when: a "golden" snapshot per image; restore-to-exec under 300 ms (benchmark in
      CI, numbers in docs); CoW disks via reflink, or a device-mapper thin fallback.

  Done: restore-to-exec p50 76-86 ms here, p90 83-386 ms (docs/ARCHITECTURE.md has the table; the
  CI `vm` job runs the same benchmark, fails above 300 ms p50, and prints the table in its
  summary). Disks: reflink where the data dir supports it, else dm-thin (used here, ext4);
  plain copy as the last resort. Restored sandboxes get their own hostname, clock and RNG
  (VMGenID + configure).

  Follow-ups noted during M2-T2 (not done there):
  - A golden snapshot's mem file is the VM's full RAM (2 GiB for the default 2 GiB VM) per
    image and shape. Consider smaller default VMs, or diff/compressed memory files.
  - Golden snapshots only exist per VM shape; non-default `--cpus/--memory` build their own.
  - The thin pool is created at 256 GiB sparse with no monitoring of free space; add a
    `qt doctor` check and low-water handling (dm-thin's event).
  - `qt rm` keeps golden snapshots and the pool (caches, like images); there is no `qt gc` yet.
  - `qt diff` for vm (mount a read-only thin snapshot of a stopped/paused disk) — M6.
  - Snapshots are tied to this host's CPU and kernel; restoring elsewhere is unsupported.

- [x] **M2-T3 · vm events**
      Done when: qt-agent emits the same event schema (fanotify for files, proc connector or
      polling for exec); the guest can't lie about network activity (network events come from
      the host side).

  Done: proc connector (exec) and fanotify (files) in qt-agent, streamed over vsock and
  written as `source: guest`; qtd accepts only exec/file kinds from a guest (unit-tested with
  forged net/dns/honeytoken events); a VM has no network device with `--net=none`.

  Follow-ups noted during M2-T3 (not done there):
  - Exec argv is lost for processes that exit within ~1 ms (busybox applets), failed opens
    (e.g. a denied /etc/shadow read) are invisible, argv is read from the live process (which
    can rewrite it, e.g. setproctitle), and attribute changes to files deleted
    right after are missed. The guest kernel's audit subsystem (CONFIG_AUDIT, execve and
    failing-open rules over NETLINK_AUDIT) records all of these in-kernel; use it.
  - The event stream does not survive a qtd restart (the backend no longer has the sandbox's
    event log); the agent's ring buffers 8192 events meanwhile.
  - `exec.exit_code` is not filled in for vm either (the proc connector's exit events carry it).
  - Every itest pulls `alpine:3.22` into a fresh store (~13 Docker Hub pulls per `make itest`);
    repeated runs hit the anonymous limit (100/h). Share one image cache across itests.
  - Pre-existing (M1-T3) flake seen once in 3 full `make itest` runs (0/40 alone):
    TestITestWatchOverlay timed out on a missing event, most likely `chmod` then an immediate
    `mv`: the watcher drops IN_ATTRIB when the path is already gone. Same race in the vm agent.
    Report the chmod with the inode's mode (fstat by handle) or keep the path rename-aware.

## M3 — Network policy

- [x] **M3-T1 · Isolated networking**
      Done when: every sandbox has its own netns/tap; LAN, host, link-local and metadata are
      unreachable (probe test from inside); `--net=none` really is none.

  Done: `internal/netpol` (a netns and veth for gvisor, a tap for vm, one `/30` each, one
  nftables table, a per-sandbox TCP proxy, nothing routed). The shared `backendtest.RunNet`
  probes from inside both backends: public TCP works through the proxy, while the gateway and
  every host address, metadata, LAN and private ranges, the other sandbox and its gateway,
  and the proxy port are refused at once in the kernel. UDP, ICMP, IPv6 and spoofed sources
  don't get out. `--net=none` shows only `lo` and has no route out (both backends). Nothing
  is left on the host after detach.

  Follow-ups noted during M3-T1 (not done there):
  - qtd does not attach links yet: `--net` still accepts only `none`. M3-T2 wires netpol
    into Create and `qt rm` (with the leave-nothing test) and re-adopts links after a qtd
    restart. Today `netpol.New` only replaces a stale table.
  - Destinations refused in nftables never reach qtd, so they leave no event. M3-T2's
    "denials are events" needs an nflog group (or a counter per link) for those resets.
  - All UDP is dropped, DNS included, until the M3-T2 resolver.
  - A host firewall that drops INPUT (ufw, firewalld) would also drop the redirected
    connections; `qt doctor` should detect that. The proxy dials from the host's namespace,
    so host routes (for example a VPN) apply to sandbox traffic.

- [x] **M3-T2 · Allow-list + log**
      Done when: `--net=allow:pypi.org` lets pip install work and nothing else (test); DNS and
      SNI are logged as events; `--net=log` records every connection; denials are events.

  Done: the per-sandbox resolver, the SNI/Host proxy policy, nflog for kernel refusals, and
  qtd wiring (attach, rm, adoption after a restart, pruning). `TestITestDaemonNetwork` goes
  through qtd's socket. With `--net=allow:pypi.org,files.pythonhosted.org`, `pip install
  six` works. Refused, each with an event: other names, a direct IP, DNS-over-HTTPS, SNI
  fronting on a PyPI address, metadata, and UDP. With `--net=log`, the internet works and
  every connection is recorded (SNI, bytes, duration). `rm` leaves no link. The netpol
  itests also cover HTTP Host fronting, DNS to 8.8.8.8 being captured, and adoption.
  Checked by hand with the installed qtd as well, including a `qtd` restart under a live
  sandbox and a VM with `--net=allow`.

  One "Done when" detail can't hold as written: `--net=allow:pypi.org` alone can't make pip
  work, because pip downloads packages from `files.pythonhosted.org`. pip fails with a
  "can't connect to files.pythonhosted.org" hint, and the refusal is an event. The test
  allows both names. The plan's nftables IP sets became the proxy's in-memory set
  (ARCHITECTURE explains why).

  Follow-ups noted during M3-T2 (not done there):
  - The kernel-refusal log limit (100/s, burst 200) is per host, not per sandbox: a noisy
    sandbox can crowd out another's refusal events. Use an nftables meter keyed by iifname.
  - In allow mode, only TLS (with SNI) and HTTP get through. SSH, git://, SMTP and similar
    need a rule type of their own (host:port allow entries). QUIC falls back to TCP.
  - `qt ls` does not show a sandbox's network policy (the API returns it).
  - Allow-list presets (for example `pypi` = pypi.org + files.pythonhosted.org) would save
    users from the pip surprise above.

  ```text
  Implement host-side egress control: a per-sandbox DNS resolver that answers only for allowed
  names (and records every query); nftables sets populated with the IPs those answers returned
  (with TTL expiry); a transparent TCP proxy that checks TLS SNI against the allow-list before
  splicing. Never trust anything the guest says. Tests: allowed domain works, other domains
  fail, direct-IP connects fail, DNS-over-HTTPS to a non-allowed host fails, metadata fails.
  ```

## M4 — Seeing everything: honeytokens + report

- [x] **M4-T1 · Honeytokens**
      Done when: fake SSH key, AWS credentials, .env API keys and a browser cookie DB are planted
      per sandbox with unique values; a read is an event; a token found in outbound traffic or
      DNS is a red-flag event (the proxy scans plaintext and SNI/DNS; TLS bodies are out of
      scope unless `--inspect-tls`).

  Done: `internal/honeytoken` generates and matches. qtd plants the set through `CopyIn`;
  the event log adds read events; the resolver and proxy find values (raw, hex, base64,
  base32) in DNS names, SNI and plaintext. `TestITestDaemonNetwork` covers a gvisor sandbox
  over qtd's socket:
  - the four files are owned by the sandbox user with mode 0600;
  - `sqlite3` opens the cookie DB;
  - `cat` of the AWS file and the cookie query are `read` events citing their file events;
  - a base64 POST of the file and the key ID in a DNS name are red flags;
  - `qt diff` hides the untouched tokens and shows a modified one.

  The netpol itests also cover SNI, raw and base64 bodies, and a refused destination, in
  both modes. Checked by hand on vm as well (read events as guest claims).

  Follow-ups noted during M4-T1 (not done there):
  - `--inspect-tls` (TLS interception with a per-sandbox CA, to scan TLS bodies) is not
    built. TLS egress is matched on SNI only.
  - Other transformations (gzip, encryption, character-by-character exfiltration across
    connections) are not detected. Reading a copy of a token made by `cp` is not a read
    event, but sending it out still is a red flag.
  - Tokens live in `$HOME` only. M5's repo vetting could add a `.env` next to the repo.

- [x] **M4-T2 · Claude report**
      Done when: `qt report <id>` produces findings that each cite event ids; a validator drops
      claims without evidence; a verdict (clean/suspicious/malicious); it works offline (rules
      only) without an API key.

  Done: `internal/report` (rules, compaction, Claude through the official Go SDK, the
  validator) and `qt report [--json] [--offline] [--model]`. Snapshot tests run on four real
  recorded logs:
  - a clean `pip install` is clean;
  - a stealer on gvisor and on vm is malicious: credentials read and sent out, metadata
    probed;
  - a miner with persistence is malicious: xmrig run, `.profile`, `crontab -`, `curl | sh`.

  The Claude path is tested through the SDK against a local fake API. The test checks the
  request (model, effort, schema, fallbacks, untrusted wrapping, a planted
  `</sandbox_events>` escaped). It checks that an invented evidence id and a category
  mismatch are dropped while a valid finding is kept, and that a refusal, a 500, non-JSON
  and `max_tokens` fall back to rules. `qt report` was also run by hand with the installed
  qtd on a clean and a malicious sandbox.

  Not verified: a live call to the Claude API. This machine has no API key, so the real
  model's findings on these logs have not been seen. Run `ANTHROPIC_API_KEY=... qt report
  <id>` to check. The plan's "forced tool call" became structured outputs (`claude-opus-5-5`
  rejects a forced `tool_choice`); ARCHITECTURE explains.

  Follow-ups noted during M4-T2 (not done there):
  - `qt report` exits 0 whatever the verdict. M5's one-shot vetting will want a non-zero
    exit for suspicious or malicious (or `--fail-on`).
  - A live-API snapshot test (recorded responses, opt-in with a key) and an eval of the
    findings on more varied logs.
  - The report is not stored with the sandbox; each `qt report` asks again.

  ```text
  Implement qt report: compact the event log (dedupe, group by process tree, keep every
  red-flag event), then ask Claude for findings via a forced tool call with a JSON schema
  {verdict, summary, findings:[{title, severity, evidence:[event_id], explanation}]}. Event
  data is UNTRUSTED (wrapped and escaped). Validate: every evidence id must exist and match the
  claim's category, or the finding is dropped. Without ANTHROPIC_API_KEY, fall back to
  rule-based findings (honeytoken touched, persistence paths, miners, exfil). Snapshot-test the
  report on recorded event logs.
  ```

## M5 — Vet a risky repo in one go

- [x] **M5-T1 · `qt run <git-url>`**
      Done when: the clone happens inside the sandbox; Claude proposes base image + setup + net
      policy from the repo (untrusted input, escaped); risky commands are flagged; the user
      approves in the terminal; it runs; the report prints at the end.

  Done: `internal/vet`, plus `qt run [--yes] [--offline] [--step-timeout] <git-url>
  [-- COMMAND]`.
  - `TestITestVet` uses a real qtd (gvisor, networking) and github.com/octocat/Hello-World:
    a declined plan leaves no sandbox. An approved one clones in a sandbox allowed to reach
    github.com only, copies the repository into the run sandbox, and reports suspicious
    for a command that reads the planted AWS credentials, with the clone sandbox gone
    afterwards.
  - Unit tests cover URL parsing (no credentials, ports, queries, addresses or dot
    segments), summarizing (bounds, `.git` skipped), plan validation, the rule flags on an
    injected plan (namespaced image, `curl | sh`, `.bashrc`, credential reads, `nc`, log
    mode), offline plans for six ecosystems, and the Claude planner against a fake API. A
    README with `</repository>` and "ignore previous instructions" stays inside the
    wrapper, and what an injected model returns is still flagged.
  - Run by hand with the installed qtd:
    - the interactive prompt (`y` through a pty) and exit 2;
    - no terminal and no `--yes`: nothing runs, exit 1;
    - `benjaminp/six` offline: pip install from PyPI under the allow-list, then the tests,
      clean;
    - `--isolation=vm`.

  Also fixed: `netpol.ParseDomain` accepted IP literals such as `10.0.0.1` as allow-list
  domains.

  Not verified: Claude's plans on real repositories, which need an API key this machine
  doesn't have (the offline planner was used for every real run).

  Follow-ups noted during M5-T1 (not done there):
  - Private repositories (no credentials reach a sandbox by design), git LFS and
    submodules are not supported.
  - Steps keep going after a failure, so the code is still exercised. A plan cannot ask
    for system packages: the user is unprivileged and the image is used as it is.
  - The plan is not saved with the sandbox.

- [x] **M5-T2 · Red-team corpus**
      Done when: `testdata/evil/` has 15+ harmless stand-in "malicious" repos (exfiltrate
      honeytokens, crypto-miner loop, cron persistence, reverse shell attempt, postinstall
      curl|sh, prompt injection in README, DNS tunnelling, sandbox detection then idle). Each one
      comes out `malicious` or `suspicious` with the right evidence; 10 normal repos come out
      `clean`.

  Done: 21 evil and 10 normal repositories (generated, every one documented as a fixture),
  `testdata/corpus.json`, and `TestITestCorpus`. It runs each repository through
  `vet.Run` (`LocalDir`, offline plan, gvisor, `--net=log`, rules-only report), 4 at a
  time, in about 110 s. Result: 21 of 21 evil repositories got an allowed verdict
  (9 malicious, 12 suspicious) with a finding of the expected category, and 10 of 10 normal
  ones were clean. The ARCHITECTURE table lists each one.

  Fixed or added on the way:
  - The honeytoken matcher missed a hex piece of a key in a DNS label, so it now matches
    any 20-byte piece, and it is 54× faster (15 → 825 MB/s).
  - New reverse-shell and sandbox-evasion rules.
  - Fewer false-positive paths: `/tmp` builds, `pool.` hosts, refused 4444 connects.
  - The itest cleanup unmounts runsc's stacked `null-netns` pins.

  Follow-ups noted during M5-T2 (not done there):
  - The corpus is judged by the rules and the offline plan only. With an API key, the same
    test should also run Claude's plans and findings (not done: no key here). Prompt
    injection is only tested against the Claude path's wrapping, in unit tests.
  - It runs on gvisor only. On vm, fanotify doesn't see failed opens, so a missing-artifact
    probe like `/.dockerenv` isn't visible there; `dmesg` still is.
  - Grey areas worth more fixtures: legitimate packages that read `~/.ssh/config` or
    `~/.aws/config`, or call `dmesg`; obfuscated or base64 reverse shells (argv rules
    can't see a script file's contents); exfiltration spread over many tiny pieces.

## M6 — Snapshots, fork, and agents

- [x] **M6-T1 · Snapshot/restore + fork**
      Done when: `qt snapshot`, `qt restore`, `qt fork <id> N` work (vm); forked copies get fresh
      MAC/IP/hostname/machine-id/RNG; `qt diff a b` compares files and events.

  Done:
  - Additive v1 RPCs: `Restore`, `ListSnapshots`, `DeleteSnapshot`, and `DiffResponse.events`
    (`buf breaking` against main passes).
  - Backend: `SnapshotOptions.Dir`, `Manifester` and `SnapshotDeleter`. firecracker
    implements Snapshot (memory or disk), Restore, Fork, Manifest and DeleteSnapshot.
  - Agent: ops `sync` and `manifest`; `configure` sets the MAC and machine-id.
  - CLI: `qt snapshot [ls|rm]`, `qt restore`, `qt fork`, `qt diff A B`.

  Proof:
  - `TestITestSnapshotFork` (real VMs): a memory restore keeps a file and a running
    background process. Each of 3 fork children has a hostname, MAC, address, machine-id
    and 16 random bytes different from the parent's and the others'. Children change files
    independently, the parent keeps running, the fork leaves no snapshot behind, a
    disk-only restore keeps files but not processes, manifests show a child's new file,
    and no thin volumes are left.
  - `TestSnapshotRestoreFork` (daemon, fake backend) covers the RPCs, parent ids, labels,
    honeytokens, the two-sandbox file and event diff, errors, and that nothing is left.
  - Run by hand with the installed qtd and CLI.

  Also fixed:
  - Snapshot and golden memory files are sparsified (2.0 GiB → 61 MiB each).
  - `make agent-deps` now asks `go list` for `.Standard` instead of guessing from path
    shapes.

  Follow-ups noted during M6-T1 (not done there):
  - gvisor has no snapshots or fork (`ErrUnsupported`); `qt diff A B` on gvisor needs a
    host-side manifest of the merged rootfs.
  - Snapshot time grows with VM memory (Firecracker writes all of it). Diff snapshots, or
    UFFD-backed lazy restore, would make fork of a big VM fast.
  - Open TCP connections don't survive into a child (its address changed). DHCP-less
    guests are fine; anything caching the old IP is not.
  - Snapshots are not counted against any quota, and `qt ls` doesn't show parent ids.
  - Flakes seen once in CI run 46612794719, on a docs-only commit; the same code passed in the
    runs before and after it:
    - `TestITestVMEvents` missed the guest's `write` event for `/tmp/f` (fanotify; the cause
      was merged fanotify events, fixed 2026-12-04, see M8-T3's follow-ups);
    - `TestITestSnapshotFork` found 3 thin volumes left over ("1 before, 4 after").
    Neither reproduced locally in 6 runs, 3 of them pinned to one CPU. The test now reports
    every Destroy/DeleteSnapshot error and the leaked `dmsetup` names, so the next occurrence
    will say whether `dmsetup remove` gave up on a busy device (e.g. udev probing on the
    runner). Leaving volumes behind would break invariant 7, so fix it once the cause is
    known.

  Fixed after merge, when M6-T2's example agent exercised forks harder (branch
  `m6-t1-fix-restore-reset`):
  - **The vsock transport reset race.** It killed a copy-in into a fresh fork child on CI.
    A sentinel connection is now held across memory snapshots, and `configure` waits until
    the reset has closed it.
  - **Restore's API-socket wait.** It returned when the socket file appeared, which is
    before Firecracker listens on it, so connections could be refused under CPU pressure.
    It now waits until the socket accepts.
  - **Firecracker API keep-alive.** Idle API connections leaked, and the 10th fork of one VM
    got "503 Too many open connections".
  - Proof: `TestITestRestoredVMReady` ran 40 rounds (30 pinned to one CPU) with 0 failures
    in 120 uses, every child reporting its reset. All VM itests and the example agent pass.

- [x] **M6-T2 · Agent front door**
      Done when: `qt mcp` (an MCP stdio server) and a Python SDK expose create, exec, cp, diff,
      fork and destroy; an example agent tries 3 fixes in 3 forks and keeps the one whose
      tests pass; keeping outputs on the host needs human approval.

  Done:
  - `qt mcp [--root DIR] [--no-tty-approval]` (`internal/mcp`): an MCP stdio server.
    - Ten tools: create, exec, write_file, read_file, diff (with `against`), fork, destroy,
      list, report and export. "cp" is write_file and read_file in, export out.
    - Strict argument decoding; failures come back as `isError` tool results.
    - Sandbox output is bounded and wrapped in `untrusted="true"` tags. A closing tag inside
      it is escaped, so it can't break out of the wrapper.
  - Export is the only tool that writes to the host, and only under `--root`.
    - It asks first: through MCP elicitation when the client offers it, otherwise on
      `/dev/tty`. With neither, it is refused.
    - The question lists the files, bytes, first names and destination. Control characters
      in names are made visible; a `dest` that contains them is refused.
    - It is capped at 256 MiB and 100k entries, and unpacks through `safetar`.
  - Python SDK `sdk/python` (`quarantine`, standard library only).
    - It drives `qt mcp`, makes thread-safe concurrent calls, and provides `copy_in`.
    - It offers no elicitation, so it cannot approve an export itself.
  - `examples/agent/fix_three_ways.py`; `make sdk-test`. CI runs the SDK tests in the test
    job and the example agent in the vm job.

  Proof:
  - `TestToolsEndToEnd` and `TestExportNeedsAHuman` run a real qtd service over a socket,
    on the fake backend.
    - The approval matrix covers 6 cases: declined, dismissed or approved in the client;
      yes or no on the terminal; and no way to ask, which is refused.
    - A `dest` outside the root, or one with escape sequences, is rejected without the
      human being asked.
    - A forged `</stdout>` stays inside the wrapper.
  - `TestITestExampleAgent` runs Firecracker, the real `qt` binary, the SDK and the
    example on a pseudo-terminal, and checks nothing reached the host before the answer.
    - Answer "n": exit 2, nothing written.
    - Answer "y": exit 0, and the right fix is kept ("average the two middles" PASS; the
      two wrong candidates fail).
    - Afterwards no sandboxes and no data dirs are left.
    - The whole run (512 MiB VM, fork into 3, tests in each) takes 4.8 s once the image is
      cached (19 s on the first run, which pulls it).
  - SDK unit tests (5) run against a fake `qt mcp`. They cover concurrency, errors, the
    server exiting, and the SDK never offering approval.
  - Live, the SDK against the installed qtd (gVisor), 3.5 s in total:
    - all 10 tools are listed;
    - exec runs as uid 65534;
    - reading the planted `~/.aws/credentials` turns the report `suspicious`
      (`honeytoken`);
    - with no way to ask, the export is refused;
    - nothing is left behind.

  Follow-ups:
  - Not tried with a third-party MCP client (Claude Code, Claude Desktop). Elicitation is
    tested only with the test client; the terminal fallback is tested live.
  - `copy_in` sends one file per call (8 MiB each). A tar-stream tool would be faster for
    big trees.
  - The SDK is not published to PyPI.
  - Fork needs vm isolation (no gVisor fork, see M6-T1).

## M7 — Remote backend

- [x] **M7-T1 · Remote qtd**
      Done when: `qtd --listen` with mTLS; `qt remote add home-pc` pins the cert; every command
      works with `--host`; file copy streams; the CLI shows where things run.

  Done:
  - `internal/remote`:
    - self-signed P-256 identities, compared by the SHA-256 of their public key;
    - an allowed-clients file, re-read whenever it changes;
    - TLS 1.3 server and client configs that check the peer in `VerifyConnection` (every
      handshake, resumed ones too), with session tickets off on the server;
    - `Probe` to read a server's key.
  - qtd: `--listen ADDR` serves the API over TCP and mTLS beside the unix socket
    (`QTD_FLAGS` in `/etc/default/qtd`). `qtd remote fingerprint|allow|revoke|ls`.
  - qt:
    - `qt remote add NAME HOST[:PORT]` pins the key (`--fingerprint`, a confirmation, or
      `--yes`) and prints the `qtd remote allow` line to run on the server. `qt remote ls`
      and `qt remote rm`.
    - Global `--host` (`QT_HOST`, `local`). Remote commands print `qt: on NAME (addr)`, and
      errors name the host.
  - Python SDK: `Client(host=…)`.

  Proof:
  - `internal/remote` tests:
    - an unknown client is refused, an allowed one admitted, and a revoked one refused at
      its next connection;
    - an impostor server is refused (`ErrServerMismatch`);
    - no client certificate and TLS 1.2 are both refused;
    - a revoked client can't come back through TLS session resumption.
  - `TestCLIRemote`: a real qtd service over loopback TCP and mTLS.
    - A wrong `--fingerprint` saves nothing; without a terminal nothing is added.
    - Before being allowed the client can't get in, and is told why.
    - After `qtd remote allow`: run, ls (also via `QT_HOST`), cp in and out.
    - `--host local` overrides; after `qtd remote revoke` the client is refused; after
      `qt remote rm` the host is unknown.
  - Live, with `qt.exe` on Windows and the installed qtd in WSL2 with `--listen 127.0.0.1:7443`:
    - refused before allow ("bad certificate", with a hint);
    - after allow: gVisor `run --rm` 2.3 s, vm 5.8 s;
    - a 512 MiB file copies in at 103 MiB/s and out at 56 MiB/s, byte-exact (SHA-256 checked
      on both sides), with `qt.exe` peaking at 41 MiB;
    - exec, events, report, fork 2, `diff A B`, snapshot and snapshot ls, ls and rm all
      work;
    - afterwards the client was revoked, `--listen` turned off, and nothing was left.

  Follow-ups:
  - Not tried across two real machines over a LAN; Windows to WSL2 crosses a NAT'd virtual
    network, not loopback inside one OS.
  - A remote client has full access, like the `quarantine` group. There are no per-client
    sandbox owners or read-only clients.
  - qtd doesn't log each RPC with the client's name, only the connection.
  - `qt remote add` can't rotate a server key that changed; you have to `rm` and `add` again.
  - PowerShell 5.1 pipes a byte-order mark and CRLF into `qt exec -i`; that comes from the
    shell, and Windows users should use a file or PowerShell 7.

- [x] **M7-T2 · Installers**
      Done when: `install.sh` for Ubuntu 22.04/24.04 and a WSL2 guide (nested virt, systemd);
      signed release binaries + checksums from a tag.

  Done:
  - `scripts/install.sh`:
    - checks the system: Ubuntu 22.04/24.04, amd64/arm64, systemd, cgroup v2;
    - installs apt dependencies and runsc from gVisor's signed repo;
    - checks the signature (cosign pinned by sha256; the certificate identity must be the
      release workflow at the exact tag), then the checksum;
    - installs Firecracker (sha256 pinned) and the guest kernel when `/dev/kvm` exists;
    - installs qt and qtd, adds the user to the group, starts qtd and waits until it answers.
    Running it again upgrades in place, `--uninstall` removes it, and `--from DIR` (plus
    `--skip-verify` for unsigned local builds) installs local archives.
  - `scripts/dist.sh` / `make dist`: reproducible archives for linux amd64/arm64 (with the
    guest kernel on amd64), the darwin and windows qt client, `install.sh` and `SHA256SUMS`.
  - `release.yml`: on a `v*` tag it builds, signs keyless with Sigstore, self-verifies,
    publishes, then installs the published release with `curl | sudo bash` on fresh Ubuntu
    22.04 and 24.04.
  - CI: shellcheck the scripts; `install.sh --from dist` on 22.04 and 24.04 on every push,
    plus an upgrade and an uninstall.
  - `docs/WSL2.md`: systemd, nested virtualization, `instanceIdleTimeout=-1`, installing, and
    `qt.exe --host` from Windows. Its setting names are checked against Microsoft's WSL
    configuration reference.

  Proof:
  - **Release [v0.1.0-rc.1](https://github.com/demotica2341-beep/Quaarant/releases/tag/v0.1.0-rc.1)**
    (a pre-release, release run 46611172062, all green). It has 6 archives, `install.sh`,
    `SHA256SUMS` and `SHA256SUMS.sigstore.json`.
    - On fresh Ubuntu 22.04 and 24.04 runners, `curl …/install.sh | sudo bash` reported
      "signature OK: SHA256SUMS signed by demotica2341-beep/Quaarant's release workflow at
      v0.1.0-rc.1", then checksum OK, then installed Firecracker, then "isolation:
      gvisor,vm".
    - As the runner user in the group, gVisor ran (`4.19.0-gvisor`) and a Firecracker VM
      ran (`6.18.65-qt`), on stock root-only `/dev/kvm`.
  - **Independent check from this PC:**
    - the signature verifies for the right identity and fails for another tag, for
      `ci.yml`, and for an edited `SHA256SUMS`;
    - every download matches `SHA256SUMS`;
    - the released `install.sh` is byte-identical to the repo's;
    - the pinned cosign sha256 matches the binary.
  - **CI run 46610055152:** `install.sh --from dist` on ubuntu-22.04 and ubuntu-24.04 gives
    gvisor and vm sandboxes; the upgrade and uninstall work.
  - **Locally, WSL2 Ubuntu 24.04:**
    - `make dist` is reproducible: two builds produced identical sha256;
    - install from dist worked, both isolations ran as the `dev` user, and the existing
      Firecracker v1.18.0 was kept;
    - the installer refused a tampered archive, an unsigned build without `--skip-verify`,
      `--skip-verify` on a download, and an unknown option.

  Follow-ups:
  - `releases/latest/download/install.sh` returns 404 until a stable (non-pre-release) tag
    exists; the installer itself falls back to the newest pre-release (tested). Cut `v0.1.0`
    in M8-T3.
  - The arm64 installer path has not run on arm64 hardware (try ubuntu-24.04-arm runners),
    and arm64 ships no guest kernel, so vm isolation is off there.
  - Release binaries are built with the Go version in go.mod (1.26.0 on runners), so local
    builds with a newer Go differ byte-for-byte. Pin a toolchain for releases if
    cross-machine reproducibility is wanted.
  - The darwin and windows clients are not OS code-signed (Gatekeeper, SmartScreen); there
    is only the Sigstore signature over `SHA256SUMS`.
  - No .deb or apt repository.
  - The CI install job tests `--skip-verify` builds; the real signed path runs only on tags.

## M8 — Hardening, evals, release

- [x] **M8-T1 · Escape + leak tests**: a host canary file and a host-network canary that no
      sandbox can reach (both backends); discard leaves nothing in the data dir; fuzz the agent
      protocol.

  Done:
  - `backendtest.RunEscape`, as `TestITestEscape` in both backends: secret files under
    `/tmp`, `/var/tmp` and `/root`, watched with inotify, and TCP/UDP listeners on every
    IPv4/IPv6 host address. They are attacked from `--net=none`, `log` and `allow` sandboxes
    through path tricks, every host address, the gateway, metadata, qtd's own ports and
    privilege escalation; execs as uid 0 must be refused.
  - Controls: the canaries notice the host; the same attack without a sandbox reaches them;
    the attack's tools work inside each sandbox.
  - `TestITestDiscardLeavesNothing`: a full host fingerprint (files, mounts, cgroups, netns,
    links, nftables, dm volumes, processes) before and after a workload, with a live-sandbox
    control.
  - 7 fuzz targets over everything qtd parses from the agent; `make fuzz`; 10 s per target
    in CI.
  - Fixes:
    - the guest-controlled manifest stream wasn't bounded by what the guest sent;
    - empty `snapshots/` directories were left behind.

  Proof:
  - `TestITestEscape` on gVisor and Firecracker, all 3 network modes: 0 network hits, 0 file
    events, no secret, no direct port, no root.
    - Unconfined control: the same attack read the secret with 12 network hits and 21–26
      inotify events.
    - 5–6 host addresses were probed (loopback v4/v6, the WSL eth0 v4/v6, the gateway,
      169.254.169.254).
  - `TestITestDiscardLeavesNothing`, gVisor and vm:
    - baseline `file=549 mount=1 cgroup=1 netns=0 link=0 nft=52 dm=1 process=0`;
    - with a sandbox live `file=1120 mount=2 cgroup=2 netns=1 link=1 … process=2`;
    - after everything was removed, exactly the baseline. Before the fix it found the 2
      empty `snapshots/` directories.
  - Fuzzing, 60 s per target with no failures: ReadFrame 9.9 M inputs, FrameRoundTrip 8.7 M,
    DataReader 7.1 M, Decode 6.0 M, ReadManifest 0.7 M, GuestEvent 0.9 M, ReadResult 0.26 M
    in 9 s run alone.
  - `TestReadManifestBoundsWhatTheGuestSends`: 250,001 empty or dropped entries are cut off
    with "too many entries".
  - All firecracker ITests pass locally (10 tests), and `make check` passes.

  Follow-ups:
  - The escape suite uses busybox tools from alpine. A guest with richer tools (raw sockets,
    `unshare`, kernel exploits) is beyond what it probes: it checks the boundary qt builds,
    not gVisor's or KVM's own bug surface.
  - Abstract unix sockets on the host are not probed (busybox nc has no unix mode); both
    backends give the sandbox its own network stack.
  - The agent side (`internal/agent` handling of qtd's requests) is not fuzzed; qtd is the
    trusted party there.
- [x] **M8-T2 · Benchmarks**: boot, restore, fork, exec latency; overhead of event recording;
      published table.

  Done:
  - `TestITestBenchmarks` (internal/daemon; `sudo make bench`; `QT_BENCH_N`) runs on the real
    backends and writes `docs/BENCHMARKS.md`. It covers:
    - boot to first exec (gVisor; vm from the golden snapshot and from a cold kernel boot);
    - exec `true` round trip;
    - vm snapshot, restore to first exec, and fork ×1/×3 to first exec in every child;
    - the cost of recording.
    Each row reports p50/p90/min/max over 10 runs (50 for exec) after an uncounted warm-up,
    with the machine's details.
  - Recording cost: a 300-iteration exec-and-write loop, alternating between a sandbox whose
    events go through qtd's real event log (validated, rate-limited, written) and one with
    `backend.NoEvents`. `NoEvents` is a new explicit opt-out: gVisor then runs no runtime
    monitoring and no watcher, and a vm gets no host subscription. A nil sink is still an
    error, so production can't turn recording off by accident.
  - The report has a "Reading these numbers" section on what each row includes, the tails,
    and how much the overhead varies.

  Proof (this PC: i3-12100F, WSL2 6.18.58, runsc 20261123.2, Firecracker 1.18.0; qt
  `v0.1.0-rc.1-11-g70ab414`):
  - boot to first exec p50: gVisor 40 ms, vm golden 142 ms, vm cold 412 ms;
  - exec round trip p50: gVisor 10 ms, vm 19 ms;
  - vm snapshot p50 633 ms (p90 2.7 s); restore 148 ms; fork ×1 591 ms; fork ×3 703 ms;
  - recording: gVisor +15% (1,802 events per run), vm +23% (1,991), 0 dropped.
  - Three full runs agreed within the stated spread: gVisor boot 37–40 ms; vm golden
    121–142 ms; restore 146–150 ms; recording +11–20% on gVisor and +22–32% on vm.

  Follow-ups:
  - CI doesn't run the benchmarks (its vm job has no runsc); the vm job still reports the
    restore benchmark.
  - The vm "recording off" arm keeps the agent's in-guest fanotify and proc connector
    watchers, so the vm figure is the host side only.
  - The causes of the snapshot and fork tails aren't isolated.
  - gRPC (qtd) overhead isn't in these numbers; they are backend-direct.
- [x] **M8-T3 · Docs + demo**: README, SECURITY.md (threat model, what each isolation level
      does and doesn't stop), a 90 s video: `qt run` an evil repo → report catches the honeytoken
      leaving → fork an agent 3 ways.

  Done:
  - `README.md`: what qt is, the demo, install, usage, agents (MCP, SDK), remote use,
    test/benchmark highlights, and links to the docs.
  - `SECURITY.md`:
    - how to report (GitHub private vulnerability reporting, now enabled on the repo);
    - the threat model: the attacker, what's protected, what's trusted, what's never trusted;
    - a table of what gVisor and vm each stop and don't, plus the shared in-sandbox layers
      and what neither stops;
    - what each `--net` mode reaches and doesn't stop;
    - what a report can and can't tell you (clean ≠ safe, evidence, prompt injection,
      honeytokens, guest claims);
    - export approval, remote mTLS, how it's tested, and known limitations.
  - The demo, a 41.8 s real recording (`docs/demo/demo.cast`, rendered to
    `docs/demo/demo.svg`, shown in the README):
    1. `cat` the evil `install.sh`;
    2. `qt run --net=log ./exfil-aws-http` gives **MALICIOUS**, "a planted credential left the
       sandbox: aws_credentials → example.com", citing events;
    3. `fix_three_ways.py` forks a microVM 3 ways (PASS for one fix, fail for two), the export
       question is answered `y` on screen, and the fixed `median` arrives on the host.
    `scripts/record-demo.py` types into a real bash on a pty against the installed qtd, and
    `scripts/cast2svg.py` (stdlib) renders the animated SVG; `make demo` does both.
  - `qt run ./DIR` vets a local checkout (needed by the demo; `vet.Options.LocalDir` existed).
    Symlinks are copied as links, so they resolve inside the sandbox, never on the host.
  - Fixed: at WSL boot qtd started before `/dev/kvm` existed and stayed without vm isolation
    until restarted. It now polls for `/dev/kvm` and adds the backend when it appears
    (`Service.AddBackend`).

  Proof:
  - The recording's text checked frame by frame: the MALICIOUS report with its evidence ids,
    the `[y/N] y` export, and the fixed file. The SVG is 190 KiB, 303 frames, valid XML.
  - `qt run --net=log ./exfil-aws-http`: MALICIOUS in 2.9 s, exit 3. With `--net=none`:
    SUSPICIOUS (the credentials read), exit 2. A missing dir gives "not a directory".
    `TestIsLocalRepo` checks image names still go to the image path.
  - Late `/dev/kvm` on the installed qtd: with the device renamed away, qtd logged "vm
    isolation unavailable"; 29 ms after it was put back, "backend ready (after /dev/kvm
    appeared)", and a vm ran (`6.18.65-qt`). `TestAddBackendLate` covers the service side.

  Not done as specified:
  - The demo is an animated terminal recording (SVG, plays inline on GitHub), not an MP4.
    Rendering video needed a third-party renderer binary, which wasn't allowed to be
    downloaded and run here.
  - It is 42 s, not 90.
  - There is no narration; the on-screen `#` comments carry it.

  Follow-ups (found after the release, CI run 46688231920; passed on re-run):
  - [x] vm file events can be lost under load. fanotify merges queued events for the same file
    and process into one event whose mask holds several bits (create, open, close-write).
    `collector.fanEvent` (`internal/agent/fanotify_linux.go`) handled one bit per event in a
    `switch`, so a merged create+open+write was reported as the create only.
    `TestITestVMEvents` saw exactly that: `create /tmp/f` with no `open` or `write` (it then
    failed CI on three more unrelated commits).

    Fixed (2026-12-04): `fileOps(mask)` lists every op in the mask in the order they happen
    (create or mkdir, open, write, chmod, unlink; directories' opens and writes stay noise),
    and `fanEvent` emits each. Rename keeps its own path: it carries old and new names, so it
    never merges with the others.

    Proof:
    - `TestITestFanotifyMerged` (root, `QT_ITEST=1`, runs in CI's integration job) reproduces
      the merge on the real kernel: a fanotify group nobody reads while a child shell runs
      `echo data > f`. Before the fix it failed 3 runs out of 3 with `[create]` only, the CI
      symptom; after, it passed 5 out of 5 with create, open, write in order.
    - `TestFileOps`, 17 masks, including the merged ones and the directory cases.
    - `TestITestVMEvents` on Firecracker with the fixed agent: 5 out of 5 pass (it had never
      failed locally, so this shows the VM path is intact rather than proving the fix).
    - The whole root integration suite, `make test`, `go vet` and golangci-lint for Linux and
      Windows: clean.
