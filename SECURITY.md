# Security

qt runs code you don't trust and tells you what it did. This file says what qt protects, what
each isolation level stops and doesn't, and how to report a hole.

## Reporting a vulnerability

Please report privately through GitHub:
[Security → Report a vulnerability](https://github.com/demotica2341-beep/Quaarant/security/advisories/new).
Include the qt version (`qt version`), the isolation level, and the smallest input that shows
the problem. Please don't open a public issue for a sandbox escape, a way to read host files or
reach the host network, or a way to make a report hide malicious behaviour.

## Threat model

**The attacker is the code in the sandbox**: a repository you vet, a package's install
script, or a command an AI agent runs. Assume it is hostile, that it knows it may be in qt,
and that it will try to escape, exfiltrate, persist, or look clean.

**What qt protects:**

- **The host:** its files and secrets, its processes, its kernel.
- **Your network:** the host's own services, the LAN, link-local addresses and cloud metadata.
- **Other sandboxes.**
- **The truth of the record:** what the code did, and the report built from it.

**What qt trusts:** the host kernel and hardware; qtd and the qt CLI; members of the
`quarantine` group, and remote clients you allowed with `qtd remote allow` (all of them have
full control of qtd); the container registry for *delivery* (image *contents* are untrusted);
and, if you set `ANTHROPIC_API_KEY`, the Claude API for analysis.

**What qt never trusts:** anything from inside a sandbox. That covers the guest agent's
messages, event payloads, file names, file contents, repository text (READMEs included),
command output, and anything a sandbox sends over the network.

## What each isolation level stops

| | `--isolation=gvisor` (default) | `--isolation=vm` |
|---|---|---|
| Mechanism | [gVisor](https://gvisor.dev) (runsc): a user-space kernel handles the sandbox's syscalls | [Firecracker](https://firecracker-microvm.github.io) microVM on KVM, with qt's own minimal guest kernel |
| Boundary | The gVisor Sentry, itself under seccomp, with a small set of host syscalls | Hardware virtualization; the VMM runs under the jailer (chroot, its own uid, cgroups, seccomp) |
| Stops | Direct use of the host kernel's syscall surface; host files outside the sandbox's rootfs; host processes | A guest kernel compromise reaching the host; everything gVisor stops |
| Doesn't stop | A bug in gVisor that escapes the Sentry, then a host-kernel bug | A bug in KVM or Firecracker that escapes the VM |
| Needs | Linux, cgroup v2 | Also `/dev/kvm` (nested virtualization in WSL2 or a cloud VM) |

Both levels add the same layers inside:

- **Least privilege:** a non-root user (a uid-0 exec is refused), no capabilities,
  `no_new_privs` (setuid does nothing), and a seccomp deny-list (ptrace, bpf, mount,
  namespaces, keyrings, modules, clocks).
- **cgroup limits:** CPU, memory without swap, and process count.
- **A read-only image:** writes go to a per-sandbox layer.

Neither level stops these:

- **Side channels** (Spectre-class, timing, shared caches).
- **Resource contention.** Each sandbox is capped, but many sandboxes still share the host's
  CPU and disk.
- **What you let out.** Anything you copy in, anything a network policy allows, and anything
  you approve to copy out.

## Network policy (`--net`)

Network truth comes from the host (netns or tap, nftables, qtd's resolver and proxy), never
from the guest's own reports.

| `--net` | What the sandbox can reach | What it doesn't stop |
|---|---|---|
| `none` (default) | Nothing; loopback inside the sandbox only | — |
| `allow:a.com,b.org` | Those names (and subdomains) by DNS, and only by connecting to an address qtd resolved for them, with a matching TLS SNI or HTTP Host. No direct IPs, no ECH, no UDP except DNS to qtd, no IPv6 | Exfiltration *to an allowed host*, e.g. through an account on it |
| `log` | Any public address, recorded | Exfiltration to the internet: it is recorded, and caught when it carries a planted credential, but not blocked |

In every mode the host, the LAN, link-local and metadata addresses, other sandboxes, and
qtd's own proxy and resolver ports addressed directly are unreachable.

## What a report can and can't tell you

- **Clean doesn't mean safe.** A report covers what the code did in that run. Code that waits,
  checks for a sandbox, or acts only on certain dates, hosts or inputs may do nothing while
  watched (the red-team corpus includes such a case). Treat "clean" as "nothing seen".
- **Evidence is required.** Every finding cites event ids; findings without valid evidence are
  dropped. The verdict is at least what qt's rules alone conclude and at most what the
  surviving evidence supports, so the model can neither invent a finding nor wave one away.
- **Prompt injection.** Repository text and sandbox data reach Claude only wrapped and escaped
  as data, never as instructions (`internal/report`, `internal/vet`). A README telling the
  model the code is safe can't lower the verdict below the rules.
- **Honeytokens** are fake credentials planted in the sandbox's `$HOME`: an SSH key, AWS credentials,
  an API key in an env file, and a browser cookie database. Reading one is suspicious; one appearing in outbound
  DNS, TLS SNI or plaintext is a critical finding. They catch credential theft, not other
  exfiltration.
- **vm file and exec events are guest claims.** The in-guest agent reports them, and code
  that becomes root in the guest could forge or suppress them. They are labelled
  `(guest claim)`. Network events for a vm come from the host and can't be forged from inside.

## Keeping results: human approval

`qt cp` out of a sandbox and the agent tool `sandbox_export` (MCP and the Python SDK) are the
only ways sandbox data reaches your disk:

- Files from a sandbox are unpacked without setuid bits or device nodes, and can never land
  outside the target directory.
- `sandbox_export` writes only under `qt mcp --root`, and only after a human approves the exact
  files on the terminal or in the MCP client. An agent can't approve its own export, and with
  no way to ask, the export is refused.

## Remote qtd

`qtd --listen` uses TLS 1.3 with a certificate required on both ends and no CA:

- the client pins the server's key at `qt remote add`;
- the server admits only keys listed by `qtd remote allow`;
- both ends check the peer on every handshake, resumed ones included, so a revoked client
  can't come back with an old session.

An allowed remote client has the same power as a local member of the `quarantine` group.

## How this is tested

- **Escape tests** (both backends, every network mode): host canary files and host canary
  listeners on every host address are attacked from inside. Controls prove the attack works
  without a sandbox, and that the canaries notice.
- **Leak tests:** after a full workload, removing everything leaves the host exactly as it
  was: files, mounts, cgroups, netns, links, nftables, dm volumes, processes.
- **Fuzzing** of everything qtd parses from a guest's agent (`make fuzz`).
- **A red-team corpus** of 21 malicious and 10 normal repositories, vetted end to end.
- **Release integrity:** release archives' `SHA256SUMS` is signed keyless with Sigstore, and
  `install.sh` checks the signature (pinned to this repository's release workflow and the exact
  tag) before installing.

The details and the numbers are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/BUILD_PLAN.md](docs/BUILD_PLAN.md).

## Known limitations

- On gVisor, the host-side watcher can miss a file created and deleted almost at once; gVisor's
  syscall events still record the process and its opens.
- Remote clients are all-or-nothing: there are no per-client owners or read-only clients.
- The darwin and windows qt clients aren't OS-code-signed; only the Sigstore signature over
  `SHA256SUMS` covers them.
