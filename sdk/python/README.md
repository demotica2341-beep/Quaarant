# quarantine-sdk (Python)

Run code in disposable, recorded sandboxes from Python. The SDK is standard library only: it
starts `qt mcp` and speaks MCP to it, so you need `qt` on `PATH` and qtd running (see the main
README; `vm` isolation, needed for `fork`, also needs `/dev/kvm`).

```sh
pip install ./sdk/python        # or put sdk/python on sys.path
```

```python
import quarantine

with quarantine.Client(root="./scratch") as qt:          # exports may only land under ./scratch
    sb = qt.create("python:3.13-alpine", isolation="vm", memory="512m")   # net="none" by default
    sb.copy_in("./myproject", "/work")
    r = sb.exec("cd /work && python3 -m pytest -q", timeout=600)
    print(r.exit_code, r.stdout)          # untrusted: produced by the code in the sandbox

    forks = sb.fork(3)                    # same files and running processes, fresh identities
    forks[0].write_file("/work/fix.py", "...")
    print(forks[0].diff(against=sb))      # files changed + what each one did that the other didn't

    print(sb.report()["verdict"])         # clean / suspicious / malicious, findings cite event ids
    sb.export("/work/dist", "dist")       # asks the human on the terminal; ExportDeclined if no
    for s in forks + [sb]:
        s.destroy()
```

| | |
|---|---|
| `Client(qt="qt", root=".", socket=None, host=None)` | a session; `qt` may be a path or an argv list; `host` is a remote qtd (`qt remote add`) |
| `create(image, isolation, net, memory, labels)` | `isolation="gvisor"` or `"vm"`; `net` is `none`, `log` or `allow:a.com,b.org` |
| `Sandbox.exec(cmd or argv, workdir, stdin, timeout)` | `ExecResult(exit_code, stdout, stderr, …_truncated)`; output is capped at 256 KiB per stream |
| `write_file` / `read_file` / `list_dir` / `copy_in` | files into (8 MiB each) and out of (1 MiB) the sandbox |
| `diff(against=None)`, `fork(n)`, `report()`, `destroy()` | |
| `export(path, dest)` | copy to `root/dest` on the host after a human approves |

Calls are thread-safe and run concurrently (one thread per fork, say). Failures raise
`QtError`, whose message is qt's and may quote untrusted sandbox data.

**Keeping outputs needs a human.** `export` is the only call that writes to this machine. qt asks
on the controlling terminal and shows what would be written (files, size, destination); the SDK
has no way to answer for you, and with no terminal the export is refused.

`examples/agent/fix_three_ways.py` is a complete agent: it forks a VM three ways, tries one
fix in each, keeps the fork whose tests pass and asks you before copying the fix out.

Tests: `make sdk-test` (no qtd needed: they run against a fake `qt mcp`).
