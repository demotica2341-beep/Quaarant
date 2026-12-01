"""Python SDK for quarantine (qt): run code in disposable, recorded sandboxes.

The SDK starts ``qt mcp`` and talks to it over MCP (JSON-RPC on stdin/stdout), so it needs
nothing but the standard library and a ``qt`` on PATH with qtd running::

    import quarantine

    with quarantine.Client() as qt:
        sb = qt.create("python:3.13-alpine", isolation="vm", memory="512m")
        sb.write_file("/work/hello.py", "print('hi')\\n")
        print(sb.exec("python3 /work/hello.py").stdout)
        a, b = sb.fork(2)                 # vm only: copies with the same files and processes
        sb.export("/work", "results")     # a human approves this on the terminal
        for s in (a, b, sb):
            s.destroy()

Everything that comes back from a sandbox (output, file contents, names) was produced by the
code inside it: treat it as untrusted data.

Copying out of a sandbox onto this machine (``export``) needs a human's approval, which qt
asks for on the controlling terminal. The SDK has no way to approve on the human's behalf.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Union

__all__ = ["Client", "Sandbox", "ExecResult", "QtError", "ExportDeclined"]
__version__ = "0.1.0"

PROTOCOL_VERSION = "2025-06-18"
MAX_LINE = 16 << 20


class QtError(Exception):
    """A qt tool failed (the message is from qt, and may quote untrusted sandbox data)."""


class ExportDeclined(QtError):
    """The human declined an export: nothing was written to the host."""


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass
class Sandbox:
    """A handle on one sandbox. Methods raise QtError when qt reports a failure."""

    id: str
    client: "Client" = field(repr=False)
    image: str = ""

    def exec(
        self,
        command: Union[str, List[str]],
        *,
        workdir: str = "",
        stdin: str = "",
        timeout: int = 300,
    ) -> ExecResult:
        """Run a shell command (str) or an argument vector (list); output is bounded to 256 KiB."""
        args: Dict[str, Any] = {"id": self.id, "timeout_seconds": int(timeout)}
        if isinstance(command, str):
            args["command"] = command
        else:
            args["argv"] = list(command)
        if workdir:
            args["workdir"] = workdir
        if stdin:
            args["stdin"] = stdin
        s = self.client._tool("sandbox_exec", args)
        return ExecResult(
            exit_code=int(s["exit_code"]),
            stdout=s.get("stdout", ""),
            stderr=s.get("stderr", ""),
            stdout_truncated=bool(s.get("stdout_truncated")),
            stderr_truncated=bool(s.get("stderr_truncated")),
        )

    def write_file(self, path: str, content: Union[str, bytes], *, executable: bool = False) -> None:
        """Create or replace one file (up to 8 MiB) at an absolute path in the sandbox."""
        args: Dict[str, Any] = {"id": self.id, "path": path, "executable": executable}
        if isinstance(content, bytes):
            args["content"], args["encoding"] = base64.b64encode(content).decode(), "base64"
        else:
            args["content"] = content
        self.client._tool("sandbox_write_file", args)

    def read_file(self, path: str) -> bytes:
        """A file's content (up to 1 MiB). Raises IsADirectoryError for a directory."""
        s = self.client._tool("sandbox_read_file", {"id": self.id, "path": path})
        if "entries" in s:
            raise IsADirectoryError(path)
        if s.get("encoding") == "base64":
            return base64.b64decode(s["content"])
        return s["content"].encode()

    def list_dir(self, path: str) -> List[Dict[str, Any]]:
        """A directory's entries: [{"name", "size", "dir"}] (names are untrusted)."""
        s = self.client._tool("sandbox_read_file", {"id": self.id, "path": path})
        if "entries" not in s:
            raise NotADirectoryError(path)
        return s["entries"] or []

    def copy_in(self, local: str, dest_dir: str) -> int:
        """Copy a local file or directory tree into dest_dir in the sandbox; returns files copied."""
        local = os.path.abspath(local)
        n = 0
        if os.path.isfile(local):
            with open(local, "rb") as f:
                self.write_file(_join(dest_dir, os.path.basename(local)), f.read(), executable=os.access(local, os.X_OK))
            return 1
        for top, dirs, files in os.walk(local):
            dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(top, d)))
            rel = os.path.relpath(top, local)
            for name in sorted(files):
                p = os.path.join(top, name)
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                with open(p, "rb") as f:
                    data = f.read()
                target = _join(dest_dir, name) if rel == "." else _join(dest_dir, *rel.split(os.sep), name)
                self.write_file(target, data, executable=os.access(p, os.X_OK))
                n += 1
        return n

    def diff(self, against: Optional["Sandbox"] = None) -> Dict[str, Any]:
        """Files changed relative to the image, or relative to another sandbox (vm) with
        ``only_in_sandbox`` / ``only_in_against``: what each did that the other did not."""
        args: Dict[str, Any] = {"id": self.id}
        if against is not None:
            args["against"] = against.id if isinstance(against, Sandbox) else str(against)
        return self.client._tool("sandbox_diff", args)

    def fork(self, count: int) -> List["Sandbox"]:
        """Clone this running vm sandbox into count copies; this one keeps running."""
        s = self.client._tool("sandbox_fork", {"id": self.id, "count": int(count)})
        return [Sandbox(i, self.client, self.image) for i in s["ids"]]

    def report(self) -> Dict[str, Any]:
        """A verdict on what the sandbox did: {"verdict", "findings": [...], ...}."""
        return self.client._tool("sandbox_report", {"id": self.id})

    def export(self, path: str, dest: str) -> Dict[str, Any]:
        """Copy path from the sandbox to dest (relative to the client's root) on this machine,
        once a human approves on the terminal. Raises ExportDeclined if they say no."""
        return self.client._tool("sandbox_export", {"id": self.id, "path": path, "dest": dest})

    def destroy(self) -> None:
        self.client._tool("sandbox_destroy", {"id": self.id})


def _join(*parts: str) -> str:
    out = "/".join(p.strip("/") for p in parts if p.strip("/"))
    return "/" + out


class Client:
    """A session with qtd through ``qt mcp``.

    root is the host directory exports may write under (default: the current directory).
    host runs the sandboxes on a remote qtd added with `qt remote add` (default: QT_HOST, else
    this machine).
    """

    def __init__(
        self,
        qt: Union[str, List[str]] = "qt",
        *,
        root: Optional[str] = None,
        socket: Optional[str] = None,
        host: Optional[str] = None,
        extra_args: Iterable[str] = (),
    ) -> None:
        argv = [qt] if isinstance(qt, str) else list(qt)
        if host:  # a remote qtd (qt remote add); exports still land on this machine
            argv += ["--host", host]
        if socket:
            argv += ["--socket", socket]
        argv += ["mcp", "--root", os.path.abspath(root or os.getcwd())]
        argv += list(extra_args)
        # stderr is inherited: qt's own logs; approval questions go to the terminal (/dev/tty).
        self._proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self._wlock = threading.Lock()
        self._lock = threading.Lock()
        self._next = 0
        self._waiting: Dict[str, Any] = {}
        self._closed = False
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        init = self._request(
            "initialize",
            {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "quarantine-python", "version": __version__}},
        )
        self.server_info = init.get("serverInfo", {})
        self._notify("notifications/initialized")

    # --- sandboxes -------------------------------------------------------------------------

    def create(
        self,
        image: str,
        *,
        isolation: str = "gvisor",
        net: str = "none",
        memory: str = "",
        labels: Optional[Dict[str, str]] = None,
    ) -> Sandbox:
        """Start a sandbox. isolation="vm" is needed for fork; net is none, log or allow:a.com,b.org."""
        args: Dict[str, Any] = {"image": image, "isolation": isolation, "net": net}
        if memory:
            args["memory"] = memory
        if labels:
            args["labels"] = labels
        s = self._tool("sandbox_create", args)
        return Sandbox(s["id"], self, s.get("image", image))

    def sandbox(self, id: str) -> Sandbox:
        """A handle on an existing sandbox."""
        return Sandbox(id, self)

    def list(self) -> List[Dict[str, Any]]:
        return self._tool("sandbox_list", {}).get("sandboxes") or []

    def tools(self) -> List[Dict[str, Any]]:
        """The MCP tool definitions qt offers."""
        return self._request("tools/list", {})["tools"]

    # --- lifecycle -------------------------------------------------------------------------

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._proc.stdin.close()  # type: ignore[union-attr]
        except OSError:
            pass
        try:
            self._proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        self._reader.join(timeout=10)
        self._proc.stdout.close()  # type: ignore[union-attr]

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # --- protocol --------------------------------------------------------------------------

    def _tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        r = self._request("tools/call", {"name": name, "arguments": args})
        text = "".join(c.get("text", "") for c in r.get("content", []) if c.get("type") == "text")
        if r.get("isError"):
            if name == "sandbox_export" and "declined" in text:
                raise ExportDeclined(text)
            raise QtError(text)
        return r.get("structuredContent") or {}

    def _send(self, msg: Dict[str, Any]) -> None:
        line = json.dumps(msg, separators=(",", ":")).encode() + b"\n"
        with self._wlock:
            if self._closed:
                raise QtError("client is closed")
            try:
                self._proc.stdin.write(line)  # type: ignore[union-attr]
                self._proc.stdin.flush()  # type: ignore[union-attr]
            except (BrokenPipeError, OSError) as e:
                raise QtError(f"qt mcp exited ({self._proc.poll()})") from e

    def _notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def _request(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        done = threading.Event()
        slot: Dict[str, Any] = {}
        with self._lock:
            self._next += 1
            rid = f"py{self._next}"
            self._waiting[rid] = (done, slot)
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        done.wait()
        if "error" in slot:
            raise QtError(f"{method}: {slot['error'].get('message', slot['error'])}")
        return slot.get("result") or {}

    def _read(self) -> None:
        out = self._proc.stdout
        assert out is not None
        while True:
            line = out.readline(MAX_LINE)
            if not line:
                break
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if not isinstance(m, dict):
                continue
            if "method" in m:
                if "id" in m:  # a request to us: we offer no client features
                    self._send({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "not supported"}})
                continue
            with self._lock:
                w = self._waiting.pop(str(m.get("id")), None)
            if w is not None:
                done, slot = w
                if m.get("error") is not None:
                    slot["error"] = m["error"]
                else:
                    slot["result"] = m.get("result")
                done.set()
        # qt mcp is gone: fail everything still waiting
        with self._lock:
            waiting, self._waiting = self._waiting, {}
        for done, slot in waiting.values():
            slot["error"] = {"message": f"qt mcp exited ({self._proc.poll()})"}
            done.set()
