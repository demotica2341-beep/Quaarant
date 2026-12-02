"""Running the external CLIs zoo drives (docker, qt); tests swap the runner for a fake."""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence

Runner = Callable[[Sequence[str], float | None], "subprocess.CompletedProcess[str]"]


def run_command(args: Sequence[str], timeout: float | None) -> subprocess.CompletedProcess[str]:
    """Run args (no shell), capturing text output; TimeoutExpired kills the process."""
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, check=False)  # noqa: S603


def tail(s: str | bytes | None, keep: int = 4000) -> str:
    """The last `keep` characters of a process's output (bytes are decoded leniently)."""
    if s is None:
        return ""
    if isinstance(s, bytes):
        s = s.decode("utf-8", "replace")
    return s if len(s) <= keep else "..." + s[-keep:]
