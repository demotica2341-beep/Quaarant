"""The hit log: one JSON object per line, for every request any sink sees.

Everything in a hit came from a specimen, so it is bounded (clip) and written with
ensure_ascii, which escapes control characters: reading the log never runs escape sequences.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

MAX_TEXT = 4096  # one string field
MAX_BODY_LOGGED = 64 * 1024  # bytes of a body kept in the log


def clip(s: str, n: int = MAX_TEXT) -> str:
    return s if len(s) <= n else s[:n] + f"...[{len(s) - n} more]"


def body_fields(data: bytes) -> dict[str, Any]:
    """A request body as log fields: size and hash of all of it, the first 64 KiB as text or base64."""
    kept = data[:MAX_BODY_LOGGED]
    out: dict[str, Any] = {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "truncated": len(data) > len(kept),
    }
    try:
        out["text"] = kept.decode("utf-8")
    except UnicodeDecodeError:
        out["b64"] = base64.b64encode(kept).decode("ascii")
    return out


class HitLog:
    """Thread-safe JSON-lines writer (to a file, or to stdout)."""

    def __init__(self, path: Path | None = None, stream: TextIO | None = None) -> None:
        self._lock = threading.Lock()
        self.path = path
        self._own = path is not None
        self._f: TextIO = path.open("a", encoding="utf-8") if path is not None else (stream or sys.stdout)

    def write(self, sink: str, **fields: Any) -> None:
        rec = {"ts": datetime.now(UTC).isoformat(timespec="microseconds"), "sink": sink, **fields}
        line = json.dumps(rec, ensure_ascii=True, default=str)
        with self._lock:
            self._f.write(line + "\n")
            self._f.flush()

    def close(self) -> None:
        if self._own:
            self._f.close()


def read_hits(path: Path) -> list[dict[str, Any]]:
    """Every hit in a log file (for selfcheck and tests)."""
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
