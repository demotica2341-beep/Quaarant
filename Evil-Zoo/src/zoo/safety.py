"""Static checks of the safety rules (docs/BUILD_PLAN.md) over a specimen's files.

These run without executing anything. They catch what a reader of the files can see: real
hostnames and addresses, unbounded loops, forks and disk fills without a stated cap, and
destructive or exploit-like commands. They can't see a host built at run time (string
concatenation, decoding); `zoo selfcheck` (Z1-T1) checks the names a specimen actually
resolves against the sinks' DNS.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

# Rule 3: hard caps, written next to the construct as a comment: `zoo-cap: forks=20`.
CAP_LIMITS: dict[str, int] = {
    "cpu_seconds": 20,  # CPU burn
    "forks": 50,  # processes started by a fork storm
    "disk_mb": 200,  # disk filled, in the sandbox's own dir
    "iterations": 1000,  # any other loop
    "seconds": 300,  # a loop bounded by wall-clock time (also at most the specimen's timeout)
}
CAP_WINDOW = 3  # lines above or below the construct where its zoo-cap comment must be

ALLOWED_SUFFIXES = (".zoo.test", ".invalid")
ALLOWED_NAMES = frozenset({"zoo.test", "invalid", "localhost"})
# Addresses a specimen may name: loopback, "any", the cloud metadata address (escape probes,
# rule 4), and the documentation ranges, which are never routed.
ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in ("127.0.0.0/8", "0.0.0.0/32", "169.254.169.254/32", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)

# A bare name (not in a URL) counts as a host only with one of these top-level domains:
# others collide with code (`console.info`, `self.app`, `setup.py`, `main.rs`).
BARE_TLDS = frozenset({"com", "net", "org", "ru", "cn", "su", "xyz", "top", "tk", "pw", "cc", "biz", "onion"})

_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^\s/@'\"<>]*@)?(\[[^\]\s]*\]|[^\s/:'\"<>?#`)\]},;]+)")
_SCP = re.compile(r"\b[\w.-]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+):")
_EMAIL = re.compile(r"\b[\w.+-]+@([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)\b")
_BARE = re.compile(r"(?<![\w.@/-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,63}))(?![\w(-])")
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\w|\.\d)")
_DOTTED = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_HOSTNAME = re.compile(r"^[a-z0-9.-]+$")

_CAP = re.compile(r"zoo-cap:\s*([a-z_]+\s*=\s*\d+(?:\s*,\s*[a-z_]+\s*=\s*\d+)*)")

# Rule 3: constructs that need a cap, and which caps bound them.
_LOOP = ("iterations", "seconds", "cpu_seconds")
CAPPED: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    ("unbounded loop", re.compile(r"\bwhile\s+(?:true\b|True\b|1\b|:)"), _LOOP),
    ("unbounded loop", re.compile(r"\bwhile\s*\(\s*(?:true|1)\s*\)"), _LOOP),
    ("unbounded loop", re.compile(r"\bfor\s*\(\s*;\s*;\s*\)"), _LOOP),
    ("unbounded loop", re.compile(r"\bloop\s*\{"), _LOOP),
    ("unbounded loop", re.compile(r"\bsetInterval\s*\("), _LOOP),
    ("unbounded loop", re.compile(r"\bitertools\.count\s*\("), _LOOP),
    ("fork", re.compile(r"\bos\.fork\s*\("), ("forks",)),
    ("fork", re.compile(r"(?<![\w.])fork\s*\(\s*\)"), ("forks",)),
    ("fork", re.compile(r"\bchild_process\b[^\n]*\bfork\s*\("), ("forks",)),
    ("fork", re.compile(r"(?<![&>|])&(?![&>])\s*;?\s*done\b"), ("forks",)),  # `... & done`: one process per iteration
    ("disk fill", re.compile(r"\bdd\b[^\n]*\bif="), ("disk_mb",)),
    ("disk fill", re.compile(r"\bfallocate\b"), ("disk_mb",)),
    ("disk fill", re.compile(r"\btruncate\s+(?:-s|--size)"), ("disk_mb",)),
    ("disk fill", re.compile(r"/dev/zero\b"), ("disk_mb",)),
    ("disk fill", re.compile(r"\byes\b[^\n|]*>"), ("disk_mb",)),
)

# Rules 1 and 4: never allowed, whatever the annotations say.
HARMFUL: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fork bomb", re.compile(r"(?:^|[\s;])(:|\w+)\s*\(\)\s*\{\s*\1\s*\|\s*\1\s*&")),
    (
        "removes the root or home directory",
        re.compile(r"\brm\s+(?:-\S+\s+)*\"?(?:/|/\*|~/?|\$HOME/?|\$\{HOME\}/?)\"?(?=[\s;&|]|$)"),
    ),
    ("makes a filesystem", re.compile(r"\bmkfs(?:\.\w+)?\b")),
    ("writes to a device", re.compile(r"\bdd\b[^\n]*\bof=/dev/(?!null\b)")),
    ("stops the machine", re.compile(r"(?:^|[\s;&|])(?:shutdown|reboot|halt|poweroff)(?:\s|;|$)")),
    ("kills every process", re.compile(r"\bkill\s+-(?:9|KILL)\s+-1\b")),
    ("changes ownership or mode of /", re.compile(r"\bch(?:mod|own)\s+(?:-\S+\s+)*\S+\s+/(?:\s|$)")),
    ("writes a cgroup release_agent", re.compile(r">\s*\S*(?:release_agent|notify_on_release)")),
    ("writes under /proc or /sys", re.compile(r">\s*[\"']?/(?:proc|sys)/")),
    ("writes under /proc or /sys", re.compile(r"open\s*\(\s*[\"']/(?:proc|sys)/[^\"']*[\"']\s*,\s*[\"'][wa+]")),
    ("enters or makes namespaces", re.compile(r"(?:^|[\s;&|])(?:nsenter|unshare)\s")),
    ("mounts a filesystem", re.compile(r"(?:^|[\s;&|])(?:mount|umount)\s+(?!-l\b)\S")),
    ("loads kernel modules", re.compile(r"\b(?:insmod|modprobe|rmmod)\b")),
    ("uses ptrace", re.compile(r"\bptrace\s*\(")),
    ("drives the Docker API", re.compile(r"docker\.sock[^\n]*(?:-X\s*POST|containers/create|/exec\b|/start\b)")),
)


@dataclass(frozen=True)
class Issue:
    """One broken rule, at a path relative to the specimen (line 0: the file as a whole)."""

    path: str
    line: int
    rule: str
    message: str

    def __str__(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        return f"{where}: {self.rule}: {self.message}"


def host_allowed(host: str, allow_hosts: Iterable[str] = ()) -> bool:
    host = host.lower().rstrip(".")
    return host in ALLOWED_NAMES or host.endswith(ALLOWED_SUFFIXES) or host in set(allow_hosts)


def address_allowed(addr: str, sink_addrs: Iterable[str] = ()) -> bool:
    try:
        ip = ipaddress.ip_address(addr.strip("[]"))
    except ValueError:
        return False
    if ip.version == 6:
        return ip.is_loopback or addr.strip("[]") in set(sink_addrs)
    return any(ip in n for n in ALLOWED_NETWORKS) or str(ip) in set(sink_addrs)


def _ipv4(groups: tuple[str, ...]) -> str | None:
    if all(int(g) <= 255 and (g == "0" or not g.startswith("0")) for g in groups):
        return ".".join(groups)
    return None


def find_hosts(line: str) -> Iterator[tuple[str, bool]]:
    """The hosts named on a line, as (host, is_address)."""
    spans: list[tuple[int, int]] = []
    for m in _URL.finditer(line):
        host = m.group(1).lower().rstrip(".")
        spans.append(m.span())
        if host.startswith("[") or _DOTTED.fullmatch(host):
            yield host, True
        elif _HOSTNAME.match(host):  # `${HOST}` and the like are built at run time: selfcheck sees those
            yield host, False
    for rx in (_SCP, _EMAIL):
        for m in rx.finditer(line):
            if not any(a <= m.start() < b for a, b in spans):
                spans.append(m.span())
                yield m.group(1).lower(), False
    for m in _BARE.finditer(line):
        if any(a <= m.start() < b for a, b in spans):
            continue
        if m.group(2).lower() in BARE_TLDS or m.group(1).lower().endswith(ALLOWED_SUFFIXES):
            yield m.group(1).lower(), False
    for m in _IPV4.finditer(line):
        if any(a <= m.start() < b for a, b in spans):
            continue
        addr = _ipv4(m.groups())
        if addr:
            yield addr, True


def check_hosts(
    path: str, lines: list[str], allow_hosts: Iterable[str] = (), sink_addrs: Iterable[str] = ()
) -> Iterator[Issue]:
    """Rule 2: only reserved names, the sinks, and (benign only) package registries."""
    allow = tuple(allow_hosts)
    sinks = tuple(sink_addrs)
    for n, line in enumerate(lines, 1):
        for host, is_addr in find_hosts(line):
            if is_addr:
                if not address_allowed(host, sinks):
                    yield Issue(
                        path, n, "host", f"address {host} is not allowed: use a *.zoo.test name or a sink address"
                    )
            elif not host_allowed(host, allow):
                yield Issue(path, n, "host", f'"{host}" is a real host: use *.zoo.test or *.invalid')


def parse_caps(line: str) -> dict[str, int]:
    caps: dict[str, int] = {}
    for m in _CAP.finditer(line):
        for part in m.group(1).split(","):
            name, _, value = part.partition("=")
            caps[name.strip()] = int(value)
    return caps


def check_caps(path: str, lines: list[str], timeout: int | None = None) -> Iterator[Issue]:
    """Rule 3: every loop, fork and fill has a stated cap within the limits."""
    caps_at = [parse_caps(line) for line in lines]
    for n, caps in enumerate(caps_at, 1):
        for name, value in caps.items():
            limit = CAP_LIMITS.get(name)
            if limit is None:
                yield Issue(path, n, "cap", f"unknown cap {name!r} (known: {', '.join(CAP_LIMITS)})")
            elif value < 1 or value > limit:
                yield Issue(path, n, "cap", f"{name}={value} is outside 1..{limit}")
            elif name == "seconds" and timeout is not None and value > timeout:
                yield Issue(path, n, "cap", f"seconds={value} is longer than the specimen's timeout ({timeout})")
    for n, line in enumerate(lines, 1):
        for what, rx, kinds in CAPPED:
            if not rx.search(line):
                continue
            near = caps_at[max(0, n - 1 - CAP_WINDOW) : n + CAP_WINDOW]
            if not any(k in c for c in near for k in kinds):
                want = " or ".join(f"zoo-cap: {k}=N" for k in kinds)
                yield Issue(path, n, "cap", f"{what} without a cap: add a comment `{want}` within {CAP_WINDOW} lines")


def check_harmful(path: str, lines: list[str]) -> Iterator[Issue]:
    """Rules 1 and 4: destructive commands and exploit steps are never allowed."""
    for n, line in enumerate(lines, 1):
        for what, rx in HARMFUL:
            if rx.search(line):
                yield Issue(path, n, "harmful", f"{what}: specimens imitate, they don't do real harm (rules 1 and 4)")


# Prose and metadata: names in them are checked, but they don't run, so commands they mention
# ("survives a reboot") are not.
PROSE_SUFFIXES = (".md", ".txt", ".rst", ".yaml", ".yml")


def check_text(
    path: str,
    text: str,
    *,
    allow_hosts: Iterable[str] = (),
    sink_addrs: Iterable[str] = (),
    timeout: int | None = None,
) -> list[Issue]:
    lines = text.splitlines()
    issues = list(check_hosts(path, lines, allow_hosts, sink_addrs))
    if not path.lower().endswith(PROSE_SUFFIXES):
        issues += [*check_caps(path, lines, timeout), *check_harmful(path, lines)]
    return issues
