#!/usr/bin/env python3
"""An agent that tries three fixes in three forks and keeps the one whose tests pass.

    python3 examples/agent/fix_three_ways.py [--qt qt] [--socket PATH] [--root DIR]

1. Start a vm sandbox with a small project whose tests fail (an off-by-one in median()).
2. Run the tests there once, so the forks start from a warm, already-checked state.
3. Fork it into three copies and, in parallel, apply one candidate fix in each and run the
   tests. (A real agent would ask a model for the candidates; here they are fixed, so the run
   is reproducible: one is right, two are plausible-looking and wrong.)
4. Keep the fork whose tests pass: show what it changed relative to the parent, then copy the
   fixed file to DIR/fixed on this machine. qt asks you to approve that on the terminal.
5. Destroy every sandbox.

Exit code: 0 when a fix was found and kept, 1 when none passed, 2 when you declined the export.
"""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor

try:
    import quarantine
except ImportError:  # running from a checkout
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "sdk", "python"))
    import quarantine

STATS = '''def median(xs):
    s = sorted(xs)
    n = len(s)
    if n % 2:
        return s[n // 2]
    return (s[n // 2] + s[n // 2 + 1]) / 2
'''

TESTS = '''import unittest
from stats import median

class MedianTest(unittest.TestCase):
    def test_odd(self):
        self.assertEqual(median([3, 1, 2]), 2)
    def test_even(self):
        self.assertEqual(median([4, 1, 3, 2]), 2.5)
    def test_pair(self):
        self.assertEqual(median([1, 2]), 1.5)

if __name__ == "__main__":
    unittest.main()
'''

BUGGY = "    return (s[n // 2] + s[n // 2 + 1]) / 2\n"
CANDIDATES = {
    "average the two upper middles": BUGGY.replace("s[n // 2] + s[n // 2 + 1]", "s[n // 2] + s[(n + 1) // 2]"),
    "average the two middles": BUGGY.replace("s[n // 2] + s[n // 2 + 1]", "s[n // 2 - 1] + s[n // 2]"),
    "integer-divide the sum": BUGGY.replace("s[n // 2] + s[n // 2 + 1]) / 2", "s[n // 2 - 1] + s[n // 2]) // 2"),
}

TEST_CMD = "cd /work && python3 -m unittest -q test_stats 2>&1"


def try_fix(fork: "quarantine.Sandbox", name: str, line: str):
    fork.write_file("/work/stats.py", STATS.replace(BUGGY, line))
    r = fork.exec(TEST_CMD, timeout=120)
    return fork, name, r


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--qt", default="qt", help="the qt binary")
    ap.add_argument("--socket", help="qtd socket")
    ap.add_argument("--root", default=".", help="host directory the fix may be exported under")
    ap.add_argument("--image", default="python:3.13-alpine")
    args = ap.parse_args()

    with quarantine.Client(args.qt, root=args.root, socket=args.socket) as qt:
        parent = qt.create(args.image, isolation="vm", memory="512m", labels={"example": "fix-three-ways"})
        sandboxes = [parent]
        try:
            print(f"sandbox {parent.id}: writing the project")
            parent.write_file("/work/stats.py", STATS)
            parent.write_file("/work/test_stats.py", TESTS)
            before = parent.exec(TEST_CMD, timeout=120)
            print(f"tests before any fix: exit {before.exit_code}")
            if before.ok:
                print("the tests already pass: nothing to fix")
                return 1

            forks = parent.fork(len(CANDIDATES))
            sandboxes += forks
            print("forked into " + ", ".join(f.id for f in forks))
            with ThreadPoolExecutor(len(forks)) as pool:
                results = list(pool.map(lambda a: try_fix(*a), [(f, n, l) for f, (n, l) in zip(forks, CANDIDATES.items())]))
            winner = None
            for fork, name, r in results:
                print(f"  {fork.id}  {'PASS' if r.ok else 'fail'}  {name}")
                if r.ok and winner is None:
                    winner = (fork, name)
            if winner is None:
                print("no candidate passed")
                return 1

            fork, name = winner
            d = fork.diff(against=parent)
            print(f"keeping {fork.id} ({name}); relative to {parent.id} it changed:")
            for c in d.get("changes") or []:
                print(f"  {c['kind']} {c['path']}")
            print("asking you to approve copying /work/stats.py to the host...")
            try:
                res = fork.export("/work/stats.py", "fixed")
            except quarantine.ExportDeclined:
                print("export declined: nothing was written to this machine")
                return 2
            print(f"kept: {res['dest']}/stats.py ({res['bytes']} bytes)")
            return 0
        finally:
            for sb in reversed(sandboxes):
                try:
                    sb.destroy()
                except quarantine.QtError as e:
                    print(f"destroy {sb.id}: {e}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
