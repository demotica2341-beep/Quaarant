#!/usr/bin/env python3
"""Record qt's demo as an asciicast v2 file: real commands, typed into a real bash on a
pseudo-terminal, against the installed qtd. Nothing is staged except the typing speed and
idle time (gaps longer than MAX_IDLE are shortened, as `asciinema rec -i` does).

    python3 scripts/record-demo.py docs/demo/demo.cast      # as a member of the quarantine group
    agg docs/demo/demo.cast docs/demo/demo.gif

The export question qt asks a human ("... Allow it? [y/N]") is answered "y" on screen.
"""

import fcntl
import json
import os
import pty
import select
import shutil
import struct
import sys
import termios
import time

COLS, ROWS = 104, 30
MAX_IDLE = 1.2  # seconds
TYPE_DELAY = 0.035
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SCENES = [
    "# A package that says it is 'handy AWS helpers'. What does it run on install?",
    "cat exfil-aws-http/install.sh",
    "# Vet it with qt: a disposable sandbox, fake credentials planted, network logged.",
    "qt run --yes --offline --rm --net=log ./exfil-aws-http",
    "# Caught. Now an agent: 3 candidate fixes, 3 forks of one microVM, keep what passes.",
    "# Copying the winner out to this machine needs a human's yes.",
    "python3 ../../examples/agent/fix_three_ways.py --root /tmp/qt-demo",
    "cat /tmp/qt-demo/fixed/stats.py",
    "# qt: run untrusted code, see everything it did, keep only what you approve.",
]


class Recorder:
    def __init__(self, path):
        self.out = open(path, "w")
        self.t = 0.0
        self.last = time.monotonic()
        header = {"version": 2, "width": COLS, "height": ROWS, "timestamp": int(time.time()),
                  "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}, "title": "qt demo"}
        self.out.write(json.dumps(header) + "\n")

    def emit(self, data):
        now = time.monotonic()
        self.t += min(now - self.last, MAX_IDLE)
        self.last = now
        self.out.write(json.dumps([round(self.t, 3), "o", data]) + "\n")


def main():
    cast = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "demo.cast")
    shutil.rmtree("/tmp/qt-demo", ignore_errors=True)
    inputrc = "/tmp/qt-demo-inputrc"
    with open(inputrc, "w") as f:
        f.write("set enable-bracketed-paste off" + chr(10))
    env = dict(os.environ, INPUTRC=inputrc, PS1="\\[\\e[1;32m\\]$\\[\\e[0m\\] ", TERM="xterm-256color", COLUMNS=str(COLS), LINES=str(ROWS))
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(os.path.join(REPO, "testdata", "evil"))
        os.execvpe("bash", ["bash", "--norc", "--noprofile", "-i"], env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    rec = Recorder(cast)
    buf = ""

    def pump(timeout):
        nonlocal buf
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return False
        try:
            data = os.read(fd, 65536).decode("utf-8", "replace")
        except OSError:
            return False
        rec.emit(data)
        buf += data
        return True

    def wait_prompt(answer=None, limit=300):
        nonlocal buf
        deadline = time.monotonic() + limit
        answered = False
        while time.monotonic() < deadline:
            pump(0.2)
            if answer and not answered and "[y/N]" in buf:
                time.sleep(1.5)  # a human reads the question
                os.write(fd, (answer + "\n").encode())
                answered = True
            if buf.rstrip(" ").endswith("$\x1b[0m"):
                return
        raise SystemExit("timed out waiting for the prompt")

    wait_prompt()
    for line in SCENES:
        buf = ""
        time.sleep(0.6)
        for ch in line:
            os.write(fd, ch.encode())
            time.sleep(TYPE_DELAY)
            pump(0)
        time.sleep(0.4)
        os.write(fd, b"\n")
        wait_prompt(answer="y" if "fix_three_ways" in line else None)
    time.sleep(2)
    pump(0.2)
    os.write(fd, b"exit\n")
    while pump(0.5):
        pass
    rec.out.close()
    print(f"{cast}: {rec.t:.1f} s")


if __name__ == "__main__":
    main()
