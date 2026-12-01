#!/usr/bin/env python3
"""Render an asciicast v2 recording as an animated SVG (stdlib only; GitHub shows it inline).

    python3 scripts/cast2svg.py docs/demo/demo.cast docs/demo/demo.svg

A small terminal emulator replays the output (text, CR/LF, backspace, tabs, SGR colours,
erase-line; other escape sequences are ignored) into screen frames. Every distinct line is
defined once; frames reference them, and CSS keyframes step through the frames.
"""

import html
import json
import re
import sys

FONT_W, LINE_H, PAD = 8.4, 17, 12
PALETTE = {30: "#3b4252", 31: "#e06c75", 32: "#98c379", 33: "#e5c07b", 34: "#61afef", 35: "#c678dd", 36: "#56b6c2", 37: "#dcdfe4",
           90: "#5c6370", 91: "#e06c75", 92: "#98c379", 93: "#e5c07b", 94: "#61afef", 95: "#c678dd", 96: "#56b6c2", 97: "#ffffff"}
FG, BG = "#dcdfe4", "#1e2127"
CSI = re.compile(r"\x1b\[([0-9;?]*)([A-Za-z])")


class Screen:
    def __init__(self, cols, rows):
        self.cols, self.rows = cols, rows
        self.lines = [[]]  # each: list of (char, style)
        self.x = 0
        self.style = (FG, False)

    def put(self, ch):
        line = self.lines[-1]
        while len(line) < self.x:
            line.append((" ", (FG, False)))
        if self.x < len(line):
            line[self.x] = (ch, self.style)
        else:
            line.append((ch, self.style))
        self.x += 1
        if self.x >= self.cols:
            self.newline()

    def newline(self):
        self.lines.append([])
        self.x = 0
        if len(self.lines) > self.rows:
            self.lines.pop(0)

    def sgr(self, params):
        fg, bold = self.style
        codes = [int(p) for p in params.split(";") if p.isdigit()] or [0]
        for c in codes:
            if c == 0:
                fg, bold = FG, False
            elif c == 1:
                bold = True
            elif c == 22:
                bold = False
            elif c == 39:
                fg = FG
            elif c in PALETTE:
                fg = PALETTE[c]
        self.style = (fg, bold)

    def feed(self, data):
        i = 0
        while i < len(data):
            ch = data[i]
            if ch == "\x1b":
                m = CSI.match(data, i)
                if m:
                    params, cmd = m.groups()
                    if cmd == "m":
                        self.sgr(params)
                    elif cmd == "K":  # erase to end of line
                        del self.lines[-1][self.x:]
                    i = m.end()
                    continue
                i += 2  # other escapes: skip ESC and the next char
                continue
            if ch == "\n":
                self.newline()
            elif ch == "\r":
                self.x = 0
            elif ch == "\b":
                self.x = max(0, self.x - 1)
            elif ch == "\t":
                for _ in range(8 - self.x % 8):
                    self.put(" ")
            elif ch >= " ":
                self.put(ch)
            i += 1

    def snapshot(self):
        return tuple(tuple(line) for line in self.lines)


def line_svg(line):
    """One terminal line as <tspan>s, one per run of the same style."""
    out, run, style = [], "", None
    for ch, st in list(line) + [(None, None)]:
        if st != style or ch is None:
            if run.strip() or (run and out):
                fg, bold = style
                attrs = ' fill="%s"' % fg if fg != FG else ""
                attrs += ' font-weight="bold"' if bold else ""
                out.append("<tspan%s>%s</tspan>" % (attrs, html.escape(run)))
            run, style = "", st
        if ch is not None:
            run += ch
    return "".join(out).rstrip()


def main():
    src, dst = sys.argv[1], sys.argv[2]
    lines = open(src, encoding="utf-8").read().splitlines()
    head = json.loads(lines[0])
    cols, rows = head["width"], head["height"]
    screen = Screen(cols, rows)
    frames = []  # (time, snapshot)
    for raw in lines[1:]:
        t, kind, data = json.loads(raw)
        if kind != "o":
            continue
        screen.feed(data)
        snap = screen.snapshot()
        if frames and t - frames[-1][0] < 0.05:
            frames[-1] = (frames[-1][0], snap)  # coalesce bursts
        elif not frames or snap != frames[-1][1]:
            frames.append((t, snap))
    end = frames[-1][0] + 3.0  # hold the last frame
    ids, defs = {}, []
    for _, snap in frames:
        for line in snap:
            if line and line not in ids:
                ids[line] = "l%d" % len(ids)
                defs.append('<text id="%s">%s</text>' % (ids[line], line_svg(line)))
    w, h = int(cols * FONT_W + 2 * PAD), rows * LINE_H + 2 * PAD
    groups, keys = [], []
    for n, (t, snap) in enumerate(frames):
        uses = "".join('<use href="#%s" y="%d"/>' % (ids[line], (i + 1) * LINE_H) for i, line in enumerate(snap) if line)
        groups.append('<g transform="translate(0 %d)">%s</g>' % (n * h, uses))
        keys.append("%.3f%%{transform:translateY(-%dpx)}" % (100 * t / end, n * h))
    css = ("@keyframes play{%s}" % "".join(keys) +
           "#frames{animation:play %.2fs steps(1,end) infinite}" % end +
           "text{font-family:'JetBrains Mono','DejaVu Sans Mono',Menlo,Consolas,monospace;font-size:14px;white-space:pre;fill:%s}" % FG)
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" role="img" aria-label="qt demo">'
           '<title>qt demo: vet an evil package, then fork an agent three ways</title>'
           '<style>%s</style><rect width="100%%" height="100%%" rx="8" fill="%s"/>'
           '<svg x="%d" y="%d" width="%d" height="%d"><defs>%s</defs><g id="frames">%s</g></svg></svg>'
           % (w, h, w, h, css, BG, PAD, PAD - 4, w - 2 * PAD, h - 2 * PAD, "".join(defs), "".join(groups)))
    open(dst, "w", encoding="utf-8").write(svg)
    print("%s: %d frames, %.1f s, %d distinct lines, %d KiB" % (dst, len(frames), end, len(ids), len(svg) // 1024))


if __name__ == "__main__":
    main()
