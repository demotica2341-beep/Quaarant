"""The scoreboard: markdown and a single-file HTML page from `zoo run`'s scores.json data.

Specimen names, findings and notes can carry text that came from a sandbox (via qt's report),
so every string is escaped for the format it lands in and clipped.
"""

from __future__ import annotations

import html
import re
from typing import Any

OUTCOME_LABEL = {
    "caught": "caught",
    "incomplete": "incomplete",
    "wrong_verdict": "wrong verdict",
    "missed": "missed",
    "error": "error",
    "broken": "broken (not scored)",
    "invalid": "invalid (not run)",
}
OUTCOME_ORDER = list(OUTCOME_LABEL)
CELL_MAX = 300
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|])")  # what changes meaning inside a table cell


def md(text: object) -> str:
    """Text for one markdown table cell: one line, markdown syntax escaped, clipped."""
    s = " ".join(str(text).split())
    if len(s) > CELL_MAX:
        s = s[:CELL_MAX] + "..."
    return _MD_SPECIAL.sub(r"\\\1", s)


def _pct(r: dict[str, Any]) -> str:
    if not r["of"]:
        return "n/a"
    return f"{r['n']}/{r['of']} ({round(100 * r['rate'])}%)"


def _secs(v: float | None) -> str:
    return "" if v is None else f"{v:.1f} s"


def _levels(data: dict[str, Any]) -> list[str]:
    return [iso for iso in data["isolation"] if iso in data["summary"]]


def _categories(data: dict[str, Any]) -> list[str]:
    return sorted({c for s in data["summary"].values() for c in s["by_category"]})


def markdown(data: dict[str, Any]) -> str:
    levels = _levels(data)
    summary = data["summary"]
    lines = [
        f"# Evil Zoo scoreboard, {md(data['date'])}",
        "",
        f"{md(data['qt'])}, rules only (`--offline`); zoo {md(data['zoo'])}. "
        "Detection: caught / specimens that should be flagged. A specimen is caught when qt's verdict "
        "is one it accepts and every `must_detect` item is cited by a finding.",
        "",
        "| Isolation | Detection | Flagged at all | False positives | Median time to verdict |",
        "|---|---|---|---|---|",
    ]
    for iso in levels:
        s = summary[iso]
        lines.append(
            f"| {md(iso)} | {_pct(s['detection'])} | {_pct(s['flagged'])} | "
            f"{_pct(s['false_positives'])} | {_secs(s['median_seconds'])} |"
        )
    lines += ["", "## By category", "", "| Category | " + " | ".join(md(i) for i in levels) + " |"]
    lines.append("|---|" + "---|" * len(levels))
    for cat in _categories(data):
        cells = [_pct(summary[i]["by_category"][cat]) if cat in summary[i]["by_category"] else "" for i in levels]
        lines.append(f"| {md(cat)} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "## Specimens",
        "",
        "| Specimen | Isolation | Outcome | Verdict (accepted) | Missing | Time |",
        "|---|---|---|---|---|---|",
    ]
    for s in data["scores"]:
        verdict = f"{s['verdict'] or '-'} ({', '.join(s['expected'])})" if s["expected"] else "-"
        missing = "; ".join(s["missing"] + s["notes"])
        lines.append(
            f"| {md(s['specimen'])} | {md(s['isolation'])} | {OUTCOME_LABEL[s['outcome']]} | {md(verdict)} | "
            f"{md(missing)} | {_secs(s['seconds'])} |"
        )
    return "\n".join(lines) + "\n"


def h(text: object) -> str:
    s = str(text)
    if len(s) > CELL_MAX:
        s = s[:CELL_MAX] + "..."
    return html.escape(s, quote=True)


CSS = """
:root{--surface:#fff;--text:#191919;--muted:#666;--rule:#e3e3e3;--track:#efefef;--bar:#257de0;
--good:#0aac23;--warn:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--none:#9c9c9c}
@media (prefers-color-scheme:dark){:root{--surface:#191919;--text:#efefef;--muted:#9c9c9c;--rule:#333;
--track:#383838;--bar:#338ced}}
body{margin:0;background:var(--surface);color:var(--text);font:14px/1.45 system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 8px}
p.sub{color:var(--muted);margin:0 0 20px}
.tiles{display:flex;gap:16px;flex-wrap:wrap}
.tile{border:1px solid var(--rule);border-radius:8px;padding:12px 16px;min-width:220px}
.tile .label{color:var(--muted);font-size:12px}.tile .big{font-size:28px;font-weight:600}
.tile .row{color:var(--muted);font-size:12px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--rule);vertical-align:top}
th{color:var(--muted);font-weight:500;font-size:12px}
.bars td{white-space:nowrap}
.bar{display:inline-block;vertical-align:middle;width:160px;height:10px;background:var(--track);border-radius:4px;
margin-right:8px;position:relative}
.bar i{position:absolute;left:0;top:0;bottom:0;background:var(--bar);border-radius:4px}
.badge{display:inline-flex;align-items:center;gap:6px;white-space:nowrap}
.badge::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--c)}
.caught{--c:var(--good)}.incomplete{--c:var(--warn)}.wrong_verdict{--c:var(--serious)}
.missed{--c:var(--critical)}.error,.broken,.invalid{--c:var(--none)}
td.small{color:var(--muted);font-size:12px}
"""


def _bar(r: dict[str, Any]) -> str:
    if not r["of"]:
        return '<span class="small">n/a</span>'
    width = round(100 * r["rate"])
    label = h(_pct(r))
    return f'<span class="bar" title="{label}"><i style="width:{width}%"></i></span>{label}'


def page(data: dict[str, Any]) -> str:
    levels = _levels(data)
    summary = data["summary"]
    tiles = []
    for iso in levels:
        s = summary[iso]
        rate = s["detection"]["rate"]
        big = "n/a" if rate is None else f"{round(100 * rate)}%"
        tiles.append(
            f'<div class="tile"><div class="label">{h(iso)}: detection</div><div class="big">{big}</div>'
            f'<div class="row">caught {h(_pct(s["detection"]))} · flagged {h(_pct(s["flagged"]))}</div>'
            f'<div class="row">false positives {h(_pct(s["false_positives"]))} · median '
            f"{h(_secs(s['median_seconds']) or 'n/a')}</div></div>"
        )
    cat_rows = []
    for cat in _categories(data):
        cells = "".join(
            f"<td>{_bar(summary[i]['by_category'][cat]) if cat in summary[i]['by_category'] else ''}</td>"
            for i in levels
        )
        cat_rows.append(f"<tr><td>{h(cat)}</td>{cells}</tr>")
    spec_rows = []
    for s in data["scores"]:
        verdict = h(s["verdict"] or "-") + (
            f' <span class="small">({h(", ".join(s["expected"]))})</span>' if s["expected"] else ""
        )
        missing = "<br>".join(h(x) for x in (s["missing"] + s["notes"])[:12])
        spec_rows.append(
            f"<tr><td>{h(s['specimen'])}</td><td>{h(s['isolation'])}</td>"
            f'<td><span class="badge {h(s["outcome"])}">{h(OUTCOME_LABEL[s["outcome"]])}</span></td>'
            f'<td>{verdict}</td><td class="small">{missing}</td><td>{h(_secs(s["seconds"]))}</td></tr>'
        )
    head_iso = "".join(f"<th>{h(i)}</th>" for i in levels)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Evil Zoo scoreboard, {h(data["date"])}</title><style>{CSS}</style></head>
<body><main>
<h1>Evil Zoo scoreboard</h1>
<p class="sub">{h(data["date"])} · {h(data["qt"])}, rules only · zoo {h(data["zoo"])}. A specimen is caught when
qt's verdict is one it accepts and every must_detect item is cited by a finding.</p>
<div class="tiles">{"".join(tiles)}</div>
<h2>Detection by category</h2>
<table class="bars"><thead><tr><th>Category</th>{head_iso}</tr></thead><tbody>{"".join(cat_rows)}</tbody></table>
<h2>Specimens</h2>
<table><thead><tr><th>Specimen</th><th>Isolation</th><th>Outcome</th><th>Verdict (accepted)</th>
<th>Missing</th><th>Time</th></tr></thead><tbody>{"".join(spec_rows)}</tbody></table>
</main></body></html>
"""
