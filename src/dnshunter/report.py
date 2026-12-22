"""Terminal summary and a single-file HTML report that loads nothing from the internet."""

from datetime import datetime
from html import escape
from pathlib import Path

from .detectors import Group
from .hunt import Result, Suspect

CSS = """
:root{color-scheme:light dark;--bg:#f6f7f8;--card:#fff;--ink:#17202a;--dim:#5b6673;--line:#dde2e7;
--high:#b3261e;--medium:#8a5a00;--low:#4d5b69}
@media(prefers-color-scheme:dark){:root{--bg:#12161b;--card:#1a2027;--ink:#e8ecf0;--dim:#9aa7b4;
--line:#2c353f;--high:#ff8a80;--medium:#f2c063;--low:#a9b6c3}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:60rem;margin:auto;padding:2rem 1rem}
h1{margin:0;font-size:1.6rem}h2{margin:2rem 0 .5rem;font-size:1.15rem}p{margin:.4rem 0}
.dim{color:var(--dim)}.stats{display:flex;flex-wrap:wrap;gap:.5rem 2rem;margin:1.2rem 0}
.stats b{display:block;font-size:1.4rem;font-variant-numeric:tabular-nums}
article{background:var(--card);border:1px solid var(--line);border-radius:8px;
padding:.9rem 1.1rem;margin:.6rem 0}
article header{display:flex;flex-wrap:wrap;gap:.2rem 1rem;align-items:baseline}
article strong{font-size:1.05rem;overflow-wrap:anywhere}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
ul{margin:.4rem 0;padding-left:1.2rem}li{overflow-wrap:anywhere}
"""


def when(seconds: float) -> str:
    return datetime.fromtimestamp(seconds).strftime("%b %d %H:%M")


def group_line(g: Group) -> str:
    return f"{g.rounds} times, about every {g.seconds / 60:.0f} minutes"


def print_summary(r: Result) -> None:
    print(f"{r.lookups:,} lookups of {r.names:,} names ({r.domains:,} domains)")
    print(f"{when(r.first)} to {when(r.last)}, {r.blocked / r.lookups:.0%} blocked by AdGuard\n")
    if not r.suspects:
        print("Nothing suspicious found.")
    for s in r.suspects:
        print(f"{s.level.upper():<7}{s.score:>4}  {s.domain}  ({s.outcome}, {s.lookups} lookups)")
        for f in s.findings:
            print(f"             {f.why}  [{f.technique}]")
        if s.group:
            print(f"             looked up by a program: see group {s.group}")
    for i, g in enumerate(r.groups, 1):
        print(f"\nGroup {i}: {len(g.names)} names always looked up together, {group_line(g)}")
        print("  One program is doing this. Find out which before judging the names in it.")
        for name in g.names:
            print(f"    {name}")
    print(f"\n{len(r.timers)} other names are contacted on a timer (listed in the report)")


def card(s: Suspect) -> str:
    reasons = "".join(
        f"<li>{escape(f.why)} <span class=dim>{escape(f.technique)}</span></li>" for f in s.findings
    )
    if s.group:
        reasons += f"<li>Looked up by a program: see group {s.group}</li>"
    return (
        f"<article><header><strong>{escape(s.domain)}</strong>"
        f"<span class={s.level}>{s.level} · {s.score}</span>"
        f"<span class=dim>{s.outcome}</span></header><ul>{reasons}</ul>"
        f"<p class=dim>{s.lookups:,} lookups, {when(s.first)} to {when(s.last)}</p></article>"
    )


def write_html(r: Result, path: Path) -> None:
    stats = [
        (f"{r.lookups:,}", "lookups"),
        (f"{r.domains:,}", "domains"),
        (f"{r.blocked / r.lookups:.0%}", "blocked by AdGuard"),
        (str(len(r.suspects)), "to review"),
    ]
    sections = ""
    for level in ("high", "medium", "low"):
        cards = [card(s) for s in r.suspects if s.level == level]
        if cards:
            sections += f"<h2 class={level}>{level.title()} ({len(cards)})</h2>{''.join(cards)}"
    for i, g in enumerate(r.groups, 1):
        names = "".join(f"<li>{escape(n)}</li>" for n in g.names)
        sections += (
            f"<h2>Group {i}: names always looked up together</h2><article><p>{group_line(g)}. "
            "People don't browse like this, so one program is behind it. Find out which before "
            f"judging the names.</p><ul>{names}</ul></article>"
        )
    if r.timers:
        rows = "".join(
            f"<li>{escape(t.name)} <span class=dim>{len(t.contacts)} times, about every "
            f"{t.seconds / 60:.1f} min</span></li>"
            for t in r.timers
        )
        sections += (
            f"<h2>Regular check-ins ({len(r.timers)})</h2><p class=dim>Mostly apps looking for "
            f"updates or messages. Nothing else about them looked wrong.</p><ul>{rows}</ul>"
        )
    path.write_text(
        "<!doctype html><html lang=en><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>DNS threat report</title><style>{CSS}</style><main><h1>DNS threat report</h1>"
        f"<p class=dim>{when(r.first)} to {when(r.last)}. A finding is a lead to check, "
        "not proof. Private: this lists sites your household visits.</p><div class=stats>"
        + "".join(f"<div><b>{n}</b><span class=dim>{label}</span></div>" for n, label in stats)
        + f"</div>{sections or '<p>Nothing suspicious found.</p>'}</main></html>",
        encoding="utf-8",
    )
