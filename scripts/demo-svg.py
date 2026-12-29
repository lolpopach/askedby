#!/usr/bin/env python3
"""Turns a terminal transcript on stdin (with colours, commands start with "$ ") into an SVG on stdout."""
import html, re, sys

W, LINE, LEFT, TOP = 1020, 19, 20, 32
lines = sys.stdin.read().rstrip("\n").split("\n")
styles = {"1": 'class="b"', "2": 'class="d"'}
rows = []
for i, line in enumerate(lines):
    spans, style = [], ""
    if line.startswith("$ "): line = "\x1b[2m$ \x1b[0m\x1b[1m" + line[2:]
    for part in re.split(r"(\x1b\[\d*m)", line):
        m = re.fullmatch(r"\x1b\[(\d*)m", part)
        if m: style = styles.get(m[1], "")
        elif part: spans.append(f"<tspan {style}>{html.escape(part)}</tspan>")
    rows.append(f'<text x="{LEFT}" y="{TOP + LINE * i}" xml:space="preserve">{"".join(spans)}</text>')
height = TOP + LINE * len(lines)
print(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height}" width="{W}" height="{height}" role="img" aria-label="Terminal: askedby names sync-contacts, started by an npm postinstall script, as the process behind a Contacts prompt that macOS shows for Demo Terminal">
<style>
text {{ font: 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #d6dae0; white-space: pre }}
.b {{ font-weight: 700; fill: #fff }} .d {{ fill: #8b95a3 }}
</style>
<rect width="100%" height="100%" rx="8" fill="#15181d"/>
{chr(10).join(rows)}
</svg>''')
