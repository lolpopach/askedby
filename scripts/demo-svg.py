#!/usr/bin/env python3
"""Turns terminal output on stdin (with colours) into docs/demo.svg. Usage: demo-svg.py 'command' < output"""
import html, re, sys

W, LINE, LEFT, TOP = 1020, 19, 20, 52
lines = sys.stdin.read().rstrip("\n").split("\n")
styles = {"1": 'class="b"', "2": 'class="d"'}
rows = []
for i, line in enumerate(lines):
    spans, style = [], ""
    for part in re.split(r"(\x1b\[\d*m)", line):
        m = re.fullmatch(r"\x1b\[(\d*)m", part)
        if m: style = styles.get(m[1], "")
        elif part: spans.append(f"<tspan {style}>{html.escape(part)}</tspan>")
    rows.append(f'<text x="{LEFT}" y="{TOP + LINE * (i + 2)}" xml:space="preserve">{"".join(spans)}</text>')
height = TOP + LINE * (len(lines) + 2)
print(f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height}" width="{W}" height="{height}" role="img" aria-label="Terminal: whoasked watch names node, started by npm, as the process behind a Desktop folder prompt that macOS shows for Demo Terminal">
<style>
text {{ font: 13px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; fill: #d6dae0; white-space: pre }}
.b {{ font-weight: 700; fill: #fff }} .d {{ fill: #8b95a3 }}
.out {{ animation: show 1.5s steps(1) }}
@keyframes show {{ from {{ opacity: 0 }} to {{ opacity: 1 }} }}
@media (prefers-reduced-motion: reduce) {{ .out {{ animation: none }} }}
</style>
<rect width="100%" height="100%" rx="8" fill="#15181d"/>
<text x="{LEFT}" y="30"><tspan class="d">$ </tspan>{html.escape(sys.argv[1])}</text>
<text x="{LEFT}" y="{TOP}" class="d"><tspan class="d">whoasked: watching for permission prompts. Press Control-C to stop.</tspan></text>
<g class="out">
{chr(10).join(rows)}
</g>
</svg>''')
