# Runs the demo and draws what it printed as docs/demo.svg, so the picture always shows real output (2026-12-27)
import html
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "demo.svg"
COMMAND = "uvx autonomous-waf demo"
WIDE, HIGH, LEFT, HOLD = 92, 22, 18, 6


def demo():
    """What the demo prints, as (seconds since the start, line)."""
    with tempfile.TemporaryDirectory() as folder:
        env = os.environ | {"PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"}
        start, seen = time.monotonic(), []
        with subprocess.Popen([sys.executable, "-c", "from awaf.cli import main; main()", "demo", "--no-ai", "--no-open"], cwd=folder, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8") as run:
            for line in run.stdout:
                seen.append((round(time.monotonic() - start, 1), re.sub(r"\S*[\\/](?=awaf-demo)", "", line.rstrip()).replace("\\", "/")))
        if run.returncode:
            raise SystemExit("The demo stopped with an error:\n" + "\n".join(line for _, line in seen))
    return seen


def wrap(line):
    rows = [""]
    for word in line.split(" "):
        if rows[-1] and len(rows[-1]) + 1 + len(word) > WIDE:
            rows.append(word)
        else:
            rows[-1] = f"{rows[-1]} {word}" if rows[-1] else word
    return rows


def draw(seen):
    rows = [(0.0, "$ " + COMMAND, "c")] + [(at + 1, part, "t") for at, line in seen for part in wrap(line)]
    whole = rows[-1][0] + HOLD
    width, height = LEFT * 2 + round(WIDE * 8.45), 58 + HIGH * len(rows)
    style, text = [], []
    for n, (at, row, kind) in enumerate(rows):
        y = 58 + HIGH * n
        if row:
            text.append(f'<text class="{kind} r{n}" x="{LEFT}" y="{y}" xml:space="preserve">{html.escape(row)}</text>')
        if at:
            share = 100 * at / whole
            style.append(f"@keyframes k{n}{{0%,{share:.1f}%{{opacity:0}}{share + 0.1:.1f}%,100%{{opacity:1}}}}.r{n}{{animation:k{n} {whole:.1f}s infinite}}")
    says = html.escape("The demo in a terminal. " + " ".join(row for _, row, _ in rows if row))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" aria-label="{says}">\n'
            "<style>text{font:14px ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}.t{fill:#d7dce2}.c{fill:#8fd694}\n"
            f"@media (prefers-reduced-motion:no-preference){{{''.join(style)}}}</style>\n"
            f'<rect width="{width}" height="{height}" rx="8" fill="#14181d"/>\n'
            + "".join(f'<circle cx="{LEFT + 6 + 18 * n}" cy="20" r="5" fill="#3b444f"/>\n' for n in range(3)) + "\n".join(text) + "\n</svg>\n")


def lines(svg):
    return [html.unescape(x) for x in re.findall(r"<text[^>]*>([^<]*)</text>", svg)]


if __name__ == "__main__":
    OUT.write_text(draw(demo()), encoding="utf-8", newline="\n")
    print(f"docs/demo.svg made, {OUT.stat().st_size / 1000:.0f} KB")
