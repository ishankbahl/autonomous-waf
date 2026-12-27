# Checks that the README and the pages in docs say what the tool really does (2026-12-25).
import json
import pathlib
import re
import subprocess
import urllib.parse

import pytest

from awaf import aws_setup, cli

ROOT = pathlib.Path(__file__).parents[3]
PAGES = [ROOT / p for p in subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.md"], cwd=ROOT, check=True, capture_output=True, encoding="utf-8").stdout.splitlines()]
GUIDE = "\n".join(p.read_text(encoding="utf-8") for p in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))])
FENCE = re.compile(r"^( *)(```+).*?^\1\2 *$", re.S | re.M)


# Traces: AWAF-READONLY
def test_the_policy_on_the_start_page_is_the_one_we_need():
    page = (ROOT / "docs" / "START.md").read_text(encoding="utf-8")
    assert json.loads(re.search(r"```json\n(.*?)```", page, re.S)[1]) == aws_setup.policy()


# Traces: AWAF-EASY-START
def test_every_command_on_the_pages_exists():
    said = set(re.findall(r"(?:`|^ *)awaf ((?:demo|sample-logs|start|permissions|watch|alerts|rules|questions)\b[^`\n]*)", GUIDE, re.M))
    assert {"demo", "sample-logs", "start awaf-sample-logs --no-ai", "start", "permissions", "start FOLDER", "start --ai", "start --claude-code", "watch", "watch --once", "watch --forget", "alerts", "alerts --test", "rules", "questions", "start --summary FILE"} <= said
    for line in said:
        assert cli.parser().parse_args(line.split()).run


# Traces: AWAF-EASY-START
def test_every_option_in_the_table_exists():
    table = re.findall(r"^\| `(--[^`]+)` \|", (ROOT / "docs" / "START.md").read_text(encoding="utf-8"), re.M)
    assert len(table) >= 9
    for option in table:
        assert cli.parser().parse_args(["start", *option.replace(" N", " 5").split()]).run


def anchors(page):
    """The names GitHub gives to the headings of a page."""
    seen, out = {}, set(re.findall(r'<a (?:id|name)="([^"]+)"', page))
    for title in re.findall(r"^#{1,6} +(.+?) *#*$", FENCE.sub("", page), re.M):
        plain = re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", title)
        name = re.sub(r"[^\w\- ]", "", plain.lower()).replace(" ", "-")
        out.add(f"{name}-{seen[name]}" if name in seen else name)
        seen[name] = seen.get(name, 0) + 1
    return out


def broken(path, text):
    out = []
    said = re.sub(r"`[^`\n]*`", "", FENCE.sub("", text))
    for link in re.findall(r"\]\(<?([^)\s>]+)>?(?: +\"[^\"]*\")?\)", said) + re.findall(r'(?:href|src)="([^"]+)"', said):
        if re.match(r"[a-z][a-z0-9+.-]*:", link, re.I):
            continue
        file, _, anchor = urllib.parse.unquote(link).partition("#")
        target = (path.parent / file).resolve() if file else path
        if not target.exists() or not target.is_relative_to(ROOT):
            out.append(f"{link}: no such file")
        elif anchor and target.suffix == ".md" and anchor not in anchors(text if target == path else target.read_text(encoding="utf-8")):
            out.append(f"{link}: no such heading")
    return out


# Traces: AWAF-PROOF
@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.relative_to(ROOT).as_posix())
def test_every_link_to_our_own_pages_works(page):
    assert broken(page, page.read_text(encoding="utf-8")) == []


# Traces: AWAF-PROOF
def test_a_broken_link_is_found():
    page = ROOT / "README.md"
    assert broken(page, "# One\n\n## Two `words`, here\n\n[a](#two-words-here) [b](docs/START.md) [c](docs/START.md#big-sites) [d](https://example.com/x)\n\n```\n[e](nothing.md)\n```\n") == []
    assert broken(page, "[a](#three) [b](docs/NOTHING.md) [c](docs/START.md#small-sites) [d](../x.md)") == [
        "#three: no such heading", "docs/NOTHING.md: no such file", "docs/START.md#small-sites: no such heading", "../x.md: no such file"]
