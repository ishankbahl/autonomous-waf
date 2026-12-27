"""Check that every number in a text comes from saved evidence or a named source (2026-12-27)."""
import json
import pathlib
import re
import sys

import evidence

# Links, code and dates hold digits that aren't claims.
NOT_CLAIMS = re.compile(r"```.*?```|`[^`\n]*`|\]\([^)\s]*\)|https?://\S+|\b20\d\d-\d\d-\d\d\b|\b\d{1,2} \w+ 20\d\d\b|^\s*\d+\. ", re.S | re.M)
NUMBER = re.compile(r"\d[\d,]*(?:\.\d+)?\s?%?")
SLOT = re.compile(r"\{([^{}]+)\}")


def shown(slot):
    """The value behind {name|path.to.value|format}, read from the evidence file called name."""
    name, path, style = (slot.split("|") + ["", ""])[:3]
    value = json.loads((evidence.ROOT / "evidence" / f"{name}.json").read_text(encoding="utf-8"))["result"]
    for step in filter(None, path.split(".")):
        value = value[int(step)] if isinstance(value, list) else value[step]
    return format(len(value) if isinstance(value, list) else value, style)


def allowed(folder):
    """Phrases that may hold numbers: ours filled in from evidence, others with the address they were read at."""
    facts = json.loads((folder / "facts.json").read_text(encoding="utf-8"))
    ours = [SLOT.sub(lambda m: shown(m[1]), says) for says in facts["ours"]]
    for other in facts["others"]:
        if not other["source"].startswith(("https://", "file:")):
            raise ValueError(f"no source for: {other['says']}")
        if other["source"].startswith("file:") and other["says"] not in (evidence.ROOT / other["source"][5:]).read_text(encoding="utf-8"):
            raise ValueError(f"{other['source'][5:]} doesn't say: {other['says']}")
    return ours, [other["says"] for other in facts["others"]]


def check(drafts):
    """(numbers with nothing behind them, how many were matched)"""
    wrong, matched = [], 0
    for draft in drafts:
        ours, others = allowed(draft.parent)
        text = NOT_CLAIMS.sub(" ", draft.read_text(encoding="utf-8"))
        for phrase in sorted(ours + others, key=len, reverse=True):
            matched += text.count(phrase) * len(NUMBER.findall(phrase))
            text = text.replace(phrase, " ")
        wrong += [f"{draft.name}: {line.strip()[:120]}" for line in text.splitlines() if NUMBER.search(line)]
    return wrong, matched


if __name__ == "__main__":
    wrong, matched = check([pathlib.Path(p) for p in sys.argv[1:]])
    print(f"{matched} numbers matched, {len(wrong)} lines hold a number with nothing behind it")
    print("\n".join(wrong))
    sys.exit(bool(wrong))
