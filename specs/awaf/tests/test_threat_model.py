# Traces: AWAF-THREAT-MODEL
import pathlib
import re

import pytest

HERE = pathlib.Path(__file__).resolve().parent
PAGE = (HERE.parents[2] / "docs/THREAT-MODEL.md").read_text(encoding="utf-8")
NEEDED = ("**Could try:**", "**What stops it:**", "**Checked by:**", "**Not covered:**")


def problems(page):
    spec = (HERE.parent / "spec.md").read_text(encoding="utf-8")
    tests = "\n".join(p.read_text(encoding="utf-8") for p in HERE.glob("test_*.py"))
    found = [f"no such requirement: {name}" for name in sorted(set(re.findall(r"AWAF-[A-Z0-9-]*[A-Z0-9]", page))) if f"### {name}:" not in spec]
    found += [f"no such test: {name}" for name in sorted(set(re.findall(r"`(test_\w+)`", page))) if f"def {name}(" not in tests]
    for part in re.split(r"^### ", page, flags=re.M)[1:]:
        title, _, text = part.partition("\n")
        found += [f"{title}: no {line}" for line in NEEDED if line not in text]
        checked = text.partition("**Checked by:**")[2].partition("\n\n")[0]
        if "`test_" not in checked and "no test" not in checked:
            found.append(f"{title}: names no test and does not say so")
    return found


def test_the_page_names_real_requirements_and_tests_and_says_what_is_not_covered():
    assert problems(PAGE) == []
    assert len(re.findall(r"^### ", PAGE, flags=re.M)) >= 14


@pytest.mark.parametrize("old, new, problem", [
    ("AWAF-BROKEN-FILES", "AWAF-NO-SUCH-THING", "no such requirement: AWAF-NO-SUCH-THING"),
    ("`test_a_rule_only_counts`", "`test_nobody_wrote`", "no such test: test_nobody_wrote"),
    ("**Not covered:** the limits are DuckDB's own.", "", "The database: no **Not covered:**"),
    ("**Checked by:** no test.", "**Checked by:** us.", "Somebody who reads our code: names no test and does not say so"),
])
def test_a_page_that_drifts_is_found(old, new, problem):
    assert old in PAGE
    assert problem in problems(PAGE.replace(old, new))
