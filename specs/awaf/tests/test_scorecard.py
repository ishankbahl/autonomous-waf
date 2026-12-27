# Traces: AWAF-SCORECARD
import json
import pathlib
import sys

import pytest

sys.path.insert(1, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import count_tests

PAGE = "Fuzzing is low.\n\n| Check | Expected | Why |\n|---|---|---|\n| Code-Review | low | one person |\n| Maintained | low | new |\n"


@pytest.fixture
def run(tmp_path, capsys):
    def go(*checks):
        (tmp_path / "score.json").write_text(json.dumps({"score": 6.4, "checks": [{"name": n, "score": s, "reason": why} for n, s, why in checks]}), encoding="utf-8")
        (tmp_path / "page.md").write_text(PAGE, encoding="utf-8")
        code = count_tests.scorecard(tmp_path / "score.json", tmp_path / "page.md")
        return code, capsys.readouterr().out.strip()
    return go


def test_every_score_is_printed_with_its_reason(run):
    code, out = run(("SAST", 10, "CodeQL"), ("Code-Review", 0, "0 of 9 changes reviewed"), ("Maintained", -1, "too new"))
    assert code == 0
    assert out == ("::notice title=Scorecard::Overall 6.4 of 10%0ACode-Review: 0 (0 of 9 changes reviewed)%0A"
                   "Maintained: not measured (too new)%0ASAST: 10 (CodeQL)")


def test_a_low_score_without_a_row_on_the_page_fails(run):
    code, out = run(("Fuzzing", 0, "project is not fuzzed"), ("Code-Review", 0, "none"))
    assert code == 1
    assert out.startswith("::error title=Scorecard::Not explained in page.md: Fuzzing")
