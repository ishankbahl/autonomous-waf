# Checks the benchmark table in the README, with made-up results (2026-12-27).
import json
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import evidence
import readme_table

SITES = ("shop", "library", "paper")
BEST = "failed requests in 5 minutes, one setting for all"


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / "awaf").mkdir()
    (tmp_path / "bench" / "final").mkdir(parents=True)
    for name in readme_table.prove.DETECTOR:
        (tmp_path / name).write_text("{}\n")
    (tmp_path / "bench" / "final" / "lock.json").write_text("{}\n")
    (tmp_path / "bench" / "marks.json").write_text(json.dumps({"stages": {"stages joined": {"at_least": 0.5}}}))
    (tmp_path / "README.md").write_bytes((ROOT / "README.md").read_bytes())
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], cwd=tmp_path, check=True, capture_output=True)
    monkeypatch.setattr(evidence, "ROOT", tmp_path)
    return tmp_path


def found(ours=0.9, simple=0.3, hit=20, alarms=2, joined=8):
    rows = [{"site": "shop", "tool": f"tool{i:02}", "kind": "fast", "attacks": 3, "ours": ours if i % 4 else 0.0, "simple": {BEST: simple, "list of script names": 0.1}} for i in range(40)]
    sites = [{"site": s, "requests": 1_000_000, "hit": hit, "days": 10, "false_alarms": alarms, "small_normal": 3} for s in SITES]
    return {"tools_in_benchmark": 60, "tools": rows, "per_site": rows, "sites": sites, "stages": {"stages joined": {"count": joined, "of": 10}},
            "simple_hits": {s: {BEST: 0.00005, "list of script names": 0.0} for s in SITES}}


def save(result):
    evidence.save("detection", readme_table.COVERS, "score", result)


# Traces: AWAF-PROOF
def test_our_own_readme_holds_what_the_script_makes():
    saved = ROOT / "evidence" / "detection.json"
    page = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme_table.swapped(page, readme_table.block(json.loads(saved.read_text(encoding="utf-8"))["result"] if saved.exists() else None)) == page


# Traces: AWAF-PROOF
def test_with_no_result_the_readme_says_what_is_known(repo, capsys):
    assert readme_table.main([]) == 0 and readme_table.main(["--check"]) == 0
    page = (repo / "README.md").read_text(encoding="utf-8")
    assert "awaf caught 24 of 60 attacks and gave more false alarms than we had allowed" in page and "| awaf |" not in page
    assert "a plain limit on failed requests did about as well or better" in page and "[our own advice was to stop](bench/RESULT.md)" in page
    result = (pathlib.Path(__file__).resolve().parents[3] / "bench" / "RESULT.md").read_text(encoding="utf-8")
    assert "**Recommendation: stop.**" in result and "(24 of 60 against 0)" in result and "| False alarms a day | at most 1 | 1.14 | missed |" in result
    assert "isn't there yet" in capsys.readouterr().out


# Traces: AWAF-PROOF
def test_the_table_has_our_share_the_best_simple_method_and_every_site(repo):
    save(found())
    assert readme_table.main(["--check"]) == 1
    assert readme_table.main([]) == 0 and readme_table.main(["--check"]) == 0
    page = (repo / "README.md").read_text(encoding="utf-8")
    assert "Measured on 40 attack tools and 120 attacks" in page
    assert "| awaf | 68% |" in page and f"| Best simple method: {BEST} | 30% |" in page
    assert "| Difference, in points | +38 (95% range +" in page
    for site in SITES:
        assert f"| {site} | 1,000,000 | 0.0020% | 0.0050% | 0.20 | 0.50 |" in page
    assert BEST in "\n".join(page.splitlines()[:45])


# Traces: AWAF-PROOF
def test_the_table_says_where_it_fails(repo):
    text = readme_table.block(found())
    assert "- It missed none of the marks we set before tuning." in text
    assert "- The simple method caught more against 10 of the 40 tools: tool00, tool04, tool08, tool12, tool16 and 5 more." in text
    assert "- awaf caught nothing from 10 of the 40 tools." in text


# Traces: AWAF-PROOF
def test_every_missed_mark_is_in_the_readme(repo):
    save(found(ours=0.3, hit=500, alarms=20, joined=2))
    assert readme_table.main([]) == 0
    page = (repo / "README.md").read_text(encoding="utf-8")
    assert "- Missed mark: the range of the difference reaches zero." in page
    assert "- Missed mark: shop: 0.0500% of normal requests hit." in page
    assert "- Missed mark: paper: 2.30 false alarms a day, the listed ones included." in page
    assert "- Missed mark: stages joined: 20%, the mark is at least 50%." in page
    assert "missed none of the marks" not in page


# Traces: AWAF-PROOF
def test_a_table_changed_by_hand_is_found(repo, capsys):
    save(found())
    readme_table.main([])
    readme = repo / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8").replace("| awaf | 68% |", "| awaf | 98% |"), encoding="utf-8", newline="\n")
    assert readme_table.main(["--check"]) == 1
    assert "Next: python tools/readme_table.py" in capsys.readouterr().err
    assert "| awaf | 98% |" in readme.read_text(encoding="utf-8")


# Traces: AWAF-PROOF
def test_a_result_from_older_code_is_refused(repo, capsys):
    save(found())
    (repo / "awaf" / "detect.py").write_text("changed\n")
    before = (repo / "README.md").read_bytes()
    assert readme_table.main([]) == 1
    assert "older code" in capsys.readouterr().err and (repo / "README.md").read_bytes() == before


# Traces: AWAF-PROOF
@pytest.mark.parametrize("page", ["no markers", readme_table.END + readme_table.BEGIN, readme_table.BEGIN * 2 + readme_table.END])
def test_a_readme_without_the_two_markers_is_refused(repo, page, capsys):
    (repo / "README.md").write_text(page)
    assert readme_table.main([]) == 1
    assert "needs these two lines" in capsys.readouterr().err and (repo / "README.md").read_text() == page
