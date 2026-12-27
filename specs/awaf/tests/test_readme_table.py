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
    (tmp_path / "bench" / "final").mkdir(parents=True)
    for name in (*readme_table.prove.DETECTOR, *readme_table.prove.SCORER):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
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
    rows = [{"site": "shop", "tool": f"tool{i:02}", "kind": "fast", "attacks": 3, "ours": ours if i % 4 else 0.0, "simple": {BEST: simple, "list of script names": 0.1},
             "beside": {"two together": 0.55}, "stopped": {"ours": 0.4, BEST: 0.25, "two together": 0.45}} for i in range(40)]
    sites = [{"site": s, "requests": 1_000_000, "hit": hit, "days": 10, "false_alarms": alarms, "small_normal": 3, "scanner_alerts": 17} for s in SITES]
    lines = {n: {"count": 3, "of": 10} for n in readme_table.prove.WITHOUT_ALERTS}
    apart = dict.fromkeys(readme_table.prove.NEED_ALERTS)
    simple_too = {BEST: lines | apart, "list of script names": lines | {"spread-out attacks caught": {"count": 4, "of": 10}, "slow attacks caught": {"count": 0, "of": 10}} | apart}
    return {"tools_in_benchmark": 60, "tools": rows, "per_site": rows, "sites": sites, "stages": {"stages joined": {"count": joined, "of": 10}},
            "stages_with_fingerprints": {"stages joined": {"count": 9, "of": 10}}, "beyond": {"ours only": 31, "simple only": 12, "both": 60, "neither": 17},
            "simple_hits": {s: {BEST: 0.00005, "list of script names": 0.0} for s in SITES}, "beside_hits": {s: {"two together": 0.0001} for s in SITES},
            "without_name_list": {"tools": [{"tool": r["tool"], "ours": r["ours"] / 3, "stopped": 0.2} for r in rows], "sites": [s | {"hit": 70, "false_alarms": 4} for s in sites], "beyond": {}},
            "stages_same_yardstick": lines | {"spread-out attacks caught": {"count": 2, "of": 10}}, "stages_same_yardstick_with_fingerprints": lines, "stages_simple": simple_too,
            "stages_simple_hits": {s: {BEST: 0.00005, "list of script names": 0.02 if s == "shop" else 0.0} for s in SITES}}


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
    result = (ROOT / "bench" / "RESULT.md").read_text(encoding="utf-8")
    for shown, measured in ((("awaf, as it was then", "24 of 60", "0.0064%"), "| Ours | 24 of 60 | 0.0064% |"),
                            (("Limit of 50 failed requests, chosen before the test", "15 of 60", "0%"), "| Over 50 failures (the setting frozen beforehand) | 15 of 60 | 0% |"),
                            (("Limit of 20 failed requests, tried after the test", "34 of 60", "0.0154%, over the 0.01% we allow"), "| Over 20 failures | 34 of 60 | 0.0154% |"),
                            (("7.4 of 17 tools, against 6.0 for awaf",), "7.4 of 17 tools against our 6.0"), (("13 of the 24 that awaf caught were one tool",), "13 of our 24 catches are one tool"),
                            (("1.14 false alarms a day, and we had allowed 1.",), "| False alarms a day | at most 1 | 1.14 | missed |"),
                            (("[our advice at the time](bench/RESULT.md) was to stop working on awaf",), "**Recommendation: stop.**")):
        assert " | ".join(shown) in page and measured in result
    assert "blocks a visitor for 4 hours after too many failed requests in 5 minutes" in page and "blocks a visitor for 4 hours after too many failed requests in 5 minutes" in result
    assert "| awaf |" not in page
    assert "isn't there yet" in capsys.readouterr().out


# Traces: AWAF-PROOF
def test_the_table_has_our_share_the_best_simple_method_and_every_site(repo):
    save(found())
    assert readme_table.main(["--check"]) == 1
    assert readme_table.main([]) == 0 and readme_table.main(["--check"]) == 0
    page = (repo / "README.md").read_text(encoding="utf-8")
    assert "Measured on 40 attack tools and 120 attacks" in page
    assert "| awaf | 68% | 40% |" in page and f"| Best simple method: {BEST} | 30% | 25% |" in page
    assert "| Difference, in points | +38 (95% range +" in page and ") | +15 |" in page
    for site in SITES:
        assert f"| {site} | 1,000,000 | 0.0020% | 0.0050% | 0.20 | 0.50 | 1.70 |" in page
    assert BEST in "\n".join(page.splitlines()[:45])


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_table_shows_the_simple_methods_together_and_what_only_they_caught(repo):
    text = readme_table.block(found())
    assert "| two together | 55% | 45% |" in text and "The last two rows were added on 2026-12-27 and are held against no mark." in text
    assert "Of all attacks, 31 were caught only by awaf, 12 only by a simple method, 60 by both and 17 by neither." in text


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_table_shows_awaf_without_the_list_it_borrowed(repo):
    text = readme_table.block(found())
    # 0.9 for 30 of the 40 tools is 68%, a third of that 22%, and the simple method has 30%.
    assert "| awaf without its rule from the OWASP name list | 22% | 20% |" in text
    assert "Without that rule the difference to the best simple method is -8 points (95% range " in text
    assert "Normal requests hit without it: 0.0070% at shop, 0.0070% at library, 0.0070% at paper. False alarms a day: 0.40 at shop, 0.40 at library, 0.40 at paper." in text
    assert "added on 2026-12-27, before any new locked part was scored" in text


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_readme_names_the_best_simple_method_on_each_stage_line(repo):
    text = readme_table.block(found())
    assert "| Held against no mark | awaf, without fingerprints | awaf, with fingerprints | Most by any of the 2 simple methods | Which one, and the normal requests it hits |" in text
    assert "| spread-out attacks caught | 2 of 10 | 3 of 10 | 4 of 10 | list of script names, up to 2.0000% |" in text
    # Where two methods do equally well the one that hits fewer normal requests is named.
    assert f"| stages caught | 3 of 10 | 3 of 10 | 3 of 10 | {BEST}, up to 0.0050% |" in text
    assert "A simple method makes no alerts, so stages found, stages joined and wrongly joined can't be measured for it." in text


# Traces: AWAF-PROOF, AWAF-BENCH
def test_no_simple_method_is_named_where_all_of_them_score_nothing(repo):
    result = found()
    for lines in result["stages_simple"].values():
        lines["one rule for two or more stages"] = {"count": 0, "of": 10}
    line = next(x for x in readme_table.block(result).splitlines() if x.startswith("| one rule for two or more stages |") and x.endswith("none of them |"))
    assert " | 0 of 10 | none of them |" in line


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_stage_lines_come_without_fingerprints_first(repo):
    text = readme_table.block(found())
    assert "| Attacks in several stages | Without fingerprints | Mark, held against the column before | With fingerprints |" in text
    assert "| stages joined | 8 of 10 (80%) | at least 50% | 9 of 10 (90%) |" in text


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_readme_always_says_what_awaf_was_not_compared_with(repo):
    for result in (None, found()):
        text = readme_table.block(result)
        assert "There is no comparison with AWS Managed Rules, Amazon's IP reputation list or Bot Control." in text and "old public logs" in text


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
    readme.write_text(readme.read_text(encoding="utf-8").replace("| awaf | 68% | 40% |", "| awaf | 98% | 40% |"), encoding="utf-8", newline="\n")
    assert readme_table.main(["--check"]) == 1
    assert "Next: python tools/readme_table.py" in capsys.readouterr().err
    assert "| awaf | 98% | 40% |" in readme.read_text(encoding="utf-8")


# Traces: AWAF-PROOF, AWAF-BENCH
@pytest.mark.parametrize("name", ["awaf/detect.py", "bench/measure.py", "bench/simple.json", "bench/marks.json"])
def test_a_result_from_older_code_is_refused(repo, capsys, name):
    save(found())
    (repo / name).write_text("changed\n")
    before = (repo / "README.md").read_bytes()
    assert readme_table.main([]) == 1
    assert "older code" in capsys.readouterr().err and (repo / "README.md").read_bytes() == before


# Traces: AWAF-PROOF
@pytest.mark.parametrize("page", ["no markers", readme_table.END + readme_table.BEGIN, readme_table.BEGIN * 2 + readme_table.END])
def test_a_readme_without_the_two_markers_is_refused(repo, page, capsys):
    (repo / "README.md").write_text(page)
    assert readme_table.main([]) == 1
    assert "needs these two lines" in capsys.readouterr().err and (repo / "README.md").read_text() == page
