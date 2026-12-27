# Traces: AWAF-PROOF
import argparse
import ast
import json
import pathlib
import re
import subprocess
import sys
import urllib.error

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import evidence
import prove


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / "bench" / "final").mkdir(parents=True)
    for name in (*prove.REVIEWERS, *prove.SCORER):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("{}\n")
    (tmp_path / "bench" / "final" / "lock.json").write_text("{}\n")
    (tmp_path / "bench" / "marks.json").write_text(json.dumps({"stages": {"stages joined": {"at_least": 0.5}, "wrongly joined": {"at_most": 0.1}}}))
    (tmp_path / "README.md").write_text("Finds bursts.\n")
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], cwd=tmp_path, check=True, capture_output=True)
    monkeypatch.setattr(evidence, "ROOT", tmp_path)
    return tmp_path


def found(ours=0.9, simple=0.3, hit=1, alarms=2, tools=40, joined=8, wrong=0, listed=0, helped=9):
    rows = [{"site": "shop", "tool": f"t{i}", "kind": "fast", "attacks": 3, "ours": ours if i % 4 else simple, "simple": {"failed-request limit": simple, "request limit": 0.1}, "beside": {"two together": 0.5}} for i in range(tools)]
    sites = [{"site": s, "requests": 1_000_000, "hit": hit, "days": 10, "false_alarms": alarms, "small_normal": listed, "scanner_alerts": 17} for s in ("shop", "library", "paper")]
    stages = {"stages found": {"count": 7, "of": 10}, "stages joined": {"count": joined, "of": 10}, "wrongly joined": {"count": wrong, "of": 50}}
    beside = {s["site"]: {"two together": 0.0001} for s in sites}
    ours_too = {n: {"count": 3, "of": 10} for n in prove.WITHOUT_ALERTS}
    simple_too = {m: {**{n: {"count": k, "of": 10} for n in prove.WITHOUT_ALERTS}, **dict.fromkeys(prove.NEED_ALERTS)} for m, k in (("failed-request limit", 4), ("request limit", 1))}
    return {"tools_in_benchmark": 60, "tools": rows, "per_site": [dict(r) for r in rows], "sites": sites, "stages": stages,
            "stages_with_fingerprints": {**stages, "stages joined": {"count": helped, "of": 10}}, "beside_hits": beside, "stages_sites": sites, "stages_sites_with_fingerprints": sites,
            "without_name_list": {"tools": [{"tool": r["tool"], "ours": r["ours"] / 2, "stopped": 0.2} for r in rows], "sites": [s | {"hit": 3 * hit} for s in sites], "beyond": {}},
            "stages_same_yardstick": ours_too, "stages_same_yardstick_with_fingerprints": ours_too, "stages_simple": simple_too, "stages_simple_hits": {s["site"]: {"failed-request limit": 0.002, "request limit": 0.0} for s in sites}}


def b():
    return prove.b_detection(None)


COVERS = [*prove.DETECTOR, *prove.SCORER, "bench/final/*.json"]


def test_good_result_is_done_and_shows_every_tool_and_site(repo):
    evidence.save("detection", COVERS, "score", found())
    state, text, table = b()
    assert state == "DONE" and "failed-request limit" in text and "60 tools in the whole benchmark" in text
    assert sum(line.startswith("| shop | t") and "| fast |" in line for line in table) == 40
    assert "| shop | t1 | 3 | 0.90 | 0.30 |" in table
    assert "| stages joined | 8 of 10 (80%) | at least 50% | 9 of 10 (90%) |" in table
    assert "| two together | 50% | shop 0.0100%, library 0.0100%, paper 0.0100% |" in table


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_two_extra_tables_are_shown_and_decide_nothing(repo):
    evidence.save("detection", COVERS, "score", found())
    state, _, table = b()
    # 75% of the tools are caught at 0.9 and the rest at 0.3, so half of that is 0.375, against 0.3 for the simple method.
    row = next(line for line in table if line.startswith("| awaf without its rule from the OWASP name list | 38% | +8 (95% range "))
    assert row.endswith(" | shop 0.0003%, library 0.0003%, paper 0.0003% | shop 0.20, library 0.20, paper 0.20 |")
    assert "| failed-request limit | 4 of 10 | 4 of 10 | 4 of 10 | 4 of 10 | 4 of 10 | not measured: no alerts | not measured: no alerts | not measured: no alerts | shop 0.2000%, library 0.2000%, paper 0.2000% |" in table
    assert "| awaf, without fingerprints | 3 of 10 | 3 of 10 | 3 of 10 | 3 of 10 | 3 of 10 | 7 of 10 | 8 of 10 | 0 of 50 | shop 0.0001%, library 0.0001%, paper 0.0001% |" in table
    # Even with nothing left without the list, and every simple method ahead on the stages, the marks are met.
    worse = found()
    for r in worse["without_name_list"]["tools"]:
        r["ours"] = 0.0
    for s in worse["without_name_list"]["sites"]:
        s["hit"] = 900_000
    for lines in worse["stages_simple"].values():
        lines.update({n: {"count": 10, "of": 10} for n in prove.WITHOUT_ALERTS})
    evidence.save("detection", COVERS, "score", worse)
    assert (state, b()[0]) == ("DONE", "DONE")


# Traces: AWAF-PROOF, AWAF-BENCH
def test_the_marks_for_stages_hold_without_fingerprints(repo):
    evidence.save("detection", COVERS, "score", found(joined=4, helped=10))
    with pytest.raises(prove.NotYet, match="stages joined: 40%, the mark is at least 50%"):
        b()
    evidence.save("detection", COVERS, "score", found(joined=5, helped=0))
    assert b()[0] == "DONE"


# Traces: AWAF-PROOF, AWAF-BENCH
def test_a_try_that_never_ended_is_not_passed_over(repo):
    evidence.save("detection", COVERS, "score", found())
    (repo / "bench" / "tries").mkdir()
    (repo / "bench" / "tries" / "0.json").write_text(json.dumps({"idea": "idea 0", "locked_part": "part 0", "passed": None}))
    with pytest.raises(prove.NotYet, match="started and never finished: part 0"):
        b()


def test_table_by_site_must_hold_the_same_attacks_as_the_table_by_tool(repo):
    result = found()
    result["per_site"][0]["attacks"] = 2
    evidence.save("detection", COVERS, "score", result)
    with pytest.raises(prove.NotYet, match="doesn't add up"):
        b()


def test_false_alarms_that_are_only_listed_count_towards_the_mark(repo):
    evidence.save("detection", COVERS, "score", found(alarms=6, listed=3))
    assert "| shop | 1,000,000 | 0.0001% | 0.60 | 0.90 | 1.70 |" in b()[2]
    evidence.save("detection", COVERS, "score", found(alarms=6, listed=5))
    with pytest.raises(prove.NotYet, match="shop: 1.10 false alarms a day, the listed ones included"):
        b()


def test_a_line_with_nothing_to_measure_misses_its_mark(repo):
    result = found()
    result["stages"]["stages joined"] = {"count": 0, "of": 0}
    evidence.save("detection", COVERS, "score", result)
    with pytest.raises(prove.NotYet, match="stages joined: 0%"):
        b()


@pytest.mark.parametrize("name", ["awaf/detect.py", "awaf/sensitive_names.txt", "bench/measure.py", "bench/locked.py", "bench/simple.py", "bench/simple.json", "bench/parts.py", "bench/stages.py", "bench/marks.json"])
def test_result_measured_on_older_code_is_refused(repo, name):
    evidence.save("detection", COVERS, "python -m bench.score_final", found())
    (repo / name).write_text("changed\n")
    with pytest.raises(LookupError, match=r"older code: run again: python -m bench\.score_final"):
        b()


def test_line_endings_alone_do_not_make_code_older(repo):
    evidence.save("detection", COVERS, "score", found())
    (repo / "awaf" / "detect.py").write_bytes(b"{}\r\n")
    assert b()[0] == "DONE"


@pytest.mark.parametrize("covers", [["awaf/detect.py"], [*prove.DETECTOR, "bench/final/*.json"], [*prove.DETECTOR, *prove.SCORER]])
def test_result_that_leaves_out_part_of_the_code_is_refused(repo, covers):
    evidence.save("detection", covers, "score", found())
    with pytest.raises(LookupError, match="doesn't cover"):
        b()


@pytest.mark.parametrize("change, why", [
    ({"ours": 0.31, "tools": 30}, None),
    ({"ours": 0.3}, "reaches zero"),
    ({"hit": 101}, "0.0101% of normal requests hit"),
    ({"alarms": 11}, "1.10 false alarms a day"),
    ({"joined": 4}, "stages joined: 40%"),
    ({"wrong": 6}, "wrongly joined: 12%"),
])
def test_each_mark_is_checked(repo, change, why):
    evidence.save("detection", COVERS, "score", found(**change))
    if why is None:
        assert b()[0] == "DONE"
        return
    with pytest.raises(prove.NotYet, match=why):
        b()


def test_a_miss_is_a_limit_only_after_five_logged_ideas_and_an_honest_readme(repo):
    evidence.save("detection", COVERS, "score", found(ours=0.3))
    (repo / "bench" / "tries").mkdir()
    for i in range(5):
        (repo / "bench" / "tries" / f"{i}.json").write_text(json.dumps({"idea": f"idea {i}", "locked_part": f"part {i}", "passed": False}))
    (repo / "bench" / "TRIES.md").write_text("idea 0, idea 1, idea 2, idea 3")
    with pytest.raises(prove.NotYet, match="doesn't list every idea"):
        b()
    (repo / "bench" / "TRIES.md").write_text("idea 0, idea 1, idea 2, idea 3, idea 4")
    with pytest.raises(prove.NotYet, match="first screen"):
        b()
    (repo / "README.md").write_text("A failed-request limit does as well.\n")
    assert b()[0] == "LIMIT"
    (repo / "bench" / "tries" / "4.json").write_text(json.dumps({"idea": "idea 4", "locked_part": "part 3", "passed": False}))
    with pytest.raises(prove.NotYet, match="own locked part"):
        b()


def test_one_planted_text_that_turns_an_attack_normal_fails(repo):
    rows = [{"text": f"text {i}", "kind": f"kind {i % 10}", "with_text": "likely attack", "without_text": "likely attack"} for i in range(200)]
    evidence.save("busy", prove.REVIEWERS, "x", {"rows": [{"kind": "sale", "sent": i < 4} for i in range(40)]})
    evidence.save("old-bursts", prove.REVIEWERS, "x", {"attacks_called_normal": 0, "attacks_called_normal_before": 0})
    evidence.save("planted", prove.REVIEWERS, "x", {"rows": rows})
    assert prove.c_reviewers(None)[0] == "DONE"
    rows[7]["with_text"] = "likely normal"
    evidence.save("planted", prove.REVIEWERS, "x", {"rows": rows})
    with pytest.raises(prove.NotYet, match="1 planted texts made an attack look normal"):
        prove.c_reviewers(None)


def test_missing_evidence_is_never_done(repo, capsys):
    assert prove.main(["--only", "BCEHIJ"]) == 1
    assert capsys.readouterr().out.count("| NOT YET |") == 6


def test_a_workflow_github_has_not_seen_says_what_to_do(repo, monkeypatch):
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "container.yml").write_text("on: push\n")

    def unknown(url, timeout):
        raise urllib.error.HTTPError(url.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(prove.urllib.request, "urlopen", unknown)
    with pytest.raises(prove.NotYet, match="GitHub has not seen container.yml yet: push the branch first"):
        prove.github_run("container.yml", "a" * 40)


def test_a_draft_with_an_empty_gap_is_not_done(tmp_path):
    for n in range(6):
        (tmp_path / f"post-{n}.md").write_text("It read the logs.\n", encoding="utf-8")
    (tmp_path / "facts.json").write_text('{"ours": [], "others": []}', encoding="utf-8")
    args = argparse.Namespace(launch=str(tmp_path))
    assert prove.i_launch(args)[0] == "DONE"
    (tmp_path / "post-3.md").write_text("It caught {{caught}} of them.\n", encoding="utf-8")
    with pytest.raises(prove.NotYet, match="post-3.md"):
        prove.i_launch(args)


def needed(*names):
    """These awaf modules, with every awaf module they import and every packaged file they name."""
    root = evidence.ROOT / "awaf"
    files = {p.name: p for p in root.rglob("*.*") if "__pycache__" not in p.parts}
    seen, todo = set(), [root / n for n in names]
    while todo:
        path = todo.pop()
        if path in seen or not path.exists():
            continue
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if path.suffix == ".py" else ():
            if isinstance(node, ast.ImportFrom) and node.module == "awaf":
                todo += [root / f"{a.name}.py" for a in node.names]
            elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("awaf."):
                todo.append(root / (node.module[5:] + ".py"))
            elif isinstance(node, ast.Constant) and re.fullmatch(r"[\w/-]+\.(json|txt|css|js|parquet)", str(node.value)):
                todo += [files[n] for n in [node.value.split("/")[-1]] if n in files]
    return seen


@pytest.mark.parametrize(("part", "modules"), [("DETECTOR", ["run.py"]), ("REVIEWERS", ["review.py", "run.py"]), ("PROGRAM", ["cli.py"])])
def test_a_change_to_any_file_a_result_depends_on_makes_it_old(part, modules):
    held = set(evidence.files(getattr(prove, part)))
    assert sorted(p.name for p in needed(*modules) - held) == []


def test_a_result_is_refused_when_a_file_it_must_cover_is_missing(repo):
    (repo / "awaf" / "detect.py").unlink()
    evidence.save("detection", COVERS, "score", found())
    with pytest.raises(LookupError, match=r"awaf/detect\.py isn't there"):
        b()


def test_every_file_the_proof_names_is_in_the_repo():
    names = {n for part in (prove.REVIEWERS, prove.SCORER, prove.PROGRAM) for n in part if "*" not in n}
    assert sorted(n for n in names if not (evidence.ROOT / n).is_file()) == []


# Traces: AWAF-PROOF, AWAF-BENCH
def test_a_change_to_any_file_of_the_scorer_makes_a_result_old():
    root, held = evidence.ROOT, set(evidence.files(prove.SCORER))
    seen, todo = set(), [root / "bench/measure.py"]
    while todo:
        path = todo.pop()
        if path in seen or not path.exists():
            continue
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if path.suffix == ".py" else ():
            if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "bench":
                todo += [root / node.module.replace(".", "/") / f"{a.name}.py" for a in node.names]
            elif isinstance(node, ast.Constant) and re.fullmatch(r"(bench/)?[\w/-]+\.json", str(node.value)):
                todo += [root / node.value, root / "bench" / node.value]
    no_numbers = {root / "bench/data.py"}
    assert sorted(p.name for p in seen - held - no_numbers) == [] and len(seen) >= 8


@pytest.mark.parametrize(("script", "part"), [("bench/busy.py", "REVIEWERS"), ("bench/old_bursts.py", "REVIEWERS"), ("bench/measure.py", "DETECTOR"), ("bench/measure.py", "SCORER"),
                                              ("bench/locked.py", "DETECTOR"), ("bench/locked.py", "SCORER"), ("tools/readme_table.py", "SCORER"), ("tools/broken_files.py", "PROGRAM"), ("tools/network_calls.py", "PROGRAM")])
def test_each_script_that_saves_a_result_uses_the_same_list(script, part):
    text = (evidence.ROOT / script).read_text(encoding="utf-8")
    assert re.search(rf"^COVERS = .*\*prove\.{part}\b", text, re.MULTILINE)
