# A locked part is scored once. Tried on a made-up part called "pretend", never on a real one (2026-12-27)
import json
import subprocess

import pytest
import test_bench_scorer as scorer
from test_bench_scorer import BEGIN, alert, camp, flag, save, sent, stage

from awaf import rules
from bench import data, locked, measure, parts, simple
from tools import evidence

# Traces: AWAF-BENCH

IDEA = ["pretend", "--idea", "limits learn every day"]
STAGES = "stages-pretend"


def git(*words):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *words], cwd=evidence.ROOT, capture_output=True, text=True, check=True).stdout


def lock(name):
    folder = parts.DATA / "parts" / name
    sites = {p.stem: {"sha256": locked.sha256(p)} for p in folder.glob("*.parquet")}
    held = {"part": name, "campaigns_sha256": locked.sha256(folder / "campaigns.json"), "sites": sites, "tools_in_benchmark": 7}
    (locked.LOCKS / f"{name}.json").write_text(json.dumps(held), encoding="utf-8")


@pytest.fixture
def pretend(tmp_path, monkeypatch):
    """A small repository with a small locked part. The number of times anything was scored is in the returned list."""
    repo, away = tmp_path / "repo", tmp_path / "data"
    monkeypatch.setattr(evidence, "ROOT", repo)
    monkeypatch.setattr(parts, "DATA", away)
    monkeypatch.setattr(parts, "SITES", {"small": ("small.parquet", {"pretend": ("2026-03-01", 9)}, None, "dotted")})
    monkeypatch.setattr(parts, "side_by_side", lambda work, jobs: [work(*job) for job in jobs])
    monkeypatch.setattr(locked, "LOCKS", repo / "bench/final")
    monkeypatch.setattr(locked, "TRIES", repo / "bench/tries")
    monkeypatch.setattr(simple, "SETTINGS", repo / "bench/simple.json")
    monkeypatch.setattr(measure, "KEPT", tmp_path / "kept")
    monkeypatch.setattr(measure.load, "__defaults__", (True, "1GB", 1))
    monkeypatch.setattr(simple.load, "__defaults__", ("1GB", 1))
    for file in (*(c for c in locked.COVERS if "*" not in c), "bench/final/x", *(c.replace("*", "one") for c in locked.COVERS if "*" in c and "final" not in c)):
        (repo / file).parent.mkdir(parents=True, exist_ok=True)
        (repo / file).write_text("made up\n", encoding="utf-8")
    (repo / "bench/simple.json").write_text(json.dumps(scorer.ONE), encoding="utf-8")
    (repo / "bench/marks.json").write_text((parts.ROOT / "bench/marks.json").read_text(encoding="utf-8"), encoding="utf-8")
    (away / "crs").mkdir(parents=True)
    for name, text in scorer.LISTS.items():
        (away / "crs" / name).write_text(text, encoding="utf-8")
    for name, camps in (("pretend", [camp("p-000", "secret-tool-name", 10, 60)]), (STAGES, [stage("p-00", 0), stage("p-00", 1)])):
        save(away / "parts" / name, "small", sent("w", -5000), sent("a", 60, 10, camps[0]["id"], ua="evil/1"), sent("b", 90, 10, camps[-1]["id"], ua="evil/1"), sent("p", 100, 9))
        (away / "parts" / name / "campaigns.json").write_text(json.dumps(camps), encoding="utf-8")
        lock(name)
    ran = []

    def played(con, begin, days, params, fits=None):
        # The record has to be there, unfinished, by the time the first request is scored.
        held = json.loads((locked.TRIES / "pretend.json").read_text(encoding="utf-8"))
        ran.append((held["runs"][-1]["outcome"], held["result"] is None))
        return [alert(60, flag(60, ua="evil/1"), rule=rules.Rule(ua="evil/1"))]
    monkeypatch.setattr(measure.runner, "run", played)
    git("init", "-q")
    git("add", ".")
    git("commit", "-qm", "made up")
    return ran


def record():
    return json.loads((locked.TRIES / "pretend.json").read_text(encoding="utf-8"))


def refused(words):
    with pytest.raises(SystemExit) as stop:
        measure.main(words)
    return str(stop.value)


def test_the_first_run_writes_its_record_before_it_scores(pretend, capsys):
    measure.main(IDEA)
    # Twice for the tools, with and without the rule from the name list, and twice for the stages.
    assert pretend == [("started", True)] * 4
    held = record()
    assert held["idea"] == "limits learn every day"
    assert held["commit"] == git("rev-parse", "HEAD").strip()
    assert held["runs"][0]["outcome"] == "first numbers"
    assert held["result"]["tools"][0]["ours"] == 1.0
    assert held["passed"] is False
    assert any("stages" in m for m in held["missed"])
    out = capsys.readouterr().out
    assert "tools 1: ours 1.000" in out
    assert "awaf without its rule from the OWASP name list" in out and "the eleven simple methods on attacks in several stages" in out
    assert [(r["tool"], r["ours"]) for r in held["result"]["without_name_list"]["tools"]] == [("secret-tool-name", 1.0)]
    assert len(held["result"]["stages_simple"]) == 11 and set(held["result"]["stages_simple_hits"]) == {"small"}
    assert evidence.load("detection", locked.COVERS) == held["result"]
    # Answers kept on disk are for the tuning part. None is read or left behind for a locked one.
    assert not measure.KEPT.exists()


@pytest.mark.parametrize("harm", ["a changed log", "a changed list of attacks", "a missing log", "a log too many", "no committed fingerprints", "changed stages"])
def test_other_data_than_the_locked_is_never_scored(pretend, capsys, harm):
    folder = parts.DATA / "parts/pretend"
    if harm == "a changed log":
        (folder / "small.parquet").write_bytes((folder / "small.parquet").read_bytes() + b"x")
    elif harm == "a changed list of attacks":
        (folder / "campaigns.json").write_text("[]", encoding="utf-8")
    elif harm == "a missing log":
        (folder / "small.parquet").unlink()
    elif harm == "a log too many":
        (folder / "other.parquet").write_bytes(b"x")
    elif harm == "no committed fingerprints":
        (locked.LOCKS / "pretend.json").unlink()
    else:
        (parts.DATA / "parts" / STAGES / "campaigns.json").write_text("[]", encoding="utf-8")
    text = refused(IDEA)
    assert text.startswith("Nothing was scored.")
    assert "secret" not in text + capsys.readouterr().out
    assert pretend == []
    assert not (locked.TRIES / "pretend.json").exists()


def test_code_that_is_not_committed_is_never_scored(pretend):
    (evidence.ROOT / "bench/new.py").write_text("x = 1\n", encoding="utf-8")
    assert "Commit these first" in refused(IDEA)
    assert "bench/new.py" in refused(IDEA)
    assert pretend == []


@pytest.mark.parametrize("harm", ["other data", "loose code"])
def test_once_scored_even_a_refusal_before_scoring_leaves_a_trace(pretend, harm):
    measure.main(IDEA)
    first, scored = record(), len(pretend)
    if harm == "other data":
        (parts.DATA / "parts/pretend/campaigns.json").write_text("[]", encoding="utf-8")
    else:
        (evidence.ROOT / "bench/new.py").write_text("x = 1\n", encoding="utf-8")
    refused(IDEA)
    last = record()["runs"][-1]["outcome"]
    assert last.startswith("refused: ") and ("pretend/campaigns.json" if harm == "other data" else "bench/new.py") in last
    assert record()["result"] == first["result"] and len(pretend) == scored


def test_a_second_run_gives_the_same_numbers_and_says_so(pretend, capsys):
    measure.main(IDEA)
    first, shown = record(), capsys.readouterr().out
    measure.main(IDEA)
    again = record()
    assert capsys.readouterr().out == shown
    assert [r["outcome"] for r in again["runs"]] == ["first numbers", "the same numbers"]
    assert {k: v for k, v in again.items() if k != "runs"} == {k: v for k, v in first.items() if k != "runs"}


def test_a_second_run_with_other_numbers_stops_shows_none_and_leaves_a_trace(pretend, monkeypatch, capsys):
    measure.main(IDEA)
    first = record()
    capsys.readouterr()
    monkeypatch.setattr(measure.runner, "run", lambda *a, **k: [])
    text = refused(IDEA)
    assert "gives other numbers in: " in text
    assert "tools" in text
    assert "secret" not in text
    assert capsys.readouterr().out == ""
    assert record()["result"] == first["result"]
    assert record()["passed"] == first["passed"]
    assert record()["runs"][1]["outcome"].startswith("other numbers in: ")


def test_a_second_idea_is_refused_before_scoring_and_leaves_a_trace(pretend):
    measure.main(IDEA)
    text = refused(["pretend", "--idea", "something new"])
    assert "it was already used for another idea: limits learn every day" in text
    assert len(pretend) == 4
    assert [r["outcome"].split(":")[0] for r in record()["runs"]] == ["first numbers", "refused"]
    assert record()["runs"][1]["idea"] == "something new"


def test_a_run_that_broke_off_leaves_a_trace_and_can_only_be_finished_with_the_same_code(pretend, monkeypatch):
    works = measure.runner.run

    def breaks(*a, **k):
        raise RuntimeError("power cut")
    monkeypatch.setattr(measure.runner, "run", breaks)
    with pytest.raises(RuntimeError):
        measure.main(IDEA)
    assert (record()["passed"], record()["result"], record()["runs"][0]["outcome"]) == (None, None, "started")
    monkeypatch.setattr(measure.runner, "run", works)
    (evidence.ROOT / "bench/measure.py").write_text("changed\n", encoding="utf-8")
    git("commit", "-qam", "changed")
    assert "a try was started with other code and never finished" in refused(IDEA)
    assert pretend == []
    git("revert", "--no-edit", "HEAD")
    measure.main(IDEA)
    assert [r["outcome"].split(":")[0] for r in record()["runs"]] == ["started", "refused", "first numbers"]


def test_a_locked_part_is_scored_whole_and_with_an_idea(pretend):
    for words in (["pretend"], [*IDEA, "--only", "tools"], [*IDEA, "--keep", "alerts.json"]):
        assert "scored whole, with --idea" in refused(words)
    assert pretend == []


def test_a_locked_part_can_be_built_again_and_is_compared(pretend, monkeypatch, capsys):
    monkeypatch.setattr(parts, "ROOT", evidence.ROOT)
    monkeypatch.setattr(data, "ready_to_build", lambda part, stages: None)
    held = json.loads((locked.LOCKS / "pretend.json").read_text(encoding="utf-8"))
    with pytest.raises(SystemExit, match="A locked part is built once"):
        parts.main("pretend", lambda: held)
    monkeypatch.setattr(parts, "DATA", parts.DATA.parent / "elsewhere")
    parts.main("pretend", lambda: held | {"built": BEGIN.isoformat()})
    assert "has the same fingerprints" in capsys.readouterr().out
    with pytest.raises(SystemExit, match="campaigns_sha256 differ from"):
        parts.main("pretend", lambda: held | {"campaigns_sha256": "other"})
    assert json.loads((locked.LOCKS / "pretend.json").read_text(encoding="utf-8")) == held
    parts.main("new", lambda: {"part": "new"})
    assert json.loads((locked.LOCKS / "new.json").read_text(encoding="utf-8")) == {"part": "new"}


def test_the_table_of_needed_files_is_the_one_the_code_uses():
    assert (parts.ROOT / "bench/DATA.md").read_text(encoding="utf-8") == data.page()
