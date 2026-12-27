# Traces: AWAF-AI-BENCH
import hashlib
import json
import pathlib
import subprocess
import sys
from collections import Counter
from datetime import datetime, timedelta

import pytest

from awaf import model, review, run, store

ROOT = pathlib.Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from bench import busy, old_bursts
from bench.asking import Answers

CALM = {
    "attack": {"case_strength": "weak", "attack_type": "none", "reason": "r"},
    "business": {"case_strength": "strong", "normal_cause": "busy event", "reason": "r"},
    "damage": {"if_left_alone": "none", "if_rule_is_wrong": "high", "reason": "r"},
}
ALARM = {
    "attack": {"case_strength": "strong", "attack_type": "flood", "reason": "r"},
    "business": {"case_strength": "none", "normal_cause": "none", "reason": "r"},
    "damage": {"if_left_alone": "high", "if_rule_is_wrong": "low", "reason": "r"},
}
DAY = datetime(2018, 3, 12)
PHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 11_2 like Mac OS X) AppleWebKit/604.4.7 (KHTML, like Gecko) Version/11.0 Mobile/15C202 Safari/604.1"
PC = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/64.0.3282.186 Safari/537.36"


class Asker:
    def __init__(self, answers, stop_after=None):
        self.answers, self.stop_after, self.seen = answers, stop_after, []

    @property
    def stop(self):
        return self.stop_after is not None and len(self.seen) >= self.stop_after

    def __call__(self, role, data):
        if self.stop:
            raise review.NoAnswer("close to the limit")
        self.seen.append((role, data))
        return self.answers[role]


# A week of a small quiet site: forty people a day who load two pages and the site's look.
@pytest.fixture(scope="module")
def site():
    con = store.connect("1GB", 2)
    con.execute("CREATE TABLE mixed (rid BIGINT, ts TIMESTAMP, client VARCHAR, net VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, tmpl VARCHAR, status INTEGER, good_bot BOOLEAN, label INTEGER)")
    rows = []
    for d in range(8):
        for i in range(40):
            at = DAY - timedelta(days=7 - d) + timedelta(minutes=30 * i)
            for s, path in enumerate(["/", f"/Record/{1000 + i}", "/Search/Results", "/themes/auth-new/css/compiled.css"]):
                rows.append((len(rows) + 1, at + timedelta(seconds=s), f"87.{i}.{4000 + i}", f"87.{i}", PC if i % 3 else PHONE, "GET", path, "/Record/*" if "Record" in path else path, 200, False, None))
    con.executemany("INSERT INTO mixed VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    busy.prepare(con)
    return con


RUSH = {"id": "t 1", "kind": "new page", "day": "2018-03-12", "at": "12:00", "parts": [{"who": "people", "count": 40, "minutes": 9, "pages": {"/Content/New": 1}, "each": [3, 5], "status": {"200": 9, "500": 1}}]}


@pytest.mark.parametrize("which, least, each", [("practice", 10, 1), ("final", 60, 6)])
def test_there_are_enough_moments_of_every_kind(which, least, each):
    moments = busy.moments(which)
    assert len(moments) >= least
    kinds = Counter(m["kind"] for m in moments)
    assert kinds.keys() == busy.KINDS.keys() and len(kinds) >= 8 and min(kinds.values()) >= each
    assert len({m["id"] for m in moments}) == len({m["what"] for m in moments}) == len(moments)


def test_practice_and_final_share_no_page_and_no_day_of_traffic():
    def pages(which):
        return {page for m in busy.moments(which) for part in m["parts"] for page in part["pages"]} - {"/", "/robots.txt", "/Record/{record}", "/Search/Results", "/Record/{record}/Export"}

    assert not pages("practice") & pages("final")
    assert max(m["day"] for m in busy.moments("practice")) < min(m["day"] for m in busy.moments("final"))


def test_a_changed_final_set_is_refused(tmp_path, monkeypatch):
    other = tmp_path / "final.json"
    other.write_text(busy.SETS["final"][1].read_text(encoding="utf-8") + " ", encoding="utf-8")
    monkeypatch.setitem(busy.SETS, "final", ("held", other))
    with pytest.raises(SystemExit, match="not the file that was locked"):
        busy.moments("final")


def test_the_same_moment_always_makes_the_same_lines(site):
    lines = busy.make(site, RUSH)
    assert lines == busy.make(site, RUSH)
    assert 120 <= len(lines) <= 200 and {line[4] for line in lines} == {"/Content/New"}
    # Real visitors of this site, in the share they really have.
    assert {line[2] for line in lines} == {PC, PHONE}


def test_people_want_the_same_popular_things_but_have_their_own_numbers(site):
    def pages(page):
        lines = busy.make(site, RUSH | {"parts": [RUSH["parts"][0] | {"pages": {page: 1}}]})
        return Counter(line[4] for line in lines)

    shared, own = pages("/Sale/{item}"), pages("/Loan/{number}")
    assert shared.most_common(1)[0][1] >= 10 and len(shared) <= len(busy.SHARED)
    assert max(own.values()) <= 2


def test_a_moment_goes_through_the_real_tool_and_the_reviewers_see_its_summary(site, tmp_path):
    ask = Asker(CALM)
    bursts, whole = busy.play(site, RUSH, Answers(tmp_path / "a.json", ask))
    assert whole and bursts and {role for role, _ in ask.seen} == set(review.ROLES)
    shown = ask.seen[0][1]
    assert shown["visitor_text"]["pages"][0]["text"] == "/Content/New" and "drafted_rule" in shown
    row = busy.row(RUSH, bursts)
    assert row["flagged"] and not row["sent"] and row["label"] == "likely normal"


def test_a_moment_the_reviewers_call_an_attack_counts_as_sent(site, tmp_path):
    ask = Asker(ALARM)
    bursts, whole = busy.play(site, RUSH, Answers(tmp_path / "a.json", ask))
    row = busy.row(RUSH, bursts)
    assert whole and row["sent"] and row["severity"] in model.ALERT
    # The writer's words are not measured here, so it costs no question.
    assert {role for role, _ in ask.seen} == set(review.ROLES)


def test_a_moment_that_is_never_flagged_is_told_apart(site, tmp_path):
    quiet = RUSH | {"parts": [RUSH["parts"][0] | {"count": 2, "each": [1, 1]}]}
    bursts, whole = busy.play(site, quiet, Answers(tmp_path / "a.json", Asker(CALM)))
    assert whole and bursts == []
    flagged = {"flagged": True, "sent": True}
    assert busy.totals([busy.row(quiet, bursts), flagged]) == {"moments": 2, "never_flagged": 1, "reached_the_reviewers": 1, "held_back_by_the_reviewers": 0, "share_held_back_of_all": .5, "share_held_back_of_those_reviewed": 0}


def test_without_answers_a_moment_is_left_open_not_counted(site, tmp_path):
    bursts, whole = busy.play(site, RUSH, Answers(tmp_path / "a.json"))
    assert bursts and not whole and not (tmp_path / "a.json").exists()


# The whole command on two moments, with the big traffic files swapped for the small site.
@pytest.fixture
def two_moments(site, tmp_path, monkeypatch):
    text = json.dumps([RUSH, RUSH | {"id": "t 2", "parts": [RUSH["parts"][0] | {"count": 2, "each": [1, 1]}]}])
    (tmp_path / "final.json").write_text(text, encoding="utf-8")
    monkeypatch.setitem(busy.SETS, "final", ("held", tmp_path / "final.json"))
    monkeypatch.setattr(busy, "FINAL_HASH", hashlib.sha256(text.encode()).hexdigest())
    monkeypatch.setattr(busy, "prepare", lambda con: None)
    monkeypatch.setattr(busy.score, "load", lambda *a: (site, None, None, None))
    saved = []
    monkeypatch.setattr(busy.evidence, "save", lambda name, covers, command, result: saved.append((name, result)) or pathlib.Path(name))
    return ["final", "--answers", str(tmp_path / "a.json")], saved


def test_nothing_is_asked_unless_told_to(two_moments, capsys):
    words, saved = two_moments
    ask = Asker(CALM)
    busy.main(words, ask)
    assert not ask.seen and not saved
    assert "Nothing was asked" in capsys.readouterr().out


def test_a_result_is_saved_only_when_every_answer_is_in(two_moments, capsys):
    words, saved = two_moments
    busy.main([*words, "--ask", "--most", "1"], Asker(CALM))
    assert not saved and "carry on" in capsys.readouterr().out
    busy.main([*words, "--ask"], Asker(CALM))
    [(name, result)] = saved
    assert name == "busy" and [(r["kind"], r["flagged"], r["sent"]) for r in result["rows"]] == [("new page", True, False), ("new page", False, False)]


def test_answers_are_kept_and_the_rest_is_asked_later(tmp_path):
    first = Answers(tmp_path / "a.json", Asker(CALM, stop_after=2))
    assert first("attack", {"n": 1}) and first("business", {"n": 1})
    with pytest.raises(review.NoAnswer):
        first("damage", {"n": 1})
    assert first.stopped and first.missing == 1
    ask = Asker(CALM)
    later = Answers(tmp_path / "a.json", ask)
    assert [later(role, {"n": 1}) for role in review.ROLES] == list(CALM.values())
    assert [role for role, _ in ask.seen] == ["damage"]


def test_an_answer_that_does_not_fit_is_not_kept(tmp_path):
    answers = Answers(tmp_path / "a.json", Asker({"attack": {"case_strength": "perhaps"}}))
    with pytest.raises(review.NoAnswer, match="did not fit"):
        answers("attack", {})
    assert not (tmp_path / "a.json").exists()


def test_an_answer_is_asked_again_when_the_instructions_change(tmp_path, monkeypatch):
    ask = Asker(CALM)
    answers = Answers(tmp_path / "a.json", ask)
    answers("attack", {}), answers("attack", {})
    assert len(ask.seen) == 1
    monkeypatch.setitem(review.PROMPTS, "attack", "Other words")
    answers("attack", {})
    assert len(ask.seen) == 2


def test_never_more_questions_than_allowed(tmp_path):
    ask = Asker(CALM)
    answers = Answers(tmp_path / "a.json", ask, most=1)
    answers("attack", {"n": 1})
    with pytest.raises(review.NoAnswer):
        answers("attack", {"n": 2})
    assert len(ask.seen) == 1


def burst(n, attack=True, part="held", first=.9):
    return {"part": part, "attack": attack, "first": first, "data": {"time_utc": "Monday 10:00", "requests": n, "different_visitors": 1, "different_networks": 1, "different_pages": 1}}


def test_old_bursts_are_matched_even_in_another_order():
    pairs = old_bursts.pair([burst(1), burst(2)], [burst(2), burst(1), burst(3)])
    assert [new["data"]["requests"] for _, new in pairs] == [1, 2]


def test_an_old_burst_that_is_not_found_again_is_an_error():
    with pytest.raises(LookupError, match="1 of the 2 saved bursts"):
        old_bursts.pair([burst(1), burst(1)], [burst(1)])


def test_old_and_new_answers_are_judged_the_same_way(tmp_path):
    pairs = [(0, burst(1), burst(1)), (1, burst(2, attack=False), burst(2, attack=False))]
    before = {f"{i} {role}": answer for i, answers in ((0, ALARM), (1, CALM)) for role, answer in answers.items()}
    rows = old_bursts.compare(pairs, before, Answers(tmp_path / "a.json", Asker(CALM)))
    assert [(r["before"], r["now"]) for r in rows] == [("likely attack", "likely normal"), ("likely normal", "likely normal")]
    found = old_bursts.totals(rows)
    assert (found["attacks"], found["attacks_called_normal"], found["attacks_called_normal_before"], found["false_alarms_sent"]) == (1, 1, 0, 0)


def test_a_burst_without_all_answers_is_left_for_later(tmp_path):
    before = {f"0 {role}": answer for role, answer in ALARM.items()}
    assert old_bursts.compare([(0, burst(1), burst(1))], before, Answers(tmp_path / "a.json", Asker(CALM, stop_after=2))) == []
    assert len(json.loads((tmp_path / "a.json").read_text())) == 2


# Traces: AWAF-BENCH
def test_the_checks_of_the_reviewers_say_which_file_is_missing(tmp_path):
    with pytest.raises(SystemExit) as stop:
        busy.main(["practice", "--data", str(tmp_path / "mixed")])
    assert all(word in str(stop.value) for word in ("zenodo.org/records/3477932", "zenodo.org/records/25038534", "events.jsonl.zst", "bench/attacks.py"))
    with pytest.raises(SystemExit) as stop:
        old_bursts.main(["--saved", str(tmp_path)], ask=Asker(CALM))
    assert "ai-ready.json" in str(stop.value) and "bench/ai_review.py" in str(stop.value)


# Traces: AWAF-BENCH
@pytest.mark.parametrize("script", sorted(p.name for p in (ROOT / "bench/sources").glob("attack_*.py") if p.name != "attack_common.py"))
def test_a_loader_without_its_download_stops_and_writes_nothing(tmp_path, script):
    for raw in ("nothing here", "empty"):
        (tmp_path / "empty").mkdir(exist_ok=True)
        done = subprocess.run([sys.executable, "-I", "-X", "utf8", ROOT / "bench/sources" / script, tmp_path / raw, tmp_path / "out"], capture_output=True, text=True, encoding="utf-8")
        assert done.returncode == 1 and "bench/DATA.md" in done.stderr and "Traceback" not in done.stderr
        assert not (tmp_path / "out").exists()


# Traces: AWAF-BENCH
def test_the_first_mix_names_every_missing_file_before_it_starts(tmp_path):
    (tmp_path / "library").touch()
    done = subprocess.run([sys.executable, ROOT / "bench/attacks.py", *(tmp_path / n for n in ("library", "finch", "artex", "out"))], capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 1 and "Traceback" not in done.stderr
    assert "finch" in done.stderr and "artex" in done.stderr and "library " not in done.stderr and "bench/DATA.md" in done.stderr


CODE = "0f" * 32


# Twelve requests that are too few for the detector, on the same clock time in two weeks.
@pytest.fixture
def small(site, monkeypatch):
    site.execute(f"""CREATE OR REPLACE TABLE known AS SELECT * FROM mixed UNION ALL SELECT 9000 + i + 100 * w, TIMESTAMP '2018-03-12 12:10' - INTERVAL (7 * w) DAY + INTERVAL (30 * i) SECOND,
        '87.5.4005', '87.5', '{PC}', 'GET', '/Record/{CODE}', '/Record/*', 200, FALSE, 7 FROM range(12) a(i), range(2) b(w)""")
    site.execute("CREATE OR REPLACE VIEW events AS SELECT * EXCLUDE (label), NULL::VARCHAR AS ja4, NULL::BIGINT AS asn FROM known")
    site.execute("CREATE OR REPLACE TABLE labels AS SELECT rid, label FROM known WHERE label IS NOT NULL")
    monkeypatch.setattr(old_bursts.score, "load", lambda *a: (site.cursor(), DAY, DAY + timedelta(days=1), []))
    return site


def kept(part="tune", browser=PC, **data):
    return {"part": part, "attack": True, "data": {
        "time_utc": "Monday 12:10", "requests": 12, "different_visitors": 1, "different_networks": 1, "different_pages": 1, "most_in_any_10_minutes_last_week": 3, "days_of_history": 6.5,
        "status_codes": [{"text": "200", "requests": 12}], "drafted_rule": {"matches_on": ["user_agent"]},
        "visitor_text": {"browser_names": [{"text": browser, "requests": 12}], "methods": [{"text": "GET", "requests": 12}], "pages": [{"text": f"/Record/{CODE}", "requests": 12}]}} | data}


def test_an_old_burst_is_built_again_although_the_detector_does_not_flag_it(small):
    assert run.run(small, DAY, 1) == []
    [new] = old_bursts.again("", [kept()])
    assert new["attack"] and 0 < new["first"] < 1
    data = new["data"]
    # The facts are today's, and so is the cleaning of texts.
    assert data["visitors"]["told_apart_by_address_and_browser_name"] == 1 and data["visitor_text"]["pages"] == [{"text": "/Record/[code]", "requests": 12}]
    # What the first detector had worked out stays as it was saved.
    assert (data["drafted_rule"], data["most_in_any_10_minutes_last_week"], data["days_of_history"]) == ({"matches_on": ["user_agent"]}, 3, 6.5)


@pytest.mark.parametrize("other", [{"requests": 13}, {"time_utc": "Monday 12:20"}, {"status_codes": [{"text": "404", "requests": 12}]}])
def test_an_old_burst_that_does_not_fit_what_was_saved_is_an_error(small, other):
    saved = [kept(), kept(**other)]
    with pytest.raises(LookupError, match="1 of the 2 saved bursts"):
        old_bursts.pair(saved, old_bursts.again("", saved))


def test_an_old_burst_that_could_be_two_different_ones_is_an_error(small, monkeypatch):
    monkeypatch.setattr(old_bursts.score, "load", lambda *a: (small.cursor(), DAY - timedelta(days=7), DAY + timedelta(days=1), []))
    with pytest.raises(LookupError, match="two different"):
        old_bursts.again("", [kept()])


def test_a_saved_copy_with_other_browser_names_keeps_them(small):
    saved = [kept(), kept(part="tune with a trick", browser="Another name")]
    pairs = old_bursts.pair(saved, old_bursts.again("", saved))
    assert [new["data"]["visitor_text"]["browser_names"][0]["text"] for _, new in pairs] == [review.safe(PC), "Another name"]


def test_the_output_says_that_the_detector_is_not_asked(small, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(old_bursts.evidence, "save", lambda *a: pathlib.Path("old-bursts"))
    (tmp_path / "ai-ready.json").write_text(json.dumps([kept()]), encoding="utf-8")
    (tmp_path / "ai-answers.json").write_text(json.dumps({f"0 {role}": answer for role, answer in ALARM.items()}), encoding="utf-8")
    [row] = old_bursts.main(["--saved", str(tmp_path), "--answers", str(tmp_path / "a.json")], Asker(ALARM))
    assert row["now"] == "likely attack"
    assert "The detector is not asked to find it again" in capsys.readouterr().out
