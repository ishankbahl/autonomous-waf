# How the attacks in several stages are made and how a site's log is mixed, on small made-up data (2026-12-27)
import random
from datetime import datetime, timedelta

import pytest

from awaf import store
from bench import parts, stages

# Traces: AWAF-BENCH

LOOK = [(timedelta(seconds=i), "1.1.1.1", "x", "GET", f"/look-{i}", None) for i in range(20)]
OWN = "Mozilla/5.0 (compatible; Heron42/3.1)"


def chain(kept, what="generated", turn=0):
    return {"id": f"tune-{turn:02d}", "what": what, "kept": kept, "rare": "t13rare", "look": LOOK}


def lands(events):
    return {e[1].rpartition(".")[0].rpartition(".")[0] for e in events}


@pytest.mark.parametrize("kept", stages.KEPT)
def test_a_chain_shares_only_what_the_attacker_keeps(kept):
    for turn in range(20):
        look, guess, use = stages.generated(chain(kept), random.Random(turn), "/login", OWN)
        assert [s[0] for s in (look, guess, use)] == ["look", "guess", "use"]
        names, prints = [{e[2] for e in s[2]} for s in (look, guess, use)], [s[3] for s in (look, guess, use)]
        assert (names == [{OWN}] * 3) == ("name" in kept)
        assert (prints == ["t13rare"] * 3) == ("fingerprint" in kept)
        assert ("t13rare" in prints) == ("fingerprint" in kept)
        if "name" not in kept:
            assert not names[0] & names[1] and not names[1] & names[2]
        # An attacker who keeps its networks has at most four, and uses any of them in each stage. Otherwise no network comes back.
        where = [lands(s[2]) for s in (look, guess, use)]
        assert set().union(*where) <= {f"10.{i}" for i in range(4)} if kept == "network" else not where[0] & where[1] and not (where[0] | where[1]) & where[2]
        seen = {e[4] for e in LOOK}
        assert [len(seen & {e[4] for e in s[2]}) for s in (guess, use)] == ([8, 8] if kept == "pages" else [0, 0])
        # Two to forty hours lie between the end of one stage and the start of the next.
        for before, after in ((look, guess), (guess, use)):
            gap = after[1] - before[1] - before[2][-1][0].total_seconds()
            assert 2 * 3600 <= gap <= 40 * 3600


def test_an_unrelated_attack_is_one_stage_with_a_stock_name():
    for turn in range(20):
        made = stages.generated(chain("nothing", "unrelated"), random.Random(turn), "/login", OWN)
        assert len(made) == 1
        assert {e[2] for e in made[0][2]} < set(stages.STOCK) and made[0][3] != "t13rare"


def test_a_recorded_chain_stays_as_it_was_or_is_moved_apart():
    start = datetime(2026, 1, 1)
    rows = {"look": [(start + timedelta(seconds=s), "9.9.9.9", "tool/1", "GET", "/a", 200) for s in (0, 5)], "guess": [(start + timedelta(seconds=s), "9.9.9.9", "tool/1", "POST", "/b", 200) for s in (60, 61)]}
    p = chain("everything", "recorded") | {"stages": list(rows.items())}
    look, guess = stages.from_recording(p, random.Random(1), OWN)
    assert (look[1], guess[1]) == (0.0, 60.0)
    assert [e[0].seconds for e in guess[2]] == [0, 1] and guess[2][0][1:] == ("9.9.9.9", "tool/1", "POST", "/b", 200)
    look, guess = stages.from_recording(p | {"what": "moved apart", "kept": "nothing"}, random.Random(1), OWN)
    assert 2 * 3600 + 5 <= guess[1] <= 40 * 3600 + 5
    assert look[2][0][1] != guess[2][0][1] and look[2][0][2] != guess[2][0][2] and look[3] != guess[3]
    look, guess = stages.from_recording(p | {"what": "moved apart", "kept": "network"}, random.Random(1), OWN)
    assert look[2][0][1] == guess[2][0][1] == "9.9.9.9"


def test_one_attacker_from_many_addresses():
    for turn in range(20):
        p = {"id": "tune-00", "what": "many addresses", "kind": "password guessing", "name": "rare browser", "rare": "t13rare"}
        (kind, gap, events, ja4), = stages.one_stage(p, random.Random(turn), "/login", ["/shop"], OWN)
        assert (kind, gap, ja4) == ("password guessing", 0.0, "t13rare")
        assert 40 >= len({e[1] for e in events}) > 30 or 400 >= len({e[1] for e in events}) > 250
        assert {(e[2], e[3], e[4]) for e in events} == {(OWN, "POST", "/login")}
        (_, _, events, _), = stages.one_stage(p | {"kind": "scraping"}, random.Random(turn), "/login", ["/shop"], OWN)
        assert {(e[3], e[4]) for e in events} == {("GET", "/shop")}


def test_a_page_answers_as_it_does_on_the_site():
    address = parts.Address(random.Random(1), "dotted", [])
    events = [(timedelta(0), "a", "x", method, path, status) for method, path, status in (("GET", "/shop", None), ("GET", "/no", None), ("PUT", "/no", None), ("GET", "/no", 302))]
    assert [r[5] for r in stages.place(events, "one", address, {"/shop": 200})] == [200, 404, 405, 302]


def test_normal_visitors_get_the_fingerprint_of_their_browser():
    stock, browser = stages.fingerprints()
    seen = {"Mozilla/5.0 Chrome/120.0 Safari/537.36": browser["Chrome/"], "Mozilla/5.0 Chrome/120.0 Safari/537.36 Edg/120.0": browser["Edg/"], "Mozilla/5.0 Firefox/115.0": browser["Firefox/"],
            "Mozilla/5.0 Version/17 Safari/605": browser["Version/"], "curl/7.1": stock["curl/8.5.0"], "Googlebot/2.1 Chrome/120.0": None, "something else": None}
    con = store.connect(memory="1GB", threads=1)
    for ua, ja4 in seen.items():
        assert con.execute(f"SELECT {stages.visitor_print()} FROM (SELECT ? AS ua)", [ua]).fetchone() == (ja4,), ua


def test_rare_fingerprints_are_never_shared_between_parts(tmp_path, monkeypatch):
    monkeypatch.setattr(parts, "DATA", tmp_path)
    (tmp_path / "ja4").mkdir()
    con = store.connect(memory="1GB", threads=1)
    ours = stages.fingerprints()[0]["curl/8.5.0"]
    con.execute("CREATE TABLE t (ja4 VARCHAR, source VARCHAR)")
    con.executemany("INSERT INTO t VALUES (?, ?)", [*((f"t13d{i:02d}", "finch") for i in range(20)), (ours, "finch"), ("t99other", "elsewhere"), ("q13", "finch")])
    con.execute(f"COPY t TO '{(tmp_path / 'ja4/ua_ja4.parquet').as_posix()}' (FORMAT parquet)")
    got = {part: set(stages.rare(con, part)) for part in ("tune", "final1", "final2")}
    assert [len(got[p]) for p in ("tune", "final1", "final2")] == [10, 5, 5]
    assert len(set().union(*got.values())) == 20
    assert ours not in set().union(*got.values())


def test_a_mixed_log_holds_the_site_and_the_planted_attack_and_is_the_same_when_built_again(tmp_path, monkeypatch):
    first = datetime(2026, 3, 1)
    monkeypatch.setattr(parts, "DATA", tmp_path)
    monkeypatch.setitem(parts.SITES, "made up", ("log.parquet", {"tune": ("2026-03-01", 9)}, "/login", "dotted"))
    (tmp_path / "crs").mkdir()
    (tmp_path / "crs/restricted-files.data").write_text(".env\n", encoding="utf-8")
    con = store.connect(memory="1GB", threads=1)
    con.execute("CREATE TABLE raw (ts TIMESTAMP, client VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, status INTEGER)")
    people = [(f"10.0.0.{i}", path, status) for i in range(4) for path, status in (("/shop", 200), ("/gone", 404), (f"/only-{i}", 200))] + [("10.0.0.9", "/.env", 404)]
    # A scanner that finds a page only one visitor ever saw doesn't make it a page that works for everyone.
    scanner = [(first + timedelta(hours=2, seconds=i), "10.0.0.8", path, status) for i, (path, status) in enumerate([*((f"/no-{x}", 404) for x in "abcdefghijklmnopqrst"), ("/only-0", 200)])]
    # One row before the part and one after it must be left out.
    con.executemany("INSERT INTO raw VALUES (?, ?, 'Mozilla/5.0', 'GET', ?, ?)",
                    [(first + timedelta(hours=i), *r) for i, r in enumerate(people)] + [(first + timedelta(days=d), "10.0.0.1", "/shop", 200) for d in (-1, 9)] + scanner)
    con.execute(f"COPY ({store.finish('SELECT * FROM raw')}) TO '{(tmp_path / 'log.parquet').as_posix()}' (FORMAT parquet)")
    known, working, _ = parts.load_normal(con, "made up", "tune")
    assert (known, working) == ({"/shop": 200}, ["/shop"])
    planted = [(first + timedelta(days=8, seconds=i), "240.1.1.1", "evil/1", "GET", "/.env", 404, "tune-000", None) for i in range(3)]
    facts = parts.save_mixed(con, "made up", "tune", tmp_path, planted)
    assert facts["requests"] == {"normal": 12, "scanner": 21, "probe": 1, "attack": 3}
    assert (facts["first"], facts["begin"], facts["end"]) == ("2026-03-01T00:00:00", "2026-03-08T00:00:00", "2026-03-10T00:00:00")
    rows = con.execute(f"SELECT rid, ts, label FROM '{(tmp_path / 'made up.parquet').as_posix()}'").fetchall()
    assert [r[0] for r in rows] == list(range(1, 38))
    assert [r[1] for r in rows] == sorted(r[1] for r in rows)
    parts.load_normal(con, "made up", "tune")
    assert parts.save_mixed(con, "made up", "tune", tmp_path, planted)["sha256"] == facts["sha256"]
