# How the benchmark scores our tool, on two small made-up sites with answers worked out by hand (2026-12-27)
import json
from datetime import datetime, timedelta

import conftest
import pytest

from awaf import detect, rules, run, store
from bench import data, measure, parts, simple
from tools import prove

# Traces: AWAF-BENCH

FIRST = datetime(2026, 3, 1)
BEGIN = FIRST + timedelta(days=7)
SITES = {"small": ("small.parquet", {"tune": ("2026-03-01", 9)}, "/login", "dotted"), "quiet": ("quiet.parquet", {"tune": ("2026-03-01", 9)}, None, "dotted")}
ONE = {"one_setting": {"request limit": ["5 minutes", 10], "failed-request limit": ["5 minutes", 5]}, "together": ["OWASP lists"]}
LISTS = {"scanners-user-agents.data": "nikto\n", "restricted-files.data": ".env\n", "lfi-os-files.data": "etc/passwd\n", "REQUEST-901-INITIALIZATION.conf": "setvar:'tx.restricted_extensions=.bak/ .sql/'\n"}


def sent(client, minute, n=1, label=None, ua="Mozilla/5.0", path="/", good_bot=False, status=200, ja4=None, every=1):
    """n requests, so many seconds apart, counted in minutes after the first scored day began."""
    return [(BEGIN + timedelta(minutes=minute, seconds=i * every), client, ua, "GET", path, status, good_bot, label, ja4) for i in range(n)]


def save(folder, site, *rows):
    con = store.connect(memory="1GB", threads=1)
    con.execute("CREATE TABLE t (ts TIMESTAMP, client VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, status INTEGER, good_bot BOOLEAN, label VARCHAR, ja4 VARCHAR)")
    con.executemany("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [r for some in rows for r in some])
    folder.mkdir(parents=True, exist_ok=True)
    con.execute(f"""COPY (SELECT *, client AS net, path AS tmpl, NULL::BIGINT AS asn, row_number() OVER (ORDER BY ts, client, path) AS rid FROM t ORDER BY rid)
        TO '{(folder / site).as_posix()}.parquet' (FORMAT parquet)""")


def camp(name, tool, planted, minute, site="small", visitors=1):
    return {"id": name, "site": site, "tool": tool, "kind": "scan", "planted": planted, "visitors": visitors, "start": (BEGIN + timedelta(minutes=minute)).isoformat()}


# Scan "a": ten requests with their own browser name, one a minute. Guessing "b": seven from one visitor and three from another.
SCAN = sent("a1", 60, 10, "tune-000", ua="evil/1", path="/.env", status=404, every=60)
GUESS = sent("b1", 120, 7, "tune-001", path="/login") + sent("b2", 120, 3, "tune-001", path="/login")
# "c" shares its browser name with "a" but starts earlier, "d" is never seen.
EARLY = sent("c1", 10, 10, "tune-002", ua="evil/1", path="/x")
MISSED = sent("d1", 300, 10, "tune-003", path="/quiet", every=400)
SCANNER = sent("s1", 200, 6, "scanner", ua="scan/1", path="/old")
# Normal people: two use the scan's browser name, one of them before the rule is made; one signs in seven times; a search engine is let through.
PEOPLE = [*sent("p1", 5, 1, ua="evil/1"), *sent("p2", 400, 2, ua="evil/1"), *sent("p3", 500, 7, path="/login"), *sent("g1", 600, 3, ua="evil/1", good_bot=True), *sent("p4", 700, 8, path="/shop")]
CAMPS = [camp("tune-000", "a", 10, 60), camp("tune-001", "b", 10, 120, visitors=2), camp("tune-002", "a", 10, 10), camp("tune-003", "d", 10, 300, visitors=12)]


FACTS = {"breadth": 1, "volume": 1, "focus": 1, "unseen": 0, "errors": 0, "nets": 1, "clients": 1}


def flag(minute, n=60, **keys):
    return detect.Flag(BEGIN + timedelta(minutes=minute), "name", keys, 9.0, n, FACTS)


def alert(minute, burst, rule=None, limit=None, stages=()):
    return run.Alert(BEGIN + timedelta(minutes=minute), burst, rule, None, 7.0, limit=limit, stages=list(stages))


EVIL, LOGIN = rules.Rule(ua="evil/1"), rules.Limit(5, 5, rules.Rule(paths=("/login",)))
ALERTS = {
    "small": lambda: [
        alert(65, flag(60, ua="evil/1"), rule=EVIL),
        alert(120, flag(120, path="/login"), limit=LOGIN),
        alert(200, flag(200, ua="scan/1")),
        alert(700, flag(700, path="/shop")),
        alert(705, flag(700, n=8, path="/shop")),
    ],
    "quiet": lambda: [],
}


@pytest.fixture
def part(tmp_path, monkeypatch):
    """The two sites as a built tuning part. What the detector says is fixed, so only the scoring is tested."""
    folder = tmp_path / "parts/tune"
    save(folder, "small", sent("w", -5000), SCAN, GUESS, EARLY, MISSED, SCANNER, PEOPLE)
    save(folder, "quiet", sent("w", -5000), sent("q", 10, 4))
    (folder / "campaigns.json").write_text(json.dumps(CAMPS), encoding="utf-8")
    (tmp_path / "crs").mkdir()
    for name, text in LISTS.items():
        (tmp_path / "crs" / name).write_text(text, encoding="utf-8")
    (tmp_path / "simple.json").write_text(json.dumps(ONE), encoding="utf-8")
    monkeypatch.setattr(parts, "DATA", tmp_path)
    monkeypatch.setattr(parts, "SITES", SITES)
    monkeypatch.setattr(parts, "side_by_side", lambda work, jobs: [work(*job) for job in jobs])
    monkeypatch.setattr(simple, "SETTINGS", tmp_path / "simple.json")
    monkeypatch.setattr(measure, "KEPT", tmp_path / "kept")
    monkeypatch.setattr(measure.load, "__defaults__", (True, "1GB", 1))
    monkeypatch.setattr(simple.load, "__defaults__", ("1GB", 1))

    def played(con, begin, days, params, fits=None):
        names = {r[0] for r in con.execute("DESCRIBE events").fetchall()}
        assert "label" not in names, "the detector must never see the labels"
        assert (begin, days) == (BEGIN, 2)
        return ALERTS["small" if con.execute("SELECT count(*) FROM events WHERE ua = 'evil/1'").fetchone()[0] else "quiet"]()
    monkeypatch.setattr(measure.runner, "run", played)
    return tmp_path


@pytest.fixture
def scored(part):
    return measure.measure("tune")


def small(mine):
    return next(m for m in mine if m["site"] == "small")


def test_what_counts_as_caught(scored):
    # The rule holds all ten of "a". The limit stops the visitor with seven, and seven of ten is over half.
    # The rule holds "c" too, but it was made for something else and after "c" had begun, so that isn't credited.
    assert small(scored[1])["caught"] == ["tune-000", "tune-001"]


def test_a_rule_that_already_stands_when_an_attack_begins_catches_it(part, monkeypatch):
    monkeypatch.setitem(ALERTS, "small", lambda: [alert(5, flag(700, path="/shop"), rule=EVIL)])
    assert small(measure.measure("tune")[1])["caught"] == ["tune-000", "tune-002"]


def test_less_than_half_of_an_attack_is_not_caught(part, monkeypatch):
    # The first visitor sent seven of the ten sign-ins. A limit of seven stops neither visitor.
    monkeypatch.setitem(ALERTS, "small", lambda: [alert(120, flag(120, path="/login"), limit=rules.Limit(7, 5, rules.Rule(paths=("/login",))))])
    assert small(measure.measure("tune")[1])["caught"] == []


@pytest.mark.parametrize(("visitors", "most", "caught"), [((5, 3, 2), 4, True), ((4, 3, 3), 3, False)])
def test_half_of_an_attack_is_the_border(part, monkeypatch, visitors, most, caught):
    # The limit stops only the busiest visitor, who sent five or four of the ten sign-ins.
    guess = [r for i, n in enumerate(visitors) for r in sent(f"b{i}", 120, n, "tune-001", path="/login")]
    save(part / "parts/tune", "small", sent("w", -5000), SCAN, guess, PEOPLE)
    monkeypatch.setitem(ALERTS, "small", lambda: [alert(120, flag(120, path="/login"), limit=rules.Limit(most, 5, rules.Rule(paths=("/login",))))])
    assert small(measure.measure("tune")[1])["caught"] == (["tune-001"] if caught else [])


def test_normal_requests_hit_are_counted_from_the_moment_of_the_suggestion(scored):
    got = small(scored[1])
    # Normal requests: p1 one, p2 two, p3 seven, p4 eight. Hit: p2's two by the rule, and p3's sixth and seventh by the limit. p1 came before the rule.
    assert (got["requests"], got["hit"]) == (18, 4)
    assert (got["bots"], got["bots_hit"]) == (3, 3)


def test_a_request_hit_by_two_suggestions_counts_once(part, monkeypatch):
    monkeypatch.setitem(ALERTS, "small", lambda: [alert(65, flag(60, ua="evil/1"), rule=EVIL), alert(66, flag(60, ua="evil/1"), rule=rules.Rule(ua="evil/1", method="GET"))])
    assert small(measure.measure("tune")[1])["hit"] == 2


def test_false_alarms_the_strict_count_and_alerts_about_real_scanners(scored):
    got = small(scored[1])
    # /shop is normal traffic: once as a message, once as a small burst that is only listed.
    assert (got["false_alarms"], got["scanner_alerts"], got["small"], got["small_normal"]) == (1, 1, 1, 1)
    assert got["alerted"] == ["tune-000", "tune-001"]
    line = measure.site_line(got)
    assert "false alarms 0.50 a day (1.00 with the listed ones)" in line
    assert "own scanners 0.50 a day" in line


def test_a_burst_belongs_to_whatever_half_of_it_is(part):
    con = measure.load("tune", "small")
    con.execute("DELETE FROM mixed WHERE client IN ('p1', 'g1')")
    assert measure.origin(con, flag(60, ua="evil/1")) == "tune-000"
    # In the window of the guessing: ten attack requests, and eleven normal ones are too many.
    con.execute("INSERT INTO mixed SELECT * REPLACE ('n' AS client, NULL AS label) FROM mixed WHERE label = 'tune-001'")
    assert measure.origin(con, flag(120, path="/login")) == "tune-001"
    con.execute("INSERT INTO mixed SELECT * FROM mixed WHERE client = 'n' LIMIT 1")
    assert measure.origin(con, flag(120, path="/login")) is None
    # Known search engines take no part in it.
    con.execute("UPDATE mixed SET good_bot = TRUE WHERE client = 'n'")
    assert measure.origin(con, flag(120, path="/login")) == "tune-001"


def test_requests_stopped_from_the_moment_it_reacts(scored):
    # The rule stands from minute 65, so five of the scan's ten. The limit stops the sixth and seventh of the ten sign-ins.
    assert small(scored[1])["stopped"] == {"tune-000": 0.5, "tune-001": 0.2, "tune-002": 0.0, "tune-003": 0.0}


def test_our_own_limit_holds_as_long_as_a_simple_one(part):
    con = measure.load("tune", "small")
    con.execute("DELETE FROM mixed")
    rows = [*[0] * 6, 280, 310, 325, 340]
    con.executemany("INSERT INTO mixed (ts, client, path, tmpl, method, good_bot, label, rid) VALUES (?, 'v', '/login', '/login', 'GET', FALSE, NULL, ?)", [(BEGIN + timedelta(seconds=s), i) for i, s in enumerate(rows)])
    con.execute("CREATE TEMP TABLE hits (rid BIGINT, label VARCHAR, good_bot BOOLEAN)")
    measure.collect(con, alert(0, flag(0, path="/login"), limit=LOGIN))
    # Six at once are over five, and seven at 280 s. At 310 s only two are left, but the count was over thirty seconds ago. At 325 s and 340 s it's free.
    assert con.execute("SELECT count(*), max(rid) FROM hits").fetchone() == (8, 7)
    ts = ", ".join(f"(TIMESTAMP '{BEGIN + timedelta(seconds=s)}', 'v')" for s in rows)
    theirs = con.execute(f"SELECT count(*) FILTER (h > 5) FROM (SELECT {simple.held('n')} AS h FROM (SELECT ts, client, {simple.within('5 MINUTE')} AS n FROM (VALUES {ts}) t(ts, client)))").fetchone()
    assert theirs == (8,)


def test_each_tool_counts_once_however_many_attacks_it_has(scored):
    found = scored[0]
    ours = {r["tool"]: (r["attacks"], r["ours"]) for r in found["tools"]}
    # Tool "a" has two attacks and one was caught.
    assert ours == {"a": (2, 0.5), "b": (1, 1.0), "d": (1, 0.0)}
    gap, _, _ = prove.difference([{"ours": o, "simple": {"x": 0.0}} for _, o in ours.values()], "x")
    assert gap == pytest.approx(0.5)


def test_the_simple_methods_see_the_same_traffic(scored):
    found = scored[0]
    lists = {r["tool"]: r["simple"]["OWASP lists"] for r in found["tools"]}
    # The lists hold /.env and nothing else here.
    assert lists == {"a": 0.5, "b": 0.0, "d": 0.0}
    assert {r["tool"]: r["beside"][simple.TOGETHER] for r in found["tools"]} == lists
    assert found["simple_hits"]["small"]["OWASP lists"] == 0
    # Nobody in the week before sent more than one request, so every limit is five. All four attacks trip one of them, the slow "d" the ones that count an hour or a day.
    assert found["beyond"] == {"ours only": 0, "simple only": 2, "both": 2, "neither": 0}


def test_who_caught_what_over_two_sites():
    camps = [camp("1", "x", 10, 0), camp("2", "x", 10, 0, "quiet"), camp("3", "y", 10, 0), camp("4", "z", 10, 0), camp("5", "z", 10, 0, "quiet")]
    mine = [{"caught": ["1", "3"], "stopped": {"1": 0.6, "3": 1.0, "4": 0.0}}, {"caught": ["2"], "stopped": {"2": 0.8, "5": 0.2}}]

    def simple_site(one, two, stopped):
        return {"methods": {"one": {"caught": one, "stopped": stopped}, "two": {"caught": two, "stopped": {}}}, "beside": {"both": {"caught": sorted({*one, *two}), "stopped": stopped}}}
    theirs = {"small": simple_site(["1"], ["1", "4"], {"1": 0.5}), "quiet": simple_site([], [], {"2": 0.1})}
    tools, by_site, beyond = measure.tool_rows(camps, mine, theirs)
    assert [(r["tool"], r["site"], r["attacks"], r["ours"], r["simple"], r["beside"]) for r in tools] == [
        ("x", "quiet, small", 2, 1.0, {"one": 0.5, "two": 0.5}, {"both": 0.5}),
        ("y", "small", 1, 1.0, {"one": 0.0, "two": 0.0}, {"both": 0.0}),
        ("z", "quiet, small", 2, 0.0, {"one": 0.0, "two": 0.5}, {"both": 0.5}),
    ]
    assert tools[0]["stopped"] == {"ours": 0.7, "one": 0.3, "two": 0.0, "both": 0.3}
    assert [(r["tool"], r["site"], r["ours"]) for r in by_site] == [("x", "quiet", 1.0), ("x", "small", 1.0), ("y", "small", 1.0), ("z", "quiet", 0.0), ("z", "small", 0.0)]
    # 2 and 3 only by us, 4 only by a simple method, 1 by both, 5 by nobody.
    assert beyond == {"ours only": 2, "simple only": 1, "both": 1, "neither": 1}
    # Two limits together can stop an attack that neither stops alone. That is no catch of a single method.
    theirs["quiet"]["beside"]["both"]["caught"] = ["5"]
    tools, _, again = measure.tool_rows(camps, mine, theirs)
    assert (tools[2]["beside"], again) == ({"both": 1.0}, beyond)


def test_the_best_simple_method_is_one_single_method(scored):
    found = scored[0]
    best, means = prove.best_simple(found["tools"])
    assert best == found["best_simple"]
    assert simple.EVERY not in means
    assert sum(r["beside"][simple.EVERY] for r in found["tools"]) / 3 >= means[best]


def test_attacks_from_ten_or_more_addresses_have_their_own_line(scored):
    assert scored[0]["recorded_from_many_addresses"] == {"count": 0, "of": 1}


def test_the_range_holds_95_percent_of_redraws():
    # Nine tools: seven where ours is one better, two equal. By the binomial, 7/9 has 0.025 and 0.975 points at 4/9 and 9/9.
    rows = [{"ours": 1.0, "simple": {"x": 0.0}}] * 7 + [{"ours": 1.0, "simple": {"x": 1.0}}] * 2
    gap, low, high = prove.difference(rows, "x")
    assert (gap, low, high) == (pytest.approx(7 / 9), pytest.approx(4 / 9), pytest.approx(1.0))


def test_kept_rivals_go_stale_with_the_code_and_the_part(part, monkeypatch):
    ran = []
    real = simple.one_site
    monkeypatch.setattr(simple, "one_site", lambda *a: ran.append(a) or real(*a))
    first = measure.rivals("tune", ["quiet"])
    assert measure.rivals("tune", ["quiet"]) == first
    assert len(ran) == 1
    monkeypatch.setattr(measure.evidence, "code_hash", lambda patterns: "newer")
    measure.rivals("tune", ["quiet"])
    assert len(ran) == 2
    measure.rivals("tune", ["quiet"], fresh=True)
    assert len(ran) == 3


# The same without the rule from the name list

def test_only_the_rule_from_the_name_list_is_switched_off():
    pages = [n if n.startswith("/") else f"/{n}" for n in rules.known_names()]
    con = conftest.tls_site(conftest.tls_scan(conftest.CHROME.format(140), conftest.BROWSER_TLS, n=240, path=lambda i: pages[i]))
    usual, without = run.run(con, conftest.DAY, 1), run.run(con, conftest.DAY, 1, fits=measure.no_name_list)
    assert [bool(a.rule and a.rule.listed) for a in usual] == [True]
    # The burst is still found, and another rule takes the place of the refused one.
    assert [(a.at, a.flag.keys, a.flag.n) for a in without] == [(a.at, a.flag.keys, a.flag.n) for a in usual]
    assert without[0].rule.parts and not without[0].rule.listed


def test_awaf_is_scored_again_without_the_rule_from_the_name_list(part, monkeypatch, capsys):
    names = rules.Rule(listed=(".env",))

    def played(con, begin, days, params, fits=None):
        if not con.execute("SELECT count(*) FROM events WHERE ua = 'evil/1'").fetchone()[0]:
            return []
        if fits is None or fits(names):
            return [alert(65, flag(60, ua="evil/1"), rule=names), alert(120, flag(120, path="/login"), limit=LOGIN)]
        return [alert(65, flag(60, ua="evil/1"), rule=EVIL), alert(699, flag(700, path="/shop"), rule=rules.Rule(paths=("/shop",)))]
    monkeypatch.setattr(measure.runner, "run", played)
    asked, load = [], measure.load
    monkeypatch.setattr(measure, "load", lambda part, site, ja4: asked.append(ja4) or load(part, site, ja4))
    found = measure.measure("tune")[0]
    # Both runs, at two sites each, are without fingerprints.
    assert asked == [False] * 4
    assert {r["tool"]: r["ours"] for r in found["tools"]} == {"a": 0.5, "b": 1.0, "d": 0.0}
    # With the list only the limit hits somebody normal: the sixth and seventh sign-in of one visitor.
    assert [(s["site"], s["hit"], s["false_alarms"]) for s in found["sites"]] == [("small", 2, 0), ("quiet", 0, 0)]
    off = found["without_name_list"]
    # The rule that takes its place is made in the scan's sixth minute, so it stops five of the ten requests of one of the two attacks of "a".
    assert off["tools"] == [{"tool": "a", "ours": 0.5, "stopped": 0.25}, {"tool": "b", "ours": 0.0, "stopped": 0.0}, {"tool": "d", "ours": 0.0, "stopped": 0.0}]
    # It hits two requests of a normal visitor with the same browser name. The burst of eight normal visits is a false alarm, and its rule hits all eight.
    assert [(s["site"], s["hit"], s["false_alarms"]) for s in off["sites"]] == [("small", 10, 1), ("quiet", 0, 0)]
    assert off["beyond"] == {"ours only": 0, "simple only": 3, "both": 1, "neither": 0}
    measure.show(found)
    before, after = capsys.readouterr().out.split("awaf without its rule from the OWASP name list, added 2026-12-27, held against no mark")
    assert before.startswith("tools 3: ours 0.500, best simple 1.000")
    gap, low, high = prove.difference([{"ours": o, "simple": {"x": 1.0}} for o in (0.5, 0, 0)], "x")
    assert f"tools caught 0.167, difference {gap:+.3f} ({low:+.3f} to {high:+.3f}) to the same simple method" in after
    line = next(x for x in after.splitlines() if x.strip().startswith("small"))
    assert "normal hit     10 of" in line and "false alarms 0.50 a day" in line


# Attacks in several stages

def stage(chain, number, kept="everything", what="generated", planted=10, visitors=1):
    return {"id": f"{chain}/{number}", "chain": chain, "what": what, "kept": kept, "planted": planted, "visitors": visitors, "site": "small", "start": BEGIN.isoformat()}


def said(*bursts, covers=None):
    """One alert that joins these bursts, each given as (its id, what it really was)."""
    return {"ids": [b[0] for b in bursts], "origins": [b[1] for b in bursts], "covers": covers or {}}


CHAINS = [stage("t-00", 0), stage("t-00", 1), stage("t-00", 2), stage("t-01", 0, "network"), stage("t-01", 1, "network"), stage("t-02", 0, "nothing"), stage("t-02", 1, "nothing"),
          stage("t-03", 0, what="many addresses"), stage("t-04", 0, what="many addresses"), stage("t-05", 0, what="slow")]


def test_the_stage_lines_by_hand():
    mine = [{"caught": ["t-03/0", "t-05/0"], "alerts": [
        # Two alerts share a burst, so they are one incident with all three stages of t-00.
        said(("1", "t-00/0"), ("2", "t-00/1"), covers={"t-00/0": 10, "t-00/1": 5}), said(("2", "t-00/1"), ("3", "t-00/2")),
        # One stage of t-01 with a normal burst joined to it, and the other alone.
        said(("4", "t-01/0"), ("5", None), covers={"t-01/0": 9}), said(("6", "t-01/1")),
        # Two of the log's own scanners joined: neither right nor wrong.
        said(("7", "scanner"), ("8", "scanner"))]}]
    lines, others = measure.stage_lines(CHAINS, mine)
    assert lines == {
        "spread-out attacks caught": {"count": 1, "of": 2},
        # t-00 has three stages, t-01 two, t-02 two. t-02 was never seen.
        "stages found": {"count": 5, "of": 7},
        # t-00 could be joined twice and was. t-01 once and wasn't. t-02 left no trace to join.
        "stages joined": {"count": 2, "of": 3},
        # Three links were made and the one to a normal burst was wrong.
        "wrongly joined": {"count": 1, "of": 3},
        # A rule for t-00 holds 15 of its 30 requests, exactly half. The one for t-01 holds 9 of 20.
        "multi-stage attacks with a safe rule": {"count": 1, "of": 3},
        "one rule for two or more stages": {"count": 1, "of": 1},
    }
    assert others["slow attacks caught"] == {"count": 1, "of": 1}
    assert others["links between the log's own scanners"] == {"count": 1, "of": 1}
    assert others["whole attack in one incident, kept everything"] == {"count": 1, "of": 1}
    assert others["whole attack in one incident, kept network"] == {"count": 0, "of": 1}


def test_the_lines_that_need_no_alert_are_counted_by_the_same_code():
    rules_of = [{"t-00/0": 10, "t-00/1": 5}, {"t-01/0": 9}]
    lines = measure.covered(CHAINS, {"t-00/0", "t-00/1", "t-01/0", "t-03/0", "t-05/0"}, rules_of)
    assert lines == {
        "spread-out attacks caught": {"count": 1, "of": 2},
        "slow attacks caught": {"count": 1, "of": 1},
        # Of the seven stages of t-00, t-01 and t-02. The spread-out and the slow attacks have only one stage each.
        "stages caught": {"count": 3, "of": 7},
        "multi-stage attacks with a safe rule": {"count": 1, "of": 3},
        "one rule for two or more stages": {"count": 1, "of": 1},
    }


@pytest.fixture
def staged(part):
    """Three attacks on the small site: one of two stages, one from many addresses and a slow one. A normal visitor asked for a listed page the week before the first scored day."""
    folder = part / "parts/stages-tune"
    rows = [sent("w", -5000, 1, path="/.env"), sent("w", -3000, 9), sent("x1", 60, 10, "t-00/0", path="/.env"), sent("x2", 90, 10, "t-00/1", path="/b.sql"),
            *(sent(f"m{i}", 200 + i, 1, "t-01/0", path="/one") for i in range(10)), sent("s", 300, 10, "t-02/0", path="/.env", every=600), sent("p", 100, 4)]
    save(folder, "small", *rows)
    (folder / "campaigns.json").write_text(json.dumps([stage("t-00", 0), stage("t-00", 1), stage("t-01", 0, what="many addresses", visitors=10), stage("t-02", 0, what="slow")]), encoding="utf-8")
    return folder


def test_the_simple_methods_on_attacks_in_several_stages(staged):
    found = measure.measure_simple_stages("tune")
    every = found["stages_simple"]
    assert len(every) == 11 and simple.TOGETHER not in every
    lists, limit = every["OWASP lists"], every["request limit, 5 minutes, set on the site's own week"]
    assert lists["spread-out attacks caught"] == {"count": 0, "of": 1}
    assert lists["slow attacks caught"] == {"count": 1, "of": 1}
    assert lists["stages caught"] == {"count": 2, "of": 2}
    # One of the ten normal requests of the week before was on a list, far more than one in ten thousand, so the lists catch it but aren't safe.
    assert lists["multi-stage attacks with a safe rule"] == {"count": 0, "of": 1}
    assert lists["one rule for two or more stages"] == {"count": 0, "of": 1}
    # Nine requests in a row the week before put the limit at ten, which each stage of ten just doesn't reach.
    assert limit["stages caught"] == {"count": 0, "of": 2} and limit["slow attacks caught"] == {"count": 0, "of": 1}
    assert found["stages_simple_hits"]["small"]["OWASP lists"] == 0


def test_the_simple_methods_are_added_up_over_all_sites(monkeypatch):
    # The two stages of one attack are at two sites, which no real part has, so that both sites have to count.
    camps = [stage("t-00", 0) | {"site": "one"}, stage("t-00", 1) | {"site": "two"}, stage("t-01", 0) | {"site": "one"}, stage("t-01", 1) | {"site": "one"}]
    at = {"one": {"caught": ["t-00/0", "t-01/0"], "safe": {"t-01/0": 10}, "hit": 0.1}, "two": {"caught": ["t-00/1"], "safe": {"t-00/1": 10}, "hit": 0.2}}
    monkeypatch.setattr(measure, "camps_of", lambda name: camps)
    monkeypatch.setattr(measure, "rivals", lambda name, sites, fresh=False: {s: {"methods": {"a limit": at[s]}} for s in sites})
    found = measure.measure_simple_stages("tune")
    assert found["stages_simple"]["a limit"]["stages caught"] == {"count": 3, "of": 4}
    assert found["stages_simple"]["a limit"]["multi-stage attacks with a safe rule"] == {"count": 2, "of": 2}
    assert found["stages_simple_hits"] == {"one": {"a limit": 0.1}, "two": {"a limit": 0.2}}


# Traces: AWAF-BENCH
def test_only_the_stage_part_is_checked_for_safe_days(part, staged):
    usual, stages = (measure.rivals(name, ["small"])["small"]["methods"] for name in ("tune", "stages-tune"))
    assert not any("safe" in m for m in usual.values()) and all("safe" in m for m in stages.values())


# Traces: AWAF-BENCH
def test_a_line_that_needs_an_alert_is_not_measured_and_never_zero(staged, capsys, monkeypatch):
    monkeypatch.setattr(measure.runner, "run", lambda *a, **k: [])
    found = measure.measure_simple_stages("tune")
    for lines in found["stages_simple"].values():
        assert {k for k, v in lines.items() if v is None} == {"stages found", "stages joined", "wrongly joined"}
    measure.main(["tune", "--only", "stages"])
    out = capsys.readouterr().out.split("the eleven simple methods on attacks in several stages, added 2026-12-27, held against no mark")[1]
    assert "stages found, stages joined, wrongly joined: not measured for a simple method, because it makes no alerts" in out
    line = next(x for x in out.splitlines() if x.strip().startswith("OWASP lists  "))
    assert [x.strip() for x in line.split("|")[1:]] == ["0 of 1", "1 of 1", "2 of 2", "0 of 1", "0 of 1", "small 0.0000%"]
    # awaf's own numbers on the same lines stand above them.
    ours = [x for x in out.splitlines() if x.strip().startswith("awaf")]
    assert [x.split("|")[0].strip() for x in ours] == ["awaf without fingerprints", "awaf with fingerprints"] and "0 of 2" in ours[0]


def test_a_rule_that_holds_only_one_stage_is_not_one_rule_for_two():
    mine = [{"caught": [], "alerts": [said(("1", "t-00/0"), ("2", "t-00/1"), covers={"t-00/0": 10, "t-00/1": 4})]}]
    lines, _ = measure.stage_lines(CHAINS, mine)
    assert lines["one rule for two or more stages"] == {"count": 0, "of": 1}
    # 14 of the 30 requests of the whole attack are less than half.
    assert lines["multi-stage attacks with a safe rule"] == {"count": 0, "of": 3}


def test_stages_are_scored_without_fingerprints_first_and_then_with_them(part, monkeypatch, capsys):
    folder = part / "parts/stages-tune"
    save(folder, "small", sent("w", -5000), sent("x1", 60, 10, "t-00/0", ua="evil/1", ja4="t13"), sent("x2", 90, 10, "t-00/1", ua="evil/1", ja4="t13"), sent("p", 100, 4))
    (folder / "campaigns.json").write_text(json.dumps([stage("t-00", 0), stage("t-00", 1)]), encoding="utf-8")

    def played(con, begin, days, params, fits=None):
        prints, = con.execute("SELECT count(ja4) FROM events").fetchone()
        return [alert(60, flag(60, ua="evil/1"), rule=rules.Rule(ja4="t13"), stages=[flag(90, ua="evil/1")])] if prints else []
    monkeypatch.setattr(measure.runner, "run", played)
    measure.main(["tune", "--only", "stages"])
    out = capsys.readouterr().out
    without, helped = out.split("stages with fingerprints")
    assert without.startswith("stages without fingerprints, which is what the marks are held against")
    assert " 0 of 2" in without.split("stages found")[1].splitlines()[0]
    assert " 2 of 2" in helped.split("stages found")[1].splitlines()[0]
    assert " 1 of 1" in helped.split("one rule for two or more stages")[1].splitlines()[0]


# Which part of the log is whose

def test_the_real_scanners_in_a_log_are_labelled_by_the_written_rule(tmp_path, monkeypatch):
    monkeypatch.setattr(parts, "DATA", tmp_path)
    (tmp_path / "crs").mkdir()
    (tmp_path / "crs/restricted-files.data").write_text("# comment\n.env\n", encoding="utf-8")
    con = store.connect(memory="1GB", threads=1)
    rows = []

    def visit(client, pages, minute=0, status=404, good_bot=False):
        rows.extend((BEGIN + timedelta(minutes=minute, seconds=i), client, page, page, status, good_bot, len(rows) + i + 1) for i, page in enumerate(pages))
    probes = [f"/{x}/.env" for x in "abcde"]
    visit("ten probes on five pages", probes * 2)
    visit("nine probes", (probes * 2)[:9])
    visit("ten probes on four pages", (probes[:4] * 3)[:10])
    visit("ten probes with a pause", probes)
    visit("ten probes with a pause", probes, minute=60)
    visit("search engine", probes * 2, good_bot=True)
    visit("twenty failed pages", [f"/missing-{x}" for x in "abcdefghijklmnopqrst"])
    visit("nineteen failed pages", [f"/missing-{x}" for x in "abcdefghijklmnopqrs"])
    visit("twenty failed pictures", [f"/missing-{x}.png" for x in "abcdefghijklmnopqrst"])
    visit("someone the page works for", ["/works/.env"], status=200)
    visit("someone it fails for", ["/works/.env"])
    con.execute("CREATE TABLE n (ts TIMESTAMP, client VARCHAR, path VARCHAR, tmpl VARCHAR, status INTEGER, good_bot BOOLEAN, rid BIGINT)")
    con.executemany("INSERT INTO n VALUES (?, ?, ?, ?, ?, ?, ?)", [(*r[:-1], i) for i, r in enumerate(rows)])
    parts.label_normal(con)
    got = {}
    for client, label, n in con.execute("SELECT client, label, count(*) FROM n LEFT JOIN found USING (rid) GROUP BY 1, 2").fetchall():
        got.setdefault(client, {})[label] = n
    assert got == {
        "ten probes on five pages": {"scanner": 10}, "nine probes": {"probe": 9}, "ten probes on four pages": {"probe": 10}, "ten probes with a pause": {"probe": 10}, "search engine": {None: 10},
        "twenty failed pages": {"scanner": 20}, "nineteen failed pages": {None: 19}, "twenty failed pictures": {None: 20}, "someone the page works for": {None: 1}, "someone it fails for": {None: 1},
    }


def test_a_newer_page_grouping_changes_nothing_in_what_is_built(tmp_path, monkeypatch):
    # The fingerprints of the locked parts hold for the grouping of the day they were locked. The scorer groups the pages again itself.
    monkeypatch.setattr(parts, "DATA", tmp_path)
    monkeypatch.setattr(parts, "SITES", SITES)
    (tmp_path / "crs").mkdir()
    (tmp_path / "crs/restricted-files.data").write_text(".env\n", encoding="utf-8")
    con = store.connect(memory="1GB", threads=1)
    pages = {"/Record/12": "/Record/*", "/photo-12.jpg": "/photo-12.jpg", "/a/0123456789abcdef.js": "/a/*.js", "/order-2026-1": "/*", "/ab1234": "/*"}
    con.execute("CREATE TABLE log AS SELECT TIMESTAMP '2026-03-02' AS ts, 'c' AS client, 'c' AS net, 'x' AS ua, 'GET' AS method, unnest(?) AS path, 'newer' AS tmpl, 200 AS status, false AS good_bot", [list(pages)])
    con.execute(f"COPY log TO '{(tmp_path / 'small.parquet').as_posix()}' (FORMAT parquet)")
    parts.load_normal(con, "small", "tune")
    parts.save_mixed(con, "small", "tune", tmp_path, [(BEGIN, "a", "x", "GET", p, 404, "tune-000", None) for p in pages])
    built = con.execute(f"SELECT path, tmpl, count(*) FROM '{(tmp_path / 'small.parquet').as_posix()}' GROUP BY ALL ORDER BY ALL").fetchall()
    assert built == sorted((p, page, 2) for p, page in pages.items())


def listed(name, tool, pages, source="flypaper"):
    return {"source": source, "campaign": name, "tool": tool, "pages": frozenset(pages), "kind": "scan"}


def test_the_same_list_of_pages_is_the_same_kit():
    pages = [f"/{i}" for i in range(12)]
    camps = [listed("1", "x", pages[:8]), listed("2", "y", pages[:4] + pages[8:]), listed("3", "z", pages[:9]), listed("4", "x", pages[:4])]
    parts.kits(camps)
    kit = {c["campaign"]: c["kit"] for c in camps}
    # 1 and 3 share eight of nine pages. 2 shares four of twelve with 1. Four pages are too few to say.
    assert kit["1"] == kit["3"] != kit["2"]
    assert len({kit["1"], kit["2"], kit["4"]}) == 3


def test_a_tool_and_a_kit_are_only_ever_on_one_side():
    # Every tenth tool uses the same lists of pages as the one before it.
    camps = [listed(f"{t}-{i}", f"tool {t}", [f"/{t - (t % 10 == 9)}/{i}/{p}" for p in range(6)]) for t in range(60) for i in range(5)]
    chosen = {part: parts.choose(camps, part)[0] for part in ("tune", "final1", "final2")}
    tools = {part: {c["tool"] for c in cs} for part, cs in chosen.items()}
    pages = {part: {c["kit"] for c in cs} for part, cs in chosen.items()}
    assert all(len(ts) > 5 for ts in tools.values())
    for a, b in (("tune", "final1"), ("tune", "final2"), ("final1", "final2")):
        assert not tools[a] & tools[b]
        assert not pages[a] & pages[b]
    for cs in chosen.values():
        assert max(sum(c["tool"] == t for c in cs) for t in {c["tool"] for c in cs}) <= parts.MOST_CAMPAIGNS


def test_tools_seen_before_the_split_are_only_tuned_on():
    seen = [listed(t, t, ["/"]) for t in sorted(parts.SEEN)] + [listed("f", "from finch", ["/"], "finch"), listed("s", "in a staged attack", ["/"], sorted(parts.TUNE_STAGED)[0])]
    side = parts.split(seen + [listed(f"{i}", f"tool {i}", ["/"]) for i in range(48)])
    assert {side[c["tool"]] for c in seen} == {"tune"}
    # 35% of the 60 tools are tuned on, and the rest is shared by the two locked parts.
    assert sorted(side.values()) == ["final1"] * 20 + ["final2"] * 19 + ["tune"] * 21


def test_a_page_seen_as_often_with_two_answers_gets_the_first_one_every_time(tmp_path, monkeypatch):
    # With several threads DuckDB broke such a tie differently from run to run, and the same part came out with other bytes.
    monkeypatch.setattr(parts, "DATA", tmp_path)
    monkeypatch.setattr(parts, "SITES", SITES)
    (tmp_path / "crs").mkdir()
    (tmp_path / "crs/restricted-files.data").write_text(".env\n", encoding="utf-8")
    con = store.connect(memory="2GB")
    con.execute("SET threads = 4")
    con.execute(f"""COPY (SELECT TIMESTAMP '2026-03-01' + to_milliseconds(i) AS ts, 'c' || (i // 100000) AS client, 'c' AS net, 'x' AS ua, 'GET' AS method, '/' || (i % 100000) AS path, '' AS tmpl,
        301 + i // 100000 AS status, false AS good_bot FROM range(200000) r(i)) TO '{(tmp_path / 'small.parquet').as_posix()}' (FORMAT parquet)""")
    known, _, _ = parts.load_normal(con, "small", "tune")
    assert (len(known), set(known.values())) == (100_000, {301})


def test_planting_keeps_the_order_and_answers_as_the_site_does():
    import random
    rows = [(timedelta(seconds=s), client, "x/1", "GET", path, status) for s, client, path, status in ((0, "1.2.3.4", "/.env", 200), (5, "1.2.9.9", "/shop", 404), (9, "1.2.3.4", "/page", 200))]
    rng = random.Random(1)
    address = parts.Address(rng, "dotted", [])
    honeypot = parts.plant(listed("1", "x", []) | {"id": "tune-000"}, rows, {"/shop": 200}, ["/shop"], None, rng, address)
    assert [(r[0].seconds, r[4], r[5]) for r in honeypot] == [(0, "/.env", 404), (5, "/shop", 200), (9, "/page", 404)]
    first, second, third = (r[1] for r in honeypot)
    assert first == third != second
    assert first.split(".")[:2] == second.split(".")[:2]
    assert int(first.split(".")[0]) >= 240
    # In a recording of a real app the page that worked becomes one that works here.
    real = parts.plant(listed("1", "x", [], "ocatak") | {"id": "tune-001"}, rows, {"/shop": 200}, ["/shop"], None, rng, address)
    assert [(r[4], r[5]) for r in real] == [("/shop", 200), ("/shop", 200), ("/shop", 200)]


# What a run needs before it starts

def test_a_run_without_its_data_says_what_to_download(tmp_path, monkeypatch):
    monkeypatch.setattr(parts, "DATA", tmp_path)
    with pytest.raises(SystemExit) as stop:
        measure.main(["tune", "--only", "tools"])
    text = str(stop.value)
    assert "The part tune isn't built yet. Build it first: uv run --group bench python -m bench.parts tune" in text
    for file, (page, _, size, licence, how) in data.EVERY.items():
        needed = file in data.for_building("tune")
        assert (f"- data/{file}\n    from {page}" in text) == needed
        if needed:
            assert f"{size:,} bytes, licence {licence}" in text
            assert how in text
    assert "sis" not in "".join(data.for_building("tune"))
    assert "ja4/ua_ja4.parquet" in data.for_building("tune", stages=True)
