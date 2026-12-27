# The simple methods the benchmark compares with, on made-up traffic with answers worked out by hand (2026-12-27)
from datetime import datetime, timedelta

import pytest

from awaf import store
from bench import parts, simple

# Traces: AWAF-BENCH

FIRST = datetime(2026, 3, 1)
LISTS = {"scanners-user-agents.data": "# a comment\nnikto\n", "restricted-files.data": ".env\n", "lfi-os-files.data": "etc/passwd\n",
         "REQUEST-901-INITIALIZATION.conf": "setvar:'tx.restricted_extensions=.bak/ .sql/'\n"}
ONE = {"one_setting": {"request limit": ["5 minutes", 10], "failed-request limit": ["5 minutes", 5]}, "together": []}


@pytest.fixture(autouse=True)
def lists(tmp_path, monkeypatch):
    (tmp_path / "crs").mkdir()
    for name, text in LISTS.items():
        (tmp_path / "crs" / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(parts, "DATA", tmp_path)


def sent(client, day, n=1, every=1, label=None, ua="Mozilla/5.0", path="/", status=200, method="GET", good_bot=False, hour=12):
    """n requests of one visitor, so many seconds apart."""
    return [(FIRST + timedelta(days=day, hours=hour, seconds=i * every), client, ua, method, path, status, good_bot, label) for i in range(n)]


def site(*rows):
    con = store.connect(memory="1GB", threads=1)
    con.execute("CREATE TABLE mixed (ts TIMESTAMP, client VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, status INTEGER, good_bot BOOLEAN, label VARCHAR)")
    con.executemany("INSERT INTO mixed VALUES (?, ?, ?, ?, ?, ?, ?, ?)", [r for some in rows for r in some])
    return con


def score(*rows, days=9, settings=ONE):
    return simple.score(site(*rows), FIRST, FIRST + timedelta(days=days), settings)


OWN = "request limit, 5 minutes, set on the site's own week"


def test_a_limit_stops_a_visitor_while_it_is_over_and_for_thirty_seconds_after():
    # Seconds 0 to 11 make twelve requests, so with a limit of ten the last two are over it. At 40 s the count is 13, still over.
    # At 5 min 15 s only that one and itself are left in the window: it is free. A second visitor shows the 30 seconds.
    first = sent("a", 7, 12) + [(FIRST + timedelta(days=7, hours=12, seconds=s), "a", "Mozilla/5.0", "GET", "/", 200, False, None) for s in (40, 315)]
    # Eleven at second 0. At 5 min 0 s they still count (12). At 5 min 20 s only two are left, but the count was over 20 seconds ago. At 6 min it is free.
    second = [(FIRST + timedelta(days=7, hours=15, seconds=s), "b", "Mozilla/5.0", "GET", "/", 200, False, None) for s in (*[0] * 11, 300, 320, 360)]
    got = score(sent("w", 1), first, second)["methods"]["request limit, one setting for all"]
    assert got["hit"] == (3 + 13) / 28


def test_a_limit_on_failed_requests_counts_only_those_but_stops_everything():
    # Six failures reach over five with the sixth. The page that works two seconds later is stopped too.
    rows = sent("a", 7, 6, status=404) + sent("a", 7, 1, hour=12) + sent("b", 7, 20, every=20)
    rows[6] = (FIRST + timedelta(days=7, hours=12, seconds=7), *rows[6][1:])
    assert score(sent("w", 1), rows)["methods"]["failed-request limit, one setting for all"]["hit"] == 2 / 27


def test_each_day_is_learned_from_the_seven_days_before_it():
    # Days count from 0. The busiest visitor of the first week sends 12, so day 7 uses 15. That day somebody normal sends 40, so days 8 to 14 use 50.
    # The week before day 15 no longer holds day 7 and has nothing over 5, so the lowest limit is back.
    rows = [sent("w", 6, 12), sent("x", 7, 40), sent("p", 7, 18, label="t-0"), sent("q", 8, 45, label="t-1"), sent("r", 15, 6, label="t-2"), sent("y", 14, 2)]
    got = score(*rows, days=16)["methods"][OWN]
    assert got["limits"] == [15, 50, 50, 50, 50, 50, 50, 50, 5]
    # Of the 42 normal requests after the first week the 16th to the 40th of one visitor are over 15.
    assert got["hit"] == 25 / 42
    assert got["caught"] == ["t-0", "t-2"]
    assert got["stopped"] == {"t-0": 3 / 18, "t-1": 0, "t-2": 1 / 6}


def test_attacks_scanners_and_search_engines_are_left_out_of_what_is_learned():
    rows = [sent("w", 1, 3), sent("a", 2, 90, label="t-9"), sent("s", 3, 90, label="scanner"), sent("g", 4, 90, good_bot=True), sent("x", 7, 3)]
    assert score(*rows)["methods"][OWN]["limits"][0] == 5


def test_a_limit_may_hit_one_in_ten_thousand_of_the_week():
    # Twenty thousand quiet requests allow two over the limit: the visitor with seven has two over five, the one with eight has three.
    for busiest, limit in ((7, 5), (8, 10)):
        con = site(sent("w", 1, busiest), sent("x", 7))
        con.execute("INSERT INTO mixed SELECT TIMESTAMP '2026-03-01' + INTERVAL (i * 30) SECOND, 'v' || i, 'Mozilla/5.0', 'GET', '/', 200, false, NULL FROM range(20000) t(i)")
        assert simple.score(con, FIRST, FIRST + timedelta(days=9), ONE)["methods"][OWN]["limits"][0] == limit


def test_a_limit_is_credited_with_every_request_of_the_visitors_it_stops():
    # The fast visitor of 12 is half of the first attack, and less than half of the second, where the slow one sent 13.
    half = sent("a", 7, 12, label="t-0") + sent("b", 7, 12, every=600, label="t-0")
    less = sent("c", 7, 12, label="t-1") + sent("d", 7, 13, every=600, label="t-1")
    got = score(sent("w", 1), sent("x", 7), half, less)["methods"]["request limit, one setting for all"]
    assert got["caught"] == ["t-0"]
    assert got["stopped"] == {"t-0": 2 / 24, "t-1": 2 / 25}


def test_a_list_catches_an_attack_when_half_of_its_requests_are_on_it():
    rows = [sent("w", 1), sent("x", 7, 3), sent("x", 7, 1, path="/old.BAK", hour=13), sent("a", 7, 2, path="/.env", label="t-0"), sent("b", 7, 2, label="t-0"),
            sent("c", 7, 1, method="PUT", label="t-1"), sent("d", 7, 2, label="t-1"), sent("e", 7, 1, ua="Nikto/2", label="t-2"), sent("f", 7, 1, path="/etc/passwd", label="t-3"),
            sent("g", 7, 1, ua="curl/8", label="t-4")]
    got = score(*rows)["methods"]
    assert got["OWASP lists"]["caught"] == ["t-0", "t-2"]
    assert got["OWASP lists"]["hit"] == 1 / 4
    assert got["OWASP lists"]["stopped"]["t-1"] == 1 / 3
    assert got["list of script names"]["caught"] == ["t-2", "t-4"]
    # System files are only used where the week showed no harm, and here it showed none.
    assert got["OWASP lists, only those quiet in the site's own week"]["caught"] == ["t-0", "t-2", "t-3"]


def test_a_list_that_hits_normal_requests_is_off_until_a_week_later():
    # One normal .bak request on day 1. It is out of the week on day 9, so the file endings count again there.
    rows = [sent("w", 0, 1, path="/x.bak"), sent("w", 6), *[sent("x", d, 1, path="/y.bak") for d in (7, 8)], sent("a", 7, 1, path="/z.sql", label="t-0"), sent("a", 8, 1, path="/.env", label="t-1")]
    got = score(*rows)["methods"]["OWASP lists, only those quiet in the site's own week"]
    # Day 8 learns from days 1 to 7, and the hit of day 7 keeps the endings off. The other lists stay on.
    assert got["caught"] == ["t-1"]
    assert got["hit"] == 0


def test_a_method_is_safe_only_on_days_when_the_week_before_was_quiet_for_it():
    # On day 2 somebody normal asked for a listed page and sent twelve requests at once. Day 9 still sees that in its week, day 10 doesn't.
    normal = [sent("w", 2, 12, path="/.env"), sent("w", 6), sent("w", 9)]
    attacks = [sent("a", 9, 12, label="t-0", path="/.env"), sent("b", 10, 12, label="t-1", path="/.env")]
    con = site(*normal, *attacks)
    got = simple.score(con, FIRST, FIRST + timedelta(days=11), ONE, safe=True)["methods"]
    for name in ("OWASP lists", "request limit, one setting for all"):
        assert got[name]["caught"] == ["t-0", "t-1"]
        # The limit of ten stops only the last two requests, and is credited with all twelve of that visitor.
        assert got[name]["safe"] == {"t-0": 0, "t-1": 12}
    # What a site learns from its own week is safe for that week by the way it is learned.
    assert got[OWN]["limits"][-1] == 5 and got[OWN]["safe"] == {"t-0": 0, "t-1": 12}


def test_a_safe_method_hit_at_most_one_in_ten_thousand_of_the_week_before():
    # Twenty thousand quiet requests and a few listed ones: two hits are allowed, three are not.
    for hits, safe in ((2, 8), (3, 0)):
        # The attacker sends eight listed requests and four others, and a list is credited only with the listed ones.
        con = site(sent("w", 1, hits, path="/.env"), sent("a", 7, 8, label="t-0", path="/.env"), sent("a", 7, 4, label="t-0", hour=13), sent("x", 7))
        con.execute("INSERT INTO mixed SELECT TIMESTAMP '2026-03-01' + INTERVAL (i * 30) SECOND, 'v' || i, 'Mozilla/5.0', 'GET', '/', 200, false, NULL FROM range(20000) t(i)")
        got = simple.score(con, FIRST, FIRST + timedelta(days=9), ONE, safe=True)["methods"]["OWASP lists"]
        assert got["caught"] == ["t-0"] and got["safe"] == {"t-0": safe}


# Traces: AWAF-BENCH
def test_a_method_is_never_called_safe_on_a_day_with_no_week_before_it():
    got = simple.score(site(sent("w", 7), sent("a", 7, 12, label="t-0", path="/.env")), FIRST, FIRST + timedelta(days=9), ONE, safe=True)["methods"]
    assert got["OWASP lists"]["caught"] == ["t-0"] and got["OWASP lists"]["safe"] == {"t-0": 0}


def test_the_safe_check_changes_no_other_number():
    rows = [sent("w", 2, 12, path="/.env"), sent("a", 9, 12, label="t-0", path="/.env"), sent("v", 9, 14)]
    usual = simple.score(site(*rows), FIRST, FIRST + timedelta(days=11), ONE)
    more = simple.score(site(*rows), FIRST, FIRST + timedelta(days=11), ONE, safe=True)
    assert {n: {k: v for k, v in m.items() if k != "safe"} for n, m in more["methods"].items()} == usual["methods"]
    assert {k: v for k, v in more.items() if k != "methods"} == {k: v for k, v in usual.items() if k != "methods"}


def test_methods_together_count_a_request_once_and_an_attack_when_one_of_them_catches_it():
    names = ["request limit, one setting for all", "OWASP lists"]
    # One visitor sends twelve requests for a listed page: the list hits all of them, the limit the last two, together it is twelve and not fourteen.
    rows = [sent("w", 1), sent("x", 7, 12, path="/a.bak"), sent("y", 7, 12), sent("a", 7, 12, label="t-0"), sent("b", 7, 1, path="/.env", label="t-1"), sent("c", 7, 1, label="t-2")]
    got = score(*rows, settings=ONE | {"together": names})
    beside = got["beside"][simple.TOGETHER]
    assert beside["hit"] == (12 + 2) / 24
    assert beside["caught"] == ["t-0", "t-1"]
    assert beside["stopped"] == {"t-0": 2 / 12, "t-1": 1, "t-2": 0}
    assert got["beside"][simple.EVERY]["hit"] >= beside["hit"]


def test_the_set_kept_together_is_the_best_one_within_the_limit():
    camps = [{"id": x, "tool": x} for x in "abcd"]

    def one(caught):
        return {"caught": caught}
    # Bits: first method 1, second 2, third 4. Of 100,000 normal requests ten may be hit. Second and third share six of their hits.
    found = [{"methods": {"first": one(["a", "b", "c"]), "second": one(["a", "c"]), "third": one(["b", "d"])}, "normal": 100_000, "masks": [(0, 99_980), (1, 9), (2, 2), (4, 2), (6, 6)]}]
    assert simple.together(camps, found) == ["second", "third"]
    found[0]["masks"] = [(0, 99_980), (1, 9), (2, 3), (4, 2), (6, 6)]
    assert simple.together(camps, found) == ["first"]


def test_one_setting_catches_the_most_tools_and_hits_at_most_one_in_ten_thousand_over_all_sites():
    camps = [{"id": "a", "tool": "x"}, {"id": "b", "tool": "x"}, {"id": "c", "tool": "y"}, {"id": "d", "tool": "z"}]

    def curve(hit, catches):
        return {"hit": [hit.get(x, 0) for x in simple.LIMITS], "catches": catches}
    nothing = {name: curve({}, {}) for name in simple.CURVES}
    # Of the 20,000 requests of both sites two may be stopped. That leaves 10 in five minutes, which misses b and d, and 20 in an hour, which misses only d. Only 15 in an hour catches d too, but it stops three.
    one = nothing | {"request limit, 5 minutes": curve({5: 3, 10: 2}, {"a": 11, "b": 9}), "request limit, 1 hour": curve({5: 3, 10: 3, 15: 3}, {"a": 21, "b": 21, "c": 21, "d": 16})}
    two = nothing | {"request limit, 5 minutes": curve({}, {"c": 11}), "request limit, 1 hour": curve({}, {})}
    assert simple.one_setting(camps, [(5_000, one), (15_000, two)])["request limit"] == ["1 hour", 20]


def test_the_highest_limit_that_catches_an_attack_is_one_less_than_the_peak_that_makes_up_half():
    # The largest visitor holds 12 of 23 requests, so every limit under 12 catches the first attack. In the second the fast one holds only 8 of 20.
    con = site(sent("a", 7, 12, label="t-0"), sent("b", 7, 8, label="t-0"), sent("c", 7, 3, label="t-0"), sent("d", 7, 8, label="t-1"), sent("e", 7, 12, every=600, label="t-1"), sent("w", 7, 7))
    simple.count(con, FIRST)
    got = simple.curves(con, simple.by_day(con))["request limit, 5 minutes"]
    assert got["catches"] == {"t-0": 12, "t-1": 1}
    assert got["hit"][:3] == [2, 0, 0]


def test_each_tool_counts_once():
    camps = [{"id": "a", "tool": "x"}, {"id": "b", "tool": "x"}, {"id": "c", "tool": "y"}]
    assert simple.by_tool(camps, {"a", "c"}) == {"x": 0.5, "y": 1}
    assert simple.mean(camps, {"a", "c"}) == 0.75
