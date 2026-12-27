# Bursts the first detector got wrong, from its own runs over real logs (2026-12-27)
from datetime import timedelta

import duckdb
import pytest
from conftest import BROWSER_TLS, CHROME, DAY, TOOL_TLS, tls_scan, tls_site

from awaf import demo, detect, rules, run

USUAL = CHROME.format(140)
HOUR = timedelta(hours=1)
SIGN_IN = [(DAY + timedelta(hours=h, minutes=12 * i), f"10.1.0.{(7 * h + i) % 250}", USUAL, "POST", "/signin", 200, None) for h in range(-168, 120) for i in range(5)]


def alerts(extra, days=1, keep=1):
    """Every keep-th request of the made-up site, and the extra ones."""
    con = tls_site(extra, tls="NULL")
    con.execute("DELETE FROM events WHERE client LIKE '10.1.0.%' AND (epoch(ts)::BIGINT // 20) % ? > 0", [keep])
    return run.run(con, DAY, days)


# Traces: AWAF-ONE-ALERT
def test_a_scan_next_to_a_bigger_burst_is_not_one_alert_for_each_page():
    scan = tls_scan(USUAL, None, n=590, clients=120, path=lambda i: f"/old{chr(97 + i % 9)}.php")
    loader = [(DAY + 5 * HOUR + timedelta(seconds=i * 0.3), "98.7.0.1", "loader/2", "GET", "/item/77", 200, None) for i in range(1900)]
    found = alerts([*scan, *loader])
    assert len(found) == 2 and all(a.rule for a in found)


# Traces: AWAF-ONE-ALERT
@pytest.mark.parametrize("pages, told", [(2, 2), (3, 1)])
def test_a_scan_is_one_wider_alert_from_three_pages_on(pages, told):
    loader = [(DAY + 5 * HOUR + timedelta(seconds=i * 0.3), "98.7.0.1", "loader/2", "GET", "/item/77", 200, None) for i in range(1900)]
    found = alerts([*tls_scan(USUAL, None, n=590, clients=120, path=lambda i: f"/old{chr(97 + i % pages)}.php"), *loader])
    assert [a.flag.keys.get("ua") == "loader/2" for a in found] == [True] + [False] * told and all(a.rule for a in found)


# Traces: AWAF-ONE-ALERT
def test_a_scan_over_a_few_pages_is_one_alert_when_one_rule_covers_it():
    for visitors in (40, 120):
        found = alerts(tls_scan(USUAL, None, n=590, clients=visitors, path=lambda i: f"/old{chr(97 + i % 12)}.php"))
        assert len(found) == 1 and found[0].replay.covers >= rules.MIN_COVER


# Traces: AWAF-FLAG
def test_a_big_download_in_pieces_is_not_an_attack():
    assert alerts(tls_scan(USUAL, None, n=590, clients=1, path=lambda i: "/search", status=206)) == []


# Traces: AWAF-BASELINE
def test_a_scan_in_the_past_week_does_not_make_its_name_normal():
    reading = [tls_scan("tool/1", None, n=300, clients=3, path=lambda i: f"/item/{i}", at=at, status=200) for at in (DAY - 19 * HOUR, DAY + 5 * HOUR)]
    scan = tls_scan("tool/1", None, n=300, clients=3, at=DAY - 19 * HOUR)
    assert [a.flag.n for a in alerts([*scan, *reading[0], *reading[1]])] == [300]


# Traces: AWAF-BASELINE
def test_yesterdays_burst_does_not_make_todays_normal():
    found = alerts([*SIGN_IN, *forms(590, 295), *forms(590, 295, 1)], days=2)
    assert [[f.window - DAY for f in a.again] for a in found] == [[29 * HOUR]]


# Traces: AWAF-FLAG
def test_one_visitor_who_fails_again_and_again_on_a_few_pages_is_flagged():
    found = alerts(tls_scan(USUAL, None, n=90, clients=1, path=lambda i: f"/old{chr(97 + i % 3)}.php"))
    assert len(found) == 1 and found[0].advice


# Traces: AWAF-FLAG
@pytest.mark.parametrize("n, pages, told", [(31, 2, 1), (28, 2, 0), (31, 1, 1), (28, 1, 0)])
def test_thirty_failed_requests_from_one_visitor_are_flagged_even_when_readers_are_much_busier(n, pages, told):
    readers = [(DAY - timedelta(days=d) + h * HOUR + timedelta(seconds=i), f"10.3.0.{h}", USUAL, "GET", f"/item/{i}", 200, None) for d in range(1, 8) for h in range(6) for i in range(400)]
    found = run.run(tls_site([*readers, *tls_scan(USUAL, None, n=n, clients=1, path=lambda i: f"/old{chr(97 + i % pages)}.html")], tls="NULL"), DAY, 1)
    assert [a.flag.kind for a in found] == ["client"] * told


# Traces: AWAF-FLAG
@pytest.mark.parametrize("pages, told", [(8, 1), (7, 0)])
def test_eight_different_missing_pages_from_one_visitor_are_flagged(pages, told):
    found = alerts(tls_scan(USUAL, None, n=10, clients=1, path=lambda i: f"/old{chr(97 + i % pages)}.php"))
    assert [a.flag.kind for a in found] == ["client"] * told


# Traces: AWAF-FLAG
@pytest.mark.parametrize("status, told", [(403, 1), (200, 0)])
def test_one_visitor_who_is_refused_on_many_pages_that_people_read_is_flagged(status, told):
    pages = [f"/help/{a}{b}" for a in "abcde" for b in "abcde"]
    readers = [(DAY - timedelta(days=d) + timedelta(minutes=20 * i + v), f"10.3.{v}.{i}", USUAL, "GET", p, 200, None) for d in range(1, 8) for v in range(3) for i, p in enumerate(pages)]
    found = alerts([*readers, *tls_scan(USUAL, None, n=75, clients=1, path=lambda i: pages[i % 25], status=status)])
    assert [a.flag.kind for a in found] == ["client"] * told


# Traces: AWAF-ONE-ALERT
def test_one_visitor_who_asks_often_for_a_few_missing_pages_is_one_alert():
    readers = [(DAY - timedelta(days=d) + h * HOUR + timedelta(seconds=i), f"10.3.0.{h}", USUAL, "GET", f"/item/{i}", 200, None) for d in range(1, 8) for h in range(3) for i in range(400)]
    found = alerts([*readers, *tls_scan(USUAL, None, n=245, clients=1, path=lambda i: f"/old{chr(97 + i % 5)}.php", status=403)], keep=10)
    assert [a.flag.kind for a in found] == ["client"]


# Traces: AWAF-FLAG
@pytest.mark.parametrize("n, told", [(140, 1), (90, 0)])
def test_one_visitor_who_loads_one_page_all_the_time_is_flagged(n, told):
    # Others read more than that in ten minutes, but every page once.
    readers = [(DAY - timedelta(days=d) + h * HOUR + timedelta(seconds=i), f"10.3.0.{h}", USUAL, "GET", f"/item/{i}", 200, None) for d in range(1, 8) for h in range(6) for i in range(150)]
    found = alerts([*readers, *tls_scan(USUAL, None, n=n, clients=1, path=lambda i: "/search", status=200)])
    assert len(found) == told and all(a.advice for a in found)


# Traces: AWAF-REPLAY
def test_requests_without_a_browser_name_do_not_count_as_covered():
    cond, vals = rules.Rule(ua="tool/1").sql()
    assert duckdb.execute(f"SELECT avg(({cond})::INT) FROM (VALUES ('tool/1'), (NULL)) t(ua)", vals).fetchone()[0] == 0.5


def forms(n, clients, day=0):
    """A burst of forms from visitors who send one or two each, on a page where people sign in every hour."""
    return [(ts, client, ua, "POST", "/signin", 200, None) for ts, client, ua, *_ in tls_scan(USUAL, None, n=n, clients=clients, at=DAY + day * 24 * HOUR + 5 * HOUR)]


def thin(extra, days, tiny):
    """A log of so many days, and on the first ones only one request by a tool was written down."""
    con = tls_site(extra, history_days=days, tls="NULL")
    con.execute("DELETE FROM events WHERE ts < ? AND ts > time_bucket(INTERVAL 1 DAY, ts)", [DAY - timedelta(days=days - tiny)])
    con.execute("UPDATE events SET ua = 'curl/8.0' WHERE ts < ?", [DAY - timedelta(days=days - tiny)])
    return con


# Traces: AWAF-BASELINE
def test_one_day_with_far_more_requests_leaves_the_other_days_as_history():
    con = tls_site([], tls="NULL")
    con.execute(f"INSERT INTO events SELECT e.* REPLACE (ts + INTERVAL (i) SECOND AS ts) FROM events e, range(30) t(i) WHERE ts >= TIMESTAMP '{DAY - timedelta(days=3)}' AND ts < TIMESTAMP '{DAY - timedelta(days=2, hours=1)}'")
    assert detect.build_baseline(con, DAY)["days"] == 7


# Traces: AWAF-BASELINE
def test_the_quieter_days_of_a_small_site_are_history():
    con = tls_site([], tls="NULL")
    con.execute("DELETE FROM events WHERE rowid NOT IN (SELECT rowid FROM events QUALIFY row_number() OVER (PARTITION BY ts::DATE ORDER BY hash(ts, client)) <= CASE WHEN day(ts) % 3 = 0 THEN 40 ELSE 200 END)")
    assert detect.build_baseline(con, DAY)["days"] == 7


# Traces: AWAF-BASELINE
@pytest.mark.parametrize("days, tiny", [(2, 1), (3, 1), (4, 2), (7, 4), (7, 6)])
def test_days_with_hardly_any_requests_are_not_history(days, tiny):
    readers = [(DAY + 5 * HOUR + timedelta(seconds=10 * i), f"10.7.0.{i}", USUAL, "GET", ("/", "/search", f"/item/{9000 + i}")[i % 3], 200, None) for i in range(60)]
    assert run.run(thin(readers, days, tiny), DAY, 1) == []
    assert detect.build_baseline(thin([], days, tiny), DAY)["days"] == days - tiny
    assert run.run(thin(tls_scan(USUAL, None), days, tiny), DAY, 1)


# Traces: AWAF-SPREAD
def test_one_visitor_who_fills_a_cart_is_left_alone():
    carts = [(DAY + timedelta(seconds=30 * i), f"10.2.0.{i % 200}", USUAL, "POST", "/cart", 200, None) for d in range(-7, 1) for i in range(d * 2880 + 600, d * 2880 + 720)]
    shopper = [(ts, client, ua, "POST", "/cart", 200, None) for ts, client, ua, *_ in tls_scan(USUAL, None, n=30, clients=1)]
    assert alerts([*carts, *shopper]) == []
    # The same page with 90 forms more is still flagged, whoever sends them.
    for clients in (1, 45):
        more = [(ts, client, ua, "POST", "/cart", 200, None) for ts, client, ua, *_ in tls_scan(USUAL, None, n=90, clients=clients)]
        assert len(alerts([*carts, *more])) == 1


# Traces: AWAF-ONE-ALERT
def test_a_small_burst_does_not_hide_a_far_bigger_one():
    found = alerts([*SIGN_IN, *forms(40, 40), *[(ts + 2 * HOUR, *rest) for ts, *rest in forms(590, 295)]])
    assert [a.advice for a in found] == [None, None] and found[0].small and found[1].flag.n >= 590


# Traces: AWAF-ONE-ALERT
def test_a_small_burst_that_comes_back_within_a_week_is_the_same_alert():
    found = alerts([*SIGN_IN, *(r for day in (0, 2, 4) for r in forms(40, 40, day))], days=5)
    assert [(a.advice, len(a.again)) for a in found] == [(None, 2)]


# Traces: AWAF-NAMES
def test_one_rule_for_the_listed_names_also_covers_the_next_names_tried():
    first = ("/.env", "/.git/config", "/wp-config.php.bak")
    later = ("/.aws/credentials", "/.git/HEAD", "/.env.local")
    found = alerts([*tls_scan(USUAL, None, n=240, path=lambda i: first[i % 3]), *tls_scan(USUAL, None, n=240, path=lambda i: later[i % 3], at=DAY + 9 * HOUR)])
    assert len(found) == 1 and found[0].rule.listed and found[0].replay.normal_hits == 0
    assert {"/.aws/credentials", "/.git/HEAD", "/.env.local"} <= {f.keys["tmpl"] for f in found[0].again}


# Traces: AWAF-QUIET
def test_a_quiet_site_gets_no_rule_on_page_names_alone():
    scan = tls_scan(USUAL, None)
    assert [a.rule for a in alerts(scan)] == [rules.Rule(parts=(("ends", ".php"),))]
    assert [a.rule for a in alerts(scan, keep=4)] == [None]


# Traces: AWAF-QUIET
def test_on_a_quiet_site_only_a_name_never_seen_before_is_slowed_down():
    reading = [tls_scan(ua, None, n=590, clients=1, path=lambda i: f"/item/{i}", status=status) for ua, status in (("Mozilla/5.0 (compatible; Gather/8.7)", 404), (USUAL, 200))]
    new, usual = (alerts(scan, keep=4)[0] for scan in reading)
    assert new.rule is None and new.limit.on.ua and new.replay.normal_hits == 0
    assert usual.advice is None


# Traces: AWAF-LIMIT-SAFE
def test_a_limit_that_stops_only_part_of_a_burst_is_better_than_none():
    pages = lambda i: f"/item/{i}"
    found = alerts([*tls_scan(USUAL, None, n=300, clients=1, path=pages), *tls_scan(USUAL, None, n=150, clients=150, path=pages)])
    assert found[0].limit and rules.HALF <= found[0].replay.covers < rules.MIN_COVER


# Traces: AWAF-ONE-ALERT, AWAF-LIMIT-SAFE
def test_a_burst_that_goes_on_is_one_alert_even_when_its_limit_stops_only_part_of_it():
    pages = lambda i: f"/item/{i}"
    found = alerts([r for part in range(4) for r in (*tls_scan(USUAL, None, n=300, clients=1, path=pages, at=DAY + 5 * HOUR + part * HOUR / 6), *tls_scan(USUAL, None, n=150, clients=150, path=pages, at=DAY + 5 * HOUR + part * HOUR / 6))])
    assert len(found) == 1 and len(found[0].again) >= 3


# Traces: AWAF-ONE-ALERT, AWAF-LIMIT-SAFE
def test_an_attack_that_grows_gets_the_advice_its_start_was_too_small_for():
    def growing(visitors):
        times = [600 * i / 55 for i in range(55)] + [600 + 2 * i for i in range(1500)]
        return alerts([*SIGN_IN, *((DAY + 5 * HOUR + timedelta(seconds=t), f"99.9.0.{i % visitors}", USUAL, "POST", "/signin", 200, None) for i, t in enumerate(times))])
    first, second = growing(6)
    assert first.advice is None and second.limit and second.replay.normal_hits == 0 and len(second.again) == 4
    assert [a.advice for a in growing(40)] == [None]


# Traces: AWAF-ONE-ALERT
def test_a_tool_that_comes_back_from_other_addresses_for_something_else_is_the_same_alert_when_its_rule_covers_it():
    scan = tls_scan("Collector/2.0", None, n=240, clients=40)
    guess = [(ts + 3 * HOUR, f"77.1.0.{i % 20}", ua, "POST", "/signin", 200, None) for i, (ts, _, ua, *_) in enumerate(tls_scan("Collector/2.0", None, n=120))]
    found = alerts([*SIGN_IN, *scan, *guess])
    assert [a.rule for a in found] == [rules.Rule(ua="Collector/2.0")] and found[0].replay.normal_hits == 0
    assert {f.keys.get("tmpl", "any") for f in found[0].again} and max(f.window for f in found[0].again) >= DAY + 8 * HOUR
    assert found[0].stages == []


# Traces: AWAF-REPLAY
def test_the_name_of_a_browser_is_no_rule_even_when_nobody_used_it_this_week():
    for path, status in ((lambda i: f"/item/{i % 40}", 200), (lambda i: f"/old{chr(97 + i % 26)}{chr(97 + i // 26)}.php", 404)):
        found = alerts(tls_scan("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", None, n=590, clients=50, path=path, status=status))
        assert found
        for rule in (a.rule for a in found if a.rule):
            assert rule.ua is None or rule.paths or rule.prefix or rule.parts or rule.listed


IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148"


# Traces: AWAF-SPREAD
@pytest.mark.parametrize("name", [
    f"{IPHONE} Instagram 384.0.0.31.94 (iPhone15,2; iOS 18_5; en_US; en; scale=3.00; 1179x2556; 737227112)", IPHONE,
    "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko", "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)", "Opera/9.80 (Android; Opera Mini/7.5; U; en) Presto/2.12 Version/12.16"])
def test_readers_who_open_a_link_in_an_app_or_an_old_browser_get_no_rule_on_its_name(name):
    found = alerts(tls_scan(name, None, n=60, clients=45, path=lambda i: "/search", status=200))
    assert len(found) == 1 and found[0].flag.kind == "ua" and found[0].rule is None


APP = "MyShop/1.0 CFNetwork/1494.0.7 Darwin/23.4.0"
GRAPHQL = [(DAY + timedelta(minutes=2 * i - 7 * 1440), f"10.1.0.{i % 200}", USUAL, "POST", "/graphql", 200, None) for i in range(7 * 720)]


def app(n, clients, at=DAY + 5 * HOUR, status=200, path="/graphql"):
    return [(ts, *row[:2], "POST", *row[3:]) for ts, *row in tls_scan(APP, None, n=n, clients=clients, path=lambda i: path, status=status, at=at)]


# Traces: AWAF-SPREAD
@pytest.mark.parametrize("each", [1, 2, 5, 15])
@pytest.mark.parametrize("known", ["never", "page", "page and name"])
@pytest.mark.parametrize("status", [200, None, 0])
def test_the_sites_own_new_app_gets_no_rule_on_its_name(each, known, status):
    tested = [r for d in range(2, 5) for r in app(1, 1, at=DAY - d * 24 * HOUR)] if known == "page and name" else []
    found = alerts([*(GRAPHQL if known != "never" else []), *tested, *app(40 * each, 40, status=status)])
    assert all(a.rule is None or known == "never" and (a.rule.paths or a.rule.parts) for a in found)


# Traces: AWAF-SPREAD
def test_a_new_name_on_many_visitors_whose_forms_mostly_fail_gets_a_rule_on_its_name():
    assert [a.rule for a in alerts([*GRAPHQL, *app(200, 40, status=401)])] == [rules.Rule(ua=APP)]


# Traces: AWAF-SPREAD
@pytest.mark.parametrize("status", [200, None, 0])
def test_a_tool_that_says_it_is_not_a_browser_can_get_a_rule_on_its_name(status):
    name = "Mozilla/5.0 (compatible; Gather/8.7)"
    found = alerts(tls_scan(name, None, n=60, clients=45, path=lambda i: f"/item/{i}", status=status))
    assert [a.rule for a in found] == [rules.Rule(ua=name)]


# Traces: AWAF-SPREAD
@pytest.mark.parametrize("codes, on_name", [([200], False), ([200, None], False), ([200, None, None, None], False), ([404, None], True), ([None], True)], ids=["all", "half", "a quarter", "half and failed", "none"])
def test_missing_answer_codes_do_not_count_as_failing(codes, on_name):
    launch = [(*row[:5], codes[i % len(codes)], row[6]) for i, row in enumerate(crowd(200, 40, lambda i: f"/launch/{chr(97 + i % 20)}", ua=APP))]
    found = alerts(launch)
    assert found and all((a.rule == rules.Rule(ua=APP)) == on_name for a in found)


OWN = "a new page, form or app of your own site"


def crowd(n, clients, path, ua=USUAL, method="GET", tls=None, status=200):
    return [(ts, *row[:2], method, *row[3:]) for ts, *row in tls_scan(ua, tls, n=n, clients=clients, path=path, status=status)]


# Traces: AWAF-NOTES
@pytest.mark.parametrize("launch", [
    crowd(120, 40, lambda i: f"/item/{i % 40}", tls="t13d1516h2_8daaf6152771_ffffffffffff"),
    crowd(45, 45, lambda i: "/survey", method="POST"),
    crowd(200, 180, lambda i: "/survey", method="POST"),
    crowd(200, 40, lambda i: f"/item/{i % 40}", ua=APP),
], ids=["browser", "form", "bigger form", "reading app"])
def test_many_visitors_who_get_what_they_ask_for_get_no_rule(launch):
    found = run.run(tls_site(launch), DAY, 1)
    assert found and all(a.advice is None and any(OWN in s for s in a.notes) for a in found)


# Traces: AWAF-NOTES, AWAF-SPREAD
@pytest.mark.parametrize("name", [APP, "Mozilla/5.0 (compatible; Gather/8.7)"])
@pytest.mark.parametrize("path, tls", [(lambda i: "/graphql", None), (lambda i: f"/item/{i % 40}", TOOL_TLS)], ids=["new page", "new fingerprint"])
def test_a_new_name_that_is_no_browser_keeps_its_rule_with_a_note(name, path, tls):
    found = run.run(tls_site(crowd(200, 40, path, ua=name, tls=tls)), DAY, 1)
    assert found and all(a.rule not in (None, rules.Rule(ua=name)) and a.replay.normal_hits == 0 and any(OWN in s for s in a.notes) for a in found)


# Traces: AWAF-NOTES
@pytest.mark.parametrize("launch, own", [
    (crowd(120, 40, lambda i: f"/item/{i % 40}", tls="t13d1516h2_8daaf6152771_ffffffffffff"), True),
    (crowd(45, 45, lambda i: "/survey", method="POST"), True),
    (crowd(45, 45, lambda i: "/survey", method="POST", status=None), True),
    (crowd(45, 45, lambda i: "/survey", method="POST", status=0), True),
    (crowd(200, 40, lambda i: "/graphql", ua=APP, method="POST"), True),
    (crowd(200, 40, lambda i: "/graphql", ua=APP, method="POST", status=401), False),
    (crowd(900, 40, lambda i: "/graphql", ua=APP, method="POST"), False),
    (crowd(120, 40, lambda i: f"/old{i}.php", status=404), False),
    (crowd(120, 40, lambda i: f"/old{chr(97 + i % 26)}{chr(97 + i // 26)}.php", ua="tool/1", status=None), True),
    (crowd(120, 40, lambda i: f"/x{i % 3}/.git/config", ua="tool/1", status=None), False),
], ids=["browser", "form", "form without answers", "form with answers to come", "app", "refused", "many each", "scan", "scan without answers", "known names without answers"])
def test_what_could_be_the_sites_own_launch_is_said_next_to_the_rule(launch, own):
    found = run.run(tls_site(launch), DAY, 1)
    assert found and all(any(OWN in s for s in a.notes) == own for a in found)
    assert not any(row[1] in s for a in found for s in a.notes for row in launch)


# Traces: AWAF-NOTES, AWAF-SPREAD
@pytest.mark.parametrize("ua, codes, rule, words", [
    (USUAL, [200, None], False, "answers that the log shows were normal"),
    (USUAL, [200] * 8 + [None] * 2, False, "answers that the log shows were normal"),
    (USUAL, [200] * 8 + [0] * 2, False, "answers that the log shows were normal"),
    (USUAL, [200] * 19 + [None], False, "nearly all of them got a normal answer"),
    (USUAL, [200] * 3 + [None] * 117, True, "answers that the log shows were normal"),
    (USUAL, [404] + [None] * 19, True, "the log does not say how the site answered"),
    (USUAL, [404, None], True, ""),
    (APP, [200, None], True, "answers that the log shows were normal"),
], ids=["half", "most", "most, the rest to come", "nearly all", "three", "few and failed", "half and failed", "app"])
def test_missing_answer_codes_do_not_hide_a_launch(ua, codes, rule, words):
    launch = [(*row[:5], codes[i % len(codes)], row[6]) for i, row in enumerate(crowd(120, 40, lambda i: "/launch", ua=ua, tls=TOOL_TLS))]
    found = run.run(tls_site(launch), DAY, 1)
    assert found and all((a.advice is not None, any(OWN in s and words in s for s in a.notes)) == (rule, bool(words)) for a in found)


# Traces: AWAF-NOTES
@pytest.mark.parametrize("name, status, told", [("PartnerSync/2.1 (stock)", 200, True), ("PartnerSync/2.1 (stock)", 404, False), (IPHONE, 200, False)])
def test_a_partners_tool_found_by_its_fingerprint_gets_the_note_too(name, status, told):
    logs = demo.load()
    tls = logs.con.execute("UPDATE events SET ua = ?, status = ? WHERE ua LIKE 'CatalogueHarvester/%' RETURNING ja4", [name, status]).fetchone()[0]
    noted = [a for a in run.run(logs.con, logs.first_day, logs.days) if any("find out who it is" in s for s in a.notes)]
    assert [(a.rule.ja4, a.flag.kind != "ua") for a in noted] == [(tls, True)] * told


# Traces: AWAF-FLAG, AWAF-SLOW, AWAF-NOTES
@pytest.mark.parametrize("ua, n, minutes, told", [("copier/1", 900, 9, 1), ("copier/1", 900, 50, 1), ("copier/1", 700, 9, 0), ("copier/1", 900, 240, 0), (IPHONE, 900, 9, 0)])
def test_a_program_with_a_new_name_that_copies_known_pages_is_flagged(ua, n, minutes, told):
    # The busiest readers load 400 pages in ten minutes.
    readers = [(DAY - timedelta(days=d) + h * HOUR + timedelta(seconds=i), f"10.3.0.{h}", USUAL, "GET", f"/item/{i}", 200, None) for d in range(1, 8) for h in range(6) for i in range(400)]
    copy = [(DAY + 5 * HOUR + timedelta(minutes=minutes) * (i / n), "98.7.0.1", ua, "GET", f"/item/{i % 400}", 200, None) for i in range(n)]
    found = alerts([*readers, *copy])
    # Many programs share the name of the library they are made with, so a rule on it would count other people too.
    assert [(a.flag.kind, a.rule) for a in found] == [("ua", None)] * told
    assert all("a search engine, a partner or a tool of your own" in " ".join(a.notes) for a in found)


# Traces: AWAF-SPREAD
@pytest.mark.parametrize("read", [True, False])
def test_a_new_name_on_pages_the_site_never_had_is_flagged_sooner(read):
    pages = [f"/help/{a}{b}" for a in "abcdef" for b in "abcdef"]
    readers = [(DAY - timedelta(days=d) + timedelta(minutes=20 * i + v), f"10.3.{v}.{i}", USUAL, "GET", p, 200, None) for d in range(1, 8) for v in range(3) for i, p in enumerate(pages)]
    found = alerts([*(readers if read else ()), *crowd(34, 34, lambda i: pages[i], ua="tool/1", status=None)])
    assert [a.flag.kind for a in found] == ([] if read else ["ua"])


# Traces: AWAF-NOTES, AWAF-SPREAD
@pytest.mark.parametrize("unknown", [None, 0])
def test_a_scan_whose_answers_are_not_known_yet_still_gets_a_rule(unknown):
    scan = crowd(300, 60, lambda i: f"/old{chr(97 + i % 26)}{chr(97 + i // 26)}.php", ua="tool/1", status=unknown)
    found = run.run(tls_site(scan), DAY, 1)
    assert [a.rule for a in found] == [rules.Rule(ua="tool/1")] and "does not say how the site answered" in " ".join(found[0].notes)


# Traces: AWAF-NOTES
def test_a_job_that_runs_every_day_is_said_next_to_its_rule():
    job = [row for d in range(4) for row in tls_scan("LinkCheck/1.0", None, n=240, clients=40, at=DAY + 24 * d * HOUR + 5 * HOUR)]
    con = tls_site(job, tls="NULL")
    con.execute(f"INSERT INTO events SELECT e.* REPLACE (ts + INTERVAL (d) DAY AS ts) FROM events e, range(1, 4) t(d) WHERE ts >= TIMESTAMP '{DAY}' AND ts < TIMESTAMP '{DAY + 24 * HOUR}' AND ua <> 'LinkCheck/1.0'")
    first, *others = run.run(con, DAY, 4)
    assert first.rule and not others
    assert any(s.startswith(f"The same was seen in {len(first.again)} more bursts, on 3 other days.") for s in first.notes)
    assert not any("was seen" in s for s in run.run(tls_site(job[:240], tls="NULL"), DAY, 1)[0].notes)
    # One burst that goes on after midnight is not a second day.
    first.again = [detect.Flag(first.flag.window + 12 * HOUR - HOUR / 6, *["ua", {}, 2.0, 20, {}])]
    assert not any("was seen" in s for s in first.notes)


# Traces: AWAF-NOTES
def test_earlier_bursts_that_a_new_rule_would_have_counted_are_said():
    small = detect.Flag(DAY - 19 * HOUR, "ua", {"ua": "LinkCheck/1.0"}, 2.0, 24, {})
    con = tls_site([*tls_scan("LinkCheck/1.0", None, n=24, clients=2, at=DAY - 19 * HOUR), *tls_scan("LinkCheck/1.0", None, n=240, clients=40)], tls="NULL")
    told = [run.Alert(small.window + HOUR / 6, small, None, None, 7.0)]
    base = detect.build_baseline(con, DAY, bursts=[small])
    new = [run.judge(con, f, told, base) for f in detect.merge(con, detect.score_range(con, DAY, DAY + 24 * HOUR, base))]
    assert (new[0].rule, new[0].replay.bursts, new[0].replay.burst_days) == (rules.Rule(ua="LinkCheck/1.0"), 1, 1)
    assert any(s.startswith("The same was seen in 1 more burst, on 1 other day.") for s in new[0].notes)


# Traces: AWAF-NOTES, AWAF-BASELINE
@pytest.mark.parametrize("days, words", [(1, "was only 1 full day"), (2, "were only 2 full days"), (3, None)])
def test_too_few_days_to_compare_with_is_said(days, words):
    found = run.run(tls_site(tls_scan("tool/1", None), history_days=days, tls="NULL"), DAY, 1)
    assert found and all(any(words in s for s in a.notes) if words else not any("full day" in s for s in a.notes) for a in found)


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("status, used", [(200, True), (404, False), (None, True)])
def test_a_rule_never_closes_a_small_page_that_people_use(status, used):
    few = [(DAY - timedelta(hours=3 * i), f"10.1.0.{i}", USUAL, "POST", "/signin", status, None) for i in range(1, 51)]
    guesses = [(DAY + 5 * HOUR + timedelta(seconds=10 * i), f"98.7.0.{i % 8}", USUAL, "POST", "/signin", status, None) for i in range(50)]
    con = tls_site([*few, *guesses], tls="NULL")
    # On a busy site 50 forms a week are less than 0.01% of everything.
    con.execute("INSERT INTO events SELECT e.* FROM events e, range(70) WHERE path = '/' AND ts < ?", [DAY])
    found = run.run(con, DAY, 1)
    assert len(found) == 1 and bool(found[0].rule) != used
    assert found[0].replay.normal_requests > 500_000 and found[0].replay.normal_hits <= 50


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("sent, others, harm, passed", [(5, 95, 0.05, True), (20, 80, 0.2, False), (9, 0, 0, True), (10, 0, 1, False)])
def test_a_rule_may_hit_one_in_ten_of_a_page_at_most(sent, others, harm, passed):
    con = duckdb.connect()
    con.execute("CREATE TABLE hist (fam VARCHAR, ua VARCHAR, method VARCHAR, tmpl VARCHAR, n INTEGER, bad INTEGER, good_bot BOOLEAN)")
    con.executemany("INSERT INTO hist VALUES (?, ?, 'POST', '/signin', ?, ?, FALSE)", [("sync/#", "sync/1", sent + 40, 40), ("x", "x", others, 0)])
    rep = rules.Replay(7, 1_000_000, sent, 0, 1.0, worst_page_share=rules.page_harm(con, rules.Rule(ua="sync/1", method="POST", paths=("/signin",)))[0])
    assert rep.worst_page_share == pytest.approx(harm) and rep.passed == passed


FORMS = tuple(f"/forms/{x}" for x in "signin signup reset contact quote refund claim invite verify leave report".split())


def busy(con, times=99, until=DAY):
    """On a busy site a hundred good answers a week are less than 0.01% of everything."""
    con.execute("INSERT INTO events SELECT e.* FROM events e, range(?) WHERE path = '/' AND ts < ?", [times, until])
    return con


def answered(pages, each, ua=USUAL, tls=None, status=200, method="GET"):
    """So many good answers in the past week on each of these pages, each for another visitor."""
    return [(DAY - timedelta(days=1 + i % 6, minutes=11 * i + j), f"10.7.{j}.{i}", ua, method, page, status, tls) for j, page in enumerate(pages) for i in range(each)]


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("pages, each", [(FORMS, 9), (("/account/signin", "/account/signin/", "/account/Signin"), 9), (tuple(f"/account/signin?step={x}" for x in "abc"), 5)], ids=["eleven small pages", "one page with three spellings", "one page with three questions"])
def test_a_rule_never_closes_small_pages_together(pages, each):
    folder = pages[0].rpartition("/")[0]
    con = busy(tls_site([*answered(pages, each), *tls_scan(USUAL, None, n=600, clients=20, path=lambda i: f"{folder}/{chr(97 + i % 26)}{chr(97 + i // 26)}")], tls="NULL"))
    found = run.run(con, DAY, 1)
    assert found and found[0].replay.normal_requests > 1_000_000
    for a in found:
        cond, vals = a.rule.sql() if a.rule else ("FALSE", [])
        assert con.execute(f"SELECT count(*) FROM events WHERE client LIKE '10.7.%' AND {cond}", vals).fetchone()[0] < 10


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("pages, harm", [
    ({"/a": (9, 9)}, 0), ({"/a": (5, 5), "/a/": (5, 5)}, 1), ({"/a": (5, 5), "/A?b=c": (5, 5)}, 1), ({"/a//b": (5, 5), "/a/b": (5, 5)}, 1),
    ({"/a/b": (5, 5), "/a/c": (0, 95)}, 0), ({"/a/b": (3, 6), "/a/c": (0, 6)}, 0.25),
    ({"/a/b": (5, 5), "/c/d": (4, 4)}, 0), ({"/a/b": (5, 5), "/c/d": (5, 5)}, 1), ({f"/{x}/y": (1, 9) for x in "abcdefghijkl"}, 1 / 9), ({"/a/b": (1, 11), "/a/c": (0, 9)}, 1 / 11),
], ids=["one small page", "slash", "question mark and capitals", "two slashes", "next to a busy page", "half a folder of small pages", "nine on two folders", "ten on two folders", "a bit of many pages", "one page of ten"])
def test_small_pages_count_together(pages, harm):
    con = duckdb.connect()
    con.execute("CREATE TABLE hist (fam VARCHAR, ua VARCHAR, method VARCHAR, tmpl VARCHAR, n INTEGER, bad INTEGER, good_bot BOOLEAN)")
    con.executemany("INSERT INTO hist VALUES (?, ?, 'GET', ?, ?, 0, FALSE)", [row for page, (hit, every) in pages.items() for row in (("sync/#", "sync/1", page, hit), ("x", "x", page, every - hit))])
    assert rules.page_harm(con, rules.Rule(ua="sync/1"))[0] == pytest.approx(harm)


def on_forms(visitor, n, minutes=0, folder="/forms", ua=USUAL):
    """One visitor who asks for pages next to small ones that people use."""
    return [(DAY + 5 * HOUR + timedelta(minutes=minutes, seconds=i * 540 / n), visitor, ua, "GET", f"{folder}/{chr(97 + i % 26)}{chr(97 + i // 26)}", 404, None) for i in range(n)]


# Traces: AWAF-ONE-ALERT
@pytest.mark.parametrize("bursts, told", [
    ([on_forms(f"99.9.0.{v}", 30) for v in range(20)], [30]),
    ([on_forms(f"99.9.0.{v}", 60) for v in range(12)], [60]),
    ([on_forms(f"99.9.0.{v}", 60, 10 * (v % 3)) for v in range(21)], [60]),
    ([on_forms("99.9.0.1", 60), on_forms("99.9.0.2", 60, 40)], [60, 60]),
    ([on_forms("99.9.0.1", 40), on_forms("99.9.0.2", 90, 10)], [40, 90]),
    ([on_forms("99.9.0.1", 60), on_forms("99.9.0.2", 60, folder="/account")], [60, 60]),
], ids=["twenty small", "twelve worth a message", "over half an hour", "half an hour later", "small, then worth a message", "on other pages"])
def test_one_attack_whose_rule_is_turned_down_is_not_an_alert_for_each_visitor(bursts, told):
    past = [*answered(FORMS, 10), *answered(("/account/signin",), 27)]
    con = busy(tls_site([*past, *(r for b in bursts for r in b)], tls="NULL"), until=DAY + timedelta(days=1))
    found = [a for a in run.run(con, DAY, 1) if a.flag.kind == "client"]
    assert [(a.flag.n, a.advice) for a in found] == [(n, None) for n in told]
    assert sum(1 + len(a.again) for a in found) == len(bursts)


# Traces: AWAF-ONE-ALERT
def test_a_burst_with_a_rule_of_its_own_is_never_lost_in_one_without():
    con = busy(tls_site([*answered(FORMS, 10), *on_forms("99.9.0.1", 90), *on_forms("99.9.0.2", 60, ua="probe/1")], tls="NULL"), until=DAY + timedelta(days=1))
    assert rules.Rule(ua="probe/1") in [a.rule for a in run.run(con, DAY, 1)]


def scanner(tls=TOOL_TLS, early=0, page="/search/", known=True, before="acme-scan/1.0"):
    """A program's scan of pages with nothing in common, and a few requests that looked the same earlier in the week."""
    scan = tls_scan("acme-scan/1.0", tls, n=600, clients=20, path=lambda i: f"/{chr(97 + i % 26)}{chr(97 + i // 26)}/{chr(97 + i * 7 % 26)}{chr(97 + i % 23)}")
    con = busy(tls_site([*scan, *answered([page], early, before, tls)]))
    if not known:
        con.execute("UPDATE events SET status = NULL")
    return run.run(con, DAY, 1)


# Traces: AWAF-REPLAY, AWAF-NOTES
@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("early", [0, 9, 10, 49, 50])
def test_a_few_early_requests_cannot_take_the_rule_away(early, known):
    found = scanner(early=early, known=known)
    assert found and found[0].flag.n == 600
    assert bool(found[0].rule) == (early < 50) and (not found[0].rule or found[0].replay.normal_hits == early)
    assert any(f" {early} answered requests " in s and "small partner" in s for s in found[0].notes) == (10 <= early < 50)


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("checks", [9, 14, 49])
def test_a_rule_that_leaves_a_small_partner_alone_goes_first(checks):
    scan = tls_scan("acme-scan/1.0", TOOL_TLS, n=600, clients=20, path=lambda i: f"/{chr(97 + i % 26)}{chr(97 + i // 26)}/{chr(97 + i * 7 % 26)}{chr(97 + i % 23)}")
    partner = [*answered(["/status"], checks, "acme-scan/1.0", TOOL_TLS, method="HEAD"), *answered(["/search"], 4, "acme-scan/1.0", TOOL_TLS)]
    found = run.run(busy(tls_site([*scan, *partner])), DAY, 1)
    assert found and found[0].flag.n == 600 and found[0].rule and found[0].replay.covers == 1
    if checks >= 10:
        assert found[0].rule.method == "GET" and found[0].replay.normal_hits == 4
        assert not any("small partner" in s for s in found[0].notes)


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("own, others, harm, left", [(49, 0, 0, 49), (50, 0, 1, 0), (49, 10, 0, 49), (50, 10, 50 / 60, 0), (5, 95, 0, 0)])
def test_the_bursts_own_look_counts_on_a_page_from_fifty_on(own, others, harm, left):
    con = duckdb.connect()
    con.execute("CREATE TABLE hist (fam VARCHAR, ua VARCHAR, method VARCHAR, tmpl VARCHAR, n INTEGER, bad INTEGER, good_bot BOOLEAN)")
    con.executemany("INSERT INTO hist VALUES (?, ?, 'GET', '/a', ?, 0, FALSE)", [("sync/#", "sync/1", own), ("x", "x", others)])
    assert rules.page_harm(con, rules.Rule(ua="sync/1"), own=("fam = ?", ["sync/#"])) == (pytest.approx(harm), left)


# Traces: AWAF-REPLAY
def test_only_a_look_that_hardly_anyone_had_is_the_bursts_own():
    con = tls_site([*tls_scan(USUAL, TOOL_TLS, n=100), *tls_scan("acme/1", BROWSER_TLS, n=100, at=DAY + 9 * HOUR), *answered(["/search"], 3, "acme/2", BROWSER_TLS), *answered(["/"], 4, USUAL, TOOL_TLS)])
    detect.build_baseline(con, DAY)
    looks = []
    for ua in (USUAL, "acme/1"):
        con.execute("CREATE OR REPLACE TEMP TABLE suspects AS SELECT * FROM events WHERE ts >= ? AND ua = ? AND client LIKE '99.9.%'", [DAY, ua])
        looks.append(rules.own_look(con, 100))
    # Four requests are more than 0.01% of 30,240, and three are not.
    assert looks == [("FALSE", []), ("fam = ? OR (fam = ? AND ja4 = ?)", ["acme/#", "acme/#", BROWSER_TLS])]


def quick(n, page="/partner/upload", status=200, before=0):
    """One partner's requests within a few minutes, two days before the burst."""
    return [(DAY - timedelta(days=2, seconds=n - i + before), "10.7.0.1", USUAL, "POST", page.format(i), status, None) for i in range(n)]


SLOWLY = [(DAY - timedelta(days=5, minutes=-3 * i), f"10.7.1.{i % 250}", USUAL, "POST", "/partner/upload", 200, None) for i in range(900)]


# Traces: AWAF-LIMIT-SAFE, AWAF-NOTES
@pytest.mark.parametrize("past, page, limit, note", [
    ([], "/partner/upload", True, []), (quick(111), "/partner/upload", True, []), (quick(112), "/partner/upload", False, []), (quick(200), "/partner/upload", False, []),
    ([*quick(200), *SLOWLY], "/partner/upload", True, []), (quick(200, status=404), "/partner/upload", True, []), (quick(200, "/partner/{}/x"), "/partner/{}/x", False, []),
    ([*quick(100, status=404, before=49), *quick(49)], "/partner/upload", True, ["49"]), ([*quick(100, status=404, before=50), *quick(50)], "/partner/upload", False, []),
], ids=["nobody came", "11 of 111 held", "12 of 112 held", "100 of 200 held", "100 of 1100 held", "none of them worked", "small pages of a folder", "49 on a page with little use", "50 on a page"])
def test_a_limit_never_holds_much_of_a_page_that_people_use(past, page, limit, note):
    scan = [(DAY + 5 * HOUR + timedelta(seconds=i * 0.3), f"99.9.0.{i % 3}", USUAL, "POST", page.format(i), 404, None) for i in range(900)]
    [a] = run.run(busy(tls_site([*scan, *past], tls="NULL")), DAY, 1)
    assert a.rule is None and bool(a.limit) == limit
    assert [s.split(" answered")[0].split()[-1] for s in a.notes if "little use" in s] == note


# Traces: AWAF-LIMIT-SAFE
@pytest.mark.parametrize("pages, harm, spared", [
    ({"/a": (49, 49)}, 0, 49), ({"/a": (4, 49)}, 0, 0), ({"/a": (9, 9)}, 0, 0), ({"/a": (50, 50)}, 1, 0), ({"/a": (5, 50)}, 0.1, 0), ({"/a": (25, 25), "/A/": (25, 25)}, 1, 25),
    ({"/a/b": (25, 25), "/a/c": (0, 25)}, 0.5, 25), ({"/a/b": (25, 25), "/a/c": (0, 50)}, 0, 25), ({"/a/b": (40, 40), "/c/d": (40, 40)}, 0, 40),
], ids=["little use", "little use, little harm", "hardly any use", "a used page", "a bit of a used page", "two spellings", "half a folder of small pages", "next to a busy page", "two folders"])
def test_which_pages_count_for_a_limit(pages, harm, spared):
    con = duckdb.connect()
    con.execute("CREATE TABLE hist (method VARCHAR, tmpl VARCHAR, n INTEGER, bad INTEGER, good_bot BOOLEAN, held INTEGER)")
    con.executemany("INSERT INTO hist VALUES ('GET', ?, ?, 0, FALSE, ?)", [(page, every, held) for page, (held, every) in pages.items()])
    assert rules.worst_page(con, {}, "SELECT tmpl, method, held AS good FROM hist", []) == (pytest.approx(harm), spared)


LEAKS = ("/.git/config", "/.env", "/wp-config.php", "/.aws/credentials", "/.svn/entries", "/.htpasswd")


def leaks(past, status=404, tls="NULL"):
    """A scan for open files, and earlier requests as (visitor, page, answer code), some minutes apart."""
    early = [(DAY - timedelta(days=5) + timedelta(minutes=17 * i), client, USUAL, "GET", page, code, None) for i, (client, page, code) in enumerate(past)]
    return tls_site([*tls_scan(USUAL, None, n=600, clients=20, path=lambda i: LEAKS[i % 6], status=status), *early], tls=tls)


# Traces: AWAF-NAMES, AWAF-REPLAY
@pytest.mark.parametrize("past, hits", [
    ([(f"10.9.0.{i % 2}", "/tools/.htaccess", None) for i in range(40)], 0), ([(f"10.9.0.{i % 2}", "/tools/.htaccess", 200) for i in range(10)], 0), ([(f"10.9.0.{i}", "/tools/.htaccess", None) for i in range(10)], 0),
    ([("10.9.0.1", "/tools/.htaccess", None)] * 9, 9), ([(f"10.9.0.{i}", f"/{'abcde'[i % 5]}/.htaccess", 200) for i in range(10)], 0), ([("10.9.0.1", f"/tools/{x}", None) for x in (".htaccess", ".npmrc", ".profile")] * 4, 0),
], ids=["two staff, codes not known", "two staff, ten good answers", "ten visitors once", "nine requests", "five small pages together", "a tool that comes back for three files"])
def test_the_listed_names_never_close_a_page_that_people_use(past, hits):
    con = leaks(past, status=None if past[0][2] is None else 404)
    [a] = run.run(busy(con), DAY, 1)
    cond, vals = a.rule.sql()
    assert a.rule.listed and a.replay.normal_hits == hits
    assert con.execute(f"SELECT count(*) FROM events WHERE ts < ? AND {cond}", [DAY, *vals]).fetchone() == (hits,)


# Traces: AWAF-NAMES
@pytest.mark.parametrize("past, hits", [
    ([("99.8.0.1", page, 200) for page in LEAKS], 6), ([("99.8.0.1", "/?q=" + page, 200) for page in LEAKS * 4], 0), ([(f"99.8.0.{i}", page, None) for i in range(5) for page in LEAKS], 0),
], ids=["each name once", "behind a question mark", "five sweeps, codes not known"])
def test_a_few_early_requests_take_no_name_off_the_list(past, hits):
    [a] = run.run(busy(leaks(past, status=past[0][2] and 404)), DAY, 1)
    assert set(a.rule.listed) == set(rules.known_names()) and a.replay.normal_hits == hits
