# What the arithmetic flags, what it leaves alone, and what counts as normal (2026-12-27)
from datetime import timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, DAY, TOOL_TLS, tls_scan, tls_site

from awaf import detect, report, rules, run

HOUR = timedelta(hours=1)
ONE = ("client = ?", ["99.9.0.1"])


# Traces: AWAF-FLAG
def test_a_burst_with_its_own_condition_is_only_those_requests():
    con = tls_site(tls_scan(CHROME.format(140), TOOL_TLS))
    base = detect.build_baseline(con, DAY)
    detect.score_range(con, DAY, DAY + timedelta(days=1), base)
    flag = detect.Flag(DAY + 5 * HOUR, "ua", {"ua": CHROME.format(140)}, 2, 2)
    assert rules.suspects(con, flag) == 150
    flag.match = ONE
    assert rules.suspects(con, flag) == 2
    detect.build_baseline(con, DAY + timedelta(days=1), bursts=[flag])
    assert con.execute("SELECT DISTINCT client FROM burst").fetchall() == [("99.9.0.1",)]


# Traces: AWAF-FLAG
def test_a_burst_can_be_longer_than_one_window():
    con = tls_site(tls_scan("slow/1", None, n=60) + tls_scan("slow/1", None, n=60, at=DAY + 8 * HOUR))
    base = detect.build_baseline(con, DAY)
    detect.score_range(con, DAY, DAY + timedelta(days=1), base)
    flag = detect.Flag(DAY + 8 * HOUR, "ua", {"ua": "slow/1"}, 2, 120, {"clients": 60}, since=DAY + 5 * HOUR)
    assert rules.suspects(con, flag) == 120
    rule, found = rules.suggest(con, flag, base)
    assert rule == rules.Rule(ua="slow/1") and found.covers == 1


# Traces: AWAF-BASELINE
def test_the_logs_may_come_from_a_table_of_any_name():
    con = tls_site(tls_scan("scanner/1", None))
    expected = [(a.flag, a.rule) for a in run.run(con, DAY, 1)]
    for name in ("calm", "logs"):
        con = tls_site(tls_scan("scanner/1", None))
        con.execute(f"ALTER TABLE events RENAME TO {name}")
        con.execute(f"CREATE VIEW events AS SELECT * FROM {name}")
        assert [(a.flag, a.rule) for a in run.run(con, DAY, 1)] == expected


def flags(extra, tls="NULL"):
    con = tls_site(extra, tls=tls)
    base = detect.build_baseline(con, DAY)
    return detect.merge(con, detect.score_range(con, DAY, DAY + timedelta(days=1), base))


def reading(ua, tls, n, clients):
    return tls_scan(ua, tls, n=n, clients=clients, path=lambda i: ("/", "/search")[i % 2], status=200)


# Traces: AWAF-SPREAD
def test_a_new_name_on_many_visitors_at_once_is_flagged():
    assert {f.kind for f in flags(reading("Collector/2.0", None, 40, 40))} == {"ua"}
    assert flags(reading("Collector/2.0", None, 40, 4)) == []
    assert flags(reading("Collector/2.0", None, 40, 11)) == [] != flags(reading("Collector/2.0", None, 40, 12))


# Traces: AWAF-SPREAD
def test_a_new_fingerprint_behind_a_common_name_on_many_visitors_is_flagged():
    found = flags(reading(CHROME.format(140), TOOL_TLS, 40, 40), tls=f"'{BROWSER_TLS}'")
    assert [(f.kind, f.keys) for f in found] == [("ja4", {"ja4": TOOL_TLS})]


# Traces: AWAF-SPREAD
def test_a_new_browser_version_on_many_visitors_is_not_a_tool():
    assert flags(reading(CHROME.format(141), "t13d1517h2_new_new", 40, 40), tls=f"'{BROWSER_TLS}'") == []


# Traces: AWAF-SPREAD
def test_a_small_new_crawler_is_not_flagged():
    assert flags(reading("Mozilla/5.0 (compatible; Newbot/1.0; +https://example.com/bot)", None, 20, 18)) == []


# Traces: AWAF-FLAG
@pytest.mark.parametrize("ua, tls, method, path, status", [
    ("tool/1", None, "GET", None, 404), (CHROME.format(140), TOOL_TLS, "GET", None, 404), ("tool/1", None, "POST", "/signin", 401), (None, None, "GET", None, 404)])
def test_requests_without_a_visitor_address_are_not_one_visitor(ua, tls, method, path, status):
    rows = [(ts, None, ua, method, path or page, status, tls) for ts, _, _, _, page, *_ in tls_scan("", None, n=200, clients=1)]
    alerts = run.run(tls_site(rows, tls="NULL"), DAY, 1)
    assert alerts and all(a.flag.kind != "client" for a in alerts)
    # A limit counts by address, so it can't stop these.
    assert not any(a.limit for a in alerts)


def signing_in(n, clients, method="POST", at=DAY + 5 * HOUR):
    usual = [(DAY - timedelta(days=d) + timedelta(hours=h, minutes=2 * i), f"10.1.0.{(7 * h + i) % 250}", CHROME.format(140), method, "/signin", 200, None) for d in range(1, 8) for h in range(24) for i in range(5)]
    return usual + [(at + timedelta(seconds=7 * i), f"99.9.0.{i % clients}", CHROME.format(140), method, "/signin", 200, None) for i in range(n)]


# Traces: AWAF-SPREAD
def test_a_jump_in_sent_forms_on_one_page_is_flagged():
    assert [(f.keys, f.since) for f in flags(signing_in(60, 20))] == [({"method": "POST", "tmpl": "/signin"}, None)]
    assert flags(signing_in(12, 12)) == []
    assert flags(signing_in(60, 20, method="GET")) == []


def slowly(n, clients, minutes, start=DAY + 5 * HOUR):
    """Forms sent to the sign-in page at an even pace, on top of the usual ones."""
    return signing_in(0, 1) + [(start + timedelta(minutes=minutes) * (i / n), f"99.9.0.{i % clients}", CHROME.format(140), "POST", "/signin", 200, None) for i in range(n)]


# Traces: AWAF-SLOW
def test_guessing_that_stays_small_in_every_ten_minutes_is_flagged_by_the_hour():
    found = flags(slowly(60, 20, 60))
    assert found and all(f.keys == {"method": "POST", "tmpl": "/signin"} and f.window - f.since == timedelta(minutes=50) for f in found)
    assert found[0].window == DAY + 5 * HOUR + timedelta(minutes=20) and max(f.n for f in found) == 60
    assert flags(slowly(24, 20, 60)) == []


# Traces: AWAF-SLOW
def test_guessing_that_stays_small_in_every_hour_is_flagged_by_the_day():
    found = flags(slowly(500, 6, 1440, DAY))
    assert found and all(f.keys == {"method": "POST", "tmpl": "/signin"} and f.window - f.since == timedelta(hours=23, minutes=50) for f in found)
    assert found[0].window == DAY + 17 * HOUR + timedelta(minutes=50) and max(f.n for f in found) == 500
    assert flags(slowly(300, 6, 1440, DAY)) == []


# Traces: AWAF-SLOW
def test_fewer_than_a_hundred_forms_in_a_day_are_not_guessing_on_a_page_with_few_forms():
    usual = [(DAY - timedelta(days=d) + timedelta(hours=2 * i), f"10.4.0.{i}", CHROME.format(140), "POST", "/signin", 200, None) for d in range(1, 8) for i in range(10)]
    found = [flags(usual + [(DAY + timedelta(days=1) * (i / n), f"99.9.0.{i % 6}", CHROME.format(140), "POST", "/signin", 200, None) for i in range(n)]) for n in (80, 160)]
    assert not found[0] and found[1]


def looking(n=24, clients=24, ua="Finder/3.1", status=404, path=lambda i: f"/old{chr(97 + i % 26)}.php", hours=12):
    return [(DAY + 5 * HOUR + timedelta(hours=hours) * (i / n), f"99.9.0.{i % clients}", ua, "GET", path(i), status, None) for i in range(n)]


# Traces: AWAF-SLOW
def test_a_new_name_that_slowly_asks_many_missing_pages_from_many_addresses_is_flagged():
    found = flags(looking())
    assert found and all(f.keys == {"ua": "Finder/3.1"} and f.window - f.since == timedelta(hours=23, minutes=50) for f in found)
    assert found[0].window == DAY + 14 * HOUR + timedelta(minutes=50) and max(f.n for f in found) == 24
    assert report.reasons(found[0])[0].endswith("too few at a time to stand out in any 10 minutes. There was nothing like it in the days before.")
    (alert,) = run.run(tls_site(looking(), tls="NULL"), DAY, 2)
    assert alert.rule == rules.Rule(ua="Finder/3.1")


# Traces: AWAF-SLOW
@pytest.mark.parametrize("calm", [
    {"clients": 11}, {"n": 19, "clients": 19}, {"status": 200}, {"path": lambda i: f"/item/{i}"}, {"ua": CHROME.format(150)},
    {"path": lambda i: "/search" if i % 4 == 0 else f"/old{chr(97 + i % 26)}.php"},
], ids=["few visitors", "few requests", "answered", "known pages", "a known browser", "a quarter on pages in use"])
def test_a_slow_new_name_that_may_be_a_reader_is_not_flagged(calm):
    assert flags(looking(**calm)) == []


# Traces: AWAF-SLOW, AWAF-ONE-ALERT
@pytest.mark.parametrize("n, again", [(29, True), (30, False)])
def test_a_burst_that_ten_minutes_already_show_is_not_flagged_again_later_in_the_day(n, again):
    found = [f for f in flags(looking(n=n, hours=n / 360)) if f.keys == {"ua": "Finder/3.1"}]
    assert any(f.since for f in found) == again
    assert again or [f.window for f in found] == [DAY + 5 * HOUR]


# Traces: AWAF-SLOW, AWAF-BASELINE
@pytest.mark.parametrize("hour", [8, 12, 16])
def test_slow_guessing_that_begins_during_the_day_is_flagged_on_the_next_one(hour):
    found = run.run(tls_site(slowly(1000, 6, 2 * 1440, DAY + hour * HOUR), tls="NULL"), DAY, 2)
    assert len(found) == 1 and found[0].flag.window <= DAY + timedelta(hours=hour + 21)


# Traces: AWAF-SLOW, AWAF-BASELINE
def test_the_hour_before_midnight_counts_for_a_burst_that_ends_just_after_it():
    found = run.run(tls_site(slowly(50, 20, 50, DAY + timedelta(hours=23, minutes=20)), tls="NULL"), DAY, 2)
    assert len(found) == 1 and found[0].again[-1].window == DAY + timedelta(days=1)


# Traces: AWAF-SLOW, AWAF-BASELINE
def test_slow_guessing_told_after_midnight_is_kept_out_of_the_day_it_began_on():
    found = run.run(tls_site(slowly(1000, 6, 2 * 1440, DAY + 14 * HOUR), tls="NULL"), DAY, 3)
    assert len(found) == 1 and found[0].flag.window.date() == (DAY + timedelta(days=1)).date()
    assert found[0].again[-1].window >= DAY + timedelta(days=2)


# Traces: AWAF-SLOW, AWAF-ONE-ALERT
def test_a_fast_burst_is_compared_with_the_busiest_ten_minutes_of_a_slow_one():
    fast = slowly(100, 40, 9, DAY + 9 * HOUR)[len(signing_in(0, 1)):]
    slow, fast = run.run(tls_site(slowly(60, 20, 60) + fast, tls="NULL"), DAY, 1)
    assert slow.flag.since and not fast.flag.since and fast.flag.n < run.BIGGER * slow.flag.n
    assert not run.covers(slow, fast.flag, run.BIGGER) and run.covers(fast, slow.flag, run.BIGGER)


# Traces: AWAF-SLOW, AWAF-ONE-ALERT
def test_guessing_that_goes_on_slowly_for_days_is_one_alert():
    found = run.run(tls_site(slowly(1500, 6, 3 * 1440, DAY), tls="NULL"), DAY, 4)
    assert len(found) == 1 and 8 <= len(found[0].again) <= 24 and found[0].again[-1].window >= DAY + timedelta(hours=60)


# Traces: AWAF-SLOW, AWAF-ONE-ALERT
def test_slow_guessing_does_not_hide_behind_a_fast_tool_on_the_same_page():
    tool = [(ts, "77" + client[2:], "tool/1", method, path, 401, tls) for ts, client, _, method, path, _, tls in signing_in(300, 30, at=DAY + 2 * HOUR)[len(signing_in(0, 1)) :]]
    alone = run.run(tls_site([*slowly(0, 1, 60), *tool], tls="NULL"), DAY, 3)
    both = run.run(tls_site([*slowly(1500, 6, 3 * 1440, DAY), *tool], tls="NULL"), DAY, 3)
    assert [a.flag.since is None for a in alone] == [True] and alone[0].advice
    assert [(a.flag.since is None, a.advice == alone[0].advice) for a in both] == [(True, True), (False, False)]


# Traces: AWAF-SLOW
def test_a_long_job_of_one_person_on_a_page_nobody_used_is_not_guessing():
    job = lambda clients: [(ts, client, ua, method, "/archive/save", *rest) for ts, client, ua, method, _, *rest in slowly(200, clients, 1440, DAY)[len(signing_in(0, 1)):]]
    assert flags(job(1)) == []
    assert flags(job(6)) != []


# Traces: AWAF-SLOW, AWAF-BASELINE
def test_a_day_of_forms_says_nothing_before_three_days_are_known():
    forms = slowly(500, 6, 1440, DAY)[len(signing_in(0, 1)):]
    for days, some in ((2, False), (4, True)):
        con = tls_site(forms, history_days=days, tls="NULL")
        assert bool(detect.score_range(con, DAY, DAY + timedelta(days=1), detect.build_baseline(con, DAY))) == some


def around(forms, before, after=0):
    """Pages the same visitor loads just before and after each form."""
    return [(ts + timedelta(seconds=k), client, ua, "GET", f"/item/{i * 10 + k}", 200, tls) for i, (ts, client, ua, _, _, _, tls) in enumerate(forms) for k in (*range(-before, 0), *range(1, after + 1))]


# Traces: AWAF-SLOW
def test_someone_at_work_who_loads_pages_between_the_forms_is_not_guessing():
    usual = len(signing_in(0, 1))
    forms = [(ts, "99.9.0.1", ua, method, "/lists/add", *rest) for ts, _, ua, method, _, *rest in slowly(48, 1, 60)[usual:]]
    assert flags(forms + around(forms, 4)) == []
    assert flags(forms) != []


# Traces: AWAF-SLOW
def test_a_tool_that_loads_the_form_before_and_a_page_after_each_try_is_still_guessing():
    forms = slowly(60, 20, 60)
    assert flags(forms + around(forms[len(signing_in(0, 1)):], 1, 1)) != []


def on_a_busy_page(ua, n, clients, hours=4, days=1, status=200):
    """A sign-in page that gets a form a minute every day, and a tool that sends n forms to it over some hours."""
    usual = [(DAY - timedelta(days=7) + timedelta(minutes=m), f"10.1.0.{m % 250}", CHROME.format(140), "POST", "/signin", 200, None) for m in range(8 * 1440)]
    return usual + [(DAY - timedelta(days=d) + 5 * HOUR + timedelta(hours=hours) * (i / n), f"99.9.0.{i % clients}", ua, "POST", "/signin", status, None) for d in range(days) for i in range(n)]


# Traces: AWAF-SLOW
def test_slow_guessing_on_a_busy_page_is_flagged_by_the_name_that_sends_the_forms():
    found = flags(on_a_busy_page("Collector/2.0", 400, 40))
    assert found and all(f.keys == {"ua": "Collector/2.0"} and f.window - f.since == timedelta(minutes=50) for f in found)
    assert flags(on_a_busy_page("Collector/2.0", 400, 3)) == []
    assert flags(on_a_busy_page(CHROME.format(140), 400, 40)) == []


# Traces: AWAF-SLOW
@pytest.mark.parametrize("loads, told", [(360, True), (800, False)])
def test_a_tool_that_loads_the_page_before_most_forms_is_still_told_by_its_name(loads, told):
    forms = on_a_busy_page("Collector/2.0", 400, 40)
    own = [r for r in forms if r[2] == "Collector/2.0"] * 2
    found = flags(forms + [(ts - timedelta(seconds=1), client, ua, "GET", path, 200, None) for ts, client, ua, _, path, *_ in own[:loads]])
    assert any(f.keys == {"ua": "Collector/2.0"} and f.since for f in found) == told


# Traces: AWAF-SLOW
def test_a_tool_that_sends_as_many_forms_every_day_is_not_flagged():
    assert flags(on_a_busy_page("sync/1", 400, 40, days=8)) == []


# Traces: AWAF-SLOW, AWAF-ONE-ALERT
def test_slow_guessing_under_an_own_name_is_one_alert_with_a_safe_rule_when_the_forms_fail():
    for status in (401, 200):
        found = run.run(tls_site(on_a_busy_page("Collector/2.0", 400, 40, status=status), tls="NULL"), DAY, 1)
        assert len(found) == 1 and len(found[0].again) > 15
        assert (found[0].rule == rules.Rule(ua="Collector/2.0") and found[0].replay.normal_hits == 0) if status == 401 else found[0].rule is None


# Traces: AWAF-SLOW
def test_slow_guessing_that_goes_on_for_hours_is_one_alert():
    found = run.run(tls_site(slowly(240, 40, 240), tls="NULL"), DAY, 1)
    assert len(found) == 1 and len(found[0].again) > 20


# Traces: AWAF-ONE-ALERT
def test_a_run_over_another_table_reads_only_that_table():
    bursts = tls_scan("tool/1", None, at=DAY + 2 * HOUR) + slowly(240, 40, 240)
    con = tls_site(bursts, tls="NULL")
    seen = [[(a.flag.keys, a.flag.window, a.advice, len(a.again)) for a in run.run(con, DAY, 1)]]
    con.execute("ALTER TABLE events RENAME TO busy")
    for other in ("SELECT * FROM busy LIMIT 0", "SELECT * FROM busy WHERE client LIKE '10.1.%'"):
        con.execute(f"CREATE OR REPLACE TABLE events AS {other}")
        seen.append([(a.flag.keys, a.flag.window, a.advice, len(a.again)) for a in run.run(con, DAY, 1, events="busy")])
    assert len(seen[0]) == 2 and seen[1] == seen[0] and seen[2] == seen[0]


# Traces: AWAF-ONE-ALERT
@pytest.mark.parametrize("history_days", [0, 1, 7])
def test_a_site_without_answer_codes_or_a_past_week_still_gets_its_alerts(history_days):
    rows = tls_scan("tool/1", None, at=DAY + 2 * HOUR) + slowly(240, 40, 240)[len(signing_in(0, 1)) if history_days < 7 else 0:] + day_by_day([1152], None)
    con = tls_site(rows, history_days=history_days, tls="NULL")
    con.execute("UPDATE events SET status = NULL")
    found = run.run(con, DAY, 1)
    assert "tool/1" in {a.flag.keys.get("ua") for a in found}


# Traces: AWAF-SLOW
def test_a_few_forms_in_the_hour_after_a_fast_burst_are_not_a_new_one():
    after = slowly(12, 12, 50, DAY + 5 * HOUR + timedelta(minutes=10))[len(signing_in(0, 1)):]
    found = run.run(tls_site(signing_in(60, 20) + after, tls="NULL"), DAY, 1)
    assert [(a.flag.since, len(a.again)) for a in found] == [(None, 0)]


# Traces: AWAF-SLOW
def test_a_fast_burst_that_goes_on_slowly_is_one_alert():
    after = slowly(60, 20, 60, DAY + 5 * HOUR + timedelta(minutes=10))[len(signing_in(0, 1)):]
    found = run.run(tls_site(signing_in(60, 20) + after, tls="NULL"), DAY, 1)
    assert [(a.flag.since, a.again[-1].window - DAY) for a in found] == [(None, 6 * HOUR)]


# Traces: AWAF-SLOW, AWAF-BASELINE
def test_slow_guessing_over_midnight_does_not_make_the_next_days_normal():
    first, second = slowly(60, 20, 60, DAY + 23.5 * HOUR), slowly(60, 30, 60, DAY + 31 * HOUR)
    found = run.run(tls_site(first + second[len(signing_in(0, 1)):], tls="NULL"), DAY, 3)
    assert {f.window.date() for a in found for f in (a.flag, *a.again)} == {(DAY + d * HOUR).date() for d in (23, 25)}
    assert max(f.window for a in found for f in (a.flag, *a.again)) > DAY + 31 * HOUR


def day_by_day(sizes, status, ua="tool/1", usual=0, method="GET", clients=60):
    """One ten-minute burst a day on the sign-in page, the last one on the day we look at."""
    rows = signing_in(0, 1, "GET")
    for back, n in enumerate(reversed(sizes)):
        at = DAY - timedelta(days=back) + 5 * HOUR
        rows += [(at + timedelta(seconds=i * 590 / n), f"99.9.0.{i % clients}", ua, method, "/signin", status, None) for i in range(n)]
    return rows + [(DAY - timedelta(days=d) + timedelta(hours=9, seconds=i), f"10.2.0.{i}", CHROME.format(140), "GET", "/signin", status, None) for d in range(1, 8) for i in range(usual)]


# Traces: AWAF-BASELINE
def test_refused_requests_that_grow_day_by_day_do_not_become_normal():
    for sizes in ([1, 11, 115], [1, 4, 18, 72], [9, 18, 36], [30, 60, 120, 240, 480]):
        assert flags(day_by_day(sizes, 401, CHROME.format(140))), sizes


# Traces: AWAF-BASELINE
def test_a_page_that_refuses_many_requests_every_day_is_not_flagged_for_a_few_more():
    assert flags(day_by_day([1, 40], 401, CHROME.format(140), usual=30)) == []


# Traces: AWAF-FLAG
@pytest.mark.parametrize("broken, told", [(8, 0), (16, 1)])
def test_a_reader_who_meets_some_broken_links_is_not_flagged_where_others_read_much_more(broken, told):
    readers = [(DAY - timedelta(days=d) + timedelta(hours=h, seconds=i), f"10.3.0.{h}", CHROME.format(140), "GET", f"/item/{i}", 200, None) for d in range(1, 8) for h in range(6) for i in range(400)]
    one = [(DAY + 5 * HOUR + timedelta(seconds=7 * i), "99.9.0.1", CHROME.format(140), "GET", *((f"/gone{chr(97 + i)}/story", 404) if i < broken else (f"/item/{i}", 200)), None) for i in range(16)]
    assert len(flags(readers + one)) == told


# Traces: AWAF-BASELINE
def test_refused_requests_are_flagged_only_at_ten_times_the_usual_day():
    assert flags(day_by_day([40], 401, CHROME.format(140), usual=4)) == []
    assert flags(day_by_day([60], 401, CHROME.format(140), usual=4))


# Traces: AWAF-BASELINE
def test_forms_that_double_every_day_do_not_become_normal():
    assert flags(day_by_day([9, 18, 36, 72, 144], 200, CHROME.format(140), method="POST"))
    assert flags(day_by_day([12, 17, 24, 34, 48, 67], 200, CHROME.format(140), method="POST")) == []


# Traces: AWAF-SLOW
def test_forms_from_few_visitors_that_double_every_day_are_flagged_from_a_hundred_a_day():
    def growing(sizes):
        return flags(day_by_day(sizes, 200, CHROME.format(140), method="POST", clients=11))
    assert growing([16, 31, 62, 125]) and growing([53, 95, 171])
    assert growing([11, 22, 45, 90]) == [] and growing([88, 132, 198]) == []


# Traces: AWAF-SPREAD
def test_a_new_name_that_many_visitors_use_more_each_day_is_still_new():
    for sizes in ([1, 11, 115], [1, 4, 18, 72], [9, 18, 36, 72]):
        assert flags(day_by_day(sizes, 200)), sizes
    assert flags(day_by_day([40, 40, 40, 40, 40, 40], 200)) == []
