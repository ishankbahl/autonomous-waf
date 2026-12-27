import pathlib
import sys
from datetime import datetime, timedelta

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3]))
from awaf import detect, rules, run, store

DAY = datetime(2026, 1, 8)
CHROME = "Mozilla/5.0 Chrome/140"


def site(extra, history_days=7):
    con = store.connect("1GB", 2)
    con.execute("CREATE TABLE raw (ts TIMESTAMP, client VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, status INTEGER)")
    con.execute(f"""INSERT INTO raw SELECT TIMESTAMP '{DAY}' - INTERVAL {history_days} DAY + INTERVAL (i * 20) SECOND, '10.1.' || (i % 300),
        '{CHROME}', 'GET', CASE i % 3 WHEN 0 THEN '/' WHEN 1 THEN '/search' ELSE '/item/' || i END, 200 FROM range({(history_days + 1) * 4320}) t(i)""")
    if extra:
        con.executemany("INSERT INTO raw VALUES (?, ?, ?, ?, ?, ?)", extra)
    con.execute(f"CREATE TABLE events AS {store.finish('SELECT * FROM raw')}")
    return con


def only_git(rule):
    """A rule on this one page, or on the listed names with it, and on nothing about the visitor."""
    return rule in (rules.Rule(paths=("/.git/config",)), rules.Rule(listed=rule.listed)) and (rule.paths or ".git/" in rule.listed)


def scan(ua, n, clients, path, at=DAY + timedelta(hours=5), status=404):
    return [(at + timedelta(seconds=i), f"99.9.{i % clients}", ua, "GET", path(i), status) for i in range(n)]


# Traces: AWAF-FLAG
def test_quiet_day_has_no_flags():
    assert run.run(site([]), DAY, 1) == []


# Traces: AWAF-FLAG
def test_one_client_asking_for_unknown_pages_is_flagged():
    alerts = run.run(site(scan("scanner/1", 200, 1, lambda i: f"/x{i}.php")), DAY, 1)
    assert len(alerts) == 1
    assert alerts[0].rule == rules.Rule(ua="scanner/1")


# Traces: AWAF-FLAG
def test_scan_spread_over_many_clients_is_flagged():
    alerts = run.run(site(scan("spread/1", 60, 60, lambda i: "/.git/config")), DAY, 1)
    assert alerts[0].flag.facts["clients"] == 60
    assert alerts[0].rule is not None


# Traces: AWAF-BASELINE
def test_same_day_traffic_is_not_in_its_own_baseline():
    con = site(scan("late/1", 50, 1, lambda i: f"/y{i}"))
    detect.build_baseline(con, DAY)
    assert con.execute("SELECT count(*) FROM hist WHERE ua = 'late/1' OR day >= ?", [DAY]).fetchone()[0] == 0


# Traces: AWAF-REPLAY
def test_common_browser_name_alone_is_never_a_rule():
    alerts = run.run(site(scan(CHROME, 60, 60, lambda i: "/.git/config")), DAY, 1)
    assert alerts and all(only_git(a.rule) and a.replay.normal_hits == 0 for a in alerts)


# Traces: AWAF-REPLAY
def test_rule_that_hits_a_good_crawler_is_rejected():
    bot = "Mozilla/5.0 (compatible; Googlebot/2.1)"
    con = site([(DAY - timedelta(days=2), "66.249.1", bot, "GET", "/old", 200)] + scan(bot, 80, 40, lambda i: "/old"))
    base = detect.build_baseline(con, DAY)
    detect.score_range(con, DAY, DAY + timedelta(days=1), base)
    con.execute("CREATE TEMP TABLE suspects AS SELECT * FROM cur WHERE ua = ?", [bot])
    result = rules.replay(con, [rules.Rule(ua=bot)], base["days"])[0]
    assert result.good_bot_hits == 1 and not result.passed


# Traces: AWAF-REPLAY
@pytest.mark.parametrize("hits,ok", [(10, True), (11, False)])
def test_limit_is_one_in_ten_thousand(hits, ok):
    assert rules.Replay(7, 100_000, hits, 0, 1.0).passed is ok


# Traces: AWAF-REPLAY
def test_short_history_is_reported():
    alerts = run.run(site(scan("scanner/1", 200, 1, lambda i: f"/x{i}.php"), history_days=3), DAY, 1)
    assert alerts[0].history_days == pytest.approx(3, abs=0.1)


# Traces: AWAF-NO-IP
def test_rule_fields_have_no_address():
    alerts = run.run(site(scan("scanner/1", 200, 1, lambda i: f"/x{i}.php")), DAY, 1)
    assert set(alerts[0].rule.as_dict()) <= {"user_agent", "method", "paths", "path_starts_with", "tls_fingerprint"}
    assert "99.9" not in str(alerts[0].rule)


# Traces: AWAF-REPLAY
def test_new_version_of_a_common_browser_is_replayed_as_that_browser():
    con = site([])
    con.execute(f"UPDATE events SET ua = 'Mozilla/5.0 Chrome/141' WHERE ts >= TIMESTAMP '{DAY}' + INTERVAL 9 HOUR")
    detect.build_baseline(con, DAY)
    con.execute("CREATE TEMP TABLE suspects AS SELECT * FROM events WHERE ua = 'Mozilla/5.0 Chrome/141'")
    result = rules.replay(con, [rules.Rule(ua="Mozilla/5.0 Chrome/141")], 7)[0]
    assert result.normal_hits == 30240
    assert not result.passed
    assert run.run(con, DAY, 1) == []


# Traces: AWAF-REPLAY
def test_new_browser_version_can_be_blocked_on_a_page_nobody_else_uses():
    alerts = run.run(site(scan("Mozilla/5.0 Chrome/141", 60, 60, lambda i: "/.git/config")), DAY, 1)
    assert only_git(alerts[0].rule) and alerts[0].replay.normal_hits == 0


# Traces: AWAF-NETWORK
@pytest.mark.parametrize("logged_days, expected", [(7, 64500), (1, None), (0, None)])
def test_a_rule_uses_the_network_only_when_the_past_week_has_it(logged_days, expected):
    attack = [(DAY + timedelta(hours=5, seconds=i // 5), f"99.9.{i % 40}", f"Agent/{i}", "GET", "/search", 200) for i in range(2500)]
    con = site(attack)
    con.execute("UPDATE events SET asn = CASE WHEN starts_with(client, '99.9.') THEN 64500 ELSE 64496 + hash(client) % 3 END WHERE ts >= ?", [DAY - timedelta(days=logged_days)])
    alerts = run.run(con, DAY, 1)
    assert {a.rule.asn if a.rule else None for a in alerts} == {expected}


# Traces: AWAF-NETWORK, AWAF-REPLAY
def test_a_network_that_ordinary_visitors_use_is_not_blocked_alone():
    attack = [(DAY + timedelta(hours=5, seconds=i // 5), f"99.9.{i % 40}", f"Agent/{i}", "GET", "/search", 200) for i in range(2500)]
    con = site(attack)
    con.execute("UPDATE events SET asn = 64500")
    assert all(a.rule is None or a.rule.asn is None for a in run.run(con, DAY, 1))


# Traces: AWAF-NAMES
def test_listed_names_match_the_letters_aws_would_match():
    con = site(scan("x", 3, 3, lambda i: ("/.KuBe/config", "/.\u212aube/config", "/.%6bube/config")[i]))
    for grouped in (False, True):
        cond, vals = rules.Rule(listed=(".kube/",)).sql(grouped=grouped)
        assert con.execute(f"SELECT path FROM events WHERE ua = 'x' AND {cond}", vals).fetchall() == [("/.KuBe/config",)]


def crowd(ua, method="POST", n=240, clients=40, before=(), status=200, params=None):
    pages = (lambda i: "/signin") if method == "POST" else (lambda i: ("/", "/search")[i % 2])
    usual = [(DAY - timedelta(hours=h), f"10.1.{h}", CHROME, "POST", "/signin", 200) for h in range(1, 168)]
    sent = [(ts, client, name, method, path, status) for ts, client, name, _, path, status in scan(ua, n, clients, pages, status=status)]
    return run.run(site([*usual, *before, *sent]), DAY, 1, params)


# Traces: AWAF-SPREAD
def test_a_name_this_site_never_saw_on_many_visitors_is_a_rule_of_its_own_only_when_their_forms_fail():
    for ua in ("collector/2.0", "Mozilla/5.0 (compatible; Gather/8.7)"):
        alerts = crowd(ua, status=401)
        assert [a.rule for a in alerts] == [rules.Rule(ua=ua)] and alerts[0].replay.normal_hits == 0
        accepted = crowd(ua)
        assert accepted and all(a.rule is None for a in accepted)


# Traces: AWAF-SPREAD
def test_a_tool_name_used_before_is_a_rule_only_together_with_the_forms_it_sends():
    for ua in ("python-requests/2.31.0", "Mozilla/5.0 (compatible; Gather/8.7)"):
        feed = [(DAY - timedelta(hours=8 * h), "10.1.200.1", ua, "GET", "/search", 200) for h in range(1, 20)]
        for status in (200, 401):
            found = crowd(ua, before=feed, status=status)
            assert len(found) == 1 and found[0].rule.ua == ua and (found[0].rule.method or found[0].rule.paths) and found[0].replay.normal_hits == 0
        assert all(a.rule is None for a in crowd(ua, "GET", before=feed))
    assert all(a.rule is None for a in crowd(CHROME))


# Traces: AWAF-SPREAD
def test_the_rule_uses_the_same_numbers_as_the_search():
    ua = "python-requests/2.31.0"
    feed = [(DAY - timedelta(hours=8 * h), "10.1.200.1", ua, "GET", "/search", 200) for h in range(1, 20)]
    assert [a.rule.ua for a in crowd(ua, before=feed, status=401)] == [ua]
    # 240 forms in ten minutes are 120 times that page's usual peak of one.
    assert [a.rule for a in crowd(ua, before=feed, status=401, params={"posts_over": 200})] == [None]


# Traces: AWAF-SPREAD
def test_many_visitors_who_only_read_with_a_new_name_may_be_the_sites_own_app():
    for ua in ("collector/2.0", "Mozilla/5.0 (compatible; Gather/8.7)"):
        alerts = crowd(ua, "GET")
        assert alerts and all(a.rule is None for a in alerts)


# Traces: AWAF-SPREAD
def test_a_browser_or_crawler_name_on_many_visitors_is_never_a_rule_of_its_own():
    for ua in ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Newbrowser/3.0 Chrome/140.0.0.0 Safari/537.36", "Mozilla/5.0 (compatible; Newbot/1.0; +https://example.com/bot)"):
        assert all(a.rule is None or a.rule.ua is None for a in crowd(ua))
