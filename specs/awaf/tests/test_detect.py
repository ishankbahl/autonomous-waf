# What the arithmetic flags, what it leaves alone, and what counts as normal (2026-12-27)
from datetime import timedelta

from conftest import BROWSER_TLS, CHROME, DAY, TOOL_TLS, tls_scan, tls_site

from awaf import detect, rules, run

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
    return detect.score_range(con, DAY, DAY + timedelta(days=1), base)


def reading(ua, tls, n, clients):
    return tls_scan(ua, tls, n=n, clients=clients, path=lambda i: ("/", "/search")[i % 2], status=200)


# Traces: AWAF-SPREAD
def test_a_new_name_on_many_visitors_at_once_is_flagged():
    assert {f.kind for f in flags(reading("Collector/2.0", None, 40, 40))} == {"ua"}
    assert flags(reading("Collector/2.0", None, 40, 4)) == []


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


def signing_in(n, clients, method="POST", at=DAY + 5 * HOUR):
    usual = [(DAY - timedelta(days=d) + timedelta(hours=h, minutes=2 * i), f"10.1.0.{(7 * h + i) % 250}", CHROME.format(140), method, "/signin", 200, None) for d in range(1, 8) for h in range(24) for i in range(5)]
    return usual + [(at + timedelta(seconds=7 * i), f"99.9.0.{i % clients}", CHROME.format(140), method, "/signin", 200, None) for i in range(n)]


# Traces: AWAF-SPREAD
def test_a_jump_in_sent_forms_on_one_page_is_flagged():
    assert [f.keys for f in flags(signing_in(60, 20))] == [{"method": "POST", "tmpl": "/signin"}]
    assert flags(signing_in(12, 12)) == []
    assert flags(signing_in(60, 20, method="GET")) == []
