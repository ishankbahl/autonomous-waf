# What the arithmetic flags, what it leaves alone, and what counts as normal (2026-12-27)
from datetime import timedelta

from conftest import CHROME, DAY, TOOL_TLS, tls_scan, tls_site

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
