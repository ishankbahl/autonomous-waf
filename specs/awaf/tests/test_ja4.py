# Attacks that copy a normal browser name but not its connection fingerprint (2026-12-25)
from datetime import timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, DAY, TOOL_TLS, tls_scan, tls_site

from awaf import detect, rules, run


# Traces: AWAF-JA4
def test_attack_behind_a_common_browser_name_gets_a_fingerprint_rule():
    con = tls_site(tls_scan(CHROME.format(140), TOOL_TLS))
    alerts = run.run(con, DAY, 1)
    assert [a.rule for a in alerts] == [rules.Rule(ja4=TOOL_TLS)]
    assert alerts[0].replay.normal_hits == 0
    s, v = alerts[0].rule.sql()
    assert con.execute(f"SELECT count(*) FILTER (net = '99.9'), count(*) FILTER (net <> '99.9') FROM events WHERE {s}", v).fetchone() == (120, 0)


# Traces: AWAF-JA4
def test_same_attack_without_fingerprints_has_no_safe_rule():
    alerts = run.run(tls_site(tls_scan(CHROME.format(140), None, n=240, clients=120, path=lambda i: f"/item/{i}"), tls="NULL"), DAY, 1)
    assert alerts and all(a.rule is None for a in alerts)
    scan = run.run(tls_site(tls_scan(CHROME.format(140), None), tls="NULL"), DAY, 1)
    assert [a.rule for a in scan] == [rules.Rule(parts=(("ends", ".php"),))]


# Traces: AWAF-PIECES
def test_an_attack_that_looks_like_a_browser_is_told_apart_by_the_pages_only_it_asks_for():
    for tls, usual in ((None, "NULL"), (BROWSER_TLS, f"'{BROWSER_TLS}'")):
        alerts = run.run(tls_site(tls_scan(CHROME.format(140), tls), tls=usual), DAY, 1)
        assert [a.rule for a in alerts] == [rules.Rule(parts=(("ends", ".php"),))] and alerts[0].replay.normal_hits == 0


# Traces: AWAF-JA4
def test_browser_fingerprint_is_never_a_rule():
    alerts = run.run(tls_site(tls_scan(CHROME.format(140), BROWSER_TLS, n=240, clients=120, path=lambda i: f"/item/{i}")), DAY, 1)
    assert alerts and all(a.rule is None for a in alerts)
    scan = run.run(tls_site(tls_scan(CHROME.format(140), BROWSER_TLS)), DAY, 1)
    assert [a.rule for a in scan] == [rules.Rule(parts=(("ends", ".php"),))]


# Traces: AWAF-FLAG
def test_a_burst_with_one_name_and_one_fingerprint_is_told_by_its_name():
    alerts = run.run(tls_site(tls_scan("probe/2.0", TOOL_TLS)), DAY, 1)
    assert [(a.flag.kind, a.flag.keys) for a in alerts] == [("ua", {"ua": "probe/2.0"})]


# Traces: AWAF-JA4
def test_new_browser_version_with_a_new_fingerprint_is_left_alone():
    con = tls_site([])
    con.execute("UPDATE events SET ua = ?, ja4 = 't13d1517h2_new_new' WHERE ts >= ?", [CHROME.format(141), DAY + timedelta(hours=9)])
    assert run.run(con, DAY, 1) == []


# Traces: AWAF-JA4
def test_claiming_a_new_browser_version_blocks_the_fingerprint_rule_only():
    alerts = run.run(tls_site(tls_scan(CHROME.format(141), TOOL_TLS, path=lambda i: "/.git/config")), DAY, 1)
    assert alerts[0].rule == rules.Rule(listed=alerts[0].rule.listed) and ".git/" in alerts[0].rule.listed


# Traces: AWAF-JA4
def test_fingerprint_alone_is_not_enough_when_nothing_failed():
    for n, clients in ((400, 40), (700, 60)):
        con = tls_site(tls_scan(CHROME.format(140), TOOL_TLS, n=n, clients=clients, path=lambda i: "/search", status=200))
        assert [a.rule for a in run.run(con, DAY, 1)] == [rules.Rule(ua=CHROME.format(140), ja4=TOOL_TLS)]


# Traces: AWAF-JA4, AWAF-SPREAD
@pytest.mark.parametrize("status, rule", [(200, None), (404, rules.Rule(ja4=TOOL_TLS)), (403, rules.Rule(ja4=TOOL_TLS))])
def test_visitors_with_few_requests_each_get_a_fingerprint_rule_only_when_they_fail(status, rule):
    con = tls_site(tls_scan(CHROME.format(140), TOOL_TLS, n=400, path=lambda i: "/search", status=status))
    alerts = run.run(con, DAY, 1)
    assert [(a.flag.kind, a.rule, a.limit) for a in alerts] == [("ja4", rule, None)]
    assert rule or "check that first" in alerts[0].notes[0]


# Traces: AWAF-JA4
def test_fingerprints_are_ignored_until_the_history_has_them():
    con = tls_site([], tls=f"CASE WHEN i > 7 * 4320 THEN '{BROWSER_TLS}' END")
    assert detect.build_baseline(con, DAY)["ja4_share"] == 0
    assert run.run(con, DAY, 1) == []


# Traces: AWAF-JA4
def test_v6_addresses_group_by_network():
    con = tls_site([(DAY, "2001:db8:1::5", "x", "GET", "/", 200, None)])
    assert con.execute("SELECT net FROM events WHERE ua = 'x'").fetchone()[0] == "2001:db8"


# Traces: AWAF-ONE-ALERT
def test_a_scan_over_many_new_pages_is_one_alert():
    pages = [f"/probe{chr(97 + i)}.php" for i in range(12)]
    con = tls_site(tls_scan(CHROME.format(140), TOOL_TLS, n=480, clients=240, path=lambda i: pages[i % 12]))
    alerts = run.run(con, DAY, 1)
    assert [(a.flag.kind, a.flag.n) for a in alerts] == [("ja4", 480)]
    assert alerts[0].rule.ja4 == TOOL_TLS and alerts[0].replay.passed


# Traces: AWAF-ONE-ALERT
def test_folding_never_trades_advice_for_one_visitor_without_any():
    rows = [r for k in range(4) for r in tls_scan(f"tool{k}/1", None, n=60, clients=1, path=lambda i, k=k: f"/part{k}{chr(97 + i % 3)}.php")]
    con = tls_site(rows, tls="NULL")
    alerts = run.run(con, DAY, 1)
    assert alerts and all(a.advice and a.replay.normal_hits == 0 for a in alerts)
    detect.build_baseline(con, DAY)
    rules.suspects(con, detect.Flag(DAY + timedelta(hours=5), "client", {"client": "99.9.0.0"}, 0, 240))
    done, vals = rules.handled(alerts[0].advice)
    assert con.execute(f"SELECT count(*) FROM suspects WHERE {done}", vals).fetchone()[0] == 240


# Traces: AWAF-JA4
def test_attacks_with_and_without_a_fingerprint_at_the_same_time():
    con = tls_site(tls_scan(CHROME.format(140), TOOL_TLS, n=600) + tls_scan("Odd/1.0", None))
    base = detect.build_baseline(con, DAY)
    flags = [f for f in detect.score_range(con, DAY, DAY + timedelta(days=1), base) if f.keys in ({"ja4": TOOL_TLS}, {"ua": "Odd/1.0"})]
    first, second = sorted(flags, key=lambda f: "ua" in f.keys)
    first.score, second.score = 9, 2
    assert detect.merge(con, [first, second]) == [first, second]
