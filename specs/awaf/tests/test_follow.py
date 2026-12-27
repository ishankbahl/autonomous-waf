# Traces: AWAF-FOLLOW
import re
from datetime import date, datetime, timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, DAY, TOOL_TLS, tls_scan, tls_site
from test_aws_logs import START, visits, write

from awaf import aws_logs, cli, detect, follow, rules, run
from awaf.messages import Stop

RULE, OTHER, LIMIT = "awaf-20260108-1-3f9a2c11", "awaf-20260108-2-aabbccdd", "awaf-20260109-1-00112233"
END, ATTACK = DAY + timedelta(days=1), "ua = 'python-requests/2.31'"


def scans(*days):
    return [row for d in days for row in tls_scan("python-requests/2.31", TOOL_TLS, at=DAY + timedelta(days=d, hours=5))]


# Two weeks of a site with 4,320 normal requests a day, up to the end of 8 January.
def site(extra):
    con = tls_site(extra, 14)
    aws_logs.read_waf(con, [], rules=True)
    aws_logs.keep_matched(con, "waf", "-", False)
    return con


def matches(con, which, name=RULE, how="COUNT", ended=False, through=True):
    con.execute(f"INSERT INTO matched SELECT '{name}', '{how}', {ended}, {through}, ts, client || ts, client, ua, tmpl, good_bot FROM events WHERE {which}")


def one(con, days=8):
    first = END - timedelta(days=days)
    bursts = [f for a in run.run(con, first, days) for f in (a.flag, *a.again)]
    found, = follow.follow(con, first, END, bursts)
    return found, follow.step(found)[0], "\n".join(follow.lines(found))


def test_a_rule_that_only_counts_the_attack_for_a_week_is_safe_to_try():
    con = site(scans(*range(-7, 1)))
    matches(con, ATTACK)
    f, kind, text = one(con)
    assert (kind, f.total, f.attack, f.replay.normal_hits, len(f.days)) == ("safe", 960, 960, 0, 8)
    assert f.replay.passed and f.replay.normal_requests >= rules.QUIET
    assert "safe to try as a challenge" in text and "still counts the attack, last on 08 January 2026" in text
    assert follow.line(f) == f"Your rule {RULE} counted 840 requests in the last 7 days, none from normal visitors. It looks safe to try as a challenge."


def test_a_rule_that_hits_normal_visitors_says_what_they_did():
    con = site(scans(*range(-7, 1)))
    matches(con, f"ts >= TIMESTAMP '{DAY}' - INTERVAL 7 DAY AND (tmpl = '/search' AND epoch(ts)::BIGINT % 900 = 20 OR {ATTACK})")
    f, kind, text = one(con)
    assert kind == "harm" and not f.replay.passed and f.attack == 960
    assert f"{f.replay.normal_hits:,} requests from {f.visitors} visitors" in text and f"/search ({f.replay.normal_hits:,})" in text and "Chrome/140" in text
    assert "10.1.0." not in text and "Narrow it or remove it" in text
    assert f"{f.replay.normal_hits:,} from normal visitors" in follow.line(f)


@pytest.mark.parametrize("hits,kind", [(3, "wait"), (4, "harm")])
def test_a_few_hits_prove_nothing_before_there_is_enough_traffic(hits, kind):
    con = site(scans(-1, 0))
    matches(con, ATTACK)
    matches(con, f"ts >= '{DAY}' AND tmpl = '/search' ORDER BY ts LIMIT {hits}")
    f, got, _ = one(con)
    assert (got, f.replay.normal_hits, hits <= rules.MAX_HIT_SHARE * rules.QUIET) == (kind, hits, kind == "wait")


def test_a_new_rule_keeps_counting_until_it_has_counted_for_a_week():
    con = site(scans(-1, 0))
    matches(con, ATTACK)
    f, kind, text = one(con)
    # It first counted on 7 January at 05:00, so a full week is over in the night to 15 January.
    assert kind == "wait" and f.first == datetime(2026, 1, 7, 5) and "Keep counting until 15 January 2026" in text and "awaf start --days 15" in text


@pytest.mark.parametrize("keep,kind,says", [(10, "wait", "awaf start --days"), (100, "small", "too little traffic")])
def test_a_quiet_site_needs_longer_and_a_tiny_one_never_gets_there(keep, kind, says):
    con = site(scans(*range(-7, 1)))
    con.execute(f"DELETE FROM events WHERE ja4 = '{BROWSER_TLS}' AND epoch(ts)::BIGINT // 20 % {keep} <> 0")
    matches(con, ATTACK)
    f, got, text = one(con)
    assert got == kind and says in text and f.replay.normal_requests < rules.QUIET and f.replay.normal_hits == 0
    if kind == "wait":
        day = follow.until(f)
        assert (day - f.first) / timedelta(days=1) * f.replay.normal_requests / f.replay.days >= rules.QUIET


def test_too_few_days_of_logs_ask_for_more():
    con = site(scans(*range(-9, 1)))
    matches(con, ATTACK)
    f, kind, text = one(con, days=3)
    assert kind == "logs" and f.replay.days == 3 and f.total == 1200 and "awaf start --days 15" in text and "not go back far enough" in text


def test_the_date_to_look_again_stays_the_same_when_only_a_week_is_kept():
    con = site(scans(*range(-9, 1)))
    con.execute(f"DELETE FROM events WHERE ja4 = '{BROWSER_TLS}' AND epoch(ts)::BIGINT // 20 % 10 <> 0")
    matches(con, ATTACK)
    seen = [follow.until(f) for days in (0, 1, 2) for f in follow.follow(con, END - timedelta(days=7 + days), END - timedelta(days=days), [])]
    assert len(seen) == 3 and max(seen) - min(seen) <= timedelta(days=1)


def test_a_site_with_no_normal_traffic_at_all_is_never_called_safe():
    con = site(scans(*range(-7, 1)))
    con.execute(f"DELETE FROM events WHERE ja4 = '{BROWSER_TLS}'")
    matches(con, ATTACK)
    assert one(con)[1] == "small"


def test_a_rule_that_counts_nothing_any_more_can_go():
    con = site(scans(-9, -8))
    matches(con, ATTACK)
    f, kind, text = one(con)
    assert kind == "remove" and f.quiet_for == 8 and "It has counted nothing for 8 days" in text
    assert follow.line(f) == f"Your rule {RULE}: it has counted nothing for 8 days. You can remove it."


def test_a_rule_that_only_meets_a_stray_visitor_can_go():
    con = site(scans(-7))
    matches(con, f"{ATTACK} OR ts = '{DAY}'")
    f, kind, text = one(con)
    assert (kind, f.replay.normal_hits, f.replay.passed) == ("remove", 1, True) and "not counted the attack for a week" in text and "no longer counts the attack" in text


def test_a_rule_that_hits_a_good_bot_is_never_safe():
    con = site(scans(*range(-7, 1)))
    con.execute("UPDATE events SET good_bot = TRUE WHERE client = '10.1.0.7'")
    matches(con, f"{ATTACK} OR client = '10.1.0.7' AND ts::DATE = DATE '{DAY:%Y-%m-%d}'")
    f, kind, text = one(con)
    assert kind == "harm" and f.replay.good_bot_hits > 0 and f.replay.normal_hits == 0 and "known good bots" in text and "known good bots" in follow.line(f)


def test_a_visitor_who_also_reads_other_pages_is_normal_even_in_a_burst():
    at = DAY + timedelta(hours=5, minutes=2)
    reader = [(at + timedelta(seconds=i), "8.8.4.4", "python-requests/2.31", "GET", f"/oldz{i}.php", 404, TOOL_TLS) for i in range(2)]
    pages = [(DAY + timedelta(hours=9, seconds=i), "8.8.4.4", "python-requests/2.31", "GET", p, 200, TOOL_TLS) for i, p in enumerate(("/", "/search", "/about"))]
    con = site(scans(*range(-7, 1)) + reader + pages)
    matches(con, f"{ATTACK} AND status = 404")
    f, _, _ = one(con)
    assert (f.replay.normal_hits, f.visitors) == (2, 1) and f.light <= f.attack == 960
    con.execute("DELETE FROM events WHERE client = '8.8.4.4' AND status = 200")
    assert one(con)[0].replay.normal_hits == 0


@pytest.mark.parametrize("codes", ["as they are", "unknown"])
def test_a_visitor_who_reads_other_pages_is_normal_with_or_without_answer_codes(codes):
    at = DAY + timedelta(hours=5, minutes=2)
    rows = [(at + timedelta(seconds=i), "8.8.4.4", "python-requests/2.31", "GET", f"/oldz{i}.php", 404, TOOL_TLS) for i in range(2)]
    rows += [(DAY + timedelta(hours=9, seconds=i), "8.8.4.4", CHROME.format(140), "GET", p, 200, BROWSER_TLS) for i, p in enumerate(("/", "/search", "/about"))]
    con = site(scans(*range(-7, 1)) + rows)
    if codes == "unknown":
        con.execute("UPDATE events SET status = 0")
    matches(con, ATTACK)
    assert one(con)[0].replay.normal_hits == 2


def busy(con):
    """Enough traffic on the front page that a dozen requests are less than 0.01% of everything."""
    con.execute("INSERT INTO events SELECT e.* FROM events e, range(12) WHERE path = '/'")
    return con


def staff(n, *days, client="8.8.4.", ua=None, tls=BROWSER_TLS, page="/staff/login", status=200):
    """Visitors to a small page, a few on each of the days."""
    return [(DAY + timedelta(days=d, hours=9, minutes=i), f"{client}{i % 5}", ua or CHROME.format(140), "GET", page, status, tls) for d in days for i in range(n)]


@pytest.mark.parametrize("hit,other,status,kind,share", [
    (10, 0, 200, "harm", 1.0), (3, 17, 200, "harm", 0.15), (2, 18, 200, "safe", 0.1), (9, 0, 200, "safe", 0.0), (10, 0, 0, "harm", 1.0), (10, 0, 404, "safe", 0.0)])
def test_a_rule_that_closes_a_small_page_is_never_called_safe(hit, other, status, kind, share):
    con = busy(site([*scans(*range(-7, 1)), *staff(hit, -1, status=status), *staff(other, -2, status=status)]))
    matches(con, f"{ATTACK} OR path = '/staff/login' AND ts > TIMESTAMP '{DAY}' - INTERVAL 1 DAY")
    f, got, text = one(con)
    assert f.replay.normal_hits == hit <= rules.MAX_HIT_SHARE * f.replay.normal_requests
    assert (got, f.replay.worst_page_share) == (kind, pytest.approx(share))
    assert (f"{share:.0%} of the answered requests" in text) == (share > 0) and ("Narrow it" in follow.line(f)) == (kind == "harm")


def test_a_small_page_is_checked_before_a_week_is_over():
    con = busy(site([*scans(-1, 0), *staff(7, 0), *staff(3, 0, client="8.8.5.")]))
    matches(con, f"{ATTACK} OR client LIKE '8.8.5.%'")
    f, kind, _ = one(con)
    assert kind == "harm" and f.replay.days < 7 and f.replay.normal_hits == 3 <= rules.MAX_HIT_SHARE * rules.QUIET


@pytest.mark.parametrize("before,last", [((60, 0), (10, 2)), ((10, 2), (60, 0))], ids=["only in the last week", "only before the last week"])
def test_a_page_closed_in_a_part_of_the_time_counts(before, last):
    rows = [staff(n - hit, d, page="/staff/login") + staff(hit, d, client="8.8.5.") for (n, hit), d in ((before, -10), (last, -1))]
    con = busy(site([*scans(*range(-13, 1)), *rows[0], *rows[1]]))
    matches(con, f"{ATTACK} OR client LIKE '8.8.5.%'")
    f, kind, _ = one(con, days=14)
    share = 0.2 if last[1] else 2 / 70
    assert f.replay.worst_page_share == pytest.approx(share) and kind == ("harm" if share > rules.MAX_PAGE_SHARE else "safe")


@pytest.mark.parametrize("early,kind", [(12, "safe"), (50, "harm")])
def test_early_requests_that_look_like_the_attack_do_not_make_its_rule_look_harmful(early, kind):
    con = busy(site([*scans(*range(-7, 1)), *staff(early, -1, ua="python-requests/2.31", tls=TOOL_TLS, page="/zz")]))
    matches(con, ATTACK)
    con.execute("INSERT INTO events SELECT e.* FROM events e, range(4) WHERE path = '/'")
    f, got, text = one(con)
    assert (got, f.replay.normal_hits, f.replay.own_hits) == (kind, early, early if kind == "safe" else 0)
    assert (f"{early} answered requests came from visitors with the same name or fingerprint" in text) == (kind == "safe")


@pytest.mark.parametrize("answers,kind,left", [(60, "harm", 0), (40, "safe", 10)])
def test_a_limit_is_judged_on_each_page_that_people_use(answers, kind, left):
    con = busy(site([*scans(*range(-7, 1)), *staff(10, -1), *staff(answers - 10, -2)]))
    con.execute(f"INSERT INTO limits_seen SELECT '{LIMIT}', d::DATE FROM range(TIMESTAMP '{DAY}' - INTERVAL 7 DAY, TIMESTAMP '{END}', INTERVAL 1 DAY) t(d)")
    matches(con, f"{ATTACK} OR path = '/staff/login' AND ts > TIMESTAMP '{DAY}' - INTERVAL 1 DAY", name=LIMIT)
    f, got, text = one(con)
    assert f.limit and (got, f.replay.own_hits) == (kind, left) and (f"{left} answered requests on pages with little use" in text) == (kind == "safe")


@pytest.mark.parametrize("how,kind,word", [("CHALLENGE", "on", "stopped by the challenge"), ("BLOCK", "on", "blocked"), ("ALLOW", "allow", "Set it back to Count")])
def test_a_rule_that_does_more_than_count_gets_no_stricter_advice(how, kind, word):
    con = site(scans(*range(-7, 1)))
    matches(con, f"{ATTACK} AND ts < '{DAY}'")
    matches(con, f"{ATTACK} AND ts >= '{DAY}'", how=how, ended=True, through=how == "ALLOW")
    if how == "CHALLENGE":
        matches(con, f"client = '10.1.0.9' AND ts >= '{DAY}' ORDER BY ts LIMIT 5", how=how)
    f, got, text = one(con)
    assert got == kind and f.stopped == {how: 120} and word in text and "safe to try" not in text + follow.line(f)
    assert ("5 requests came from visitors who had passed its challenge" in text) == (how == "CHALLENGE")


def test_a_limit_nobody_went_over_is_known_all_the_same():
    con = site([])
    con.execute(f"INSERT INTO limits_seen SELECT '{LIMIT}', d::DATE FROM range(TIMESTAMP '{DAY}' - INTERVAL 2 DAY, TIMESTAMP '{END}', INTERVAL 1 DAY) t(d)")
    f, kind, text = one(con)
    assert f.limit and f.total == 0 and kind == "wait" and "no visitor went over it" in text


def test_nothing_a_visitor_typed_gets_through_as_it_is():
    con = site([(DAY + timedelta(hours=3, seconds=i), "8.8.4.4", "Evil 203.0.113.9 \x1b[31m me@example.com", "GET", "/find/me@example.com/203.0.113.9", 200, BROWSER_TLS) for i in range(9)])
    matches(con, "client = '8.8.4.4'")
    f, kind, text = one(con)
    assert kind == "harm" and "9 requests from 1 visitor" in text
    assert not any(bad in text for bad in ("203.0.113.9", "8.8.4.4", "me@example.com", "\x1b"))


def test_the_daily_lines_leave_the_tables_of_the_watcher_alone():
    con = site(scans(*range(-7, 1)))
    matches(con, ATTACK)
    detect.build_baseline(con, DAY)
    before = con.execute("SELECT (SELECT count(*) FROM d_apart), (SELECT sum(n) FROM d_hist), (SELECT min(day) FROM d_day)").fetchone()
    bursts = [f for a in run.run(site(scans(*range(-7, 1))), END - timedelta(days=7), 7) for f in (a.flag, *a.again)]
    line, = follow.daily_lines(con, END, bursts)
    assert line.startswith(f"Your rule {RULE} counted 840 requests in the last 7 days")
    con.execute("UPDATE matched SET ts = ts - INTERVAL 14 DAY")
    assert follow.daily_lines(con, END, bursts) == []
    assert before == con.execute("SELECT (SELECT count(*) FROM d_apart), (SELECT sum(n) FROM d_hist), (SELECT min(day) FROM d_day)").fetchone()


def group(rule=None, also=(), excluded=None):
    return [{"ruleGroupId": "arn:aws:wafv2:us-east-1:123456789012:global/rulegroup/mine/1", "terminatingRule": rule and {"ruleId": rule[0], "action": rule[1]},
             "nonTerminatingMatchingRules": [{"ruleId": n, "action": "COUNT"} for n in also], "excludedRules": excluded}]


ODD = [{"nonTerminatingMatchingRules": None, "ruleGroupList": None, "rateBasedRuleList": None}, {"nonTerminatingMatchingRules": "odd", "ruleGroupList": 7, "rateBasedRuleList": {"a": 1}},
       {"nonTerminatingMatchingRules": [None, 3, {"action": "COUNT"}], "ruleGroupList": [{"terminatingRule": "x"}], "terminatingRuleId": ["y"]}]
SHAPES = [
    ({"counted": [RULE, "their-rule", "awaf-log-networks", RULE + "\n", "xawaf-20260108-1"]}, [(RULE, "COUNT", False, True)]),
    ({"counted": ["awaf-20260108-1"]}, [("awaf-20260108-1", "COUNT", False, True)]),
    ({"counted": [OTHER], "ended": (RULE, "BLOCK")}, [(RULE, "BLOCK", True, False), (OTHER, "COUNT", False, False)]),
    ({"counted": [OTHER], "ended": ("their-rule", "BLOCK")}, [(OTHER, "COUNT", False, False)]),
    ({"passed": [RULE]}, [(RULE, "CHALLENGE", False, True)]),
    ({"counted": [RULE], "group": "mine"}, [(RULE, "COUNT", False, True)]),
    ({"ended": (RULE, "CHALLENGE"), "group": "mine"}, [(RULE, "CHALLENGE", True, False)]),
    ({"fields": {"ruleGroupList": group((RULE, "BLOCK"))}}, [(RULE, "COUNT", False, True)]),
    ({"fields": {"ruleGroupList": group(excluded=[{"exclusionType": "EXCLUDED_AS_COUNT", "ruleId": RULE}])}}, [(RULE, "COUNT", False, True)]),
    ({"limits": [LIMIT, "their-limit"]}, []), *(({"fields": f}, []) for f in ODD)]


def test_every_way_aws_logs_a_match_is_read(tmp_path):
    rows = visits(days=5)
    for r, (more, _) in zip(rows[600:], SHAPES, strict=False):
        r.update(more)
    write(tmp_path, rows, shape=None)
    con = aws_logs.load(tmp_path, rules=True).con
    got = con.execute("SELECT ts, rule, how, ended, through FROM matched ORDER BY ALL").fetchall()
    assert got == sorted((r["ts"], *m) for r, (_, found) in zip(rows[600:], SHAPES, strict=False) for m in found)
    assert con.execute("FROM limits_seen").fetchall() == [(LIMIT, date(2026, 1, 3))]
    plain = aws_logs.load(tmp_path).con
    assert not plain.execute("SELECT table_name FROM information_schema.tables WHERE table_name IN ('matched', 'limits_seen')").fetchall()
    assert plain.execute("SELECT count(*) FROM events").fetchone() == con.execute("SELECT count(*) FROM events").fetchone()


def test_a_request_the_watcher_reads_twice_counts_once(tmp_path):
    rows = visits(days=5)
    for r in rows[600:640]:
        r["counted"] = [RULE, OTHER]
    write(tmp_path, rows, shape=None)
    con = aws_logs.load(tmp_path).con
    for _ in range(2):
        aws_logs.read_waf(con, [str(p) for p in tmp_path.rglob("*.gz")], table="new_waf", kind="TEMP TABLE", rules=True)
        aws_logs.keep_matched(con, "new_waf", con.execute("SELECT site FROM new_waf LIMIT 1").fetchone()[0], False)
        assert con.execute("SELECT rule, count(*) FROM matched GROUP BY rule ORDER BY rule").fetchall() == [(RULE, 40), (OTHER, 40)]


def test_the_command_prints_every_rule_and_no_address(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    rows = visits(days=9)
    for r in rows:
        r["limits"] = [LIMIT]
    rows += [{"i": f"s{i}", "ts": START + timedelta(days=8, hours=5, seconds=i), "ip": f"99.9.0.{i % 60}", "ua": "python-requests/2.31", "method": "GET", "path": f"/old{i}.php", "status": 404, "ja4": TOOL_TLS, "counted": [RULE]} for i in range(240)]
    write(tmp_path / "awaf-data" / "shop-acl" / "logs", rows)
    assert cli.main(["rules"]) == 0
    said = capsys.readouterr().out
    assert f"{RULE} (only counts)" in said and "It matched 240 requests: 09 January (240)." in said and f"{LIMIT} (only counts, a limit)" in said
    assert "never changes a rule" in said and "leaves nothing in the logs" in said and not re.search(r"\b(99\.9|10\.1)\.0\.\d", said)
    (tmp_path / "awaf-data" / "blog" / "logs").mkdir(parents=True)
    assert cli.main(["rules"]) != 0
    assert "several firewalls" in "".join(capsys.readouterr())


@pytest.mark.parametrize("shape", [None, "alb"])
def test_a_small_page_that_a_rule_closes_is_found_in_the_log_files(tmp_path, capsys, shape):
    rows = visits(days=9)
    rows += [{"i": f"s{i}", "ts": START + timedelta(days=7, hours=9, minutes=i), "ip": f"99.9.0.{i % 5}", "ua": CHROME.format(140), "method": "GET", "path": "/staff/login", "status": 200, "ja4": BROWSER_TLS,
              "counted": [RULE] if i < 3 else []} for i in range(10)]
    write(tmp_path, rows, shape=shape)
    assert cli.main(["rules", str(tmp_path)]) == 0
    said = capsys.readouterr().out
    assert "3 requests from 3 visitors" in said and "that is 30% of the answered requests" in said and "Narrow it or remove it" in said


def test_logs_without_our_rules_say_what_that_can_mean(tmp_path, capsys):
    write(tmp_path / "waf", visits(days=5), shape=None)
    assert cli.main(["rules", str(tmp_path / "waf")]) == 0
    said = capsys.readouterr().out
    assert "No rule from awaf matched anything" in said and "another name" in said
    write(tmp_path / "access", visits(days=5), firewall=False)
    assert cli.main(["rules", str(tmp_path / "access")]) != 0
    assert "only the firewall logs say which rule matched" in "".join(capsys.readouterr())


def test_no_copied_logs_yet_says_what_to_run(tmp_path):
    with pytest.raises(Stop, match="awaf start"):
        cli.copied_logs(tmp_path / "awaf-data")
