# Traces: AWAF-REPORT, AWAF-SCORES, AWAF-LIMIT, AWAF-LIMIT-ADVICE, AWAF-SMALL, AWAF-STAGES-SHOWN
import csv
import json
import re
from copy import copy
from dataclasses import replace
from datetime import timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, DAY, TOOL_TLS, fast_visitors, small_visitor, tls_scan, tls_site

from awaf import aws_rules, compare, detect, report, rules, run
from awaf.aws_logs import Logs
from awaf.messages import note
from awaf.report import Report
from awaf.review import Verdict

NASTY = '</script><img src=x onerror=alert(1)>"\'&<b>'
SECRET_PAGE, SECRET_NAME = "/hidden-page-771.php", "SecretTool/9 " + NASTY


def build(folder, extra, status_share=1.0, ai=None, notes=(), days=1):
    con, first = tls_site(extra, 6 + days), DAY - timedelta(days=days - 1)
    logs = Logs(con, "secret-site.example", first, days, list(notes), {"requests": 34560, "days_of_logs": 7 + days, "firewall_logs": True, "status_share": status_share,
                "fingerprint_share": 1.0, "stopped_already": 0, "behind_proxy": False, "joined_by_id": True})
    r = Report(logs, folder, ai=ai)
    run.run(con, first, days, on_alert=r.add, fits=aws_rules.fits)
    return r, r.write().read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("report")
    r, page = build(folder, tls_scan(SECRET_NAME, TOOL_TLS, path=lambda i: SECRET_PAGE))
    return folder, r, page


def scores_in(page):
    return json.loads(re.search(r'<script type="application/json" id="base">(.*?)</script>', page, re.S).group(1))


def test_scores_hold_no_address_page_browser_name_or_site(made):
    _, r, page = made
    text = json.dumps(scores_in(page))
    assert scores_in(page)["alerts"]
    for secret in ("99.9.", "10.1.", "hidden-page", "SecretTool", "Mozilla", "secret-site", TOOL_TLS, BROWSER_TLS, "2026"):
        assert secret not in text


def test_scores_only_have_known_fields(made):
    s = scores_in(made[2])
    assert set(s) == {"made_by", "demo", "live", "days_checked", "days_of_history", "requests_about", "firewall_logs", "share_with_status", "share_with_fingerprint", "behind_proxy", "joined_by_id", "notes", "limit_only_visitors", "alerts", "would_use"}
    assert set(s["alerts"][0]) == {"number", "day", "about", "score", "requests_about", "came_back", "visitors_about", "share_failed", "share_limit_stops", "rule_uses", "rule_hits_normal", "normal_requests_about", "ai_says", "mark",
                                   "minutes", "small", "limit_requests", "limit_minutes", "limit_uses", "share_rule_covers", "other_stages", "stage"}
    assert (s["requests_about"], s["alerts"][0]["requests_about"], s["alerts"][0]["mark"]) == (35000, 120, None)


def test_text_from_visitors_cannot_run_in_the_page(made):
    page = made[2]
    assert "<img" not in page and "onerror=alert" in page
    assert page.count("<script") == 2 and "default-src 'none'" in page and "unsafe" not in page
    assert not re.search(r'(?:src|href)="(?!#)', page) and " style=" not in page


def test_page_shows_no_visitor_address(made):
    assert "99.9.0." not in made[2] and "10.1.0." not in made[2]


def test_each_rule_is_saved_and_only_counts(made):
    folder, r, _ = made
    saved = [json.loads(p.read_text(encoding="utf-8")) for p in (folder / "rules").glob("*.json")]
    assert len(saved) == sum(1 for i in r.items if i["alert"].rule) >= 1
    assert all(s["Action"] == {"Count": {}} for s in saved)


def test_spreadsheet_does_not_run_visitor_text(tmp_path):
    r, _ = build(tmp_path, tls_scan("=cmd|' /C calc'!A0", TOOL_TLS))
    rows = list(csv.DictReader(open(next((tmp_path / "requests").glob("*.csv")), encoding="utf-8-sig")))
    assert rows and all(x["browser_name"].startswith("'=cmd") for x in rows)


def test_new_fingerprint_gets_a_warning(tmp_path):
    _, page = build(tmp_path, tls_scan(CHROME.format(140), TOOL_TLS))
    assert "never seen here in the days before" in page and "It can be an attacker's program, but a new browser version or a new app looks the same." in page
    assert "probably the attacker" not in page


def test_without_status_it_does_not_claim_a_comparison(tmp_path):
    r, page = build(tmp_path, tls_scan("x/1", TOOL_TLS, status=0), status_share=0)
    assert "nothing to compare with" in page and "would have stopped" not in page
    assert scores_in(page)["alerts"][0]["share_limit_stops"] is None


def test_quiet_week_says_so(tmp_path):
    _, page = build(tmp_path, [], notes=[note("no_ja4")])
    assert "Nothing unusual was found." in page and note("no_ja4")["what"] in page
    assert scores_in(page)["alerts"] == [] and scores_in(page)["notes"] == ["no_ja4"]


def test_second_run_removes_the_first_runs_files(tmp_path):
    build(tmp_path, tls_scan("x/1", TOOL_TLS))
    build(tmp_path, [])
    assert not list(tmp_path.glob("*/awaf-*"))


def test_a_cut_off_run_leaves_no_older_page(tmp_path):
    r, _ = build(tmp_path, [])
    Report(r.logs, tmp_path)
    assert not (tmp_path / "report.html").exists()


def test_traffic_that_comes_back_is_one_alert_that_says_so(tmp_path):
    later = DAY + timedelta(hours=9)
    r, page = build(tmp_path, tls_scan("x/1", TOOL_TLS) + tls_scan("x/1", TOOL_TLS, at=later))
    assert len(r.items) == 1 and scores_in(page)["alerts"][0]["came_back"] == 1
    assert f"1 other burst too, on {later:%d %B at %H:%M}" in page


def test_traffic_that_comes_back_much_later_points_to_the_old_rule(tmp_path):
    visits = [tls_scan("x/1", TOOL_TLS, at=DAY + timedelta(days=d, hours=5)) for d in (-9, -5, 0)]
    r, page = build(tmp_path, sum(visits, []), days=10)
    assert [bool(i["aws"]) for i in r.items] == [True, False]
    assert 'The rule from <a href="#a1">burst 1</a> counts this too' in page and "Every rule we tried" not in page


def test_visitors_in_a_burst_that_came_back_are_not_called_missed(tmp_path):
    one_visitor = lambda at: tls_scan("x/1", TOOL_TLS, clients=1, at=at)
    r, page = build(tmp_path, tls_scan("x/1", TOOL_TLS) + [(ts, "99.9.7.7", *rest) for ts, _, *rest in one_visitor(DAY + timedelta(hours=9))])
    assert len(r.items) == 1 and "would not have blocked anyone that this tool did not flag" in page


def test_cut_short_lists_say_so(tmp_path, monkeypatch):
    monkeypatch.setattr(report, "CSV_ROWS", 50)
    _, page = build(tmp_path, tls_scan("x/1", TOOL_TLS))
    assert "The first 50 of the 120 requests" in page and "<i>all others</i></td><td>110<" in page


@pytest.mark.parametrize("site, shown", [("123456789012:EDFDVBD6EXAMPLE", "CloudFront distribution EDFDVBD6EXAMPLE"), ("123456789012-app/shop/50dc6c495c0c9188", "load balancer shop"), ("www.example.com", "www.example.com")])
def test_site_is_named_without_the_account_number(site, shown):
    assert report.site_name(site) == shown


# 60 failures in a minute from one visitor: the limit starts at the 51st and lasts 4 hours after the last one.
def test_failed_request_limit():
    start = DAY + timedelta(hours=5)
    rows = [(start + timedelta(seconds=i), "99.9.0.1", "a", "GET", "/x", 404, None) for i in range(60)]
    rows += [(start + timedelta(hours=h), "99.9.0.1", "a", "GET", "/x", 200, None) for h in (3, 5)]
    rows += [(start + timedelta(minutes=i), "99.9.0.2", "b", "GET", "/y", 404, None) for i in range(60)]
    con = tls_site(rows)
    compare.block(con)
    assert con.execute("SELECT client, a, b FROM spans").fetchall() == [("99.9.0.1", start + timedelta(seconds=50), start + timedelta(hours=4, seconds=59))]
    total, shown = compare.only_limit(con, [], DAY, DAY + timedelta(days=1))
    assert total == 1 and shown[0]["requests"] == 61 and "client" not in shown[0]


def test_ai_answers_are_shown_but_change_no_rule(tmp_path):
    says = lambda con, a: Verdict("likely normal", "low", 0.1, {"attack": {"reason": "<i>calm</i>"}, "business": None})
    r, page = build(tmp_path, tls_scan("x/1", TOOL_TLS), ai=says)
    assert "likely normal" in page and "&lt;i&gt;calm" in page and r.items[0]["aws"]


# Traces: AWAF-CONFIRM
def test_the_report_asks_the_owner_about_a_burst_that_only_reads(tmp_path):
    rows = tls_scan("copier/1", TOOL_TLS, clients=1, path=lambda i: f"/book/{i}", status=200)
    page = {label: build(tmp_path / label, rows, ai=lambda con, a, label=label: Verdict(label, "medium", 0.6))[1] for label in ("unclear", "likely normal")}
    question = "<b>Is this yours?</b> 1 IP address read 120 different pages in 10 minutes, and most of them worked."
    assert question in page["unclear"] and "somebody may be copying your site" in page["unclear"]
    assert "Is this yours?" not in page["likely normal"]


# Traces: AWAF-CONFIRM
def test_bursts_the_ai_does_not_confirm_come_last_and_are_still_shown(tmp_path):
    said = {"a/1": Verdict("likely normal", "low", 0.1), "b/1": Verdict("likely attack", "critical", 0.9, words="Looks for <b>weak</b> pages."), "c/1": Verdict("not reviewed")}
    rows = [r for n, ua in enumerate(said) for r in tls_scan(ua, None, path=lambda i, ua=ua: f"/{ua[0]}/x{i}", at=DAY + timedelta(hours=2 + 3 * n))]
    r, page = build(tmp_path, rows, ai=lambda con, a: said[a.flag.keys["ua"]])
    assert [i["review"]["label"] for i in r.items] == ["likely normal", "likely attack", "not reviewed"]
    where = [page.index(f'<article id="a{n}"') for n in (2, 3, 1)]
    assert where == sorted(where) and where[1] < page.index('id="held"') < where[2]
    assert "confirmed 1 of 3 as an attack" in page and "1 could not be checked" in page
    assert "severity critical" in page and "Looks for &lt;b&gt;weak&lt;/b&gt; pages." in page


# Traces: AWAF-CONFIRM
def test_without_the_ai_the_page_says_nothing_is_confirmed(made):
    assert "Not confirmed." in made[2] and 'id="held"' not in made[2]
    live = copy(made[1])
    live.live = DAY
    for page, whom in ((made[2], "them"), (live.confirmed(), "the next ones")):
        assert f"with <code>--claude-code</code> to have {whom} checked. That sends a short summary of each burst to Anthropic." in page


def test_an_attack_that_looks_like_normal_visitors_gets_a_limit(tmp_path):
    r, page = build(tmp_path, fast_visitors())
    [item], [score] = r.items, scores_in(page)["alerts"]
    limit = item["alert"].limit
    assert "more than 50 requests in 5 minutes from one address" in page and "the page is <code>/search</code>" in page
    assert "0 of 30,240 normal requests (0%) would have been over it" in page
    saved = json.loads((tmp_path / "rules" / f"{item['name']}.json").read_text("utf-8"))
    assert saved["Statement"]["RateBasedStatement"]["Limit"] == limit.most == score["limit_requests"] == 50
    assert saved["Action"] == {"Count": {}}
    assert (score["rule_uses"], score["limit_minutes"], score["limit_uses"], score["small"]) == (None, 5, ["method", "paths"], False)
    assert "99.9.0." not in page and "/search" not in json.dumps(scores_in(page))


def test_a_limit_that_reaches_half_of_a_burst_says_so(tmp_path):
    r, _ = build(tmp_path, fast_visitors())
    a = r.items[0]["alert"]
    r.add(r.logs.con, replace(a, replay=replace(a.replay, covers=0.55)))
    assert "sent 55% of this burst, so it slows down only a part of it." in r.write().read_text("utf-8")


def test_a_small_burst_is_in_its_own_list_at_the_end_and_no_ai_looks_at_it(tmp_path):
    asked = []

    def ai(con, alert):
        asked.append(alert.flag.n)
        return Verdict("likely normal")
    r, page = build(tmp_path, [*small_visitor(), *tls_scan("scanner/1", TOOL_TLS)], ai=ai)
    assert [i["alert"].small for i in r.items] == [False, True] and asked == [120]
    held, small = page.index("scanner/1"), page.index('id="small"')
    assert held < small < page.index("/item/0/amber") and "Small bursts (1)" in page
    assert "fewer than 50 requests, and we found no safe rule or limit for it" in page
    assert [a["small"] for a in scores_in(page)["alerts"]] == [False, True]
    assert (tmp_path / "requests" / f"{r.items[1]['name']}.csv").exists()


def longer(alert, because):
    """The same burst as the last part of an attack that began the evening before."""
    f = alert.flag
    look = replace(f, window=f.window - timedelta(hours=9), n=64, role="look")
    guess = replace(f, window=f.window - timedelta(hours=1), n=380, role="guess", because=because)
    return replace(alert, flag=replace(f, role="use", because=("It has the same connection fingerprint.",)), stages=[guess, look])


def test_a_longer_attack_is_shown_as_one_timeline(tmp_path):
    r, _ = build(tmp_path, tls_scan("scanner/1", TOOL_TLS))
    r.add(r.logs.con, longer(r.items[0]["alert"], ("It asked for the same page. " + NASTY,)))
    page = r.write().read_text("utf-8")
    first, second, third = (page.index(x) for x in ("07 Jan 20:00 to 20:10, looking around: 64 requests", "04:00 to 04:10, guessing: 380 requests", "05:00 to 05:10, using what it found, this burst: 120 requests"))
    assert first < second < third and "likely link, not proof" in page
    assert "<img" not in page and "onerror=alert" in page and "99.9.0." not in page
    score = scores_in(page)["alerts"][1]
    assert (score["other_stages"], score["stage"]) == (2, "use") and "fingerprint." not in json.dumps(score)


OWN_PAGE = "This can be a new page, form or app of your own site, so check that first."


def readers():
    """Many visitors with a browser and a new fingerprint, who read a few known pages each."""
    return tls_scan(CHROME.format(140), BROWSER_TLS[:-4] + "ffff", n=120, clients=40, path=lambda i: f"/item/{i % 40}", status=200)


# Traces: AWAF-NOTES, AWAF-NO-IP
def test_what_to_check_first_is_in_the_card_as_plain_text(tmp_path, monkeypatch):
    r, page = build(tmp_path, readers())
    assert OWN_PAGE in r.items[0]["alert"].notes[0] and page.count(OWN_PAGE) == 1
    assert "<b>Check first:</b>" in page and not re.search(r"10\.\d+\.\d+\.\d+", page)
    monkeypatch.setattr(run.Alert, "notes", [NASTY])
    page = r.write().read_text("utf-8")
    assert NASTY not in page and "&lt;b&gt;" in page.split("Check first:")[1][:200]


# Traces: AWAF-NOTES
def test_nothing_to_check_first_leaves_the_words_out(made):
    assert not made[1].items[0]["alert"].notes and "Check first:" not in made[2]


# Traces: AWAF-NOTES, AWAF-REPORT
def test_visitors_like_readers_are_named_as_the_reason_for_no_rule(tmp_path):
    r, page = build(tmp_path, readers())
    a = r.items[0]["alert"]
    assert a.advice is None and a.replay.passed and a.replay.covers == 1
    said = report.no_advice(a)
    assert said == ("A rule for this traffic would have hit 0 of 30,240 normal requests, but we don't suggest it: these visitors look like normal readers, "
                    "with the name of a browser, a few requests each and nearly all of them answered normally. Such a rule could count your real visitors from now on. "
                    "If you started nothing new on your site then, it can still be an attack, such as password guessing from many addresses, so look at its requests.")
    assert said in page and "would have hit only" not in page
    assert "The requests are in <code>requests/" in page and "we know of no step" not in page


# Traces: AWAF-REPORT, AWAF-FLAG, AWAF-SLOW
@pytest.mark.parametrize("since, peak, facts, words", [
    (None, 7, {}, "120 requests in 10 minutes. The busiest 10 minutes like this in the days before had 7."),
    (None, 0, {}, "120 requests in 10 minutes. There was nothing like it in the days before."),
    (50, 7, {}, "120 requests spread over 60 minutes, too few at a time to stand out in any 10 minutes. The busiest hour like this in the days before had 7."),
    (1430, 7, {}, "120 requests spread over 24 hours, too few at a time to stand out in any 10 minutes. The busiest day like this in the days before had 7."),
    (170, 7, {}, "120 requests spread over 3 hours, too few at a time to stand out in any 10 minutes. The busiest 3 hours like this in the days before had 7."),
    (1430, 0, {}, "120 requests spread over 24 hours, too few at a time to stand out in any 10 minutes. There was nothing like it in the days before."),
    (50, 7, {"peak_minutes": 10}, "120 requests in 60 minutes. In the days before, hardly any visitor sent more than 7 in 10 minutes."),
], ids=["ten minutes", "nothing before", "hour", "day", "three hours", "nothing in a day", "copying"])
def test_the_time_that_was_counted_in_the_days_before_is_named(since, peak, facts, words):
    f = detect.Flag(DAY + timedelta(hours=5), "ua", {"ua": "tool/1"}, 2.0, 120, {"peak": peak, "unseen": 0, "errors": 0, "newagent": 0, "clients": 3} | facts, since and DAY + timedelta(hours=5, minutes=-since))
    assert report.reasons(f)[0] == words


# Traces: AWAF-REPLAY, AWAF-REPORT
def test_a_page_that_people_use_is_named_as_the_reason_for_no_rule():
    f = detect.Flag(DAY, "tmpl", {"tmpl": "/signin"}, 2.0, 50, {"peak": 5, "unseen": 0, "errors": 0, "newagent": 0, "clients": 3})
    a = run.Alert(DAY, f, None, rules.Replay(7, 1_000_000, 92, 0, 1.0, worst_page_share=1.0), 7)
    assert report.no_advice(a) == ("The closest one we tried would have hit 100% of this burst, but also 100% of the normal, answered requests to one page, or to small pages together, that your visitors use. "
                                   "Turned into a block, it would keep them away from there.")
    small = replace(a, replay=replace(a.replay, covers=0.5, worst_page_share=0.1))
    assert report.no_advice(small) == "The closest one we tried would have hit only 50% of this burst."


# Traces: AWAF-REPORT, AWAF-FLAG
def test_copying_is_compared_with_ten_minutes_of_one_visitor(tmp_path):
    readers = [(DAY - timedelta(days=d) + timedelta(hours=h, seconds=i), f"10.3.0.{h}", CHROME.format(140), "GET", f"/item/{i}", 200, None) for d in range(1, 8) for h in range(6) for i in range(400)]
    copy = [(DAY + timedelta(hours=5, seconds=10 * i / 3), "98.7.0.1", "copier/1", "GET", f"/item/{i % 400}", 200, None) for i in range(900)]
    [item] = build(tmp_path, [*readers, *copy])[0].items
    f = item["alert"].flag
    assert f.since and f.peak_minutes == 10 and "hardly any visitor sent more than 400 in 10 minutes." in report.reasons(f)[0]
    assert item["summary"]["most_in_any_10_minutes_last_week"] == 400 and "most_in_as_many_minutes_last_week" not in item["summary"]
