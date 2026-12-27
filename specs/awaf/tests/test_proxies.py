# Traces: AWAF-PROXY, AWAF-LIMIT-ADVICE, AWAF-AWS-JSON, AWAF-TERRAFORM
import ipaddress
import json
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, TOOL_TLS

from awaf import alerts, aws_logs, cli, terraform
from bench import aws_files, aws_match

START = datetime(2026, 1, 1, tzinfo=UTC)
DAYS = 8
ALB = {"source": "ALB", "site": "123456789012-app/shop/50dc6c495c0c9188"}
MADE_UP = "6.6.6.6"

# How a request from `who` reaches the load balancer: the address that connects, and the headers it carries.
WAYS = {
    "none": lambda who, i: (who, []),
    "Cloudflare": lambda who, i: (f"172.70.1.{1 + i % 2}", [("CF-Connecting-IP", who), ("X-Forwarded-For", f"{MADE_UP}, {who}")]),
    "CloudFront": lambda who, i: (f"64.252.70.{1 + i % 2}", [("X-Forwarded-For", f"{MADE_UP}, {who}"), ("X-Amz-Cf-Id", "abc")]),
    "other": lambda who, i: (f"10.0.0.{5 + i % 2}", [("X-Forwarded-For", who)]),
}


def ask(at, who, path="/search", **kw):
    return {"ts": at, "who": who, "ua": CHROME.format(140), "method": "GET", "path": path, "status": 200, "ja4": BROWSER_TLS} | kw


def reading(step=20, days=DAYS):
    for i in range(days * 86400 // step):
        yield ask(START + timedelta(seconds=i * step), f"10.1.{i % 5}.{i % 250}", ("/", "/search", f"/item/{i}")[i % 3])


# Each day at noon 200 people search at once, so a proxy's address is busy while no visitor is.
def noon():
    for d in range(DAYS):
        for i in range(1200):
            yield ask(START + timedelta(days=d, hours=12, seconds=i), f"10.2.0.{i % 200}")


# One visitor is a little over 50 requests in 5 minutes, which is few enough for a limit of 50 to be safe.
def keen():
    return [ask(START + timedelta(days=4, hours=9, seconds=5 * i), "10.3.0.1") for i in range(53)]


def rush(n=590):
    return [ask(START + timedelta(days=DAYS - 1, hours=5, seconds=i), f"99.9.0.{i % 3}") for i in range(n)]


# Each row gets the address that connected (`ip`) and its headers, the way AWS would log it.
def sent(rows, way):
    out = []
    for i, r in enumerate(sorted(rows, key=lambda r: r["ts"])):
        ip, headers = WAYS[r.get("way", way)](r["who"], i)
        out.append(r | {"i": i, "ip": ip, "headers": headers + r.get("also", [])})
    return out


def write(folder, rows, **kw):
    groups = defaultdict(list)
    for r in rows:
        groups[r["ts"].replace(minute=0, second=0)].append(aws_files.waf(r, headers=r["headers"], **(ALB | kw)))
    for t, lines in groups.items():
        aws_files.save(folder / f"AWSLogs/123456789012/WAFLogs/us-east-2/shop/{t:%Y/%m/%d/%H}/123456789012_waflogs_us-east-2_shop_{t:%Y%m%dT%H%MZ}_ab.log.gz", lines)
    return folder


# `awaf start` over a folder of logs, and the report it made.
def start(tmp_path, monkeypatch, rows):
    pages, finish = [], cli.finish

    def kept(logs, *a, **k):
        pages.append(finish(logs, *a, **k))
        pages[-1].flooders = clients(logs, "path LIKE '/old%'")
        return pages[-1]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "finish", kept)
    cli.main(["start", str(write(tmp_path / "logs", rows)), "--no-open", "--no-ai", "--yes", "--out", str(tmp_path / "out")])
    return pages[0]


def clients(logs, where="true"):
    return {c for c, in logs.con.execute(f"SELECT DISTINCT client FROM events WHERE {where}").fetchall()}


# The address AWS counts by. For a header that is its first address, and a request without the header is not counted at all.
def counted_by(limit, r):
    if limit["AggregateKeyType"] == "IP":
        return r["ip"]
    assert limit["AggregateKeyType"] == "FORWARDED_IP"
    name = limit["ForwardedIPConfig"]["HeaderName"].lower()
    return next((v.split(",")[0].strip() for k, v in r["headers"] if k.lower() == name), None)


def over_in_aws(rows, statement):
    limit, seen, over = statement["RateBasedStatement"], defaultdict(deque), 0
    for r in rows:
        who = counted_by(limit, r)
        if who is None or not aws_match.matches(statement, r):
            continue
        times = seen[who]
        times.append(r["ts"])
        while times[0] <= r["ts"] - timedelta(seconds=limit["EvaluationWindowSec"]):
            times.popleft()
        over += len(times) > limit["Limit"]
    return over


@pytest.mark.parametrize("way,key", [("none", "IP"), ("other", "IP"), ("Cloudflare", "CF-Connecting-IP")])
def test_a_limit_counts_in_aws_what_the_replay_counted(tmp_path, monkeypatch, way, key):
    rows = sent([*reading(), *noon(), *keen(), *rush()], way)
    page = start(tmp_path, monkeypatch, rows)
    limits = [i for i in page.items if i["alert"].limit]
    if way == "other":
        # Everybody shares two addresses, so no limit on an address is safe.
        assert not limits
        return
    item, = limits
    statement = json.loads(item["aws"])["Statement"]
    before = [r for r in rows if r["ts"] < START + timedelta(days=DAYS - 1)]
    assert (item["alert"].limit.most, item["alert"].replay.normal_hits, over_in_aws(before, statement)) == (50, 3, 3)
    limit = statement["RateBasedStatement"]
    name = f" in the {key} header" if key != "IP" else ""
    assert limit.get("ForwardedIPConfig") == ({"HeaderName": key, "FallbackBehavior": "NO_MATCH"} if name else None)
    code = (tmp_path / "out/rules" / f"{item['name']}.tf").read_text(encoding="utf-8")
    assert f'aggregate_key_type = "{"FORWARDED_IP" if name else "IP"}"' in " ".join(code.split())
    assert ('header_name = "CF-Connecting-IP"' in " ".join(code.split())) == bool(name)
    words = f"more than 50 requests in 5 minutes from one address{name}"
    assert f"<b>{words}</b>" in (tmp_path / "out/report.html").read_text(encoding="utf-8")
    assert f"{words}, only where the method is GET" in alerts.rule(item, tmp_path)


# Behind CloudFront AWS would count by the address a visitor wrote. Somebody who can go around Cloudflare can write one too.
@pytest.mark.parametrize("way,around,why,step,look", [
    ("CloudFront", 0, "the first address in the X-Forwarded-For header", "Put a web ACL on the CloudFront distribution itself", "let the IP set look at the last address in the X-Forwarded-For header"),
    ("Cloudflare", 5, "without going through Cloudflare", "Let only Cloudflare reach your site", "let the IP set look at the CF-Connecting-IP header"),
])
def test_no_limit_is_given_where_a_visitor_can_choose_what_aws_counts(tmp_path, monkeypatch, way, around, why, step, look):
    past = [ask(START + timedelta(days=2, hours=i), f"10.4.0.{i}", way="none") for i in range(around)]
    page = start(tmp_path, monkeypatch, sent([*reading(), *noon(), *keen(), *rush(), *past], way))
    # Each of the three visitors is a burst of its own, and the same rule was turned down for all of them.
    assert [i["alert"].advice for i in page.items] == [None] and not list((tmp_path / "out/rules").glob("awaf-2*"))
    told = page.items[0]["alert"]
    assert sorted(f.keys["client"] for f in (told.flag, *told.again)) == ["99.9.0.0", "99.9.0.1", "99.9.0.2"]
    cards = (tmp_path / "out/report.html").read_text(encoding="utf-8").split("No safe rule or limit")[1:]
    assert len(cards) == 1
    for text in [alerts.rule(i, tmp_path) for i in page.items] + cards:
        assert why in text and step in text
    assert all(look in card for card in cards)


def test_behind_cloudfront_only_the_address_it_added_is_believed(tmp_path):
    login = [ask(START + timedelta(days=4, hours=5, seconds=i), f"99.9.0.{i % 3}", "/login", also=[("CF-Connecting-IP", f"7.7.{i % 200}.1")]) for i in range(600)]
    logs = aws_logs.load(write(tmp_path, sent([*reading(300, 5), *login], "CloudFront")))
    assert clients(logs, "path = '/login'") == {"99.9.0.0", "99.9.0.1", "99.9.0.2"}
    assert clients(logs, "path <> '/login'") == {r["who"] for r in reading(300, 5)}
    assert logs.facts["behind_proxy"] is True


@pytest.mark.parametrize("header", ["CF-Connecting-IP", "X-Forwarded-For", "X-Amz-Cf-Id"])
def test_a_flood_with_a_made_up_header_hides_nothing(tmp_path, monkeypatch, header):
    quiet = list(reading(60))
    n = len(quiet) * 11 // 10
    flood = [ask(START + timedelta(days=DAYS - 1, hours=5, seconds=i // 4), f"99.9.0.{i % 2}", f"/old{i % 700}x.php", status=404, ja4=TOOL_TLS, also=[(header, f"7.{i % 200}.{i % 250}.1")]) for i in range(n)]
    page = start(tmp_path, monkeypatch, sent([*quiet, *flood], "none"))
    assert page.logs.facts["behind_proxy"] is False
    assert page.flooders == {"99.9.0.0", "99.9.0.1"}
    assert [i["alert"].rule.ja4 for i in page.items] == [TOOL_TLS]


# The addresses are Cloudflare's own, so a flood sent through it can't be told from its customers. One day of it still changes nothing.
@pytest.mark.parametrize("way,flood_way", [("none", "Cloudflare"), ("Cloudflare", "none")])
def test_one_day_does_not_decide_what_is_in_front(tmp_path, way, flood_way):
    quiet = list(reading(300, 5))
    flood = [ask(START + timedelta(days=4, seconds=20 * i), f"99.9.0.{i % 2}", "/flood", way=flood_way) for i in range(2 * len(quiet))]
    logs = aws_logs.load(write(tmp_path, sent([*quiet, *flood], way)))
    assert logs.facts["behind_proxy"] is (way == "Cloudflare")
    assert clients(logs, "path <> '/flood'") == {r["who"] for r in quiet}
    assert clients(logs, "path = '/flood'") == ({"99.9.0.0", "99.9.0.1"} if way == "Cloudflare" else {"172.70.1.1", "172.70.1.2"})


# A web ACL on a CloudFront distribution that has Cloudflare in front sees Cloudflare's address too.
def test_a_firewall_on_cloudfront_believes_cloudflare_as_well(tmp_path):
    logs = aws_logs.load(write(tmp_path, sent(reading(300, 5), "Cloudflare"), source="CF", site="123456789012:EDFDVBD6EXAMPLE"))
    assert clients(logs) == {r["who"] for r in reading(300, 5)}


def test_a_proxy_that_awaf_does_not_know_is_said_out_loud(tmp_path):
    logs = aws_logs.load(write(tmp_path, sent(reading(300, 5), "other")))
    assert clients(logs) == {"10.0.0.5", "10.0.0.6"}
    told, = (n for n in logs.notes if n["name"] == "proxy_unknown")
    assert "it counts the address that connected" in told["what"] and "many visitors share its address" in told["next"]


# Every edge of every published range, and the addresses just outside it.
def test_the_published_ranges_are_read_to_the_last_address(tmp_path):
    from awaf import proxies
    own = {name: [ipaddress.ip_network(c) for c in ranges.split()] for name, ranges in proxies.RANGES.items()}
    assert {name: len(nets) for name, nets in own.items()} == {"Cloudflare": 22, "CloudFront": 85}
    edges = {ipaddress.ip_address(int(n[k]) + d) if n.version == 4 else ipaddress.IPv6Address(int(n[k]) + d) for nets in own.values() for n in nets for k, d in ((0, 0), (0, -1), (-1, 0), (-1, 1))}
    more = [ipaddress.ip_address(x) for x in ("2606:4700::1", "2606:4700:0:1::", "2600:9000::1000:5", "::ffff:172.70.1.1", "127.0.0.1")]
    rows, want = [], {}
    for n, ip in enumerate([*sorted(edges, key=str), *more]):
        front = next((name for name, nets in own.items() if any(ip in net for net in nets)), None)
        want[f"/{n}"] = {"Cloudflare": "1.1.1.1", "CloudFront": "2.2.2.2", None: None}[front]
        text = ip.exploded if n % 2 and ip.version == 6 else str(ip)
        rows.append(ask(START + timedelta(seconds=n), "", f"/{n}") | {"i": n, "ip": text, "headers": [("CF-Connecting-IP", "1.1.1.1"), ("X-Forwarded-For", "2.2.2.2")]})
    con = aws_logs.store.connect()
    write(tmp_path, rows)
    aws_logs.read_waf(con, [str(p) for p in tmp_path.rglob("*.gz")])
    got = dict(con.execute("SELECT path, via.visitor FROM waf").fetchall())
    assert len(want) > 300 and got == want


# awaf 0.2.0 kept only whether there was a proxy, so its saved data can't say what AWS would have to count.
def test_saved_data_from_an_older_version_gets_no_limit(tmp_path):
    from awaf import aws_rules, proxies
    from awaf.rules import Limit, Rule
    con = aws_logs.store.connect()
    write(tmp_path, sent(reading(3600, 1), "Cloudflare"))
    aws_logs.read_waf(con, [str(p) for p in tmp_path.rglob("*.gz")])
    seen = con.execute(f"SELECT DISTINCT client FROM ({aws_logs.visits_sql('waf', True)})", [ALB["site"]]).fetchall()
    assert {c for c, in seen} == {r["who"] for r in reading(3600, 1)}
    for behind in (True, False):
        fits = aws_rules.fits_for({"behind_proxy": behind})
        assert fits(Limit(50)) is not behind and fits(Rule(method="GET", paths=("/search",)))
        assert ("awaf watch --forget" in proxies.no_limit({"behind_proxy": behind})) is behind


# `awaf watch` reads new logs for weeks, so what was true in its first week can change.
def test_watching_stops_giving_limits_once_somebody_goes_around_cloudflare(tmp_path):
    from awaf import aws_rules, kept
    from awaf.rules import Limit
    today = datetime(2026, 1, 1 + DAYS)
    write(tmp_path / "logs", sent(reading(600), "Cloudflare"))
    k = kept.begin(aws_logs.load(tmp_path / "logs", db=tmp_path / "watch.duckdb", until=today), today, today, [])
    for n, (way, can) in enumerate([("Cloudflare", True), ("none", False), ("Cloudflare", False)]):
        k.add(write(tmp_path / "logs" / str(n), sent([ask(today.replace(tzinfo=UTC) + timedelta(hours=n), "10.9.9.9")], way)), today.date())
        assert aws_rules.fits_for(k.get("facts"))(Limit(50)) is can
    k.con.close()


# awaf 0.2.0 saw no proxy in front of a CloudFront distribution, also when every address in the logs was Cloudflare's.
# Traces: AWAF-PROXY, AWAF-RESTART
@pytest.mark.parametrize("way,flood_way,behind,can", [
    ("none", "none", False, True), ("none", "Cloudflare", False, True), ("Cloudflare", "none", False, False), ("Cloudflare", "none", True, False)])
def test_a_week_saved_by_an_older_version_gets_a_limit_only_without_a_proxy(tmp_path, monkeypatch, way, flood_way, behind, can):
    from awaf import aws_rules, kept, proxies
    from awaf.rules import Limit
    today, db = datetime(2026, 1, 1 + DAYS), tmp_path / "watch.duckdb"
    if not behind:
        monkeypatch.setattr(proxies, "in_front", lambda *a: "")
    flood = [r | {"way": flood_way} for r in rush(3000)]
    write(tmp_path / "logs", sent([*reading(600), *flood], way), source="CF", site="123456789012:EDFDVBD6EXAMPLE")
    k = kept.begin(aws_logs.load(tmp_path / "logs", db=db, until=today), today, today, [])
    k.set(proxy=behind, facts={n: v for n, v in k.get("facts").items() if n not in ("proxy", "limit_by")} | {"behind_proxy": behind})
    k.con.close()
    for _ in range(2):
        k = kept.reopen(db, tmp_path / "logs")
        facts = k.get("facts")
        assert aws_rules.fits_for(facts)(Limit(50)) is can and ("awaf watch --forget" in proxies.no_limit(facts)) is not can
        k.con.close()


def test_terraform_refuses_a_limit_key_it_does_not_know():
    with pytest.raises(terraform.DoesNotFit):
        terraform.statement({"RateBasedStatement": {"Limit": 50, "EvaluationWindowSec": 300, "AggregateKeyType": "FORWARDED_IP", "ForwardedIPConfig": {"HeaderName": "X", "FallbackBehavior": "NO_MATCH", "More": 1}}}, terraform.LEVELS)
