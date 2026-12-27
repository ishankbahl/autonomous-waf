# Traces: AWAF-PROXY
import ipaddress
from collections import defaultdict
from datetime import UTC, datetime, timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, TOOL_TLS

from awaf import aws_logs, cli
from bench import aws_files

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
