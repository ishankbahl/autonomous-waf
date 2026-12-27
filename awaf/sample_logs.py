# Writes the made-up AWS WAF logs of `awaf sample-logs`, the same ones each time (2026-12-27)
import gzip
import json
import pathlib
import zlib
from datetime import UTC, datetime, timedelta

FOLDER = "awaf-sample-logs"
ACCOUNT, ACL, SITE = "123456789012", "sample-acl", "EDFDVBD6EXAMPLE"
START, DAYS = datetime(2026, 12, 1, tzinfo=UTC), 9
BROWSERS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:144.0) Gecko/20100101 Firefox/144.0",
)
PAGES = ("/", "/search", "/basket", "/help", *(f"/item/{n}" for n in range(1, 41)))
SCANNER = "sample-scanner/1.0"
BURST_AT, BURST = START + timedelta(days=8, hours=19), 300


# The same number for the same words on every computer, so the files never change.
def pick(what, *words):
    return what[zlib.crc32(" ".join(map(str, words)).encode()) % len(what)]


def visits():
    rows, at, n = [], START, 0
    while at < START + timedelta(days=DAYS):
        visitor = pick(range(1, 401), "visitor", n)
        ip = f"203.0.113.{visitor}" if visitor < 201 else f"198.51.100.{visitor - 200}"
        rows.append((at, ip, pick(BROWSERS, "browser", visitor), pick(PAGES, "page", n)))
        at += timedelta(seconds=pick(range(40, 81), "wait", n) * (1 if 7 <= at.hour < 23 else 3))
        n += 1
    rows += [(BURST_AT + timedelta(seconds=n), f"192.0.2.{n % 60 + 1}", SCANNER, f"/old/{pick(range(1000), 'file', n):03}.php") for n in range(BURST)]
    return sorted(rows)


def line(n, at, ip, browser, page):
    return json.dumps({
        "timestamp": round(at.timestamp() * 1000), "formatVersion": 1, "webaclId": f"arn:aws:wafv2:us-east-1:{ACCOUNT}:global/webacl/{ACL}/11111111-2222-3333-4444-555555555555",
        "terminatingRuleId": "Default_Action", "terminatingRuleType": "REGULAR", "action": "ALLOW", "terminatingRuleMatchDetails": [], "httpSourceName": "CF", "httpSourceId": f"{ACCOUNT}:{SITE}",
        "ruleGroupList": [], "rateBasedRuleList": [], "nonTerminatingMatchingRules": [], "requestHeadersInserted": None, "responseCodeSent": None,
        "httpRequest": {"clientIp": ip, "country": "US", "headers": [{"name": "Host", "value": "shop.example.com"}, {"name": "User-Agent", "value": browser}],
                        "uri": page, "args": "", "httpVersion": "HTTP/2.0", "httpMethod": "GET", "requestId": f"sample-{n:06}"},
        "labels": []}, separators=(",", ":"))


def write(folder):
    hours: dict[datetime, list[str]] = {}
    for n, row in enumerate(visits()):
        hours.setdefault(row[0].replace(minute=0, second=0), []).append(line(n, *row))
    for hour, lines in hours.items():
        file = pathlib.Path(folder, "AWSLogs", ACCOUNT, "WAFLogs", "cloudfront", ACL, f"{hour:%Y/%m/%d/%H/%M}", f"{ACCOUNT}_waflogs_cloudfront_{ACL}_{hour:%Y%m%dT%H%MZ}_sample.log.gz")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(gzip.compress("".join(f"{text}\n" for text in lines).encode(), mtime=0))
    return len(hours), sum(len(lines) for lines in hours.values())
