"""A fake AWS on this machine for `awaf watch`: starts a burst and checks the message that comes out (2026-12-27)."""
import argparse
import hashlib
import json
import logging
import pathlib
import re
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from io import BytesIO

import boto3

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from bench import aws_files

HERE = "127.0.0.1"
WAF_LOGS, ACCESS_LOGS = "aws-waf-logs-shop", "shop-access-logs"
TOOL, REQUESTS = "scanner/1.0", 300
BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140 Safari/537.36"
BROWSER_TLS, TOOL_TLS = "t13d1516h2_8daaf6152771_02713d6af862", "t13d190900_9dc949149365_97f8aa674fc9"
FIVE, TEN, HOUR, DAY = timedelta(minutes=5), timedelta(minutes=10), timedelta(hours=1), timedelta(days=1)
WAF_DELAY, ACCESS_DELAY = timedelta(minutes=6), timedelta(minutes=80)
READ_ONLY = re.compile("Get|List|Describe|Filter")


def now():
    return datetime.now(UTC)


def floor(t, step):
    return t - (t - datetime.min.replace(tzinfo=UTC)) % step


class Front:
    """Writes down every request awaf makes, and fills the two gaps moto has."""

    def __init__(self, moto):
        self.moto, self.calls, self.first, self.acl = moto, [], None, None

    def ask(self, environ, body, **changes):
        answer = {}
        asked = {**environ, **changes, "wsgi.input": BytesIO(body), "CONTENT_LENGTH": str(len(body))}
        data = b"".join(self.moto(asked, lambda status, headers, exc_info=None: answer.update(status=status, headers=headers)))
        return answer["status"], [h for h in answer["headers"] if h[0].lower() != "content-length"], data

    def __call__(self, environ, start_response):
        self.first = self.first or now()
        body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
        method, path = environ["REQUEST_METHOD"], environ["PATH_INFO"]
        signed = re.search(r"Credential=[^/]+/\d+/[^/]+/([^/]+)/", environ.get("HTTP_AUTHORIZATION", ""))
        action = re.search(rb"(?:^|&)Action=(\w+)", body)
        named = environ.get("HTTP_X_AMZ_TARGET", "").rpartition(".")[2] or (action[1].decode() if action else "")
        self.calls.append((signed[1] if signed else "unsigned", method, named, path))
        if named == "ListLoggingConfigurations":
            # moto only finds a CloudFront web ACL's settings when it is asked for the regional ones.
            want = json.loads(body)
            status, headers, data = self.ask(environ, json.dumps(want | {"Scope": "REGIONAL"}).encode())
            part = ":global/" if want["Scope"] == "CLOUDFRONT" else ":regional/"
            data = json.dumps({"LoggingConfigurations": [c for c in json.loads(data)["LoggingConfigurations"] if part in c["ResourceArn"]]}).encode()
        elif "/distributionsByWebACLId/" in path and path.endswith(self.acl):
            # moto has no such list, but this account has one distribution and it uses this web ACL.
            everything = path.partition("/distributionsByWebACLId/")[0] + "/distribution"
            status, headers, data = self.ask(environ, b"", PATH_INFO=everything, RAW_URI=everything, REQUEST_URI=everything)
        else:
            status, headers, data = self.ask(environ, body)
        start_response(status, [*headers, ("Content-Length", str(len(data)))])
        return [data]

    def writes(self):
        """Requests that could change something: any verb that is not a reading one."""
        return [c for c in self.calls if not (READ_ONLY.match(c[2]) if c[2] else c[1] in ("GET", "HEAD"))]


class Hook:
    """The web address that awaf sends its messages to."""

    def __init__(self):
        self.got = []

    def __call__(self, environ, start_response):
        self.got.append((now(), json.loads(environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"])))))
        start_response("200 OK", [("Content-Length", "0")])
        return [b""]


class Account:
    """One site behind CloudFront and a web ACL, with a week of quiet traffic in its logs."""

    def __init__(self, port):
        keys = {"endpoint_url": f"http://{HERE}:{port}", "aws_access_key_id": "owner", "aws_secret_access_key": "owner", "region_name": "us-east-1"}
        self.s3, waf, cdn = (boto3.client(name, **keys) for name in ("s3", "wafv2", "cloudfront"))
        for bucket in (WAF_LOGS, ACCESS_LOGS):
            self.s3.create_bucket(Bucket=bucket)
        self.acl = waf.create_web_acl(Name=aws_files.ACL, Scope="CLOUDFRONT", DefaultAction={"Allow": {}},
                                      VisibilityConfig={"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False, "MetricName": "shop"})["Summary"]["ARN"]
        waf.put_logging_configuration(LoggingConfiguration={"ResourceArn": self.acl, "LogDestinationConfigs": [f"arn:aws:s3:::{WAF_LOGS}"]})
        origin = {"Id": "o", "DomainName": "origin.example.com", "CustomOriginConfig": {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only"}}
        self.site = cdn.create_distribution(DistributionConfig={
            "CallerReference": "1", "Comment": "", "Enabled": True, "WebACLId": self.acl, "Aliases": {"Quantity": 1, "Items": ["shop.example.com"]}, "Origins": {"Quantity": 1, "Items": [origin]},
            "Logging": {"Enabled": True, "IncludeCookies": False, "Bucket": f"{ACCESS_LOGS}.s3.amazonaws.com", "Prefix": "cdn/"},
            "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "https-only", "MinTTL": 0,
                                     "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}}}})["Distribution"]["Id"]
        self.put, self.burst = {}, None
        self.waf_until = self.access_until = floor(now(), DAY) - 8 * DAY

    def rows(self, first, last):
        """One request every five minutes, plus the burst once its time is known."""
        out = []
        for n in range((last - first) // FIVE):
            t = first + FIVE * n
            i = int(t.timestamp()) // 300
            out.append({"ts": t, "ip": f"10.1.0.{i % 250}", "ua": BROWSER, "path": ("/", "/search", f"/item/{i}")[i % 3], "status": 200, "ja4": BROWSER_TLS, "method": "GET", "i": i})
        for i in range(REQUESTS if self.burst else 0):
            t = self.burst + timedelta(seconds=i)
            if first <= t < last:
                out.append({"ts": t, "ip": f"99.9.0.{i % 60}", "ua": TOOL, "path": f"/old{chr(97 + i % 26)}{chr(97 + i // 26)}.php", "status": 404, "ja4": TOOL_TLS, "method": "GET", "i": -i - 1})
        return sorted(out, key=lambda r: r["ts"])

    def publish(self, until):
        """Adds the log files that AWS would have finished by this time."""
        waf_until = max(self.waf_until, floor(until - WAF_DELAY, FIVE) + FIVE)
        access_until = max(self.access_until, floor(until - ACCESS_DELAY, HOUR) + HOUR)
        with tempfile.TemporaryDirectory() as folder:
            waf, access = pathlib.Path(folder, "waf"), pathlib.Path(folder, "access")
            aws_files.write_waf(waf, self.rows(self.waf_until, waf_until), site=f"{aws_files.ACCOUNT}:{self.site}")
            aws_files.write_access(access, self.rows(self.access_until, access_until), "tsv")
            files = [(WAF_LOGS, p.relative_to(waf).as_posix(), p.read_bytes()) for p in waf.rglob("*.gz")]
            files += [(ACCESS_LOGS, p.relative_to(access).as_posix().replace("EDFDVBD6EXAMPLE", self.site), p.read_bytes()) for p in access.rglob("*.gz")]
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda f: self.s3.put_object(Bucket=f[0], Key=f[1], Body=f[2]), files))
        self.put |= {(bucket, key): hashlib.md5(data, usedforsecurity=False).hexdigest() for bucket, key, data in files}
        self.waf_until, self.access_until = waf_until, access_until
        return len(files)

    def stored(self):
        return {(bucket, o["Key"]): o["ETag"].strip('"') for bucket in (WAF_LOGS, ACCESS_LOGS)
                for page in self.s3.get_paginator("list_objects_v2").paginate(Bucket=bucket) for o in page.get("Contents", [])}


def wrong_with(message, site, burst, name=None):
    """What a person would miss, or should never see, in the message about the burst. A settings file gives the site a name."""
    text, minutes = message["title"] + "\n" + message["text"], f"{burst:%H:%M} to {burst + TEN:%H:%M} UTC"
    wrong = [f"it does not say {part!r}" for part in (name or site, minutes, TOOL, "60 visitors", "Nothing was blocked") if part not in text]
    if (told := message.get("finding", {}).get("site")) != (logged := f"{aws_files.ACCOUNT}:{site}"):
        wrong.append(f"its finding is about the site {told!r}, not {logged!r}")
    count = re.search(r"([\d,]+) requests in 10 minutes", message["title"])
    if not count or not REQUESTS <= int(count[1].replace(",", "")) <= REQUESTS + 2:
        wrong.append(f"its title does not give the {REQUESTS} requests")
    if message["confirmed"] is not False:
        wrong.append("it calls the burst confirmed although nobody reviewed it")
    if aws_files.SECRET in json.dumps(message):
        wrong.append("it holds a cookie or a query value from the logs")
    return wrong


def wait_for_burst(front, hook, account, end):
    while now() < end:
        if front.first:
            if not account.burst:
                account.burst = floor(front.first, TEN)
                print(f"The first request came at {front.first:%H:%M:%S}. The burst starts at {account.burst:%H:%M} UTC.", flush=True)
            account.publish(now())
        for when, message in list(hook.got):
            if message["type"] in ("burst", "more"):
                return when, message
        time.sleep(1)
    sys.exit(f"Failed: no message about the burst. {len(front.calls)} requests came in, and these messages: {[m['title'] for _, m in hook.got]}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--minutes", type=int, default=40, help="how long to wait for the message")
    p.add_argument("--port", type=int, default=4566, help="port of the fake AWS; the next two are used too")
    p.add_argument("--name", help="the name that awaf's settings file gives this firewall, if there is such a file")
    args = p.parse_args()
    # Loaded only here, so the tests can use the check above without moto.
    from moto.moto_server.werkzeug_app import DomainDispatcherApplication, create_backend_app
    from werkzeug.serving import make_server
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    moto = DomainDispatcherApplication(create_backend_app)
    front, hook = Front(moto), Hook()
    for app, port in ((front, args.port), (hook, args.port + 1), (moto, args.port + 2)):
        threading.Thread(target=make_server(HERE, port, app, threaded=True).serve_forever, daemon=True).start()
    account = Account(args.port + 2)
    front.acl = account.acl
    print(f"Ready: a fake AWS with {account.publish(floor(now(), DAY))} log files on http://{HERE}:{args.port}, messages to http://{HERE}:{args.port + 1}/hook", flush=True)
    when, message = wait_for_burst(front, hook, account, now() + timedelta(minutes=args.minutes))
    print(json.dumps(message, indent=2), flush=True)
    wrong = [f"The message is wrong: {w}." for w in wrong_with(message, account.site, account.burst, args.name)] + [f"awaf tried to write: {w}." for w in front.writes()]
    if hook.got[0][1]["type"] != "start":
        wrong.append("The first message was not the one that says watching has begun.")
    if account.stored() != account.put:
        wrong.append("The files in the fake AWS are not the ones that were put there.")
    kinds = sorted({f"{service}:{named or method}" for service, method, named, _ in front.calls})
    print(f"{len(front.calls)} requests: {', '.join(kinds)}", flush=True)
    if wrong:
        sys.exit("Failed: " + " ".join(wrong))
    print(f"Passed: the message about {REQUESTS} requests from {TOOL} came {(when - account.burst).total_seconds() / 60:.0f} minutes after the burst began. "
          f"All {len(front.calls)} requests to the fake AWS only read, and its {len(account.put)} log files are unchanged. "
          "The fake AWS is moto, a real web server that awaf's own signed requests reach. Two lists that moto lacks or gets wrong "
          "(sites of a web ACL, log settings of a CloudFront web ACL) are filled in from moto's own data.", flush=True)


if __name__ == "__main__":
    main()
