# Traces: AWAF-READONLY, AWAF-EASY-START, AWAF-MESSAGES
import builtins
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from botocore import exceptions as problems
from botocore.parsers import QueryParser
from conftest import BROWSER_TLS, CHROME, TOOL_TLS
from fake_aws import ACCESS_BUCKET, ACCOUNT, ACL, BALANCER, DIST, FIREWALL_BUCKET, FakeAws, acl_arn

from awaf import aws_setup, claude_code, cli, messages, review
from bench import aws_files

TODAY = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
DAYS = 9
S3 = f"arn:aws:s3:::{FIREWALL_BUCKET}"


class Noon(datetime):
    # The made-up logs are dated once, so a run that passes midnight needs the same day all through.
    @classmethod
    def now(cls, tz=None):
        return TODAY + timedelta(hours=12)


@pytest.fixture(autouse=True)
def same_day(monkeypatch):
    monkeypatch.setattr(aws_setup, "datetime", Noon)


def traffic(days=DAYS):
    rows = []
    for i in range(days * 288):
        t = TODAY - timedelta(days=days) + timedelta(minutes=5 * i)
        rows.append({"ts": t, "ip": f"10.1.0.{i % 250}", "ua": CHROME.format(140), "path": ("/", "/search", f"/item/{i}")[i % 3], "status": 200, "ja4": BROWSER_TLS})
    at = TODAY - timedelta(hours=5)
    rows += [{"ts": at + timedelta(seconds=i), "ip": f"99.9.0.{i % 60}", "ua": "scanner/1.0", "path": f"/old{chr(97 + i % 26)}{chr(97 + i // 26)}.php", "status": 404, "ja4": TOOL_TLS} for i in range(300)]
    return [r | {"i": i, "method": "GET"} for i, r in enumerate(sorted(rows, key=lambda r: r["ts"]))]


@pytest.fixture(scope="session")
def files(tmp_path_factory):
    root, rows = tmp_path_factory.mktemp("made"), traffic()
    aws_files.write_waf(root / "waf", rows, minutes=60)
    aws_files.write_waf(root / "waf-alb", rows, minutes=60, source="ALB", site=f"123456789012-{BALANCER}")
    for shape in ("tsv", "json", "alb"):
        aws_files.write_access(root / shape, rows, shape)
    return root


@pytest.fixture
def cloud(files, monkeypatch, tmp_path):
    fake = FakeAws()
    fake.firewall(S3)
    fake.upload(FIREWALL_BUCKET, files / "waf")
    fake.legacy = {"Enabled": True, "IncludeCookies": False, "Bucket": f"{ACCESS_BUCKET}.s3.amazonaws.com", "Prefix": "cdn/"}
    fake.upload(ACCESS_BUCKET, files / "tsv")
    monkeypatch.setattr(aws_setup.boto3, "Session", fake.session)
    monkeypatch.chdir(tmp_path)
    return fake


def answers(monkeypatch, *typed):
    left = list(typed)

    def read(prompt=""):
        print(prompt)
        if not left:
            raise EOFError
        return left.pop(0)
    monkeypatch.setattr(builtins, "input", read)


def start(*args):
    return cli.main(["start", "--no-open", *args])


def test_demo_leaves_a_real_report_alone(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "awaf-report").mkdir()
    (tmp_path / "awaf-report/report.html").write_text("mine", encoding="utf-8")
    assert not cli.main(["demo", "--no-open"])
    assert (tmp_path / "awaf-report/report.html").read_text(encoding="utf-8") == "mine"
    assert "a university library (demo)" in (tmp_path / "awaf-demo/report.html").read_text(encoding="utf-8")


def scores(tmp_path):
    return json.loads((tmp_path / "awaf-report/scores.json").read_text(encoding="utf-8"))


def alerts(tmp_path):
    return len(list((tmp_path / "awaf-report/rules").glob("awaf-2*.json")))


def only_read(fake):
    assert {(s, op) for s, op, _ in fake.calls} <= set(aws_setup.READS)


def test_cloudfront_site_goes_from_nothing_to_a_report(cloud, monkeypatch, tmp_path, capsys):
    answers(monkeypatch, "3", "y")
    assert start() == 0
    said = capsys.readouterr().out
    assert "This copies 9 days" in said and "Nothing in AWS is changed" in said
    assert f"s3://{ACCESS_BUCKET} ({DIST})" in said
    assert alerts(tmp_path) == 1
    only_read(cloud)


# Traces: AWAF-SCORES
def test_the_summary_has_counts_and_nothing_private(cloud, tmp_path, capsys):
    assert start("--yes", "--no-ai", "--summary", "counts.json") == 0
    text = (tmp_path / "counts.json").read_text(encoding="utf-8")
    told = json.loads(text)
    assert len(told["alerts"]) == 1 and told["run"]["files"] > 0 and told["run"]["megabytes"] > 0 and told["run"]["ai"] == {"asked": "nobody"}
    private = [DIST, FIREWALL_BUCKET, ACCESS_BUCKET, "99.9.0.", "10.1.0.", "scanner", ".php", "/item", tmp_path.name, ACL, ACCOUNT]
    assert [p for p in private if p in text] == []
    assert "counts.json" in capsys.readouterr().out


def test_load_balancer_site_goes_from_nothing_to_a_report(files, monkeypatch, tmp_path, capsys):
    fake = FakeAws()
    fake.firewall(S3 + "/team", "us-east-2", "regional")
    for key, data in {p.relative_to(files / "waf-alb").as_posix(): p.read_bytes() for p in (files / "waf-alb").rglob("*.gz")}.items():
        fake.buckets.setdefault(FIREWALL_BUCKET, {})["team/" + key.replace("/cloudfront/", "/us-east-2/")] = data
    fake.balancer = [{"Key": "access_logs.s3.enabled", "Value": "true"}, {"Key": "access_logs.s3.bucket", "Value": ACCESS_BUCKET}, {"Key": "access_logs.s3.prefix", "Value": "lb"}]
    fake.upload(ACCESS_BUCKET, files / "alb", "lb/")
    monkeypatch.setattr(aws_setup.boto3, "Session", fake.session)
    monkeypatch.chdir(tmp_path)
    assert start("--yes") == 0
    assert f"s3://{ACCESS_BUCKET} (shop)" in capsys.readouterr().out
    assert alerts(tmp_path) == 1
    only_read(fake)


@pytest.mark.parametrize("suffix", ["", "{DistributionId}/{yyyy}/{MM}/{dd}/{HH}"])
def test_new_style_cloudfront_logs_are_found(cloud, files, monkeypatch, tmp_path, suffix):
    cloud.legacy = {"Enabled": False, "IncludeCookies": False, "Bucket": "", "Prefix": ""}
    cloud.deliveries = [{"to": f"arn:aws:s3:::{ACCESS_BUCKET}", "format": "json", "s3": {"enableHiveCompatiblePath": False} | ({"suffixPath": suffix} if suffix else {})}]
    cloud.buckets[ACCESS_BUCKET] = {}
    for path in (files / "json").rglob("*.gz"):
        day = re.search(r"(\d{4})-(\d\d)-(\d\d)-(\d\d)", path.name)
        folder = suffix and "/".join([DIST, *day.groups()]) + "/"
        cloud.buckets[ACCESS_BUCKET][f"AWSLogs/{aws_files.ACCOUNT}/CloudFront/{folder}{path.name}"] = path.read_bytes()
    assert start("--yes") == 0
    assert list((tmp_path / "awaf-data/shop-acl/logs/access").glob(f"{DIST}.*.gz"))
    assert alerts(tmp_path) == 1


def test_firewall_logs_in_cloudwatch(cloud, files, tmp_path, capsys):
    group = f"arn:aws:logs:us-east-1:{aws_files.ACCOUNT}:log-group:aws-waf-logs-shop"
    cloud.logging[acl_arn()]["LogDestinationConfigs"] = [group]
    cloud.groups["aws-waf-logs-shop"] = [aws_files.waf(r) for r in traffic()]
    assert start("--yes", "--days", "9") == 0
    assert "size not known" in capsys.readouterr().out
    assert alerts(tmp_path) == 1
    only_read(cloud)


@pytest.mark.parametrize("typed", [["3", "n"], []], ids=["no", "no keyboard"])
def test_saying_no_copies_nothing(cloud, monkeypatch, tmp_path, capsys, typed):
    answers(monkeypatch, *typed)
    assert start() == 1
    assert messages.STOPS["copy_said_no"][0] + "\nNext: Run `awaf start` again" in capsys.readouterr().out
    assert "GetObject" not in {op for _, op, _ in cloud.calls}
    assert not (tmp_path / "awaf-data").exists()


def test_fewer_days_can_be_typed(cloud, monkeypatch, tmp_path, capsys):
    answers(monkeypatch, "99", "5", "y")
    assert start("--no-ai") == 0
    said = capsys.readouterr().out
    assert "Pick a number from 4 to 8." in said and "This copies 5 days" in said
    assert len({p.name[:10] for p in (tmp_path / "awaf-data/shop-acl/logs/waf").iterdir()}) == 5


# Traces: AWAF-CLAUDE-CODE
def test_the_ai_question_is_asked_again_when_the_chosen_way_is_not_ready(cloud, monkeypatch, tmp_path, capsys):
    asked = []

    def not_there():
        raise messages.Stop("no_claude_code")
    monkeypatch.setattr(claude_code, "signed_in", not_there)
    monkeypatch.setattr(review, "review", lambda con, a, ask=None, failed=None: asked.append(a) or review.Verdict("likely attack", "high", 0.9))
    signed_in = SimpleNamespace(Anthropic=lambda **_: SimpleNamespace(models=SimpleNamespace(list=lambda limit: [])), AnthropicError=OSError)
    monkeypatch.setitem(sys.modules, "anthropic", signed_in)
    answers(monkeypatch, "1", "2", "y")
    assert start() == 0
    said = capsys.readouterr().out
    assert said.count(cli.AI_QUESTION) == 2 and messages.STOPS["no_claude_code"][0].split("{")[0] in said
    assert len(asked) == 1 and "confirmed 1 of them" in said


# Traces: AWAF-MESSAGES
def test_unfinished_ai_checks_say_what_to_do(cloud, monkeypatch, capsys):
    def fails(role, data):
        raise review.NoAnswer("Claude gave no usable answer")
    monkeypatch.setattr(cli, "ai_reviewer", lambda args, told=False: review.Reviewers(fails))
    assert start("--yes", "--claude-code") == 0
    assert "did not finish 1 of them: Claude gave no usable answer.\nNext: Run the same command again, or use `--no-ai` to leave the AI out." in capsys.readouterr().out


# Traces: AWAF-OFFLINE
@pytest.mark.parametrize("args,typed", [(["--yes"], []), (["--no-ai"], ["y"]), ([], ["3", "y"])], ids=["yes", "no ai", "typed"])
def test_no_ai_is_asked_unless_the_person_chose_it(cloud, monkeypatch, capsys, args, typed):
    def never(*args, **kwargs):
        raise AssertionError("the AI was asked")
    monkeypatch.setattr(claude_code, "signed_in", never)
    monkeypatch.setattr(review, "ask_api", never)
    answers(monkeypatch, *typed)
    assert start(*args) == 0
    assert cli.AI_OFF in capsys.readouterr().out


# Traces: AWAF-EASY-START
@pytest.mark.parametrize("gigabytes, files, group, says", [
    (0.001, 12, None, "at most about $0.01"),
    (200, 1_000_000, None, "at most about $18.40"),
    (0, 0, "aws-waf-logs-shop", "The cost isn't known"),
])
def test_the_question_says_what_the_copy_can_cost(gigabytes, files, group, says):
    day = datetime(2026, 12, 1, tzinfo=UTC).date()
    each = aws_setup.File("logs", "k", int(gigabytes * 1024**3 / files) if files else 0, day, "n")
    plan = aws_setup.Plan(None, [aws_setup.Source("Firewall logs", "somewhere", "us-east-1", [each] * files, group)], [day], [])
    told = aws_setup.describe(plan, "awaf-data")
    assert says in told and "$0.09 a GB" in told and "Nothing in AWS is changed" in told


def test_a_second_run_copies_only_what_is_missing(cloud, tmp_path):
    assert start("--yes") == 0
    copied = sorted((tmp_path / "awaf-data/shop-acl/logs").rglob("*.gz"))
    copied[5].unlink()
    before = len(cloud.calls)
    assert start("--yes") == 0
    assert [op for _, op, _ in cloud.calls[before:]].count("GetObject") == 1


# Traces: AWAF-HOSTILE-FILES
def test_a_file_name_in_the_bucket_cannot_choose_where_the_copy_goes(cloud, tmp_path):
    renamed = {f"{key.rpartition('/')[0]}/../../../../../{key.rpartition('/')[2]}": body for key, body in cloud.buckets[FIREWALL_BUCKET].items()}
    cloud.buckets[FIREWALL_BUCKET] = renamed
    assert start("--yes") == 0
    copies = list(tmp_path.rglob("*.gz"))
    assert {c.parent for c in copies} == {tmp_path / "awaf-data/shop-acl/logs/waf", tmp_path / "awaf-data/shop-acl/logs/access"}
    assert all(re.search(r"[.-][0-9a-f]{16}(\.log)?\.gz$", c.name) for c in copies)
    assert len([c for c in copies if c.parent.name == "waf"]) == len(renamed)


def test_a_broken_copy_says_how_far_it_got_and_goes_on_next_time(cloud, monkeypatch, tmp_path, capsys):
    whole, count = cloud.GetObject, []

    def breaks(region, **sent):
        count.append(1)
        if len(count) > 40:
            cloud.denied["GetObject"] = "SlowDown"
        return whole(region, **sent)
    monkeypatch.setattr(cloud, "GetObject", breaks)
    monkeypatch.setattr(aws_setup, "THREADS", 4)
    assert start("--yes") == 1
    assert re.search(r"[34]\d of \d+", capsys.readouterr().out)
    cloud.denied.clear()
    monkeypatch.setattr(cloud, "GetObject", whole)
    assert start("--yes") == 0


# Traces: AWAF-READONLY, AWAF-MESSAGES
def test_writing_to_aws_is_refused():
    aws = aws_setup.Aws(FakeAws().session())
    for service, call, sent in (("s3", "put_object", {"Bucket": "b", "Key": "k", "Body": b""}), ("wafv2", "delete_logging_configuration", {"ResourceArn": acl_arn()}), ("wafv2", "get_web_acl", {"Name": "a", "Scope": "REGIONAL", "Id": "1"})):
        with pytest.raises(RuntimeError, match="this tool only reads.*bug in awaf.*https://github.com/.*/issues"):
            getattr(aws.client(service, "us-east-1"), call)(**sent)


def test_the_policy_covers_every_call_and_nothing_else():
    allowed = {a for s in aws_setup.policy()["Statement"] for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])}
    assert allowed == {a for a in aws_setup.READS.values() if a}
    assert all(re.match(r"\w+:(List|Get|Describe|Filter)", a) for a in allowed)


# Traces: AWAF-READONLY
@pytest.mark.parametrize("named,opened", [
    (["--bucket", "aws-waf-logs-shop", "--bucket", "shop-access-logs"], {
        "s3:ListBucket": ["arn:aws:s3:::aws-waf-logs-shop", "arn:aws:s3:::shop-access-logs"],
        "s3:GetObject": ["arn:aws:s3:::aws-waf-logs-shop/*", "arn:aws:s3:::shop-access-logs/*"]}),
    (["--log-group", "aws-waf-logs-shop"], {"logs:FilterLogEvents": ["arn:aws:logs:*:*:log-group:aws-waf-logs-shop:*"]}),
])
def test_a_policy_for_named_logs_opens_no_others(named, opened, capsys):
    assert cli.main(["permissions", *named]) == 0
    printed = capsys.readouterr()
    settings, *logs = json.loads(printed.out)["Statement"]
    assert settings == aws_setup.policy()["Statement"][0]
    assert {s["Action"]: s["Resource"] for s in logs} == opened
    assert "YOUR-ACCESS-LOG-BUCKET" not in printed.out + printed.err


# Traces: AWAF-READONLY
@pytest.mark.parametrize("wrong", [("--bucket", "*"), ("--bucket", "aws-waf-logs-*"), ("--bucket", "s3://shop"), ("--log-group", "*"), ("--log-group", "shop")])
def test_a_name_that_would_open_more_logs_is_refused(wrong, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["permissions", *wrong])
    assert stop.value.code == 2 and "name" in capsys.readouterr().err


# Traces: AWAF-EASY-START
@pytest.mark.parametrize("hidden,asked", [
    ([{"SingleHeader": {"Name": "cookie"}}, {"SingleHeader": {"Name": "authorization"}}, {"QueryString": {}}], ""),
    ([{"SingleHeader": {"Name": "x-amz-cf-id"}}], ""),
    ([{"SingleHeader": {"Name": "x-forwarded-for"}}, {"SingleHeader": {"Name": "cf-connecting-ip"}}], "The firewall hides x-forwarded-for, cf-connecting-ip in its logs"),
    ([{"SingleHeader": {"Name": "Cookie"}}, {"SingleHeader": {"Name": "User-Agent"}}, {"QueryString": {}}, {"UriPath": {}}, {"Method": {}}], "The firewall hides User-Agent, UriPath, Method in its logs"),
])
def test_only_hidden_fields_that_awaf_reads_are_asked_for(cloud, tmp_path, capsys, hidden, asked):
    cloud.logging[acl_arn()]["RedactedFields"] = hidden
    assert start("--yes", "--no-ai") == 0
    for text in (capsys.readouterr().out, (tmp_path / "awaf-report/report.html").read_text(encoding="utf-8")):
        assert ("The firewall hides" in text) == bool(asked)
        assert asked in text


# Traces: AWAF-EASY-START
@pytest.mark.parametrize("closed,says", [(True, "cloudfront:GetDistributionConfig"), (False, "There are no access logs")])
def test_the_question_says_why_access_logs_are_missing(cloud, monkeypatch, capsys, closed, says):
    if closed:
        cloud.denied["GetDistributionConfig"] = "AccessDenied"
    else:
        cloud.legacy = {"Enabled": False, "IncludeCookies": False, "Bucket": "", "Prefix": ""}
    answers(monkeypatch)
    assert start() == 1
    said = capsys.readouterr().out
    assert says in said.split("Copy them?")[0]


# Traces: AWAF-READONLY
def test_the_policy_says_which_permission_shows_secrets_and_can_be_left_out(capsys):
    assert cli.main(["permissions"]) == 0
    said = capsys.readouterr()
    assert "cloudfront:GetDistributionConfig" in json.dumps(json.loads(said.out))
    told = said.err.split("cloudfront:GetDistributionConfig")[1]
    assert "secret headers" in told and "You can leave it out" in told and "skips the access logs" in told and "`awaf watch` reports" in told


def test_access_logs_that_are_closed_to_us_are_skipped(cloud, tmp_path, capsys):
    cloud.denied["GetDistributionConfig"] = "AccessDenied"
    assert start("--yes") == 0
    page = (tmp_path / "awaf-report/report.html").read_text(encoding="utf-8")
    assert "The access logs were skipped." in page and "cloudfront:GetDistributionConfig" in page


@pytest.mark.parametrize("bucket", [FIREWALL_BUCKET, ACCESS_BUCKET])
def test_a_file_that_vanishes_during_the_copy_is_left_out(cloud, monkeypatch, tmp_path, bucket):
    whole, gone = cloud.GetObject, sorted(cloud.buckets[bucket])[0]

    def expired(region, **sent):
        if sent["Key"] == gone:
            cloud.buckets[bucket].pop(gone, None)
        return whole(region, **sent)
    monkeypatch.setattr(cloud, "GetObject", expired)
    assert start("--yes") == 0
    assert alerts(tmp_path) == 1
    assert not list((tmp_path / "awaf-data").rglob("*.part"))


@pytest.mark.parametrize("why,says", [("no", f"s3:GetObject on the bucket {ACCESS_BUCKET}"), ("not authorized to perform: kms:Decrypt", f"s3://{ACCESS_BUCKET}")])
def test_access_logs_we_cannot_open_do_not_stop_the_run(cloud, monkeypatch, tmp_path, why, says):
    whole, cloud.why = cloud.GetObject, why

    def closed(region, **sent):
        if sent["Bucket"] == ACCESS_BUCKET:
            raise problems.ClientError({"Error": {"Code": "AccessDenied", "Message": why}}, "GetObject")
        return whole(region, **sent)
    monkeypatch.setattr(cloud, "GetObject", closed)
    assert start("--yes") == 0
    page = (tmp_path / "awaf-report/report.html").read_text(encoding="utf-8")
    assert "The access logs were skipped." in page and says in page


def test_two_firewalls_with_one_name_can_be_told_apart(cloud, capsys, monkeypatch):
    cloud.firewall(S3, "eu-west-1", "regional", "shop-acl")
    answers(monkeypatch)
    assert start("--firewall", "shop-acl") == 1
    assert "shop-acl (CloudFront), shop-acl (eu-west-1)" in capsys.readouterr().out
    assert start("--firewall", "shop-acl (CloudFront)", "--yes") == 0


def locked(cloud):
    cloud.denied["GetObject"], cloud.why = "AccessDenied", "User is not authorized to perform: kms:Decrypt on the resource"


def bucket_gone(cloud):
    cloud.denied["ListObjectsV2"] = "NoSuchBucket"


def two_firewalls(cloud):
    cloud.firewall(S3, "eu-west-1", "regional", "second-acl")


def two_with_one_name(cloud):
    cloud.firewall(S3, "eu-west-1", "regional")


def no_firewalls(cloud):
    cloud.acls.clear()


def logging_off(cloud):
    cloud.logging.clear()


def to_firehose(cloud):
    cloud.logging[acl_arn()]["LogDestinationConfigs"] = ["arn:aws:firehose:us-east-1:123456789012:deliverystream/aws-waf-logs-x"]


def empty_bucket(cloud):
    cloud.buckets[FIREWALL_BUCKET].clear()


def not_logs(cloud):
    cloud.buckets[FIREWALL_BUCKET] = dict.fromkeys(cloud.buckets[FIREWALL_BUCKET], b"hello")


def refuse(name, code="AccessDeniedException"):
    return lambda cloud: cloud.denied.update({name: code})


def answer_with(body):
    def setup(cloud):
        def odd(region, **sent):
            raise problems.ClientError(QueryParser().parse({"body": body, "headers": {}, "status_code": 403}, None), "GetCallerIdentity")
        cloud.GetCallerIdentity = odd
    return setup


def full_disk(cloud):
    aws_setup.shutil.disk_usage = lambda _: type("Disk", (), {"free": 1000})()


@pytest.mark.parametrize("name,setup,args,says", [
    ("no_firewall", no_firewalls, (), aws_files.ACCOUNT),
    ("no_firewall", no_firewalls, (), "run the same command with `--profile NAME`"),
    ("no_firewall", no_firewalls, (), "If you have none yet, make one in the AWS WAF console"),
    ("no_such_firewall", None, ("--firewall", "nope"), "shop-acl"),
    ("many_firewalls", two_firewalls, (), "shop-acl (CloudFront), second-acl (eu-west-1)"),
    ("same_name", two_with_one_name, ("--firewall", "shop-acl", "--yes"), acl_arn()),
    ("same_name", two_with_one_name, ("--firewall", "shop-acl"), acl_arn("eu-west-1", "regional")),
    ("logging_off", logging_off, (), "shop-acl"),
    ("firehose", to_firehose, (), "aws-waf-logs-x"),
    ("no_logs_in_bucket", empty_bucket, (), f"s3://{FIREWALL_BUCKET}/AWSLogs/123456789012/WAFLogs/cloudfront/shop-acl/"),
    ("wrong_shape", not_logs, ("--yes",), FIREWALL_BUCKET),
    ("no_permission", refuse("ListWebACLs"), (), "wafv2:ListWebACLs"),
    ("no_permission", refuse("ListLoggingConfigurations"), (), "wafv2:ListLoggingConfigurations"),
    ("no_permission", refuse("ListObjectsV2", "AccessDenied"), (), f"s3:ListBucket on the bucket {FIREWALL_BUCKET}"),
    ("no_permission", refuse("GetObject", "AccessDenied"), ("--yes",), f"s3:GetObject on the bucket {FIREWALL_BUCKET}"),
    ("no_key", locked, ("--yes",), f"s3://{FIREWALL_BUCKET}"),
    ("gone", bucket_gone, (), f"s3://{FIREWALL_BUCKET}"),
    ("sign_in_expired", refuse("GetCallerIdentity", "ExpiredToken"), (), "sign in"),
    ("aws_error", refuse("ListWebACLs", "WAFInternalErrorException"), (), "WAFInternalErrorException"),
    ("sign_in_expired", answer_with(b"<Error><Code>ExpiredToken</Code><Message>The token has expired.</Message></Error>"), (), "sign in"),
    ("aws_error", answer_with(b"<html><body>Blocked by the company proxy</body></html>"), (), "an unknown error"),
    ("disk_full", full_disk, ("--yes",), "GB"),
    ("too_few_days", None, ("--yes", "--days", "4"), "add `--days` to `awaf start`, or put their files in the folder you named"),
])
def test_each_missing_piece_says_what_to_do(cloud, monkeypatch, tmp_path, capsys, name, setup, args, says):
    monkeypatch.setattr(aws_setup.shutil, "disk_usage", aws_setup.shutil.disk_usage)
    if name == "too_few_days":
        cut = f"{TODAY - timedelta(days=2):%Y/%m/%d}"
        cloud.buckets[FIREWALL_BUCKET] = {k: v for k, v in cloud.buckets[FIREWALL_BUCKET].items() if k.split("shop-acl/")[1][:10] >= cut}
        cloud.legacy = cloud.legacy | {"Enabled": False}
    if setup:
        setup(cloud)
    answers(monkeypatch)
    assert start(*args) == 1
    said = capsys.readouterr().out
    first = max(re.split(r"\{\w+\}", messages.STOPS[name][0]), key=len)
    assert first in said and says.lower() in said.lower() and "\nNext: " in said
    assert "Traceback" not in said and not re.search(r"\{\w+\}", said)
    only_read(cloud)


def own_config(monkeypatch, tmp_path, text=""):
    (tmp_path / "config").write_text(text)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize("config,args,name,says", [
    ("", (), "no_sign_in", "awaf start FOLDER"),
    ("[profile a]\nregion=us-east-1\n[profile b]\nregion=us-east-1\n", (), "many_profiles", "a, b"),
    ("", ("--profile", "zz"), "no_profiles", "aws configure"),
    ("[profile a]\nregion=us-east-1\n", ("--profile", "zz"), "no_profile", "`--profile` and one of these: a"),
    ("[profile a]\nregion=us-east-1\nsso_start_url=https://x.awsapps.com/start\nsso_region=us-east-1\nsso_account_id=123456789012\nsso_role_name=r\n", ("--profile", "a"), "sign_in_expired", "sign in"),
    ("[profile a]\nregion=us-east-1\ncredential_process=not-a-program-here\n", (), "bad_sign_in_setting", "credential_process"),
    ("[profile a]\nregion=us-east-1\ncredential_process=not-a-program-here\n", ("--profile", "a"), "bad_sign_in_setting", "credential_process"),
    ("[profile a]\nregion=us-east-1\ncredential_process=\"C:/x/y.exe --a\n", ("--profile", "a"), "bad_sign_in_setting", "credential_process"),
    ("[default]\nregion=us-east-1\ncredential_process=\"C:/x/y.exe --a\n", (), "bad_sign_in_setting", "credential_process"),
    ("[profile a]\nregion=us-east-1\ncredential_process=PYTHON -c print(1+)\n", ("--profile", "a"), "sign_in_expired", "sign in"),
    ("[profile a]\nregion=us-east-1\ncredential_process=PYTHON -c \"print('no')\"\n", ("--profile", "a"), "bad_sign_in_setting", "credential_process"),
    ("[profile a]\nregion=us-east-1\nrole_arn=arn:aws:iam::123456789012:role/r\nweb_identity_token_file=gone.txt\n", ("--profile", "a"), "bad_sign_in_setting", "web_identity_token_file"),
])
def test_sign_in_problems(monkeypatch, tmp_path, capsys, config, args, name, says):
    own_config(monkeypatch, tmp_path, config.replace("PYTHON", f'"{sys.executable}"'))
    answers(monkeypatch)
    assert start(*args) == 1
    said = capsys.readouterr().out
    assert messages.STOPS[name][0].split("{")[0] in said and says.lower() in said.lower()


def test_an_unexpected_error_leaves_a_note_without_log_contents(cloud, monkeypatch, tmp_path, capsys):
    def bad(*_, **__):
        raise ValueError("visitor 10.1.0.7 asked for /secret")
    monkeypatch.setattr(cli, "finish", bad)
    assert start("--yes") == 1
    left = (tmp_path / "awaf-error.txt").read_text()
    assert "ValueError" in left and "10.1.0.7" not in left + capsys.readouterr().out and "/secret" not in left


# Traces: AWAF-MESSAGES
def test_a_missing_ai_package_stops_before_anything_is_copied(cloud, monkeypatch, capsys, tmp_path):
    monkeypatch.setitem(sys.modules, "anthropic", None)
    assert start("--yes", "--ai") == 1
    assert messages.STOPS["no_ai"][0] in capsys.readouterr().out
    assert not cloud.calls and not (tmp_path / "awaf-data").exists()


# Traces: AWAF-MESSAGES
def test_a_file_in_place_of_a_folder_says_so(tmp_path, capsys):
    file = tmp_path / "logs.gz"
    file.write_bytes(b"")
    assert start(str(file)) == 1
    assert "is a file, not a folder" in capsys.readouterr().out


# Traces: AWAF-MESSAGES
def test_a_folder_name_without_quotes_gets_a_hint(capsys):
    assert start("my", "web", "logs") == 1
    assert 'awaf start "my web logs"' in capsys.readouterr().out


# Traces: AWAF-MESSAGES
def test_an_unknown_option_shows_the_options_of_that_command(capsys):
    with pytest.raises(SystemExit):
        start("--nope")
    said = capsys.readouterr().err
    assert "--firewall" in said and "--nope" in said and "run `awaf start --help`" in said


# Traces: AWAF-MESSAGES
@pytest.mark.parametrize("words,says", [(["--nope"], "`awaf --help`"), (["demo", "extra"], "`awaf demo --help`"), (["watch", "extra"], "`awaf watch --help`")])
def test_words_that_no_command_takes_point_to_the_help(capsys, words, says):
    with pytest.raises(SystemExit) as stop:
        cli.main(words)
    assert stop.value.code == 2 and f"run {says}" in capsys.readouterr().err


# Traces: AWAF-MESSAGES
@pytest.mark.parametrize("command", ["start", "rules", "questions"])
def test_a_file_in_place_of_a_folder_names_the_command_that_was_run(tmp_path, monkeypatch, capsys, command):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "one.log").write_text("{}", encoding="utf-8")
    assert cli.main([command, "one.log", *(["--no-ai"] if command == "start" else [])]) == 1
    assert f"Put the log files in a folder, and run `awaf {command}` with the name of that folder." in capsys.readouterr().out


# Traces: AWAF-EASY-START
def test_a_failed_run_leaves_no_database(cloud, monkeypatch, tmp_path, capsys):
    def stopped(*_, **__):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli, "finish", stopped)
    assert start("--yes") == 1
    assert "Stopped. Nothing was changed in AWS. Run the same command to start again." in capsys.readouterr().out
    assert list(tmp_path.glob("awaf-data/*/logs")) and not list(tmp_path.glob("awaf-data/**/awaf.duckdb*"))
