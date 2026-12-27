# Finds the firewall and its logs with read-only AWS calls, then copies the log files to this computer (2026-12-25)
import gzip
import hashlib
import os
import pathlib
import re
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta

import boto3
import botocore.session
from botocore import exceptions as problems
from botocore import xform_name
from botocore.config import Config

from awaf import aws_logs
from awaf.messages import Stop, note

DAYS, FEWER_DAYS, BIG = 14, 8, 10 * 1024**3
A_GB, A_THOUSAND = 0.09, 0.0004  # AWS's public price list, us-east-1, 2026-12-16
MOST_ACCESS_LOGS = 3
# Measured: 10 million requests in 1.3 GB of log files needed 5.9 GB in all.
DISK_FACTOR = 5
LOG_FIELDS = {"uripath", "method", "user-agent", "x-forwarded-for", "cf-connecting-ip", "x-amz-cf-id"}
THREADS = 16

READS = {
    ("sts", "GetCallerIdentity"): None,
    ("wafv2", "ListWebACLs"): "wafv2:ListWebACLs",
    ("wafv2", "ListLoggingConfigurations"): "wafv2:ListLoggingConfigurations",
    ("wafv2", "ListResourcesForWebACL"): "wafv2:ListResourcesForWebACL",
    ("cloudfront", "ListDistributionsByWebACLId"): "cloudfront:ListDistributionsByWebACLId",
    ("cloudfront", "GetDistributionConfig"): "cloudfront:GetDistributionConfig",
    ("logs", "DescribeDeliverySources"): "logs:DescribeDeliverySources",
    ("logs", "DescribeDeliveries"): "logs:DescribeDeliveries",
    ("logs", "GetDeliveryDestination"): "logs:GetDeliveryDestination",
    ("logs", "FilterLogEvents"): "logs:FilterLogEvents",
    ("elbv2", "DescribeLoadBalancerAttributes"): "elasticloadbalancing:DescribeLoadBalancerAttributes",
    ("s3", "HeadBucket"): "s3:ListBucket",
    ("s3", "ListObjectsV2"): "s3:ListBucket",
    ("s3", "GetObject"): "s3:GetObject",
}
NARROW = {
    "s3:ListBucket": ["arn:aws:s3:::aws-waf-logs-*", "arn:aws:s3:::YOUR-ACCESS-LOG-BUCKET"],
    "s3:GetObject": ["arn:aws:s3:::aws-waf-logs-*/*", "arn:aws:s3:::YOUR-ACCESS-LOG-BUCKET/*"],
    "logs:FilterLogEvents": ["arn:aws:logs:*:*:log-group:aws-waf-logs-*"],
}
DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AllAccessDisabled", "403", "WAFAccessDeniedException"}
EXPIRED = {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException", "SignatureDoesNotMatch", "InvalidAccessKeyId", "InvalidToken"}
SIGN_IN_AGAIN = (problems.SSOError, problems.TokenRetrievalError, problems.LoginError, problems.CredentialRetrievalError, problems.RefreshNonRecoverableWhenCredentialsExpiredError)
OFFLINE = (problems.ConnectionError, problems.HTTPClientError)
# boto3 passes these on as they are when a sign-in program or file named in the AWS settings does not work.
BAD_SETTING = (OSError, ValueError)


def policy(buckets=(), groups=()):
    anywhere = sorted({a for a in READS.values() if a and a not in NARROW})
    named = {
        "s3:ListBucket": [f"arn:aws:s3:::{b}" for b in buckets],
        "s3:GetObject": [f"arn:aws:s3:::{b}/*" for b in buckets],
        "logs:FilterLogEvents": [f"arn:aws:logs:*:*:log-group:{g}:*" for g in groups],
    }
    narrow = [{"Effect": "Allow", "Action": a, "Resource": where} for a, where in (named if buckets or groups else NARROW).items() if where]
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": anywhere, "Resource": "*"}, *narrow]}


def only_reads(model, **_):
    if (model.service_model.service_name, model.name) not in READS:
        raise RuntimeError(f"Refused {model.name}: this tool only reads.")


def explain(error, action, bucket=""):
    if isinstance(error, problems.ClientError):
        # A proxy on the way can answer in a form that has no Error part.
        said = error.response.get("Error") or error.response
        code = said.get("Code") or ""
        if code.startswith("KMS.") or code in DENIED and "kms:" in (said.get("Message") or "").lower():
            return Stop("no_key", place=f"s3://{bucket}" if bucket else action)
        if code in ("NoSuchKey", "NoSuchBucket"):
            return Stop("gone", place=f"s3://{bucket}")
        if code in DENIED:
            return Stop("no_permission", action=action)
        return Stop("sign_in_expired") if code in EXPIRED else Stop("aws_error", action=action, code=code or "an unknown error")
    if isinstance(error, (problems.NoCredentialsError, problems.PartialCredentialsError)):
        return Stop("no_sign_in")
    if isinstance(error, SIGN_IN_AGAIN):
        return Stop("sign_in_expired")
    if isinstance(error, BAD_SETTING):
        return Stop("bad_sign_in_setting")
    return Stop("no_connection") if isinstance(error, OFFLINE) else Stop("aws_error", action=action, code=type(error).__name__)


class Aws:
    def __init__(self, session):
        self.session, self.clients, self.lock = session, {}, threading.Lock()

    def client(self, service, region):
        with self.lock:
            if (service, region) not in self.clients:
                made = self.session.client(service, region_name=region, config=Config(connect_timeout=8, read_timeout=60, max_pool_connections=THREADS, retries={"mode": "standard", "total_max_attempts": 6}))
                made.meta.events.register_first("before-call", only_reads)
                self.clients[service, region] = made
            return self.clients[service, region]

    def call(self, service, region, operation, **params):
        action = READS[service, operation] or "sts:GetCallerIdentity"
        try:
            return getattr(self.client(service, region), xform_name(operation))(**params)
        except (problems.BotoCoreError, *BAD_SETTING) as e:
            raise explain(e, action) from e
        except problems.ClientError as e:
            where = f" on the bucket {params['Bucket']}" if "Bucket" in params else ""
            raise explain(e, action + where, params.get("Bucket", "")) from e

    def pages(self, service, region, operation, key, sent, got, **params):
        while True:
            page = self.call(service, region, operation, **params)
            page = page.get("DistributionList", page)
            items = page.get(key) or []
            yield from items
            if not page.get(got) or (not items and service == "wafv2"):
                return
            params[sent] = page[got]


def sign_in(profile, ask):
    try:
        session = boto3.Session(profile_name=profile)
        if not profile and session.get_credentials() is None:
            names = sorted(session.available_profiles)
            if not names:
                raise Stop("no_sign_in")
            profile = names[0] if len(names) == 1 else names[ask("Which AWS profile?", names, Stop("many_profiles", names=", ".join(names)))]
            session = boto3.Session(profile_name=profile)
    except problems.ProfileNotFound:
        known, wanted = ", ".join(sorted(botocore.session.Session().available_profiles)), profile or os.environ.get("AWS_PROFILE")
        raise (Stop("no_profile", profile=wanted, names=known) if known else Stop("no_profiles", profile=wanted)) from None
    except (problems.BotoCoreError, *BAD_SETTING) as e:
        raise explain(e, "sts:GetCallerIdentity") from e
    aws = Aws(session)
    return aws, aws.call("sts", session.region_name or "us-east-1", "GetCallerIdentity")["Account"]


@dataclass
class Firewall:
    name: str
    arn: str
    region: str
    cloudfront: bool
    logging: dict | None

    @property
    def goes_to(self):
        return (self.logging or {}).get("LogDestinationConfigs", [""])[0]

    @property
    def service(self):
        return self.goes_to.split(":")[2] if self.goes_to else ""

    def __str__(self):
        return f"{self.name} ({'CloudFront' if self.cloudfront else self.region})"


def firewalls(aws, account):
    def look(place):
        scope, region = place
        try:
            acls = list(aws.pages("wafv2", region, "ListWebACLs", "WebACLs", "NextMarker", "NextMarker", Scope=scope, Limit=100))
            logs = {c["ResourceArn"]: c for c in aws.pages("wafv2", region, "ListLoggingConfigurations", "LoggingConfigurations", "NextMarker", "NextMarker", Scope=scope, Limit=100)} if acls else {}
        except Stop as e:
            return e
        return [Firewall(a["Name"], a["ARN"], region, scope == "CLOUDFRONT", logs.get(a["ARN"])) for a in acls]

    places = [("CLOUDFRONT", "us-east-1"), *(("REGIONAL", r) for r in aws.session.get_available_regions("wafv2"))]
    with ThreadPoolExecutor(THREADS) as pool:
        seen = list(pool.map(look, places))
    found = [f for s in seen if not isinstance(s, Stop) for f in s]
    if not found and isinstance(seen[0], Stop):
        raise seen[0]
    if not found:
        raise next((s for s in seen if isinstance(s, Stop) and s.name == "no_permission"), None) or Stop("no_firewall", account=account)
    return found


def pick_firewall(found, name, ask):
    if name:
        named = [f for f in found if name in (f.name, str(f), f.arn)]
        if not named:
            raise Stop("no_such_firewall", name=name, names=", ".join(sorted({f.name for f in found})[:10]))
        found = named
    logged = sorted((f for f in found if f.goes_to), key=lambda f: (f.service != "s3", f.service == "firehose", not f.cloudfront, f.name))
    if not logged:
        raise Stop("logging_off", acl=found[0].name if len(found) == 1 else f"{found[0].name} (and {len(found) - 1} more)")
    if len(logged) == 1:
        return logged[0]
    if name:
        raise Stop("same_name", name=name, names=", ".join(map(str, logged)), arns=", ".join(f.arn for f in logged))
    return logged[ask("Several web ACLs save their logs. Which one?", [str(f) for f in logged], Stop("many_firewalls", names=", ".join(str(f) for f in logged)))]


@dataclass
class File:
    bucket: str
    key: str
    size: int
    day: date
    name: str


@dataclass
class Source:
    label: str
    place: str
    region: str
    files: list = field(default_factory=list)
    group: str | None = None
    acl: str | None = None


def short(key):
    return hashlib.sha1(key.encode(), usedforsecurity=False).hexdigest()[:16]


def by_day(aws, region, bucket, prefix, days, name, wanted=""):
    folders: dict[str, list] = {}
    for d in days:
        folders.setdefault(d.strftime(prefix), []).append((d, d.strftime(wanted)))

    def look(folder):
        keys = [o for o in aws.pages("s3", region, "ListObjectsV2", "Contents", "ContinuationToken", "NextContinuationToken", Bucket=bucket, Prefix=folder[0]) if o["Size"] and o.get("StorageClass") not in ("GLACIER", "DEEP_ARCHIVE")]
        return [File(bucket, o["Key"], o["Size"], d, name.format(day=d, id=short(o["Key"]))) for d, pattern in folder[1] for o in keys if re.search(pattern, o["Key"])]

    with ThreadPoolExecutor(THREADS) as pool:
        return [f for files in pool.map(look, folders.items()) for f in files]


def split_bucket(arn):
    bucket, _, prefix = arn.split(":::", 1)[1].partition("/")
    return bucket, prefix.strip("/") + "/" if prefix.strip("/") else ""


# A percent sign in a bucket prefix would be read as a date code by strftime.
def fixed(text):
    return text.replace("%", "%%")


def firewall_logs(aws, account, fw, days, live=False):
    if fw.service == "firehose":
        raise Stop("firehose", acl=fw.name, stream=fw.goes_to.rsplit("/", 1)[-1])
    if fw.service == "logs":
        group = fw.goes_to.split(":log-group:")[1].removesuffix(":*")
        return Source("Firewall logs", f"CloudWatch group {group}", fw.region, group=group, acl=fw.arn)
    bucket, prefix = split_bucket(fw.goes_to)
    root = f"{prefix}AWSLogs/{account}/WAFLogs/{'cloudfront' if fw.cloudfront else fw.region}/{fw.name}/"
    files = by_day(aws, fw.region, bucket, fixed(root) + "%Y/%m/%d/", days, "waf/{day}-{id}.log.gz")
    if not files and not live:
        raise Stop("no_logs_in_bucket", acl=fw.name, days=len(days), place=f"s3://{bucket}/{root}")
    return Source("Firewall logs", f"s3://{bucket}", fw.region, files)


def load_balancer_logs(aws, account, fw, days, site):
    for arn in aws.call("wafv2", fw.region, "ListResourcesForWebACL", WebACLArn=fw.arn, ResourceType="APPLICATION_LOAD_BALANCER").get("ResourceArns", []):
        name = arn.split(":loadbalancer/")[1]
        if site and site != name:
            continue
        has = {a["Key"]: a.get("Value", "") for a in aws.call("elbv2", fw.region, "DescribeLoadBalancerAttributes", LoadBalancerArn=arn)["Attributes"]}
        if has.get("access_logs.s3.enabled") != "true":
            continue
        bucket, prefix = split_bucket(f":::{has['access_logs.s3.bucket']}/{has.get('access_logs.s3.prefix') or ''}")
        root = f"{prefix}AWSLogs/{account}/elasticloadbalancing/{fw.region}/"
        file = f"{account}_elasticloadbalancing_{fw.region}_{name.replace('/', '.')}_"
        yield Source("Access logs", f"s3://{bucket} ({name.split('/')[1]})", fw.region, by_day(aws, fw.region, bucket, f"{fixed(root)}%Y/%m/%d/{fixed(file)}", days, "access/{day}-{id}.log.gz"))


def delivered(aws, account, arn):
    sources = {s["name"] for s in aws.pages("logs", "us-east-1", "DescribeDeliverySources", "deliverySources", "nextToken", "nextToken") if arn in s.get("resourceArns", []) and s.get("logType") == "ACCESS_LOGS"}
    if not sources:
        return
    for d in aws.pages("logs", "us-east-1", "DescribeDeliveries", "deliveries", "nextToken", "nextToken"):
        if d["deliverySourceName"] in sources and d.get("deliveryDestinationType") == "S3":
            to = aws.call("logs", "us-east-1", "GetDeliveryDestination", name=d["deliveryDestinationArn"].rsplit(":", 1)[1])["deliveryDestination"]
            yield to["deliveryDestinationConfiguration"]["destinationResourceArn"], to.get("outputFormat"), d.get("s3DeliveryConfiguration", {})


# AWS lets people put dates, account and distribution in the folder name, so fill in what is known and stop at the rest.
def day_folder(options, account, distribution):
    if options.get("enableHiveCompatiblePath"):
        return ""
    folder = options.get("suffixPath", "")
    for code, value in {"{DistributionId}": distribution, "{accountid}": account, "{yyyy}": "%Y", "{MM}": "%m", "{dd}": "%d"}.items():
        folder = folder.replace(code, value).replace(code.lower() if len(code) > 6 else code, value)
    return folder.split("{")[0].lstrip("/")


def cloudfront_logs(aws, account, fw, days, site, notes):
    for dist in aws.pages("cloudfront", "us-east-1", "ListDistributionsByWebACLId", "Items", "Marker", "NextMarker", WebACLId=fw.arn):
        if site and site != dist["Id"]:
            continue
        places = []
        old = aws.call("cloudfront", "us-east-1", "GetDistributionConfig", Id=dist["Id"])["DistributionConfig"].get("Logging", {})
        if old.get("Enabled") and old.get("Bucket"):
            places += [(old["Bucket"].split(".s3")[0], f"{fixed(p)}{dist['Id']}.%Y-%m-%d") for p in dict.fromkeys([old["Prefix"], old["Prefix"].rstrip("/") + "/" if old["Prefix"] else ""])]
        for arn, shape, options in delivered(aws, account, dist["ARN"]):
            if shape == "parquet":
                notes.append(note("access_parquet", site=dist["Id"]))
                continue
            bucket, prefix = split_bucket(arn)
            folder = day_folder(options, account, dist["Id"])
            places += [(bucket, f"{fixed(prefix)}{middle}{folder}") for middle in (f"AWSLogs/{account}/CloudFront/", "")]
        for bucket, prefix in places:
            files = by_day(aws, "us-east-1", bucket, prefix, days, "access/" + dist["Id"] + ".{day}.{id}.gz", rf"{dist['Id']}\.%Y-%m-%d")
            if files:
                yield Source("Access logs", f"s3://{bucket} ({dist['Id']})", "us-east-1", files)
                break


@dataclass
class Plan:
    firewall: Firewall
    sources: list
    days: list
    notes: list

    @property
    def files(self):
        return [f for s in self.sources for f in s.files]

    @property
    def size(self):
        return sum(f.size for f in self.files)

    def only_last(self, n):
        self.days = self.days[-n:]
        for s in self.sources:
            s.files = [f for f in s.files if f.day >= self.days[0]]


def make_plan(aws, account, fw, days=None, site=None, today=None):
    today = today or datetime.now(UTC).date()
    wanted = [today - timedelta(days=n) for n in range(days or DAYS, 0, -1)]
    notes = []
    if fw.logging.get("LoggingFilter"):
        notes.append(note("filtered"))
    hidden = [h.get("SingleHeader", {}).get("Name") or next(iter(h)) for h in fw.logging.get("RedactedFields") or []]
    if needed := [name for name in hidden if name.lower() in LOG_FIELDS]:
        notes.append(note("redacted", fields=", ".join(needed)))
    sources = find_sources(aws, account, fw, wanted, site, notes)
    plan = Plan(fw, sources, [d for d in wanted if sources[0].group or d >= min(f.day for f in sources[0].files)], notes)
    plan.only_last(len(plan.days))
    if not days and (plan.size > BIG or sources[0].group):
        plan.only_last(FEWER_DAYS)
    return plan


# With `live`, finding no files is normal: nothing new has come in yet.
def find_sources(aws, account, fw, wanted, site, notes, live=False):
    sources = [firewall_logs(aws, account, fw, wanted, live)]
    try:
        found = list(cloudfront_logs(aws, account, fw, wanted, site, notes) if fw.cloudfront else load_balancer_logs(aws, account, fw, wanted, site))
        sources += sorted((s for s in found if s.files), key=lambda s: -sum(f.size for f in s.files))[:MOST_ACCESS_LOGS]
    except Stop as e:
        if e.name not in ("no_permission", "aws_error", "gone"):
            raise
        notes.append(note("access_logs_closed", why=e.what))
    return sources


def size(n):
    return f"{n / 1024**3:,.1f} GB" if n >= 1024**3 / 10 else f"{max(n / 1024**2, 0.1):,.1f} MB"


# Told before the copy, because turning on missing logs takes days to help.
def known_gaps(plan):
    explained = {"access_logs_closed", "access_parquet"} & {n["name"] for n in plan.notes}
    return plan.notes + ([] if len(plan.sources) > 1 or explained else [note("no_access_logs")])


def cost(plan):
    each = f"${A_GB:.2f} a GB copied out and ${A_THOUSAND} per 1,000 files read"
    free = "The first 100 GB you copy out of AWS each month are free."
    if any(s.group for s in plan.sources):
        return f"The cost isn't known, because CloudWatch doesn't say how big these logs are. AWS's list price in US East is {each}. {free}"
    most = plan.size / 1024**3 * A_GB + len(plan.files) / 1000 * A_THOUSAND
    return f"It can cost at most about ${max(most, 0.01):,.2f}, at AWS's list price in US East ({each}). Other regions can cost more. {free}"


def describe(plan, folder):
    rows = [(s.label, f"{len(s.files):,} files" if s.files else "size not known", size(sum(f.size for f in s.files)) if s.files else "", s.place) for s in plan.sources]
    wide = [max(len(r[i]) for r in rows) for i in range(3)]
    lines = [f"  {a:<{wide[0]}}  {b:>{wide[1]}}  {c:>{wide[2]}}  {d}" for a, b, c, d in rows]
    return "\n".join([*lines, "", f"This copies {len(plan.days)} days ({plan.days[0]:%b %d} to {plan.days[-1]:%b %d}){f', {size(plan.size)}' if plan.size else ''} to {folder}", f"Nothing in AWS is changed. {cost(plan)}"])


class Copying:
    def __init__(self, aws, folder, say, total, total_size):
        self.aws, self.folder, self.say, self.total, self.total_size = aws, folder, say, total, total_size
        self.done = self.bytes = 0
        self.lock, self.stopped = threading.Lock(), threading.Event()

    def finished(self, n):
        with self.lock:
            self.done, self.bytes = self.done + 1, self.bytes + n
            self.say(self.done, self.total, self.bytes, self.total_size)

    def save(self, path, write):
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_name(path.name + ".part")
        write(part)
        part.replace(path)

    def file(self, source, f):
        path = self.folder / f.name
        if self.stopped.is_set():
            return
        if not (path.exists() and path.stat().st_size == f.size):
            def write(part):
                body = self.aws.call("s3", source.region, "GetObject", Bucket=f.bucket, Key=f.key)["Body"]
                with open(part, "wb") as out:
                    shutil.copyfileobj(body, out, 1024 * 1024)
            try:
                self.save(path, write)
            except Stop as e:
                if e.name != "gone":
                    raise
        self.finished(f.size)

    def period(self, source, start, name, minutes):
        path = self.folder / name
        if self.stopped.is_set():
            return
        if not path.exists():
            def write(part):
                begin = int(start.timestamp() * 1000)
                with gzip.open(part, "wt", encoding="utf-8", newline="\n") as out:
                    for e in self.aws.pages("logs", source.region, "FilterLogEvents", "events", "nextToken", "nextToken", logGroupName=source.group, startTime=begin, endTime=begin + minutes * 60_000 - 1, filterPattern=f'{{ $.webaclId = "{source.acl}" }}'):
                        out.write(e["message"].strip() + "\n")
            self.save(path, write)
        self.finished(path.stat().st_size)


def copied(plan):
    return {f.name for f in plan.files} | {f"waf/{d}-{h:02}.log.gz" for s in plan.sources if s.group for d in plan.days for h in range(24)}


def delete_copied(folder, plan):
    for name in copied(plan):
        (pathlib.Path(folder) / name).unlink(missing_ok=True)


def clear_old(folder, plan):
    keep = copied(plan)
    for kind in ("waf", "access"):
        for path in (folder / kind).glob("*") if (folder / kind).is_dir() else []:
            if f"{kind}/{path.name}" not in keep and re.search(r"\d{4}-\d\d-\d\d.*\.gz(\.part)?$", path.name):
                path.unlink()


def copy(aws, plan, folder, say=lambda *_: None, meanwhile=None):
    folder = pathlib.Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    clear_old(folder, plan)
    missing = sum(f.size for f in plan.files if not (folder / f.name).exists())
    free = shutil.disk_usage(folder).free
    if missing + plan.size * (DISK_FACTOR - 1) > free:
        raise Stop("disk_full", need=size(missing + plan.size * (DISK_FACTOR - 1)), folder=folder, free=size(free))
    hours = [(s, datetime(d.year, d.month, d.day, h, tzinfo=UTC), f"waf/{d}-{h:02}.log.gz", 60) for s in plan.sources if s.group for d in plan.days for h in range(24)]
    work = Copying(aws, folder, say, len(plan.files) + len(hours), plan.size)
    firewall = plan.sources[0]
    for f in firewall.files[:3]:
        work.file(firewall, f)
        if (folder / f.name).exists() and not aws_logs.kind(folder / f.name):
            raise Stop("wrong_shape", place=firewall.place)
    for s in plan.sources[1:]:
        try:
            work.file(s, s.files[0])
        except Stop as e:
            if e.name not in ("no_permission", "no_key"):
                raise
            plan.notes.append(note("access_logs_closed", why=e.what))
            plan.sources.remove(s)
            work.total, work.total_size = work.total - len(s.files), work.total_size - sum(f.size for f in s.files)
    rest: list[tuple] = [(work.file, s, f) for s in plan.sources for f in s.files[3 if s is firewall else 1:]]
    with ThreadPoolExecutor(4 if hours else THREADS) as pool:
        jobs = [pool.submit(*job) for job in [*rest, *((work.period, *h) for h in hours)]]
        try:
            for job in jobs:
                while meanwhile and not wait([job], 1).done:
                    meanwhile()
                job.result()
        except (Stop, OSError, *OFFLINE, KeyboardInterrupt) as e:
            work.stopped.set()
            pool.shutdown(cancel_futures=True)
            if isinstance(e, Stop) and e.name in ("no_permission", "no_key"):
                raise
            why = "you stopped it" if isinstance(e, KeyboardInterrupt) else e.what.rstrip(".") if isinstance(e, Stop) else "the connection or the disk failed"
            raise Stop("copy_failed", done=work.done, total=work.total, why=why) from e


# CloudWatch has no files, so each ten minutes are asked for once they are over, and again an hour later for lines that came in late.
def ten_minutes(days, now):
    for d in days:
        for n in range(144):
            start = datetime(d.year, d.month, d.day, tzinfo=UTC) + timedelta(minutes=10 * n)
            if start + timedelta(minutes=70) <= now:
                yield start, f"waf/{start:%Y-%m-%d-%H%M}-late.log.gz"
            elif start + timedelta(minutes=15) <= now:
                yield start, f"waf/{start:%Y-%m-%d-%H%M}.log.gz"


def refused(error):
    return isinstance(error, Stop) and error.name in ("no_permission", "no_key")


# Returns what could not be read: the firewall logs, the access logs. One closed bucket must not stop the rest.
def fetch_new(aws, account, fw, site, days, now, folder, loaded):
    folder = pathlib.Path(folder)
    notes: list[dict] = []
    sources = find_sources(aws, account, fw, days, site, notes, live=True)
    no_firewall, no_access = None, next((n["what"].partition("skipped. ")[2] for n in notes if n["name"] == "access_logs_closed"), None)
    files = [(s, f) for s in sources for f in s.files if f.name not in loaded]
    periods = [(s, start, name, 10) for s in sources if s.group for start, name in ten_minutes(days, now) if name not in loaded]
    folder.mkdir(parents=True, exist_ok=True)
    need, free = sum(f.size for _, f in files) * DISK_FACTOR, shutil.disk_usage(folder).free
    if need > free:
        raise Stop("disk_full", need=size(need), folder=folder, free=size(free))
    work = Copying(aws, folder, lambda *_: None, 0, 0)
    for s in sources:
        # One question per closed place, not one per file.
        try:
            if newest := next((f for x, f in reversed(files) if x is s), None):
                work.file(s, newest)
        except Stop as e:
            if not refused(e):
                raise
            files = [f for f in files if f[0] is not s]
            no_firewall, no_access = (e, no_access) if s is sources[0] else (no_firewall, e.what)
    with ThreadPoolExecutor(4 if periods else THREADS) as pool:
        jobs = [(f[0], pool.submit(work.file, *f)) for f in files] + [(p[0], pool.submit(work.period, *p)) for p in periods]
        for s, job in jobs:
            try:
                job.result()
            except KeyboardInterrupt:
                work.stopped.set()
                pool.shutdown(cancel_futures=True)
                raise
            except Stop as e:
                if not refused(e):
                    raise
                no_firewall, no_access = (e, no_access) if s is sources[0] else (no_firewall, e.what)
    return no_firewall, no_access, [n for n in notes if n["name"] == "access_parquet"]
