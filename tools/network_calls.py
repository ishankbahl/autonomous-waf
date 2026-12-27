# Runs every command, writes down each connection it tries, lets none of them out, and compares them with docs/NETWORK.md (2026-12-27)
import argparse
import ast
import itertools
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "specs/awaf/tests")]

import evidence  # noqa: E402
import prove  # noqa: E402

PAGE = ROOT / "docs" / "NETWORK.md"
COVERS = (*prove.PROGRAM, "docs/NETWORK.md", "tools/network_calls.py", "specs/awaf/tests/fake_aws.py", "uv.lock")
# Made-up names for the places a person sets up, and what the page calls them.
YOURS = {"hook.example.com": "<your https address>", "mail.example.com": "<your mail server>", "proxy.example.com": "<your proxy>", "this-computer": "<this computer's own name>"}
PARTS = {"<region>": r"[a-z]{2}(-[a-z]+)+-\d", "<bucket>": r"[a-z0-9][a-z0-9.-]+"}
CAN_CONNECT = {"socket", "ssl", "http", "urllib.request", "smtplib", "ftplib", "poplib", "imaplib", "xmlrpc", "socketserver", "asyncio", "subprocess", "multiprocessing",
               "webbrowser", "ctypes", "boto3", "botocore", "anthropic", "requests", "httpx", "urllib3", "aiohttp"}
SCENARIOS = {}


def scenario(work):
    SCENARIOS[work.__name__] = work
    return work


# What the page says

def section(heading):
    text = PAGE.read_text(encoding="utf-8")
    found = re.search(rf"^## {re.escape(heading)}$(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not found:
        raise LookupError(f"docs/NETWORK.md has no part called {heading}")
    rows = [line.strip().strip("|").split("|") for line in found[1].splitlines() if line.startswith("|")][2:]
    return [[re.findall(r"`([^`]+)`", cell) for cell in row] for row in rows]


def listed(heading):
    return [name for row in section(heading) for name in row[0]]


def matches(name, pattern):
    parts = re.split(r"(<region>|<bucket>)", pattern)
    return name == pattern or bool(re.fullmatch("".join(PARTS.get(p, re.escape(p)) for p in parts), name))


def files_that_can_connect():
    """Every file of the program that loads something able to open a connection or start a program."""
    found = {}
    for path in sorted((ROOT / "awaf").glob("*.py")):
        names = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            loaded = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or "", *(f"{node.module}.{a.name}" for a in node.names)] if isinstance(node, ast.ImportFrom) else []
            names |= {known for name in loaded for known in CAN_CONNECT if name == known or name.startswith(known + ".")}
        if names:
            found[path.name] = sorted(names)
    return found


# Runs inside the child process

class Log:
    def __init__(self):
        self.hosts, self.programs, self.local, self.allowed, self.pages, self.native = set(), set(), set(), set(), [], []

    def host(self, name):
        name = (name.decode() if isinstance(name, bytes) else str(name)).lower().rstrip(".")
        if name in ("127.0.0.1", "::1", "localhost"):
            self.local.add(name)
            return False
        self.hosts.add("this-computer" if name == socket.gethostname().lower() else name)
        return True

    def program(self, command):
        # On Windows the program and its arguments arrive as one text.
        first = str(command[0]) if isinstance(command, (list, tuple)) else command[1:].split('"')[0] if command.startswith('"') else command.split(" ")[0]
        self.programs.add(re.sub(r"\.(exe|cmd|bat)$", "", pathlib.PurePath(first).name.lower()))
        return first not in self.allowed

    def hook(self, event, args):
        if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr") and args[0] is not None:
            if self.host(args[0]):
                raise socket.gaierror(socket.EAI_NONAME, "stopped by the test")
        elif event in ("socket.connect", "socket.sendto", "socket.sendmsg") and args[1] is not None:
            if self.host(args[1][0] if isinstance(args[1], tuple) else args[1]):
                raise ConnectionRefusedError("stopped by the test")
        elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.startfile", "os.spawn", "pty.spawn"):
            if self.program(args[1] if event == "subprocess.Popen" else args[1] if event == "os.spawn" else args[0]):
                raise FileNotFoundError("stopped by the test")


def must(true, why="this scenario did not do what it should"):
    if not true:
        raise AssertionError(why)


def run(*args, want=0):
    from awaf import cli
    code = cli.main(list(args))
    must(code == want, f"awaf {' '.join(args)} ended with {code}, not {want}")


def example_files():
    import test_start

    from bench import aws_files
    aws_files.write_waf(pathlib.Path("logs"), test_start.traffic(), minutes=60)


def note_names(log, session):
    """The stand-in for AWS answers before a connection is made, so the real name is taken from the request."""
    def made(*args, **kwargs):
        out = session(*args, **kwargs)
        out.events.register_first("before-call", lambda params, **_: log.host(urllib.parse.urlsplit(params["url"]).hostname) and None)
        return out
    return made


@scenario
def demo(log, patch):
    import webbrowser
    webbrowser.register("stand-in", None, type("Page", (), {"open": lambda self, url, *_: log.pages.append(url.split(":")[0]) or True})(), preferred=True)
    run("demo")
    must(len(log.pages) == 1)
    run("permissions")


@scenario
def saved_files(log, patch):
    from awaf import store
    example_files()
    run("start", "logs", "--no-open", "--no-ai")
    run("rules", "logs")
    con = store.connect("1GB", 1, None, only=pathlib.Path("logs"))
    asked = "SELECT count(*) FROM duckdb_settings() WHERE name IN ('autoinstall_known_extensions', 'autoload_known_extensions', 'allow_community_extensions') AND value = 'false'"
    must(con.execute(asked).fetchone() == (3,))
    run("sample-logs")


@scenario
def copied_from_aws(log, patch):
    import test_start
    from fake_aws import FakeAws

    from awaf import aws_setup
    from bench import aws_files
    rows, fake = test_start.traffic(), FakeAws()
    aws_files.write_waf(pathlib.Path("waf"), rows, minutes=60)
    aws_files.write_access(pathlib.Path("tsv"), rows, "tsv")
    fake.firewall(test_start.S3)
    fake.upload(test_start.FIREWALL_BUCKET, "waf")
    fake.legacy = {"Enabled": True, "IncludeCookies": False, "Bucket": f"{test_start.ACCESS_BUCKET}.s3.amazonaws.com", "Prefix": "cdn/"}
    fake.upload(test_start.ACCESS_BUCKET, "tsv")
    patch.setattr(aws_setup.boto3, "Session", note_names(log, fake.session))
    run("start", "--yes", "--no-open", "--no-ai")


@scenario
def watching(log, patch):
    from http.server import ThreadingHTTPServer

    import test_alerts
    import test_watch

    from awaf import aws_setup, watch
    server = test_alerts.serve(ThreadingHTTPServer(("127.0.0.1", 0), test_alerts.Web))
    server.answers = []
    folder = pathlib.Path("site").resolve()
    folder.mkdir()
    cloud, now = test_watch.Cloud(patch, test_watch.make_site(folder).stored), [test_watch.BEGAN]
    patch.setattr(aws_setup.boto3, "Session", note_names(log, aws_setup.boto3.Session))
    patch.setenv("AWAF_WEBHOOK_URL", f"http://127.0.0.1:{server.server_port}/hook")
    patch.setattr(watch, "utc_now", lambda: now[0])
    init = watch.Watcher.__init__
    patch.setattr(watch.Watcher, "__init__", lambda self, *a, **k: init(self, *a, **k | {"now": lambda: now[0]}))
    for at in (test_watch.BEGAN, test_watch.FIRST + timedelta(minutes=30)):
        now[0] = at
        cloud.at(at)
        run("watch", "--yes", "--no-ai", "--once")
    must(len(server.got) == 2, server.got)


@scenario
def every_aws_question(log, patch):
    import boto3
    import botocore.session

    from awaf import aws_setup
    from awaf.messages import Stop
    patch.setattr(time, "sleep", lambda _: None)
    aws = aws_setup.Aws(boto3.Session("made-up", "made-up"))

    def filled(shape):
        if shape.type_name == "structure":
            return {name: filled(shape.members[name]) for name in shape.required_members}
        if shape.type_name == "list":
            return [filled(shape.member)]
        return 1 if shape.type_name in ("integer", "long") else (shape.enum[0] if getattr(shape, "enum", None) else "example-name".ljust(shape.metadata.get("min", 0), "x"))

    # The first region of Amazon has other names than the rest.
    for (service, operation), region in itertools.product(aws_setup.READS, ("eu-west-1", "us-east-1")):
        needs = botocore.session.get_session().get_service_model(service).operation_model(operation).input_shape
        sent = filled(needs) if needs else {}
        # Amazon S3 uses another kind of name for a bucket with a dot in it.
        for more in ({}, {"Bucket": "example.name"}) if service == "s3" else ({},):
            before = set(log.hosts)
            log.hosts.clear()
            try:
                aws.call(service, region, operation, **sent | more)
                raise AssertionError(f"{operation} got an answer from somewhere")
            except Stop as why:
                must(why.name == "no_connection", why.name)
            must(len(log.hosts) == 1, log.hosts)
            log.hosts |= before


CONFIG = """
[profile sso]
region = eu-west-1
sso_session = example
sso_account_id = 123456789012
sso_role_name = reader
[sso-session example]
sso_start_url = https://example.awsapps.com/start
sso_region = eu-west-1
sso_registration_scopes = sso:account:access
[profile login]
region = eu-west-1
login_session = arn:aws:iam::123456789012:user/example
[profile keys]
aws_access_key_id = made-up
aws_secret_access_key = made-up
[profile role]
region = eu-west-1
role_arn = arn:aws:iam::123456789012:role/reader
source_profile = keys
[profile token]
region = eu-west-1
role_arn = arn:aws:iam::123456789012:role/reader
web_identity_token_file = token.txt
[profile program]
region = eu-west-1
credential_process = example-sign-in-program
"""


@scenario
def every_aws_sign_in(log, patch):
    import base64
    import hashlib

    from awscrt.crypto import EC, ECExportFormat, ECType
    from botocore.utils import generate_login_cache_key

    from awaf import aws_setup
    from awaf.messages import Stop
    patch.setattr(time, "sleep", lambda _: None)
    aws = pathlib.Path.home() / ".aws"
    for folder in ("sso/cache", "login/cache"):
        (aws / folder).mkdir(parents=True)
    (aws / "config").write_text(CONFIG, encoding="utf-8")
    pathlib.Path("token.txt").write_text("made-up", encoding="utf-8")
    now, form = datetime.now(UTC), "%Y-%m-%dT%H:%M:%SZ"
    later, soon = (now + timedelta(hours=8)).strftime(form), (now + timedelta(minutes=2)).strftime(form)
    sso = aws / "sso/cache" / f"{hashlib.sha1(b'example', usedforsecurity=False).hexdigest()}.json"
    token = {"startUrl": "https://example.awsapps.com/start", "region": "eu-west-1", "accessToken": "made-up", "refreshToken": "made-up",
             "clientId": "made-up", "clientSecret": "made-up", "registrationExpiresAt": later}
    key = base64.b64encode(EC.new_generate(ECType.P_256).export_key(ECExportFormat.SEC1)).decode()
    login = {"accessToken": {"accessKeyId": "made-up", "secretAccessKey": "made-up", "sessionToken": "made-up", "accountId": "123456789012", "expiresAt": soon},
             "refreshToken": "made-up", "clientId": "made-up", "dpopKey": key}
    (aws / "login/cache" / f"{generate_login_cache_key('arn:aws:iam::123456789012:user/example')}.json").write_text(json.dumps(login), encoding="utf-8")

    def sign_in(profile, *expected, **settings):
        before, programs = set(log.hosts), set(log.programs)
        log.hosts.clear()
        with patch.context() as only_now:
            for name, value in settings.items():
                only_now.setenv(name, value)
            try:
                aws_setup.sign_in(profile, None)
                raise AssertionError(f"{profile or settings} signed in without a network")
            except Stop:
                pass
        # Python itself may start "ver" on Windows, to tell AWS the version of Windows.
        got = log.hosts | (log.programs - programs - {"cmd"})
        must(got == set(expected), f"{profile or settings}: {got}")
        log.hosts |= before

    sso.write_text(json.dumps(token | {"expiresAt": later}), encoding="utf-8")
    sign_in("sso", "portal.sso.eu-west-1.amazonaws.com")
    sso.write_text(json.dumps(token | {"expiresAt": soon}), encoding="utf-8")
    sign_in("sso", "oidc.eu-west-1.amazonaws.com", "portal.sso.eu-west-1.amazonaws.com")
    sign_in("login", "eu-west-1.signin.aws.amazon.com", "sts.eu-west-1.amazonaws.com")
    sign_in("role", "sts.eu-west-1.amazonaws.com")
    sign_in("token", "sts.eu-west-1.amazonaws.com")
    sign_in("program", "example-sign-in-program")
    (aws / "config").write_text("", encoding="utf-8")
    sign_in(None, "169.254.169.254")
    sign_in(None, "169.254.170.2", AWS_CONTAINER_CREDENTIALS_RELATIVE_URI="/made-up")
    sign_in(None, "169.254.170.23", AWS_CONTAINER_CREDENTIALS_FULL_URI="http://169.254.170.23/v1/credentials")


FAR = {"AWAF_SLACK_URL": "https://hooks.slack.com/services/T000/B000/made-up", "AWAF_PAGERDUTY_KEY": "0" * 32, "AWAF_WEBHOOK_URL": "https://hook.example.com/made-up",
       "AWAF_SMTP_HOST": "mail.example.com", "AWAF_SMTP_FROM": "awaf@example.com", "AWAF_SMTP_TO": "me@example.com"}


@scenario
def test_messages(log, patch):
    import socketserver
    from http.server import ThreadingHTTPServer

    import test_alerts
    for name, value in FAR.items():
        patch.setenv(name, value)
    run("alerts", "--test", want=1)
    patch.setenv("AWAF_PAGERDUTY_HOST", "events.eu.pagerduty.com")
    run("alerts", "--test", want=1)
    patch.setenv("AWAF_SLACK_URL", FAR["AWAF_SLACK_URL"].replace("slack.com", "slack-gov.com"))
    run("alerts", "--test", want=1)
    for name in FAR | {"AWAF_PAGERDUTY_HOST": ""}:
        patch.delenv(name)
    web = test_alerts.serve(ThreadingHTTPServer(("127.0.0.1", 0), test_alerts.Web))
    mail = test_alerts.serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), test_alerts.Mail))
    web.answers, mail.auth, mail.refuse = [], "235 ok", []
    near = {"AWAF_WEBHOOK_URL": f"http://127.0.0.1:{web.server_port}/", "AWAF_SMTP_HOST": "127.0.0.1", "AWAF_SMTP_PORT": str(mail.server_address[1]),
            "AWAF_SMTP_FROM": "awaf@example.com", "AWAF_SMTP_TO": "me@example.com"}
    for name, value in near.items():
        patch.setenv(name, value)
    run("alerts", "--test")
    must(len(web.got) == len(mail.got) == 1)


@scenario
def reviewers_with_an_api_key(log, patch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    import test_alerts
    from test_claude_code import GOOD
    patch.setenv("ANTHROPIC_API_KEY", "made-up")
    run("demo", "--no-open", "--ai", want=1)

    class Api(BaseHTTPRequestHandler):
        def answer(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            self.answer({"data": [], "has_more": False, "first_id": None, "last_id": None})

        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.server.got.append(asked)
            fields = asked["output_config"]["format"]["schema"]["properties"].keys()
            [good] = [g for g in GOOD.values() if g.keys() == fields]
            self.answer({"id": "msg_1", "type": "message", "role": "assistant", "model": asked["model"], "stop_reason": "end_turn", "stop_sequence": None,
                         "usage": {"input_tokens": 1, "output_tokens": 1}, "content": [{"type": "text", "text": json.dumps(good)}]})

        def log_message(self, *_):
            pass

    server = test_alerts.serve(ThreadingHTTPServer(("127.0.0.1", 0), Api))
    patch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    before = set(log.hosts)
    run("demo", "--no-open", "--ai")
    must(server.got and log.hosts == before)


@scenario
def reviewers_through_bedrock(log, patch):
    before = set(log.hosts)
    import boto3

    from awaf import aws_setup, bedrock, review
    patch.setattr(time, "sleep", lambda _: None)
    patch.setattr(aws_setup, "sign_in", lambda profile, ask: (aws_setup.Aws(boto3.Session("made-up", "made-up")), "111122223333"))
    try:
        bedrock.Asker("us-east-1")("attack", {})
    except review.NoAnswer as stopped:
        must("could not reach" in str(stopped))
    must(log.hosts == before | {"bedrock-runtime.us-east-1.amazonaws.com"}, log.hosts)


@scenario
def reviewers_through_claude_code(log, patch):
    import test_claude_code
    home = pathlib.Path("bin").resolve()
    home.mkdir()
    (home / "standin.py").write_text(test_claude_code.PROGRAM, encoding="utf-8")
    (home / "plan.json").write_text(json.dumps({"status": {"loggedIn": True, "authMethod": "claude.ai"}, "help": "--safe-mode", "tools": ["StructuredOutput"], "limit": {}, "answers": test_claude_code.GOOD}))
    program = home / ("claude.cmd" if os.name == "nt" else "claude")
    program.write_text(f'@"{sys.executable}" "{home / "standin.py"}" %*\n' if os.name == "nt" else f'#!/bin/sh\nexec "{sys.executable}" "{home / "standin.py"}" "$@"\n', encoding="utf-8")
    program.chmod(0o755)
    patch.setenv("PATH", str(home), prepend=os.pathsep)
    log.allowed.add(shutil.which("claude"))
    run("demo", "--no-open", "--claude-code")
    must(list(home.glob("asked-*.json")))


@scenario
def behind_a_proxy(log, patch):
    from awaf import aws_setup
    from awaf.messages import Stop
    patch.setattr(time, "sleep", lambda _: None)
    for name in ("HTTPS_PROXY", "https_proxy"):
        patch.setenv(name, "http://proxy.example.com:8080")
    patch.setenv("AWS_ACCESS_KEY_ID", "made-up")
    patch.setenv("AWS_SECRET_ACCESS_KEY", "made-up")
    try:
        aws_setup.sign_in(None, None)
        raise AssertionError("signed in without a network")
    except Stop:
        pass
    patch.setenv("AWAF_WEBHOOK_URL", FAR["AWAF_WEBHOOK_URL"])
    run("alerts", "--test", want=1)
    patch.setenv("ANTHROPIC_API_KEY", "made-up")
    run("demo", "--no-open", "--ai", want=1)
    must(log.hosts == {"proxy.example.com"}, log.hosts)


# Not one of the commands: it shows that a connection nobody listed is found.
def planted(log, patch):
    import urllib.request

    import awscrt.io
    awscrt.io.ClientBootstrap.get_or_create_static_default()
    try:
        urllib.request.urlopen("https://not-on-the-page.example.net/", timeout=5)
    except OSError:
        pass
    try:
        subprocess.run(["not-on-the-page"], check=False)
    except OSError:
        pass


def child(name, out):
    import awscrt.io
    import pytest
    log = Log()
    # Python cannot see what Amazon's own library written in C does, but it can see it being started.
    begin = awscrt.io.ClientBootstrap.__init__
    awscrt.io.ClientBootstrap.__init__ = lambda *args: log.native.append("awscrt") or begin(*args)
    # Loading the test helpers may start programs of its own, which are not the tool's.
    import test_alerts  # noqa: F401
    import test_start  # noqa: F401
    sys.addaudithook(log.hook)
    with pytest.MonkeyPatch.context() as patch:
        SCENARIOS.get(name, planted)(log, patch)
    out.write_text(json.dumps({"hosts": sorted(log.hosts), "programs": sorted(log.programs), "pages": log.pages, "local": sorted(log.local), "native": log.native}), encoding="utf-8")


# Runs in the parent process

def one(name):
    with tempfile.TemporaryDirectory(prefix="awaf-network-", ignore_cleanup_errors=True) as box:
        home = pathlib.Path(box) / "home"
        work = pathlib.Path(box) / "work"
        home.mkdir()
        work.mkdir()
        ours = ("AWS_", "AWAF_", "ANTHROPIC_", "CLAUDE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith(ours)} | {"HOME": str(home), "USERPROFILE": str(home), "PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        out = pathlib.Path(box) / "seen.json"
        done = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), "--child", name, "--out", str(out)], cwd=work, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
        if done.returncode or not out.exists():
            raise RuntimeError(f"{name} failed:\n{done.stdout[-1500:]}\n{done.stderr[-3000:]}")
        return json.loads(out.read_text(encoding="utf-8"))


def look(names=None, jobs=4):
    names = list(SCENARIOS) if names is None else names
    with ThreadPoolExecutor(jobs) as pool:
        return dict(zip(names, pool.map(one, names), strict=True))


def compare(found):
    """What was tried but is not on the page, and what is on the page and was tried."""
    places, programs = listed("Where it connects"), listed("Programs it starts")
    undocumented, seen = [], set()
    for name, log in found.items():
        for host in log["hosts"]:
            known = [p for p in places if matches(YOURS.get(host, host), p)]
            seen |= set(known)
            undocumented += [] if known else [f"{host} ({name})"]
        undocumented += [f"the program {p} ({name})" for p in log["programs"] if p not in programs and not p.startswith("example-")]
        undocumented += [f"a page opened with {p}: ({name})" for p in log["pages"] if p != "file"]
        undocumented += [f"a connection made by {m} ({name})" for m in log["native"]]
    return sorted(undocumented), [p for p in places if p in seen]


def main():
    ask = argparse.ArgumentParser(description=__doc__)
    ask.add_argument("--jobs", type=int, default=4)
    ask.add_argument("--no-save", action="store_true")
    ask.add_argument("--child", help=argparse.SUPPRESS)
    ask.add_argument("--out", type=pathlib.Path, help=argparse.SUPPRESS)
    args = ask.parse_args()
    if args.child:
        return child(args.child, args.out)
    found = look(jobs=args.jobs)
    undocumented, seen = compare(found)
    unseen = [p for p in listed("Where it connects") if p not in seen]
    for name, log in found.items():
        print(f"{name}: {', '.join(log['hosts'] + log['programs']) or 'nothing'}")
    print(f"{len(seen)} of the places on the page were tried. Not on the page: {', '.join(undocumented) or 'none'}. On the page but never tried: {', '.join(unseen) or 'none'}.")
    if not args.no_save:
        evidence.save("network", COVERS, "python tools/network_calls.py", {"undocumented": undocumented, "seen": seen, "never_tried": unseen, "commands": found})
    return 1 if undocumented or unseen else 0


if __name__ == "__main__":
    sys.exit(main())
