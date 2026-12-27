"""`awaf watch` for several firewalls at once, with a settings file and a made-up clock (2026-12-27)."""
import gzip
import io
import json
import pathlib
import re
import shutil
import sys
from datetime import UTC, datetime, timedelta

import duckdb
import pytest
from botocore.exceptions import EndpointConnectionError
from fake_aws import acl_arn
from test_watch import ACCESS_BUCKET, BEGAN, FIREWALL_BUCKET, FIRST, S3, SECOND, Cloud, browsers, files, made, ready_at  # noqa: F401 - made is a fixture

from awaf import aws_setup, cli, detect, health, kept, lock, metrics, places, service, store, told, watch
from awaf.messages import Stop

BLOCKS = {"shop": "shop in Production", "blog": "blog in Test"}
SETTINGS = """
[watch]
data = "kept"
out = "report"
copy_without_asking = true
{more}
[messages]
slack = "SHOP_SLACK"

[[firewall]]
name = "shop"
account_name = "Production"
web_acl = "shop-acl"
profile = "shop"

[[firewall]]
name = "blog"
account_name = "Test"
web_acl = "shop-acl"
profile = "blog"
"""


class Office:
    """Two made-up accounts with the same traffic, one clock, and every message that was sent."""

    def __init__(self, tmp_path, patch, made):  # noqa: F811
        self.folder, self.patch, self.now, self.end, self.sent, self.fail = tmp_path, patch, BEGAN, BEGAN, [], None
        self.clouds = {name: Cloud(patch, made.stored) for name in BLOCKS}
        self.hide, self.each, self.made = {name: lambda bucket, key: False for name in BLOCKS}, lambda: None, made
        patch.chdir(tmp_path)
        patch.setenv("SHOP_SLACK", "https://hooks.slack.com/services/T000/B000/planted-secret")
        patch.setattr(aws_setup.boto3, "Session", self.session)
        patch.setattr(places, "send", self.send)
        patch.setattr(watch, "utc_now", lambda: self.now)
        real = watch.Watcher
        patch.setattr(watch, "Watcher", lambda *a, **k: real(*a, **k, now=lambda: self.now, sleep=self.sleep))
        patch.setattr(service, "clock", lambda: (self.now - BEGAN).total_seconds())

    def session(self, profile_name=None):
        return self.clouds[profile_name or "shop"].fake.session()

    def send(self, place, x, m):
        if self.fail:
            raise self.fail
        self.sent.append((self.now, m))

    def at(self, now):
        self.now = now
        for name, cloud in self.clouds.items():
            cloud.at(now, self.hide[name])

    def sleep(self, seconds):
        self.at(self.now + timedelta(seconds=seconds))
        self.each()
        if self.now >= self.end:
            raise KeyboardInterrupt

    def go(self, until, *args, more="", start=None):
        """Runs the real command until this time. It ends as with Ctrl+C."""
        (self.folder / "awaf.toml").write_text(SETTINGS.format(more=more), "utf-8")
        self.end = until
        self.at(start or self.now)
        return cli.main(["watch", "--settings", "awaf.toml", *args])

    def ready(self, *names):
        """Folders that were set up at 03:02, so that a test does not have to copy the week again."""
        for name in names or BLOCKS:
            shutil.copytree(self.made.path.parent, self.folder / "kept" / name)
        return self

    def told(self, kind, name=None):
        return [m for _, m in self.sent if m["kind"] == kind and (not name or BLOCKS[name] in m["title"])]

    def state(self, name):
        return self.folder / "kept" / name / "watch.duckdb"

    def health(self, *args):
        return cli.main(["health", "--settings", "awaf.toml", *args])


@pytest.fixture
def office(tmp_path, monkeypatch, made):  # noqa: F811
    return Office(tmp_path, monkeypatch, made)


def spoil(path):
    path.write_bytes(path.read_bytes()[:len(path.read_bytes()) // 2])


# Traces: AWAF-SEVERAL, AWAF-SETTINGS
def test_two_firewalls_are_set_up_and_watched_each_with_its_own_messages_and_report(office, capsys):
    assert office.go(FIRST + timedelta(minutes=30)) == 0
    for name, label in BLOCKS.items():
        assert [m["kind"] for _, m in office.sent if label in m["title"]] == ["start", "burst"]
        assert office.state(name).is_file() and "scanner/1.0" in (office.folder / "report" / name / "report.html").read_text("utf-8")
    assert len(office.sent) == 4
    assert "Stopped." in capsys.readouterr().out


# Traces: AWAF-MESSAGES
def test_saying_no_to_the_copy_names_the_command_that_was_run(office, monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    office.at(BEGAN)
    assert cli.main(["watch", "--no-ai", "--firewall", "shop-acl"]) == 1
    assert "Nothing was copied.\nNext: Run `awaf watch` again when you are ready" in capsys.readouterr().out


# Traces: AWAF-SEVERAL
def test_only_the_firewall_that_is_checked_has_its_saved_logs_open(office):
    office.ready()
    real, open_now, most = kept.reopen, [], []

    def reopen(path, *args):
        k = real(path, *args)
        open_now[:] = [x for x in open_now if is_open(x)] + [k.con]
        most.append(len(open_now))
        return k
    office.patch.setattr(kept, "reopen", reopen)
    assert office.go(BEGAN + timedelta(minutes=20)) == 0
    assert max(most) == 1 and len(most) >= 8


# Traces: AWAF-MEND, AWAF-WATCH
@pytest.mark.parametrize("words", [(), ("--firewall", "shop-acl"), ("--settings", "awaf.toml", "--firewall", "shop")])
def test_forgetting_also_deletes_a_file_that_was_put_aside_when_nothing_else_is_left(office, capsys, words):
    folder = office.folder / ("kept/shop" if "--settings" in words else "awaf-data/shop-acl")
    folder.mkdir(parents=True)
    (office.folder / "awaf.toml").write_text(SETTINGS.format(more=""), "utf-8")
    for name in ("watch.damaged-20260106-040000.duckdb", "watch.damaged-20260106-040000.duckdb.wal", "told.damaged-20260106-040000.json"):
        (folder / name).write_text("192.0.2.1", "utf-8")
        assert cli.main(["watch", "--forget", *words]) == 0 and "Deleted the kept logs" in capsys.readouterr().out
        assert not (folder / name).exists()
    assert cli.main(["watch", "--forget", *words]) == 0
    assert "nothing to delete. If you started `awaf watch` elsewhere, run this there or add `--data FOLDER`." in capsys.readouterr().out


# Traces: AWAF-MEND
def test_forgetting_asks_which_one_when_files_were_put_aside_for_two_firewalls(office, capsys):
    for name in ("shop-acl", "blog-acl"):
        (office.folder / "awaf-data" / name).mkdir(parents=True)
        (office.folder / "awaf-data" / name / "watch.damaged-20260106-040000.duckdb").write_text("192.0.2.1", "utf-8")
    assert cli.main(["watch", "--forget"]) == 1 and "blog-acl, shop-acl" in capsys.readouterr().out
    assert len(list(office.folder.glob("awaf-data/*/watch.damaged-*"))) == 2


# Traces: AWAF-WATCH
def test_forgetting_names_copied_logs_that_no_watch_uses(office, capsys):
    logs = office.folder / "awaf-data" / "shop-acl" / "logs"
    (logs / "waf").mkdir(parents=True)
    (logs / "waf" / "one.gz").write_text("192.0.2.1", "utf-8")
    assert cli.main(["watch", "--forget"]) == 0
    out = capsys.readouterr().out
    assert "nothing to delete" in out and f"{logs} holds copied logs with visitor addresses" in out and (logs / "waf" / "one.gz").exists()


# Traces: AWAF-SEVERAL
def test_what_is_normal_is_worked_out_once_a_day_for_each_firewall_and_not_at_every_check(office):
    built, real, found = [], detect.build_baseline, {}
    office.patch.setattr(detect, "build_baseline", lambda con, day, **more: built.append(day) or real(con, day, **more))
    for words in (("--firewall", "shop"), ()):
        shutil.rmtree(office.folder / "kept", ignore_errors=True)
        office.ready()
        assert office.go(FIRST + timedelta(hours=1), *words, start=BEGAN) == 0
        found[words] = len(built), burst_lines(office.state("shop"))
        built.clear()
        # After a new start nothing is taken from the run before, because awaf itself may have changed.
        office.go(FIRST + timedelta(minutes=90), *words)
        assert len(built) == (1 if words else 2)
        built.clear()
    assert found[()] == (2 * found["--firewall", "shop"][0], found["--firewall", "shop"][1]) and found[()][0] == 2 and found[()][1]


def burst_lines(path):
    con = duckdb.connect(str(path), read_only=True)
    try:
        return con.execute("SELECT * FROM alerts ORDER BY n").fetchall()
    finally:
        con.close()


# The same logs as if Cloudflare were in front: its address connects, and the visitor's address is in a header.
def behind_cloudflare(stored):
    out = {}
    for (bucket, key), (when, data) in stored.items():
        lines = gzip.decompress(data).decode("utf-8").splitlines()
        for n, line in enumerate(lines):
            if bucket == FIREWALL_BUCKET:
                request = json.loads(line)
                asked = request["httpRequest"]
                asked["headers"].append({"name": "CF-Connecting-IP", "value": asked["clientIp"]})
                asked["clientIp"] = "172.70.1.1"
                lines[n] = json.dumps(request)
            elif not line.startswith("#"):
                parts = line.split("\t")
                lines[n] = "\t".join([*parts[:4], "172.70.1.1", *parts[5:]])
        out[bucket, key] = when, gzip.compress(("\n".join(lines) + "\n").encode())
    return out


# Traces: AWAF-SEVERAL, AWAF-PROXY
def test_each_firewall_keeps_its_own_answer_about_what_is_in_front_of_it(office):
    normal = browsers(BEGAN - timedelta(days=8), SECOND)
    guesses = [normal[0] | {"ts": (FIRST + timedelta(seconds=i / 4)).replace(tzinfo=UTC), "ip": f"99.9.0.{i % 3}", "method": "POST", "path": "/login", "status": 401} for i in range(900)]
    # Without a fingerprint, which awaf ignores behind a proxy, a limit is the best step for both.
    plain = files(office.folder / "logs", [r | {"ja4": None} for r in sorted(normal + guesses, key=lambda r: r["ts"])])
    office.clouds["blog"].stored = plain
    office.clouds["shop"].stored = behind_cloudflare(plain)
    assert office.go(FIRST + timedelta(minutes=20), start=FIRST - timedelta(minutes=8)) == 0
    found = {}
    for name in BLOCKS:
        con = duckdb.connect(str(office.state(name)), read_only=True)
        found[name] = {c for c, in con.execute("SELECT DISTINCT client FROM visits WHERE client LIKE '99.9.%' OR client LIKE '172.%'").fetchall()}
        con.close()
        rule, = (office.folder / "report" / name / "rules").glob("awaf-2*.json")
        limit = json.loads(rule.read_text("utf-8"))["Statement"]["RateBasedStatement"]
        by = {"shop": ("FORWARDED_IP", {"HeaderName": "CF-Connecting-IP", "FallbackBehavior": "NO_MATCH"}), "blog": ("IP", None)}[name]
        assert (limit["AggregateKeyType"], limit.get("ForwardedIPConfig")) == by
    assert found == dict.fromkeys(BLOCKS, {"99.9.0.0", "99.9.0.1", "99.9.0.2"})


# Traces: AWAF-SEVERAL
def test_the_saved_picture_of_normal_traffic_goes_when_the_visits_go(office):
    office.ready()
    office.go(FIRST + timedelta(minutes=30))
    k = kept.reopen(office.state("shop"), office.folder)
    seen = "SELECT count(*) FROM duckdb_tables() WHERE schema_name = 'normal'"
    k.forget_old(FIRST + timedelta(days=2))
    assert k.con.execute(seen).fetchone()[0] > 5
    k.forget_old(FIRST + timedelta(days=3))
    assert k.con.execute(seen).fetchone()[0] == 0
    k.con.close()


def is_open(con):
    try:
        return bool(con.execute("SELECT 1").fetchone())
    except Exception:  # noqa: BLE001 - DuckDB raises its own kind for a closed one
        return False


# Traces: AWAF-SEVERAL, AWAF-SILENCE
def test_one_firewall_that_cannot_be_read_is_told_and_does_not_stop_the_other(office, capsys):
    office.ready()
    office.clouds["blog"].fake.denied["GetCallerIdentity"] = "ExpiredToken"
    assert office.go(FIRST + timedelta(minutes=30)) == 0
    assert len(office.told("burst", "shop")) == 1 and not office.told("trouble", "shop")
    assert len(office.told("trouble", "blog")) == 1 and not office.told("burst", "blog")
    assert "blog in Test: " in capsys.readouterr().out
    office.clouds["blog"].fake.denied.clear()
    assert office.go(FIRST + timedelta(minutes=50)) == 0
    assert len(office.told("fixed", "blog")) == len(office.told("burst", "blog")) == len(office.told("burst", "shop")) == 1


class Out(io.StringIO):
    """A terminal, pipe or log file that can stop taking text."""
    wrong = None

    def write(self, text):
        if self.wrong:
            raise self.wrong
        return super().write(text)


# Traces: AWAF-SILENCE, AWAF-JSON-LOG
@pytest.mark.parametrize("words", [(), ("--log", "json", "--firewall", "shop"), ("--log", "json")])
@pytest.mark.parametrize("wrong", [OSError(28, "No space left on device"), BrokenPipeError(32, "Broken pipe"), ValueError("I/O operation on closed file")])
def test_output_that_cannot_be_written_never_stops_the_messages(office, words, wrong):
    office.ready()
    out = Out()
    office.patch.setattr(sys, "stdout", out)
    office.patch.setattr(sys, "stderr", out)
    out.wrong = wrong

    def later():
        out.wrong = None if office.now >= FIRST + timedelta(minutes=30) else wrong
    office.each = later
    assert office.go(FIRST + timedelta(minutes=45), *words) == 0
    assert len(office.told("burst", "shop")) == 1 and len(office.told("burst")) == (1 if "shop" in words else 2)
    assert not office.told("trouble") and out.getvalue().count("Some lines before this one could not be written") == 1


# Traces: AWAF-SEVERAL
def test_a_firewall_that_cannot_be_set_up_is_told_and_set_up_later(office):
    office.ready("shop")
    office.clouds["blog"].fake.denied["ListWebACLs"] = "AccessDenied"
    office.each = lambda: office.clouds["blog"].fake.denied.clear() if office.now >= BEGAN + timedelta(minutes=30) else None
    assert office.go(BEGAN + timedelta(hours=1)) == 0
    [trouble], [fixed] = office.told("trouble"), office.told("fixed")
    assert BLOCKS["blog"] in trouble["title"] and "tries again in 10 minutes" in places.text(trouble)
    assert BLOCKS["blog"] in fixed["title"] and len(office.told("start", "blog")) == 1
    assert office.state("blog").is_file()


# Traces: AWAF-SEVERAL
def test_when_no_firewall_can_be_set_up_it_stops_and_says_why_for_each(office, capsys):
    for cloud in office.clouds.values():
        cloud.fake.denied["ListWebACLs"] = "AccessDenied"
    assert office.go(BEGAN + timedelta(hours=1)) == 1
    out = capsys.readouterr().out
    assert all(f"{label}: " in out for label in BLOCKS.values()) and office.now == BEGAN
    assert "again at the next check" not in out and "None of the firewalls could be set up, so awaf stopped." in out


# Traces: AWAF-SEVERAL
@pytest.mark.parametrize("kept", [True, False])
def test_a_container_that_never_got_set_up_and_restarts_in_a_loop_sends_one_message_at_most(office, capsys, kept):
    denied, sent = office.clouds["shop"].fake.denied, []
    denied["ListWebACLs"] = "ExpiredToken"
    for minute in range(4):
        assert office.go(BEGAN + timedelta(hours=1), "--firewall", "shop", start=BEGAN + timedelta(minutes=minute)) == 1
        assert "Sign in again" in capsys.readouterr().out
        sent.append(len(office.sent))
        if not kept:
            shutil.rmtree(office.folder / "kept", ignore_errors=True)
    assert sent == ([0, 1, 1, 1] if kept else [0, 0, 0, 0])
    if kept:
        text = places.text(office.told("trouble", "shop")[0])
        assert "awaf has stopped. Start it again when this is solved." in text and "tries again" not in text
        denied.clear()
        assert office.go(BEGAN + timedelta(minutes=10), "--firewall", "shop") == 0
        assert len(office.told("trouble")) == len(office.told("fixed", "shop")) == 1


# Traces: AWAF-SEVERAL
def test_several_firewalls_that_never_got_set_up_send_one_message_each(office):
    for cloud in office.clouds.values():
        cloud.fake.denied["ListWebACLs"] = "ExpiredToken"
    for _ in range(3):
        assert office.go(BEGAN + timedelta(hours=1), start=BEGAN) == 1
    for name in BLOCKS:
        [trouble] = office.told("trouble", name)
        assert "If none of the firewalls could be set up, awaf has stopped. Start it again when this is solved. Otherwise awaf tries again in 10 minutes." in places.text(trouble)


# Traces: AWAF-SEVERAL
@pytest.mark.parametrize("reached", [True, False])
def test_without_a_settings_file_a_first_start_that_fails_only_says_so_on_the_screen(office, monkeypatch, capsys, reached):
    def nobody_answers(*args, **kwargs):
        raise EndpointConnectionError(endpoint_url="https://wafv2.us-east-1.amazonaws.com/")

    office.clouds["shop"].fake.denied["ListWebACLs"] = "ExpiredToken"
    if not reached:
        monkeypatch.setattr(office.clouds["shop"].fake, "answer", nobody_answers)
    office.at(BEGAN)
    for _ in range(3):
        assert cli.main(["watch", "--yes"]) == 1
        assert ("Sign in again" if reached else "This computer could not reach AWS.") in capsys.readouterr().out and not office.sent


# Traces: AWAF-SEVERAL
def test_after_the_first_round_it_says_that_it_goes_on_trying_the_one_that_failed(office, capsys):
    office.ready("shop")
    office.clouds["blog"].fake.denied["ListWebACLs"] = "AccessDenied"
    assert office.go(BEGAN + timedelta(minutes=3)) == 0
    assert "Not set up yet: blog in Test. awaf goes on trying by itself." in capsys.readouterr().out


# Traces: AWAF-SETTINGS
def test_a_firewall_name_that_now_means_another_web_acl_or_account_is_refused(office, capsys):
    office.ready()
    text = SETTINGS.replace('web_acl = "shop-acl"', 'web_acl = "other-acl"', 1).replace('profile = "blog"', 'profile = "blog"\naccount = "999999999999"')
    office.patch.setattr("test_service.SETTINGS", text)
    assert office.go(BEGAN + timedelta(hours=1)) == 1
    out = capsys.readouterr().out
    assert "other-acl" in out and "999999999999" in out and all(office.state(name).is_file() for name in BLOCKS)


# Traces: AWAF-SETTINGS
@pytest.mark.parametrize("words", [("--settings", "awaf.toml", "--firewall", "shop"), ("--yes", "--firewall", "shop-acl"), ("--yes",)])
def test_awaf_never_guesses_which_of_two_web_acls_it_has_to_watch(office, capsys, words):
    (office.folder / "awaf.toml").write_text(SETTINGS.format(more=""), "utf-8")
    office.clouds["shop"].fake.firewall(S3, "eu-west-1", "regional")
    office.at(BEGAN)
    assert cli.main(["watch", "--once", *words]) == 1
    out = "".join(capsys.readouterr())
    assert all(one in out for one in ([acl_arn(), acl_arn("eu-west-1", "regional")] if "--firewall" in words else ["shop-acl (CloudFront)", "shop-acl (eu-west-1)"]))
    assert ("Say which one with its ARN" if "--firewall" in words else "Run it again with `--firewall`") in out and not list(office.folder.rglob("*.duckdb"))


# Traces: AWAF-SETTINGS
def test_awaf_never_guesses_which_aws_profile_it_has_to_use(office, capsys):
    class NoSignIn:
        available_profiles = ["prod", "test"]

        def get_credentials(self):
            return None
    office.patch.setattr(aws_setup.boto3, "Session", lambda profile_name=None: pytest.fail(f"it took {profile_name}") if profile_name else NoSignIn())
    assert cli.main(["watch", "--once", "--yes"]) == 1
    assert "There are several AWS profiles on this computer." in "".join(capsys.readouterr())


# Traces: AWAF-SETTINGS
@pytest.mark.parametrize("damaged", [False, True])
def test_a_profile_that_was_taken_out_of_the_file_is_not_used_any_more(office, damaged):
    office.ready()
    used, real = [], office.session
    office.patch.setattr(aws_setup.boto3, "Session", lambda profile_name=None: (used.append(profile_name), real(profile_name))[1])
    assert office.go(BEGAN, "--once", "--firewall", "shop") == 0 and set(used) == {"shop"}
    used.clear()
    if damaged:
        spoil(office.state("shop"))
    office.patch.setattr("test_service.SETTINGS", SETTINGS.replace('profile = "shop"\n', ""))
    office.go(BEGAN + timedelta(minutes=5), "--once", "--firewall", "shop", start=BEGAN + timedelta(minutes=5))
    assert used and set(used) == {None}


# Traces: AWAF-SETTINGS
def test_the_command_line_picks_one_firewall_and_wins_over_the_file(office):
    office.ready()
    assert office.go(BEGAN + timedelta(minutes=10), "--firewall", "blog", "--out", "elsewhere") == 0
    assert [m["title"] for m in office.told("start")] and not office.told("start", "shop")
    assert (office.folder / "elsewhere" / "blog" / "report.html").is_file() and not (office.folder / "report").exists()


# Traces: AWAF-MEND, AWAF-RESTART
@pytest.mark.parametrize("how", ["cut short", "wrong bytes", "newer version"])
def test_a_damaged_file_is_set_aside_and_nothing_is_told_twice(office, how, capsys):
    office.ready()
    path, old = office.state("shop"), {}

    def damage():
        if office.now >= FIRST + timedelta(minutes=30) and not old:
            if how == "newer version":
                k = cli.open_watched(path)
                k.set(layout=kept.LAYOUT + 1)
                k.con.close()
            elif how == "cut short":
                spoil(path)
            else:
                path.write_bytes(b"not a database" * 999)
            old["bytes"] = path.read_bytes()
    office.each = damage
    assert office.go(SECOND + timedelta(hours=1)) == 0
    [aside] = path.parent.glob("watch.damaged-*.duckdb")
    assert aside.read_bytes()[4096:] == old["bytes"][4096:] and len(old["bytes"]) == aside.stat().st_size
    [trouble], [fixed] = office.told("trouble"), office.told("fixed")
    assert BLOCKS["shop"] in fixed["title"]
    assert BLOCKS["shop"] in trouble["title"] and aside.name in places.text(trouble) and ("newer version" in str(trouble)) == (how == "newer version")
    assert [len(office.told("burst", name)) for name in BLOCKS] == [2, 2] and [len(office.told("start", name)) for name in BLOCKS] == [1, 1]
    page = (office.folder / "report" / "shop" / "report.html").read_text("utf-8")
    assert "scanner/1.0" in page and "probe/2.0" in page
    assert "Traceback" not in "".join(capsys.readouterr())


# Traces: AWAF-MEND
def test_a_burst_from_the_time_the_file_was_broken_is_still_told(office):
    office.ready()
    office.go(FIRST - timedelta(minutes=10))
    spoil(office.state("shop"))
    office.at(FIRST + timedelta(hours=2, minutes=30))
    office.go(FIRST + timedelta(hours=3))
    assert len(office.told("burst", "shop")) == 2


# Traces: AWAF-MEND
def test_a_file_that_breaks_twice_in_a_day_is_left_alone_until_the_next_day(office, capsys):
    office.ready()
    path = office.state("shop")
    office.each = lambda: spoil(path) if office.now.minute % 30 < 5 and path.is_file() else None
    assert office.go(BEGAN + timedelta(hours=3)) == 0
    assert len(list(path.parent.glob("watch.damaged-*.duckdb"))) == 1
    assert "The disk may be failing" in places.text(office.told("trouble", "shop")[-1]) and len(office.told("trouble", "shop")) == 2
    assert office.health("--firewall", "shop") == health.STOPPED
    held = lock.take(path.parent)
    capsys.readouterr()
    assert office.health("--firewall", "shop") == health.DAMAGED and "damaged" in capsys.readouterr().out
    held.close()
    office.each = lambda: None
    office.go(BEGAN + timedelta(hours=25))
    assert len(list(path.parent.glob("watch.damaged-*.duckdb"))) == 2 and office.told("fixed", "shop")
    assert "shop in Production: The kept logs in" in capsys.readouterr().out


# Traces: AWAF-MEND
def test_a_mending_that_was_cut_off_goes_on_at_the_next_start(office):
    office.ready("shop")
    office.go(FIRST + timedelta(minutes=30), "--firewall", "shop")
    spoil(office.state("shop"))
    real = aws_setup.copy

    def off(*args):
        raise KeyboardInterrupt
    office.patch.setattr(aws_setup, "copy", off)
    assert office.go(FIRST + timedelta(minutes=40), "--firewall", "shop") == 0 and not office.state("shop").exists()
    office.patch.setattr(aws_setup, "copy", real)
    assert office.go(FIRST + timedelta(minutes=50), "--firewall", "shop") == 0
    assert len(office.told("burst")) == len(office.told("start")) == len(office.told("fixed")) == 1


# Traces: AWAF-MEND
def test_a_full_disk_is_not_damage(office):
    office.ready("shop")
    office.go(BEGAN + timedelta(minutes=10), "--firewall", "shop")
    before = office.state("shop").read_bytes()

    def full(*args):
        raise Stop("kept_no_space", folder="kept")
    office.patch.setattr(kept, "reopen", full)
    office.go(BEGAN + timedelta(minutes=30), "--firewall", "shop")
    assert office.state("shop").read_bytes() == before and not list(office.state("shop").parent.glob("*damaged*"))


PASSING = ['Cannot open file "{file}": Too many open files', 'Could not read from file "{file}": Input/output error', 'Cannot open file "{file}": Stale file handle', 'Something no one saw before']


# Traces: AWAF-MEND, AWAF-SILENCE
@pytest.mark.parametrize("said", PASSING)
def test_an_error_that_is_not_known_as_damage_leaves_the_file_alone_and_is_told(office, said):
    office.ready()
    path, real, before = office.state("shop"), store.connect, []

    def connect(memory="4GB", threads=4, path=":memory:", *rest):
        if "shop" in str(path) and timedelta(minutes=10) <= office.now - BEGAN < timedelta(minutes=40):
            before.append(office.state("shop").read_bytes())
            raise duckdb.IOException("IO Error: " + said.format(file=path))
        return real(memory, threads, path, *rest)
    office.patch.setattr(store, "connect", connect)
    assert office.go(FIRST + timedelta(minutes=30)) == 0
    assert len(before) >= 3 and len(set(before)) == 1 and not list(path.parent.glob("*damaged*"))
    [trouble], [_] = office.told("trouble"), office.told("fixed")
    assert BLOCKS["shop"] in trouble["title"] and said.split('": ')[-1] in places.text(trouble) and "damaged" not in places.text(trouble)
    assert "was not changed" in places.text(trouble) and "tries again at the next check" in places.text(trouble)
    assert len(office.told("burst", "shop")) == 1 and len(office.told("start", "shop")) == 1


# Traces: AWAF-MEND
@pytest.mark.parametrize("said", [
    duckdb.Error("Failure while replaying WAL file 'x.wal': Corrupt WAL file: entry at byte position 9 computed checksum 9 does not match stored checksum 9"),
    duckdb.Error("Corrupt database file: computed checksum 9 does not match stored checksum 9 in block at location 9"),
    duckdb.IOException('IO Error: Could not read file "C:/kept/watch.duckdb" (error in ReadFile(location: 9, nr_bytes: 9)): Reached the end of the file.\r\n'),
    duckdb.IOException('IO Error: Could not read all bytes from file "/kept/watch.duckdb": wanted=9 read=9'),
    duckdb.IOException('IO Error: Could not read enough bytes from file "/kept/watch.duckdb": attempted to read 9 bytes from location 9'),
    duckdb.IOException('IO Error: The file "/kept/watch.duckdb" exists, but it is not a valid DuckDB database file!')])
def test_the_words_duckdb_uses_for_a_damaged_file_are_known(said):
    assert kept.damaged(said)


# Traces: AWAF-MEND, AWAF-HOSTILE-FILES
@pytest.mark.parametrize("said", [
    duckdb.IOException('IO Error: Cannot open file "/corrupt database file/watch.duckdb": Too many open files'),
    duckdb.IOException('IO Error: Could not read all bytes from file "/logs/a.log.gz": wanted=9 read=9'),
    duckdb.IOException('IO Error: Could not read enough bytes from file "/logs/a.log.gz": attempted to read 9 bytes from location 9'),
    duckdb.IOException('IO Error: Corrupt temporary file "/tmp/x.tmp": block header size (9) or block size (9) exceeds file size 9'),
    duckdb.ConversionException("Conversion Error: Could not convert string corrupt database file to TIMESTAMP"),
    duckdb.InvalidInputException('Invalid Input Error: Malformed JSON in file a.log.gz: corrupt database file'),
    OSError(24, "Too many open files")])
def test_other_errors_and_words_from_visitors_are_not_taken_for_damage(said):
    assert not kept.damaged(said)


# Traces: AWAF-MEND
def test_a_file_written_by_a_newer_duckdb_is_called_newer(tmp_path, monkeypatch):
    def newer(*args):
        raise duckdb.IOException('IO Error: Trying to read a database file with storage version number 99, but we can only read storage versions between 64 and 67.\nThe database file was created with a newer version')
    monkeypatch.setattr(store, "connect", newer)
    with pytest.raises(Stop) as stop:
        kept.reopen(tmp_path / "watch.duckdb", tmp_path)
    assert stop.value.name == "kept_newer"


# Traces: AWAF-MEND
def test_a_memory_that_cannot_be_read_right_now_is_not_moved_away(office):
    office.ready()
    office.go(FIRST + timedelta(minutes=30))
    spoil(office.state("shop"))
    real, wrong = told.read, []

    def read(folder):
        if len(wrong) < 2:
            wrong.append(folder)
            raise OSError(24, "Too many open files")
        return real(folder)
    office.patch.setattr(told, "read", read)
    office.go(FIRST + timedelta(minutes=50))
    assert len(wrong) == 2 and not list(office.state("shop").parent.glob("told.damaged*")) and len(office.told("burst", "shop")) == 1


# Traces: AWAF-MEND
def test_a_message_that_was_waiting_when_the_file_broke_still_goes_out(office):
    office.ready()
    office.fail = places.Failed("Slack is down")

    def later():
        if office.now >= FIRST + timedelta(minutes=30) and office.fail:
            spoil(office.state("shop"))
            office.fail = None
    office.each = later
    office.go(FIRST + timedelta(minutes=50))
    assert len(office.told("burst", "shop")) == len(office.told("start", "shop")) == len(office.told("trouble", "shop")) == 1


# Traces: AWAF-MEND
def test_an_unreadable_memory_of_what_was_told_is_set_aside_too(office, capsys):
    office.ready("shop")
    office.go(BEGAN + timedelta(minutes=10), "--firewall", "shop")
    spoil(office.state("shop"))
    spoil(office.state("shop").parent / told.NAME)
    office.go(BEGAN + timedelta(minutes=30), "--firewall", "shop")
    assert len(list(office.state("shop").parent.glob("told.damaged-*.json"))) == 1
    assert "may be told again" in capsys.readouterr().out and "starts afresh" in places.text(office.told("trouble")[0])
    assert office.state("shop").is_file()


# Traces: AWAF-MEND, AWAF-EASY-START
def test_one_firewall_without_a_settings_file_is_mended_too_and_forgotten_whole(office, capsys):
    shutil.copytree(office.made.path.parent, office.folder / "awaf-data" / "shop-acl")
    office.patch.setattr(places, "chosen", lambda: {"slack": "x"})
    path = office.folder / "awaf-data" / "shop-acl" / "watch.duckdb"
    office.at(FIRST + timedelta(minutes=30))
    assert cli.main(["watch", "--once"]) == 0
    spoil(path)
    office.at(FIRST + timedelta(minutes=35))
    assert cli.main(["watch", "--once"]) == 0
    assert [m["kind"] for _, m in office.sent] == ["start", "burst", "trouble", "fixed"]
    left = path.parent / "logs" / "waf" / "copy.log.gz"
    left.parent.mkdir(parents=True, exist_ok=True)
    left.write_bytes(b"left by a start that was cut off")
    assert cli.main(["watch", "--forget"]) == 0
    assert [p.name for p in path.parent.iterdir()] == [lock.NAME]
    capsys.readouterr()
    assert cli.main(["watch", "--forget"]) == 0 and "nothing to delete" in capsys.readouterr().out


# Traces: AWAF-STOP
def test_a_second_run_on_the_same_folder_is_refused_from_the_first_moment(office, capsys):
    held = lock.take(office.folder / "kept" / "blog")
    other = lock.take(office.folder / "kept" / "shop")
    assert office.go(BEGAN + timedelta(minutes=10)) == 1
    assert capsys.readouterr().out.count("is already running for") == 2
    held.close()
    other.close()
    shutil.copytree(office.made.path.parent, office.folder / "awaf-data" / "shop-acl")
    held = lock.take(office.folder / "awaf-data" / "shop-acl")
    assert cli.main(["watch", "--once"]) == 1 and "already running for shop-acl" in capsys.readouterr().out
    assert cli.main(["watch", "--forget"]) == 1 and "already running for shop-acl" in capsys.readouterr().out
    held.close()


# Traces: AWAF-HEALTH
def test_health_says_how_each_firewall_is(office, capsys):
    office.ready()
    (office.folder / "awaf.toml").write_text(SETTINGS.format(more=""), "utf-8")
    assert office.health() == health.NEVER
    capsys.readouterr()
    office.clouds["blog"].fake.denied["GetCallerIdentity"] = "ExpiredToken"
    seen = []

    def look():
        if office.now >= BEGAN + timedelta(minutes=10):
            office.patch.setattr(health, "utc_now", lambda: office.now)
            capsys.readouterr()
            seen.append((office.health("--firewall", "shop"), office.health("--firewall", "blog"), office.health(), office.health("--running"), capsys.readouterr().out))
    office.each = look
    office.go(BEGAN + timedelta(minutes=15))
    shop, blog, both, running, text = seen[-1]
    assert (shop, blog, both, running) == (health.FINE, health.NEVER, health.NEVER, health.FINE)
    assert "shop in Production: fine. Its logs were last read 5 minutes ago." in text and "blog in Test: not checked yet." in text and "Your AWS sign-in" in text
    office.patch.setattr(health, "utc_now", lambda: office.now)
    assert office.health() == health.STOPPED and office.health("--running") == health.STOPPED
    assert "not running" in capsys.readouterr().out


# Traces: AWAF-HEALTH, AWAF-CONTAINER
@pytest.mark.parametrize("words", [(), ("--firewall", "shop")])
@pytest.mark.parametrize("off, limit", [(timedelta(minutes=20), 0.5), (timedelta(hours=5), 0.5), (timedelta(hours=26), 3)])
def test_a_first_check_after_a_restart_gets_hours_only_when_a_day_or_more_is_missing(office, words, off, limit):
    office.ready()
    office.go(BEGAN + timedelta(minutes=10), *words)
    office.at(BEGAN + timedelta(minutes=10) + off)
    real, seen = kept.reopen, []

    def reopen(*args):
        if not seen:
            for later in (0, limit - 0.1, limit + 0.1):
                office.patch.setattr(health, "utc_now", lambda later=later: office.now + timedelta(hours=later))
                seen.append(office.health("--running"))
        return real(*args)
    office.patch.setattr(kept, "reopen", reopen)
    office.go(BEGAN + timedelta(minutes=20) + off, *words)
    assert seen == [health.FINE, health.FINE, health.STOPPED]
    held = lock.take(office.state("shop").parent)
    office.patch.setattr(health, "utc_now", lambda: office.now + timedelta(minutes=31))
    assert office.health("--running") == health.STOPPED
    held.close()


# Traces: AWAF-HEALTH
def test_health_after_checks_from_a_scheduler_goes_by_the_time_only(office, capsys):
    office.ready("shop")
    office.go(BEGAN, "--once", "--firewall", "shop", start=BEGAN + timedelta(minutes=5))
    office.patch.setattr(health, "utc_now", lambda: BEGAN + timedelta(minutes=34))
    assert office.health("--firewall", "shop") == health.FINE
    office.patch.setattr(health, "utc_now", lambda: BEGAN + timedelta(minutes=36))
    assert office.health("--firewall", "shop") == health.LATE and "late" in capsys.readouterr().out
    assert office.health("--firewall", "shop", "--late", "60") == health.FINE


def looks(office, capsys, *args):
    """What `awaf health` says between two checks: the time, the exit code and the lines."""
    office.patch.setattr(health, "utc_now", lambda: office.now)
    seen = []

    def look():
        capsys.readouterr()
        seen.append((office.now, office.health(*args), capsys.readouterr().out))
    office.each = look
    return seen


def told_to_be_open(office):
    """Whether a message about a problem was sent, and none yet that it is over."""
    return len(office.told("trouble")) > len(office.told("fixed"))


def looks_with_the_container(office, capsys, *args):
    """The same, and next to each what the container's health check would say and whether a message is out about a problem."""
    seen, more = looks(office, capsys, *args), []
    look = office.each
    office.each = lambda: (look(), more.append((office.health("--running"), told_to_be_open(office))))
    return seen, more


def hide_the_firewall_logs(office, since, back=None):
    office.hide["shop"] = lambda bucket, key: bucket == FIREWALL_BUCKET and since < ready_at(key) and (not back or office.now < back)


# Traces: AWAF-HEALTH, AWAF-SILENCE, AWAF-CONTAINER
def test_health_is_not_fine_while_no_firewall_logs_come_in_and_the_container_is_left_alone(office, capsys):
    office.ready("shop")
    quiet, back = BEGAN + timedelta(minutes=30), BEGAN + timedelta(hours=2, minutes=30)
    hide_the_firewall_logs(office, quiet, back)
    seen, more = looks_with_the_container(office, capsys, "--firewall", "shop")
    for until in (BEGAN + timedelta(hours=2), BEGAN + timedelta(hours=3)):
        assert office.go(until, "--firewall", "shop") == 0
    assert [code for _, code, _ in seen] == [health.LATE if told else health.FINE for _, told in more]
    assert {running for running, _ in more} == {health.FINE}
    late = [(now, text) for now, code, text in seen if code == health.LATE]
    assert quiet + timedelta(hours=1) < late[0][0] <= quiet + timedelta(hours=1, minutes=20) and back <= late[-1][0] <= back + timedelta(minutes=5)
    for _, text in late:
        assert "attacks can go by without a message. No firewall logs have come in since 10 Jan 03:" in text and "Check that the site is up, and that logging is still on for this web ACL in AWS." in text
        assert "awaf first saw this" in text and "fine" not in text and text.count("No firewall logs") == 1
    assert seen[-1][1] == health.FINE and "Problem" not in seen[-1][2]


# Traces: AWAF-HEALTH, AWAF-SILENCE
@pytest.mark.parametrize("signed_in", [True, False])
def test_health_still_says_that_the_logs_stopped_after_a_restart_a_day_later(office, capsys, signed_in):
    office.ready("shop")
    hide_the_firewall_logs(office, BEGAN + timedelta(minutes=30))
    assert office.go(BEGAN + timedelta(hours=2), "--firewall", "shop") == 0
    if not signed_in:
        office.clouds["shop"].fake.denied["GetCallerIdentity"] = "ExpiredToken"
    seen, later = looks(office, capsys, "--firewall", "shop", "--late", "3000"), BEGAN + timedelta(hours=32)
    assert office.go(later + timedelta(minutes=15), "--firewall", "shop", start=later) == 0
    assert len(seen) == 3
    for _, code, text in seen:
        assert code == health.LATE and "No firewall logs have come in since 10 Jan 03:" in text and "awaf first saw this 30 hours ago." in text
        assert ("Problem: Your AWS sign-in has expired." in text) == (not signed_in)


# Traces: AWAF-HEALTH, AWAF-SILENCE, AWAF-CONTAINER
def test_health_is_not_fine_while_awaf_cannot_look_for_bursts_and_the_container_is_left_alone(office, capsys):
    office.ready("shop")
    real, broken = detect.merge, [True]

    def merge(*args):
        if broken:
            # The name of the error may change from check to check while nothing is looked at.
            raise (RuntimeError if office.now.minute % 2 else ValueError)("planted")
        return real(*args)
    office.patch.setattr(detect, "merge", merge)
    seen, more = looks_with_the_container(office, capsys, "--firewall", "shop")
    assert office.go(SECOND + timedelta(minutes=30), "--firewall", "shop") == 0
    first = next(n for n, (_, _, text) in enumerate(seen) if "Something went wrong inside awaf" in text)
    assert seen[first][0] <= FIRST + timedelta(minutes=30) and not office.told("burst")
    assert [code for _, code, _ in seen] == [health.FINE] * (first + 1) + [health.LATE] * (len(seen) - first - 1)
    broken.clear()
    assert office.go(office.now + timedelta(minutes=10), "--firewall", "shop") == 0
    assert seen[-1][1] == health.FINE and "Problem" not in seen[-1][2] and len(office.told("burst")) == 2
    assert {running for running, _ in more} == {health.FINE}
    text = next(text for _, code, text in seen if code == health.LATE)
    assert "attacks can go by without a message. Something went wrong inside awaf (" in text and "awaf-error.txt" in text
    assert "start `awaf watch` again" in text and "https://github.com/ishankbahl/autonomous-waf/issues" in text and text.count("Something went wrong") == 1


# Traces: AWAF-HEALTH, AWAF-SILENCE
def test_health_stays_fine_on_a_quiet_site_until_the_message_about_missing_logs(office, capsys):
    last = BEGAN + timedelta(hours=2)
    office.clouds["shop"].stored = files(office.folder / "logs", browsers(BEGAN - timedelta(days=8), last)[::10])
    seen, more = looks_with_the_container(office, capsys, "--firewall", "shop")
    assert office.go(last + timedelta(hours=3), "--firewall", "shop") == 0
    assert [code for _, code, _ in seen] == [health.LATE if told else health.FINE for _, told in more]
    # One visit every 50 minutes, so no logs for up to 150 minutes is normal there.
    first = next(now for now, code, _ in seen if code == health.LATE)
    assert timedelta(minutes=100) < first - last < timedelta(minutes=165)
    assert all("Problem" not in text for now, _, text in seen if now < first - timedelta(minutes=5))


# Traces: AWAF-HEALTH
def test_health_stays_fine_when_only_the_access_logs_cannot_be_read(office, capsys):
    office.ready("shop")
    office.clouds["shop"].fake.closed = {("GetObject", ACCESS_BUCKET)}
    seen = looks(office, capsys, "--firewall", "shop")
    assert office.go(BEGAN + timedelta(minutes=40), "--firewall", "shop") == 0
    assert {code for _, code, _ in seen} == {health.FINE} and "Problem: The access logs cannot be read" in seen[-1][2] and office.told("trouble")


# Traces: AWAF-HEALTH, AWAF-ALERT
@pytest.mark.parametrize("wait", [None, 3600])
def test_health_says_for_as_long_as_it_lasts_that_messages_do_not_arrive(office, capsys, wait):
    office.ready("shop")
    office.fail, seen = places.Failed("It answered with 503.", wait=wait), looks(office, capsys, "--firewall", "shop")
    assert office.go(BEGAN + timedelta(hours=2), "--firewall", "shop") == 0
    for now, code, text in seen:
        assert "Problem: Slack did not take a message: It answered with 503." in text and "503.." not in text
        assert code == (health.LATE if now - BEGAN > timedelta(minutes=30) else health.FINE), now
        assert ("messages do not arrive. The first one was refused" in text) == (code == health.LATE)
    office.fail, seen[:] = None, []
    assert office.go(office.now + timedelta(minutes=70), "--firewall", "shop") == 0
    assert seen[-1][1] == health.FINE and "Problem" not in seen[-1][2] and office.told("start")


# Traces: AWAF-HEALTH, AWAF-MEND
def test_health_counts_the_messages_that_wait_outside_the_kept_logs_too(office, capsys):
    office.ready("shop")
    real, office.fail = office.send, None

    def send(place, x, m):
        if "damaged" in str(m):
            raise places.Failed("It answered with 503.")
        real(place, x, m)
    office.patch.setattr(places, "send", send)
    spoil(office.state("shop"))
    seen = looks(office, capsys, "--firewall", "shop")
    assert office.go(BEGAN + timedelta(hours=1), "--firewall", "shop", "--metrics", "awaf.prom") == 0
    assert office.told("start") and seen[-1][1] == health.LATE and "messages do not arrive" in seen[-1][2] and "Slack did not take a message: It answered with 503." in seen[-1][2]
    assert 'awaf_open_problems{firewall="shop",account="Production"} 1' in (office.folder / "awaf.prom").read_text("utf-8")


# Traces: AWAF-ALERT, AWAF-MEND
def test_an_incident_about_damaged_logs_is_closed_under_the_name_it_was_opened_with(office):
    folder = office.folder / "awaf-data" / "shop-acl"
    shutil.copytree(office.made.path.parent, folder)
    office.patch.setattr(places, "chosen", lambda: {"pagerduty": {"key": "x" * 32, "host": "events.pagerduty.com"}})
    office.at(BEGAN + timedelta(minutes=5))
    assert cli.main(["watch", "--once"]) == 0
    spoil(folder / "watch.duckdb")
    assert cli.main(["watch", "--once"]) == 0
    [trouble], [fixed] = office.told("trouble"), office.told("fixed")
    assert trouble["key"] == fixed["key"]


# Traces: AWAF-ALERT, AWAF-SETTINGS
def test_an_incident_is_closed_under_its_old_name_when_the_person_gave_the_firewall_a_new_one(office):
    office.ready("shop")
    office.clouds["shop"].fake.denied["GetCallerIdentity"] = "ExpiredToken"
    assert office.go(BEGAN + timedelta(minutes=20), "--firewall", "shop") == 0
    office.clouds["shop"].fake.denied.clear()
    office.patch.setattr(sys.modules[__name__], "SETTINGS", SETTINGS.replace('account_name = "Production"', 'account_name = "Live"'))
    assert office.go(office.now + timedelta(minutes=20), "--firewall", "shop") == 0
    [trouble], [fixed] = office.told("trouble"), office.told("fixed")
    assert trouble["key"] == fixed["key"] and "Production" in trouble["key"]


# Traces: AWAF-ALERT, AWAF-SEVERAL
@pytest.mark.parametrize("why", ["never set up", "in use"])
def test_a_problem_from_before_the_folder_was_ours_is_called_over_too(office, why):
    office.ready("shop", *(["blog"] if why == "in use" else []))
    held = lock.take(office.state("blog").parent) if why == "in use" else None
    if not held:
        office.clouds["blog"].fake.denied["GetCallerIdentity"] = "ExpiredToken"

    def mend():
        if office.now == BEGAN + timedelta(minutes=30):
            office.clouds["blog"].fake.denied.clear()
            if held:
                held.close()
    office.each = mend
    assert office.go(BEGAN + timedelta(hours=2)) == 0
    [trouble], [fixed] = office.told("trouble"), office.told("fixed")
    assert trouble["key"] == fixed["key"] and BLOCKS["blog"] in fixed["title"]


# Traces: AWAF-METRICS
def test_a_restart_never_sets_the_counted_numbers_back(office):
    office.ready()
    texts, real = [], metrics.write
    office.patch.setattr(metrics, "write", lambda path, notes: (real(path, notes), texts.append(pathlib.Path(path).read_text("utf-8"))))
    for minutes in (10, 20):
        assert office.go(BEGAN + timedelta(minutes=minutes), "--metrics", "awaf.prom") == 0
    for name in BLOCKS:
        read = [int(n) for text in texts for n in re.findall(rf'^awaf_requests_read_total{{firewall="{name}",.*}} (\d+)$', text, re.M)]
        assert read == sorted(read) and read[-1] > 0 and len(read) >= 5


# Traces: AWAF-METRICS, AWAF-SEVERAL
def test_a_firewall_whose_folder_is_in_use_keeps_its_own_name_in_the_metrics(office):
    office.ready()
    held = lock.take(office.state("blog").parent)
    assert office.go(BEGAN + timedelta(minutes=5), "--metrics", "awaf.prom") == 0
    names = re.findall(r'^awaf_errors_total\{firewall="(\w*)",account="(\w*)"\}', (office.folder / "awaf.prom").read_text("utf-8"), re.M)
    assert names == [("shop", "Production"), ("blog", "Test")]
    held.close()


# Traces: AWAF-METRICS, AWAF-STOP
@pytest.mark.parametrize("words", [["--settings", "awaf.toml"], ["--yes"]])
def test_a_second_run_that_is_refused_leaves_the_metrics_of_the_first_alone(office, capsys, words):
    office.ready("shop")
    shutil.copytree(office.made.path.parent, office.folder / "awaf-data" / "shop-acl")
    assert office.go(BEGAN + timedelta(minutes=5), "--firewall", "shop", "--metrics", "awaf.prom") == 0
    file = office.folder / "awaf.prom"
    before, held = file.read_bytes(), [lock.take(folder) for folder in (office.state("shop").parent, office.folder / "awaf-data" / "shop-acl")]
    capsys.readouterr()
    office.at(office.now + timedelta(minutes=5))
    assert cli.main(["watch", *words, "--firewall", "shop" if "--settings" in words else "shop-acl", "--metrics", "awaf.prom"]) == 1
    assert "is already running for" in capsys.readouterr().out
    assert file.read_bytes() == before and b"awaf_last_check_timestamp_seconds{" in before
    for lock_ in held:
        lock_.close()


# Traces: AWAF-METRICS
def test_the_metrics_file_has_plain_numbers_for_each_firewall(office):
    office.ready()
    office.clouds["blog"].fake.denied["GetCallerIdentity"] = "ExpiredToken"
    assert office.go(FIRST + timedelta(minutes=30), "--metrics", "awaf.prom") == 0
    text = (office.folder / "awaf.prom").read_text("utf-8")
    got = {(name, dict(re.findall(r'(\w+)="([^"]*)"', labels)).get("firewall")): float(value) for name, labels, value in re.findall(r"^(\w+)\{(.*)\} (\S+)$", text, re.M)}
    assert got["awaf_requests_read_total", "shop"] > 300 and got["awaf_requests_read_total", "blog"] == 0
    assert got["awaf_bursts_total", "shop"] == 1 and got["awaf_open_problems", "blog"] == 1 and got["awaf_open_problems", "shop"] == 0
    assert got["awaf_messages_sent_total", "shop"] == 2 and got["awaf_state_bytes", "shop"] > 100_000
    assert 0 < got["awaf_log_lag_seconds", "shop"] < 1800
    last = office.now - timedelta(minutes=5)
    for name in BLOCKS:
        assert datetime.fromtimestamp(got["awaf_last_check_timestamp_seconds", name], UTC).replace(tzinfo=None) == last
    assert all(re.fullmatch(r"# (HELP|TYPE) \w+ .+|\w+(\{\w+=\"[^\"\n]*\"(,\w+=\"[^\"\n]*\")*\})? \S+", line) for line in text.splitlines())


# Traces: AWAF-METRICS
def test_a_metrics_file_that_cannot_be_written_never_stops_the_watching(office, capsys):
    office.ready("shop")
    assert office.go(BEGAN + timedelta(minutes=20), "--firewall", "shop", "--metrics", str(office.folder)) == 0
    assert capsys.readouterr().out.count("cannot write the metrics file") == 1 and office.told("start")


# Traces: AWAF-MEMORY, AWAF-SETTINGS
def test_every_database_that_is_opened_gets_the_memory_and_threads_from_the_file_or_the_command_line(office):
    office.ready("shop")
    got, real = [], store.connect
    office.patch.setattr(store, "connect", lambda memory, threads, *args: got.append((memory, threads)) or real(memory, threads, *args))
    assert office.go(BEGAN + timedelta(minutes=5), more='memory = "0.7 GB"\nthreads = 2') == 0
    assert set(got) == {("700MB", 2)} and len(got) >= 4
    got.clear()
    assert office.go(office.now + timedelta(minutes=5), "--threads", "3", more='memory = "0.7 GB"\nthreads = 2') == 0
    assert set(got) == {("700MB", 3)}


# Traces: AWAF-SEVERAL
def test_the_others_are_checked_while_one_is_still_copied(office):
    office.ready("shop")
    checked, real = [], aws_setup.copy

    def slow(aws, plan, folder, say, meanwhile):
        for _ in range(12):
            office.at(office.now + timedelta(minutes=5))
            meanwhile()
            checked.append(health.read(office.state("shop").parent)["checked"])
        return real(aws, plan, folder, say, meanwhile)
    office.patch.setattr(aws_setup, "copy", slow)
    assert office.go(BEGAN + timedelta(hours=1)) == 0
    assert checked == sorted(set(checked)) and len(checked) == 12


# Traces: AWAF-SEVERAL
def test_the_first_round_text_is_said_once(office, capsys):
    office.ready()
    office.go(BEGAN + timedelta(minutes=20))
    assert capsys.readouterr().out.count("It checks every 5 minutes") == 1


# Traces: AWAF-SEVERAL
def test_a_saved_state_that_cannot_even_be_closed_does_not_stop_the_others(office):
    office.ready()
    real = kept.reopen

    class Stuck:
        def __init__(self, con):
            self.con = con

        def __getattr__(self, name):
            return getattr(self.con, name)

        def close(self):
            self.con.close()
            if BEGAN + timedelta(minutes=8) < office.now < BEGAN + timedelta(minutes=25):
                raise duckdb.IOException("could not write to the file")

    def reopen(path, *args):
        k = real(path, *args)
        if path.parent.name == "shop":
            k.con = Stuck(k.con)
        return k
    office.patch.setattr(kept, "reopen", reopen)
    assert office.go(FIRST + timedelta(minutes=30)) == 0
    assert office.told("burst", "blog") and office.told("burst", "shop")
