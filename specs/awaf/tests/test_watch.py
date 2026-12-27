"""The live watcher, run against a made-up AWS account and a made-up clock (2026-12-26)."""
import json
import os
import re
import shutil
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import BROWSER_TLS, CHROME, TOOL_TLS, WORDS, once_for_all_workers
from fake_aws import ACCESS_BUCKET, FIREWALL_BUCKET, FakeAws

from awaf import aws_logs, aws_setup, cli, detect, places, rules, run, watch
from awaf.messages import Stop
from awaf.review import Verdict
from bench import aws_files

S3 = f"arn:aws:s3:::{FIREWALL_BUCKET}"
TODAY = datetime(2026, 1, 10)
BEGAN = TODAY + timedelta(hours=3, minutes=2)
FIRST = TODAY + timedelta(hours=4)
SECOND = TODAY + timedelta(hours=5)
OTHER_TLS = TOOL_TLS[:-4] + "beef"
SURE = Verdict("likely attack", "high", 0.97, {}, "A scanner tried 300 old addresses.")
NOT_SURE = Verdict("likely normal", "low", 0.05, {})
FAILED = Verdict("not reviewed", why="Claude did not answer.")


def browsers(first, last):
    n = int((last - first).total_seconds() // 300)
    return [{"ts": (first + timedelta(minutes=5 * i)).replace(tzinfo=UTC), "ip": f"10.1.0.{i % 250}",
             "ua": CHROME.format(140), "path": ("/", "/search", f"/item/{i}")[i % 3], "status": 200,
             "ja4": BROWSER_TLS} for i in range(n)]


def tool(at, ua="scanner/1.0", tls=TOOL_TLS, start="old", n=300):
    return [{"ts": (at + timedelta(seconds=i)).replace(tzinfo=UTC), "ip": f"99.9.0.{i % 60}", "ua": ua,
             "path": f"/{start}{chr(97 + i % 26)}{chr(97 + i // 26)}.php", "status": 404, "ja4": tls} for i in range(n)]


def ready_at(key):
    """When AWS would have finished writing this file."""
    if found := re.search(r"_(\d{8}T\d{4})Z_", key):
        return datetime.strptime(found[1], "%Y%m%dT%H%M") + timedelta(minutes=5)
    hour = re.search(r"\.(\d{4}-\d\d-\d\d-\d\d)\.", key)[1]
    return datetime.strptime(hour, "%Y-%m-%d-%H") + timedelta(hours=1, minutes=20)


def files(folder, rows):
    rows = [{"method": "GET", "i": i, **r} for i, r in enumerate(rows)]
    old = [r["ts"].replace(tzinfo=None) < TODAY - timedelta(days=1) for r in rows].count(True)
    aws_files.write_waf(folder / "waf", rows[:old], minutes=60)
    aws_files.write_waf(folder / "waf", rows[old:])
    aws_files.write_access(folder / "tsv", rows, "tsv")
    out = {}
    for bucket, part in ((FIREWALL_BUCKET, "waf"), (ACCESS_BUCKET, "tsv")):
        for p in sorted((folder / part).rglob("*.gz")):
            key = p.relative_to(folder / part).as_posix()
            out[bucket, key] = (ready_at(key), p.read_bytes())
    return out


class Cloud:
    """The made-up account, showing only the files that exist at a given time."""

    def __init__(self, patch, stored):
        self.stored, self.fake, self.late = dict(stored), FakeAws(), {}
        self.fake.firewall(S3)
        self.fake.legacy = {"Enabled": True, "IncludeCookies": False,
                            "Bucket": f"{ACCESS_BUCKET}.s3.amazonaws.com", "Prefix": "cdn/"}
        patch.setattr(aws_setup.boto3, "Session", self.fake.session)

    def at(self, now, hide=lambda bucket, key: False):
        shown = {FIREWALL_BUCKET: {}, ACCESS_BUCKET: {}}
        for (bucket, key), (when, data) in self.stored.items():
            if when + self.late.get(bucket, timedelta()) <= now and not hide(bucket, key):
                shown[bucket][key] = data
        self.fake.buckets.update(shown)


@pytest.fixture(scope="session")
def made(tmp_path_factory, worker_id):
    """A week of logs, two bursts today, and a watcher that was set up at 03:02."""
    base = tmp_path_factory.getbasetemp()
    return once_for_all_workers(base if worker_id == "master" else base.parent, "made-site", make_site)


def make_site(folder):
    rows = browsers(TODAY - timedelta(days=8), TODAY + timedelta(hours=9)) + tool(FIRST)
    rows += tool(SECOND + timedelta(minutes=2), "probe/2.0", OTHER_TLS, "try")
    stored = files(folder / "logs", sorted(rows, key=lambda r: r["ts"]))
    with pytest.MonkeyPatch.context() as patch:
        cloud = Cloud(patch, stored)
        cloud.at(BEGAN)
        patch.chdir(folder)
        patch.setattr(watch, "utc_now", lambda: BEGAN)
        patch.setattr(places, "chosen", lambda: {"slack": "x"})
        patch.setattr(cli, "finish", lambda *a, **k: None)
        path, _ = cli.set_up(cli.parser().parse_args(["watch", "--yes", "--no-ai"]))
    return SimpleNamespace(folder=folder, stored=stored, path=folder / path)


class Live:
    """One watcher that moves through made-up time and remembers every message."""

    def __init__(self, tmp_path, patch, made):
        self.cloud = Cloud(patch, made.stored)
        self.folder = tmp_path / "kept"
        shutil.copytree(made.path.parent, self.folder)
        self.out, self.now, self.sent, self.errors, self.fail = tmp_path / "out", BEGAN, [], [], None
        self.hide = lambda bucket, key: False
        patch.setattr(places, "send", self.send)
        patch.setattr(watch, "utc_now", lambda: self.now)
        self.open()

    def send(self, place, x, m):
        if self.fail:
            raise self.fail
        self.sent.append((self.now, place, m))

    def open(self, ai=None, say=lambda *a, **k: None, on_error=None):
        path = self.folder / "watch.duckdb"
        k = cli.open_watched(path)
        login = watch.Login(None, k.get("account"), k.get("firewall"))
        k.con.close()
        self.w = watch.Watcher(lambda: cli.open_watched(path), login, self.folder, self.out,
                               lambda: {"slack": "x"}, ai, say=say,
                               on_error=on_error or self.errors.append, now=lambda: self.now, sleep=lambda s: None)
        return self.w

    def close(self):
        self.w.kept.con.close()

    def step(self, minutes=5):
        self.now += timedelta(minutes=minutes)
        self.cloud.at(self.now, self.hide)
        return self.w.once()

    def to(self, when, minutes=5):
        while self.now + timedelta(minutes=minutes) <= when:
            self.step(minutes)
        assert self.errors == []
        return self

    def told(self, kind):
        return [m for _, _, m in self.sent if m["kind"] == kind]

    def when(self, kind):
        return [t for t, _, m in self.sent if m["kind"] == kind]


@pytest.fixture
def live(tmp_path, monkeypatch, made):
    monkeypatch.chdir(tmp_path)
    x = Live(tmp_path, monkeypatch, made)
    yield x
    x.close()


def found(items):
    return [(i["alert"].at, i["alert"].flag.keys, i["alert"].rule) for i in items]


# Traces: AWAF-WATCH
def test_logs_that_arrive_over_time_give_the_same_bursts_and_rules_as_one_run(cores_as_shipped, live, made, tmp_path):
    live.to(TODAY + timedelta(hours=8))
    logs = aws_logs.load(made.folder / "logs", str(tmp_path / "all.duckdb"), None, until=TODAY + timedelta(days=1))
    once = [a for a in run.run(logs.con, TODAY, 1) if a.at < TODAY + timedelta(hours=8)]
    assert [(a.at, a.flag.keys, a.rule) for a in once] == found(live.w.page.items)
    assert len(once) == 2 and all(a.rule for a in once)


# Traces: AWAF-ALERT, AWAF-ONE-ALERT
def test_each_burst_is_sent_once_and_soon(live):
    live.to(TODAY + timedelta(hours=8))
    title = "Unusual traffic on CloudFront distribution EDFDVBD6EXAMPLE, not confirmed"
    assert [m["title"].split(":")[0] for m in live.told("burst")] == [title] * 2
    first, second = live.when("burst")
    assert FIRST < first <= FIRST + timedelta(minutes=25)
    assert SECOND < second <= SECOND + timedelta(minutes=30)


# Traces: AWAF-WATCH
def test_each_log_file_is_fetched_only_once(live, monkeypatch):
    got, real = [], aws_setup.fetch_new

    def fetch(aws, account, fw, site, days, now, folder, loaded):
        out = real(aws, account, fw, site, days, now, folder, loaded)
        got.extend(p.name for p in folder.rglob("*.gz"))
        return out
    monkeypatch.setattr(aws_setup, "fetch_new", fetch)
    live.to(TODAY + timedelta(hours=5))
    assert len(got) == len(set(got)) and len(got) >= 60


# Traces: AWAF-LATE-LOGS
def test_late_access_logs_score_the_burst_again_without_a_second_message(live):
    live.cloud.late[ACCESS_BUCKET] = timedelta(hours=2)
    live.to(TODAY + timedelta(hours=5))
    [item] = live.w.page.items
    assert item["alert"].flag.facts["errors"] == 0
    live.to(TODAY + timedelta(hours=8, minutes=30))
    assert live.w.page.items[0]["alert"].flag.facts["errors"] > 0.9
    assert len(live.told("burst")) == 2


# Traces: AWAF-RESTART
def test_a_restart_repeats_nothing_and_forgets_nothing(live):
    live.to(FIRST + timedelta(minutes=30))
    before = found(live.w.page.items)
    live.close()
    live.open()
    assert found(live.w.page.items) == before and len(before) == 1
    live.to(TODAY + timedelta(hours=8))
    assert len(live.told("burst")) == 2 and len(live.told("start")) == 1
    assert "scanner/1.0" in (live.out / "report.html").read_text("utf-8")


# Traces: AWAF-RESTART
@pytest.mark.parametrize("name", ["save", "announce", "write", "deliver", "settle"])
def test_stopping_in_the_middle_of_a_check_loses_and_repeats_nothing(live, name):
    live.to(FIRST + timedelta(minutes=10))
    stopped = 0
    for _ in range(4):
        real = getattr(live.w, name)

        def stop(*args, real=real):
            if name == "announce":
                real(*args)
            raise KeyboardInterrupt
        setattr(live.w, name, stop)
        try:
            live.step()
        except KeyboardInterrupt:
            stopped += 1
        live.close()
        live.open()
    assert stopped
    live.to(TODAY + timedelta(hours=8))
    assert len(live.told("burst")) == 2
    assert [i["n"] for i in live.w.page.items] == [1, 2]


# Traces: AWAF-SILENCE
def test_missing_logs_are_told_once_and_once_more_when_they_are_back(live):
    quiet, back = SECOND + timedelta(minutes=30), TODAY + timedelta(hours=8)
    live.hide = lambda bucket, key: bucket == FIREWALL_BUCKET and quiet < ready_at(key) and live.now < back
    live.to(TODAY + timedelta(hours=8, minutes=30))
    [problem], [_] = live.told("trouble"), live.told("fixed")
    assert "No firewall logs have come in since 10 Jan 05:2" in str(problem)
    assert quiet + timedelta(hours=1) <= live.when("trouble")[0] <= quiet + timedelta(hours=1, minutes=20)
    assert back <= live.when("fixed")[0] <= back + timedelta(minutes=10)


# Traces: AWAF-SILENCE
def test_an_expired_sign_in_is_told_once_and_the_missed_logs_are_read_later(live):
    live.to(TODAY + timedelta(hours=3, minutes=30))
    live.cloud.fake.denied["ListObjectsV2"] = "ExpiredToken"
    live.to(FIRST + timedelta(hours=1, minutes=30))
    [problem] = live.told("trouble")
    assert "sign" in str(problem).lower() and not live.told("burst") and not live.told("fixed")
    live.cloud.fake.denied.clear()
    live.to(FIRST + timedelta(hours=2))
    assert len(live.told("fixed")) == 1 and len(live.told("burst")) == 2


# Traces: AWAF-SILENCE, AWAF-ALERT
def test_a_place_that_refuses_gets_the_burst_later(live):
    live.to(FIRST)
    live.fail = places.Failed("it answered 500")
    live.to(FIRST + timedelta(minutes=40))
    assert not live.told("burst")
    live.fail = None
    live.to(FIRST + timedelta(hours=1, minutes=40))
    assert len(live.told("burst")) == 2 and len(live.told("fixed")) <= 1


# Traces: AWAF-ALERT
def test_a_busy_place_is_left_alone_for_as_long_as_it_asks(live, monkeypatch):
    live.to(FIRST)
    tried = []

    def busy(place, x, m):
        tried.append(live.now)
        raise places.Failed("it is too busy", 1800)
    monkeypatch.setattr(places, "send", busy)
    live.to(FIRST + timedelta(minutes=50))
    gaps = [b - a for a, b in zip(tried, tried[1:]) if a != b]
    assert len(tried) >= 2 and min(gaps) >= timedelta(minutes=30)


# Traces: AWAF-SILENCE
def test_an_error_inside_awaf_is_told_and_watching_goes_on(live, monkeypatch):
    real = live.w.tidy
    monkeypatch.setattr(live.w, "tidy", lambda now: 1 / 0)
    assert not live.step() and not live.step() and not live.step()
    monkeypatch.setattr(live.w, "tidy", real)
    assert live.step()
    assert [type(e) for e in live.errors] == [ZeroDivisionError] * 3
    assert len(live.told("trouble")) == 1 and len(live.told("fixed")) == 1
    live.errors.clear()
    live.to(FIRST + timedelta(minutes=30))
    assert len(live.told("burst")) == 1


# Traces: AWAF-HOSTILE-FILES
def test_a_damaged_log_file_is_skipped_and_counted(live):
    [key] = [k for k in live.cloud.stored if k[0] == FIREWALL_BUCKET and "20260110T0315Z" in k[1]]
    live.cloud.stored[key] = (live.cloud.stored[key][0], b"\x1f\x8bnot really gzip")
    live.w.kept.set(next_daily=(TODAY + timedelta(hours=4, minutes=30)).isoformat())
    live.to(TODAY + timedelta(hours=4, minutes=40))
    assert len(live.told("burst")) == 1
    [daily] = live.told("daily")
    assert "Skipped 1 damaged log file" in str(daily)


# Traces: AWAF-ALERT
def test_the_daily_message_comes_on_time_once(live):
    live.w.kept.set(next_daily=(TODAY + timedelta(hours=6)).isoformat())
    live.to(TODAY + timedelta(hours=8))
    [daily] = live.told("daily")
    assert live.when("daily")[0] <= TODAY + timedelta(hours=6, minutes=5)
    assert "2 bursts sent" in str(daily) and daily["title"].startswith("Still watching")
    assert live.w.kept.time("next_daily") == TODAY + timedelta(days=1, hours=6)


# Traces: AWAF-WATCH, AWAF-SILENCE
def test_traffic_from_a_long_time_off_is_said_to_be_unchecked(live):
    live.to(FIRST + timedelta(minutes=30))
    live.step(26 * 60)
    [note] = live.told("missed")
    assert "traffic from 10 Jan 04:2" in str(note) and "was not checked" in str(note)
    assert len(live.told("burst")) == 1


def more_files(live, tmp_path, rows):
    for (bucket, key), x in files(tmp_path / "more", sorted(rows, key=lambda r: r["ts"])).items():
        live.cloud.stored[bucket, key.replace("_ab12", "_cd34").replace("a1b2c3d4", "d4c3b2a1")] = x


# Traces: AWAF-ALERT
def test_no_more_than_six_burst_messages_an_hour(live, tmp_path):
    rows = []
    for n in range(9):
        rows += tool(TODAY + timedelta(hours=6, minutes=1), f"tool{n}/1.0", f"{TOOL_TLS[:-2]}{n:02}", f"p{n}")
    more_files(live, tmp_path, rows)
    live.to(TODAY + timedelta(hours=8))
    late = [t for t in live.when("burst") if t >= TODAY + timedelta(hours=6)]
    items = [i for i in live.w.page.items if i["alert"].at >= TODAY + timedelta(hours=6)]
    assert len(items) > 6 and len(late) == 6
    [more] = live.told("more")
    assert str(len(items) - 6) in more["title"] + str(more["lines"])


# Traces: AWAF-CONFIRM
def test_with_the_ai_on_only_a_confirmed_attack_is_sent(live):
    live.close()
    window = []
    live.open(lambda con, alert: SURE if "probe" in str(alert.flag.keys) else NOT_SURE, say=window.append)
    live.w.kept.set(next_daily=(TODAY + timedelta(hours=7)).isoformat())
    live.to(TODAY + timedelta(hours=8))
    [burst] = live.told("burst")
    assert burst["title"].startswith("Attack confirmed") and "probe/2.0" in str(burst)
    assert all(m["title"] in "\n".join(window) for _, _, m in live.sent)
    assert "A scanner tried 300 old addresses." in str(burst)
    [daily] = live.told("daily")
    assert "1 unusual burst not confirmed by the AI" in str(daily)
    page = (live.out / "report.html").read_text("utf-8")
    assert page.index("probe/2.0") < page.index("scanner/1.0")


# Traces: AWAF-CONFIRM, AWAF-SILENCE
def test_an_ai_failure_never_holds_a_burst_back(live):
    live.close()
    live.open(lambda con, alert: FAILED)
    live.to(TODAY + timedelta(hours=8))
    assert [m["title"].startswith("Unusual traffic") for m in live.told("burst")] == [True, True]
    assert "not confirmed" in live.told("burst")[0]["title"]


# Traces: AWAF-CONFIRM
def test_after_the_daily_limit_of_ai_checks_bursts_go_out_unconfirmed(live):
    asked = []
    live.close()
    live.open(lambda con, alert: asked.append(1) or SURE)
    live.w.kept.set(ai_used=["2026-01-10", watch.AI_A_DAY - 1])
    live.to(TODAY + timedelta(hours=8))
    assert len(asked) == 1
    assert [m["title"].split(" on ")[0] for m in live.told("burst")] == ["Attack confirmed", "Unusual traffic"]


# Traces: AWAF-CONFIRM
def test_a_slow_ai_does_not_hold_up_the_other_bursts(live, tmp_path, monkeypatch):
    rows = tool(FIRST, "tool1/1.0", OTHER_TLS, "p")
    more_files(live, tmp_path, rows)
    spent, asked = [0], []

    def slow(con, alert):
        spent[0] += 1000
        asked.append(1)
        return SURE
    live.close()
    live.open(slow)
    monkeypatch.setattr(live.w, "clock", lambda: spent[0])
    live.to(FIRST + timedelta(minutes=30))
    assert len(asked) == 1 and len(live.told("burst")) == 2


# Traces: AWAF-NO-IP, AWAF-HOSTILE-TEXT
def test_no_visitor_address_is_in_any_message(live, tmp_path):
    more_files(live, tmp_path, tool(TODAY + timedelta(hours=6), "bad 99.9.0.7 https://evil.example/x @channel", OTHER_TLS[:-1] + "0", "z"))
    live.to(TODAY + timedelta(hours=8))
    text = str([m for _, _, m in live.sent])
    assert len(live.told("burst")) == 3
    assert not re.search(r"\b(99\.9\.0|10\.1\.0)\.\d", text) and "https://evil" not in text


@pytest.fixture
def typed(tmp_path, monkeypatch, made):
    """Runs the real command at a made-up time, in a folder of its own."""
    cloud, sent, clock = Cloud(monkeypatch, made.stored), [], [BEGAN]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(places, "chosen", lambda: {"slack": "x"})
    monkeypatch.setattr(places, "send", lambda place, x, m: sent.append(m))
    monkeypatch.setattr(watch, "utc_now", lambda: clock[0])
    init = watch.Watcher.__init__
    monkeypatch.setattr(watch.Watcher, "__init__", lambda self, *a, **k: init(self, *a, **k | {"now": lambda: clock[0]}))

    def go(at, *args):
        clock[0] = at
        cloud.at(at)
        return cli.main(["watch", *args])
    return SimpleNamespace(go=go, sent=sent, folder=tmp_path, cloud=cloud)


# Traces: AWAF-EASY-START, AWAF-RESTART
def test_the_command_sets_up_goes_on_and_forgets(typed, capsys):
    assert typed.go(BEGAN, "--yes", "--no-ai", "--once") == 0
    db = typed.folder / "awaf-data" / "shop-acl" / "watch.duckdb"
    assert db.exists() and not list(typed.folder.glob("awaf-data/**/*.gz"))
    assert (typed.folder / "awaf-live" / "report.html").exists()
    capsys.readouterr()
    assert typed.go(FIRST + timedelta(minutes=30), "--yes", "--once") == 0
    assert "Copying" not in capsys.readouterr().out
    assert [m["kind"] for m in typed.sent] == ["start", "burst"]
    assert typed.go(FIRST + timedelta(minutes=35), "--yes", "--forget") == 0
    assert not db.exists() and not list(typed.folder.glob("awaf-data/**/*.duckdb*"))


# Traces: AWAF-MESSAGES
def test_a_second_watcher_on_the_same_data_stops_with_a_clear_text(live):
    import subprocess
    import sys
    code = ("import sys; from pathlib import Path; from awaf import cli; from awaf.messages import Stop\n"
            "try:\n    cli.open_watched(Path(sys.argv[1]))\nexcept Stop as s:\n    print(s.name)")
    env = os.environ | {"PYTHONPATH": str(Path(cli.__file__).parents[1])}
    done = subprocess.run([sys.executable, "-c", code, str(live.folder / "watch.duckdb")], capture_output=True, text=True, timeout=60, env=env)
    assert done.stdout.strip() == "watch_running", done.stderr[-500:]


# Traces: AWAF-CONFIRM, AWAF-SILENCE
def test_a_lost_ai_sign_in_does_not_stop_the_watching(typed, monkeypatch, capsys):
    assert typed.go(BEGAN, "--yes", "--no-ai", "--once") == 0

    def lost(args, told=False):
        raise Stop("no_claude_code_sign_in")
    monkeypatch.setattr(cli, "ai_reviewer", lost)
    assert typed.go(FIRST + timedelta(minutes=30), "--yes", "--once", "--claude-code") == 1
    assert "Watching goes on" in capsys.readouterr().out
    [burst] = [m for m in typed.sent if m["kind"] == "burst"]
    assert "The AI could not check this one" in places.text(burst)


# Traces: AWAF-ALERT, AWAF-ONE-ALERT
@pytest.mark.parametrize("n, messages", [(600, 0), (6000, 1)])
def test_a_told_burst_hides_a_later_one_only_while_it_is_not_much_bigger(live, tmp_path, n, messages):
    at = TODAY + timedelta(hours=6)
    more_files(live, tmp_path, [r | {"ts": (at + timedelta(seconds=i * 540 / n)).replace(tzinfo=UTC)} for i, r in enumerate(tool(at, n=n))])
    live.to(TODAY + timedelta(hours=7, minutes=30))
    later = [m for t, _, m in live.sent if m["kind"] == "burst" and t > at]
    assert len(later) == messages
    assert all("The rule from burst 1 counts this too." in places.text(m) for m in later)


# Traces: AWAF-SILENCE
def test_a_full_disk_or_a_closed_window_never_stops_the_messages(live, monkeypatch):
    def full(*args, **kw):
        raise OSError(28, "No space left on device")
    live.close()
    live.open(say=full, on_error=full)
    live.to(FIRST + timedelta(minutes=40))
    assert len(live.told("burst")) == 1
    monkeypatch.setattr(live.w, "tidy", lambda now: 1 / 0)
    live.step(), live.step()
    assert len(live.told("trouble")) == 1


# Traces: AWAF-SILENCE, AWAF-REPORT
def test_a_report_that_cannot_be_saved_does_not_hold_the_messages_back(live):
    live.out.mkdir(exist_ok=True)
    for name in ("rules", "requests"):
        shutil.rmtree(live.out / name, ignore_errors=True)
        (live.out / name).write_text("in the way")
    (live.out / "report.html").unlink(missing_ok=True)
    (live.out / "report.html").mkdir()
    live.to(FIRST + timedelta(minutes=40))
    assert len(live.told("burst")) == 1
    [trouble] = live.told("trouble")
    assert "The report could not be saved" in trouble["title"]
    for name in ("rules", "requests"):
        (live.out / name).unlink()
    (live.out / "report.html").rmdir()
    live.step()
    assert len(live.told("fixed")) == 1
    assert (live.out / "report.html").is_file()
    assert len(list((live.out / "requests").glob("*.csv"))) == 1
    assert len(list((live.out / "rules").glob("*.json"))) == 1


# Traces: AWAF-SILENCE
def test_one_block_that_cannot_be_checked_does_not_hide_the_attacks_after_it(live, monkeypatch):
    score = watch.detect.score_range

    def broken(con, start, *args):
        if start == FIRST:
            raise RuntimeError("cannot score this one")
        return score(con, start, *args)
    monkeypatch.setattr(watch.detect, "score_range", broken)
    while live.now < SECOND + timedelta(minutes=45):
        live.step()
    assert ["try" in places.text(m) for m in live.told("burst")] == [True]
    assert len(live.told("trouble")) == 1
    monkeypatch.setattr(watch.detect, "score_range", score)
    live.step()
    assert len(live.told("burst")) == 2
    assert len(live.told("fixed")) == 1


# Traces: AWAF-SILENCE, AWAF-READONLY
@pytest.mark.parametrize("call, bucket", [("GetObject", ACCESS_BUCKET), ("ListObjectsV2", ACCESS_BUCKET), ("GetDistributionConfig", None)])
def test_closed_access_logs_do_not_stop_the_check_of_the_firewall_logs(live, call, bucket):
    live.cloud.fake.closed = {(call, bucket)}
    live.to(FIRST + timedelta(minutes=40))
    assert len(live.told("burst")) == 1
    [trouble] = live.told("trouble")
    assert "The access logs cannot be read" in trouble["title"]
    live.cloud.fake.closed = set()
    live.step()
    assert len(live.told("fixed")) == 1


# Traces: AWAF-SILENCE
def test_closed_firewall_logs_are_told(live):
    live.cloud.fake.closed = {("GetObject", FIREWALL_BUCKET)}
    live.to(BEGAN + timedelta(minutes=30))
    [trouble] = live.told("trouble")
    assert "awaf permissions" in places.text(trouble)


# Traces: AWAF-MESSAGES
def test_a_file_in_use_cannot_be_deleted_and_a_damaged_one_can(typed, capsys):
    import subprocess
    import sys
    assert typed.go(BEGAN, "--yes", "--no-ai", "--once") == 0
    db = typed.folder / "awaf-data" / "shop-acl" / "watch.duckdb"
    holder = subprocess.Popen([sys.executable, "-c", "import duckdb, sys; c = duckdb.connect(sys.argv[1]); print('open', flush=True); sys.stdin.read()", str(db)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    holder.stdout.readline()
    capsys.readouterr()
    assert typed.go(BEGAN, "--forget") == 1 and db.exists()
    assert "already running" in "".join(capsys.readouterr())
    holder.communicate(b"")
    db.write_bytes(b"not a database" * 999)
    assert typed.go(BEGAN, "--forget") == 0 and not db.exists()


# Traces: AWAF-SILENCE
def test_a_file_that_gets_damaged_while_watching_is_told(live):
    live.step()
    live.w.kept.con.close()
    (live.folder / "watch.duckdb").write_bytes(b"not a database" * 999)
    live.w.once()
    [told] = live.told("trouble")
    assert "seems to be damaged" in str(told) and "awaf watch --forget" in str(told)


# Traces: AWAF-ALERT, AWAF-SILENCE
def test_mail_that_reaches_only_some_people_is_not_sent_again(live):
    live.fail = places.Failed("The mail server refused 1 of the addresses, the others got the message", arrived=True)
    live.step()
    assert not live.w.kept.due(live.now + timedelta(days=1))
    live.fail = None
    live.step(60)
    assert not live.sent


THIRD = TODAY + timedelta(hours=6)


def few(n):
    return [{"ts": (THIRD + timedelta(seconds=12 * i)).replace(tzinfo=UTC), "ip": "99.9.1.7", "ua": CHROME.format(140), "path": f"/item/{i}/{WORDS[i % 20]}", "status": 404, "ja4": BROWSER_TLS} for i in range(n)]


# Traces: AWAF-SMALL, AWAF-RESTART
def test_a_small_burst_waits_for_the_daily_message(live, tmp_path):
    asked = []
    live.close()
    live.open(lambda con, alert: asked.append(alert.flag.n) or SURE)
    live.w.kept.set(next_daily=(TODAY + timedelta(hours=8)).isoformat())
    more_files(live, tmp_path, few(40))
    live.to(THIRD + timedelta(minutes=90))
    [small] = [i for i in live.w.page.items if i["alert"].small]
    live.close()
    live.open(lambda con, alert: asked.append(alert.flag.n) or SURE)
    live.to(TODAY + timedelta(hours=8, minutes=30))
    assert len(live.told("burst")) == 2 and len(asked) == 2 and small["alert"].flag.n not in asked
    [daily] = live.told("daily")
    assert f"1 small burst with no safe rule or limit, so not sent: burst {small['n']} at 10 Jan 06:00 UTC, 40 requests" in str(daily)
    page = (live.out / "report.html").read_text("utf-8")
    assert page.index("probe/2.0") < page.index('id="small"') < page.index("/item/0/amber")


# Traces: AWAF-SMALL, AWAF-LATE-LOGS
def test_a_small_burst_that_later_logs_make_bigger_is_sent(live, tmp_path):
    more_files(live, tmp_path, few(40))
    late = [r | {"ts": (THIRD + timedelta(seconds=2 * i)).replace(tzinfo=UTC), "path": f"/item/{i}/{WORDS[i % 19]}x"} for i, r in enumerate(few(260))]
    for (bucket, key), (_, data) in files(tmp_path / "late", late).items():
        live.cloud.stored[bucket, key.replace("_ab12", "_ef56").replace("a1b2c3d4", "e5f6a7b8")] = (TODAY + timedelta(hours=7, minutes=40), data)
    live.to(THIRD + timedelta(minutes=90))
    [small] = [i for i in live.w.page.items if i["alert"].small]
    assert len(live.told("burst")) == 2
    live.to(TODAY + timedelta(hours=8, minutes=10))
    [grown] = [i for i in live.w.page.items if i["n"] == small["n"]]
    assert grown["alert"].flag.n >= 260 and not grown["alert"].small
    assert len(live.told("burst")) == 3 and f"(burst {small['n']})" in str(live.told("burst")[-1])
    live.to(TODAY + timedelta(hours=9))
    assert len(live.told("burst")) == 3


NEW_FIELDS = {"flag": ("since", "role", "because", "match"), "rule": ("parts", "listed"), "replay": ("bursts", "burst_days", "own_hits")}


# CloudFront's answer codes come about an hour after the burst, and only they show that most requests worked.
# Traces: AWAF-CONFIRM
def test_the_daily_message_asks_about_a_burst_whose_answer_codes_came_later(live, tmp_path):
    live.close()
    live.open(lambda con, alert: Verdict("unclear", "medium", 0.6))
    live.cloud.late[ACCESS_BUCKET] = timedelta(hours=1)
    rows = tool(THIRD + timedelta(minutes=1), "copier/1.0", TOOL_TLS[:-4] + "cafe")
    more_files(live, tmp_path, [r | {"ip": "99.9.1.7", "status": 200, "path": f"/book/{i}"} for i, r in enumerate(rows)])
    live.to(THIRD + timedelta(minutes=95))
    [item] = [i for i in live.w.page.items if i["alert"].flag.window == THIRD]
    assert item["summary"]["share_with_a_known_status"] == 0
    live.w.kept.set(next_daily=(THIRD + timedelta(hours=3)).isoformat())
    live.to(THIRD + timedelta(hours=3, minutes=10))
    [daily] = live.told("daily")
    assert [line for line in daily["lines"] if line.startswith("Is this yours?")] == [
        f"Is this yours? 1 IP address read 300 different pages in 10 minutes, starting at 10 Jan 06:00 UTC, and most of them worked (burst {item['n']})."]
    assert "Is this yours?" in (live.out / "report.html").read_text("utf-8")


# Traces: AWAF-RESTART
def test_state_saved_by_version_0_2_0_still_loads(live):
    saved = json.loads((Path(__file__).parent / "saved_by_0_2_0.json").read_text("utf-8"))
    item = watch.unpack(json.dumps(saved))
    a = item["alert"]
    assert (a.flag.window, a.flag.keys, a.flag.n, a.rule, a.held) == (datetime(2026, 1, 8, 5), {"ua": "scanner/1"}, 120, rules.Rule(ua="scanner/1"), False)
    assert (a.limit, a.stages, a.flag.since, a.flag.role, a.flag.because, a.small) == (None, [], None, "", (), False)
    again = json.loads(watch.pack(item))
    assert {k: v for k, v in again.items() if k not in ("limit", "stages", "flag", "rule", "replay")} == {k: v for k, v in saved.items() if k not in ("flag", "rule", "replay")}
    assert again["replay"] == saved["replay"] | {"bursts": 0, "burst_days": 0, "own_hits": 0}

    live.to(FIRST + timedelta(minutes=40))
    con = live.w.kept.con
    [[n, text]] = con.execute("SELECT n, value FROM alerts").fetchall()
    old = json.loads(text)
    del old["limit"], old["stages"]
    for part, names in NEW_FIELDS.items():
        for name in names:
            del old[part][name]
    assert old.keys() == saved.keys() and all(old[k].keys() == saved[k].keys() for k in ("flag", "rule", "replay"))
    con.execute("UPDATE alerts SET value = ? WHERE n = ?", [json.dumps(old), n])
    live.close()
    live.open()
    live.to(TODAY + timedelta(hours=6))
    assert len(live.told("burst")) == 2 and "scanner/1.0" in (live.out / "report.html").read_text("utf-8")


# Traces: AWAF-RESTART, AWAF-ONE-ALERT
def test_the_rule_that_was_turned_down_is_kept_over_a_restart():
    flag, rule = detect.Flag(TODAY, "client", {"client": "99.9.0.1"}, 1.0, 60, {}), rules.Rule(prefix="/forms/", parts=(("ends", ".php"),))
    for refused in (rule, None):
        item = dict.fromkeys(watch.SAME) | {"alert": run.Alert(TODAY, flag, None, rules.Replay(7, 10, 5, 0, 1.0, refused=refused), 7.0)}
        text = watch.pack(item)
        assert watch.unpack(text)["alert"].replay == item["alert"].replay and ("refused" in json.loads(text)["replay"]) == bool(refused)


# Traces: AWAF-RESTART, AWAF-STAGES-SHOWN, AWAF-LIMIT-ADVICE
def test_limits_and_parts_of_a_longer_attack_survive_a_restart(live):
    live.to(FIRST + timedelta(minutes=40))
    [item] = live.w.page.items
    a = item["alert"]
    part = replace(a.flag, window=a.flag.window - timedelta(hours=2), since=a.flag.window - timedelta(hours=5), role="look", because=("It has the same connection fingerprint.",), match=("ja4 = ? AND n > ?", [TOOL_TLS, 3]))
    a.flag = replace(a.flag, role="guess", because=("One reason.", "Another."))
    a.stages, a.rule = [part], rules.Rule(method="GET", parts=(("starts", "/wp-content/"), ("ends", ".php")), listed=(".env", "wp-login.php"))
    a.limit = rules.Limit(40, 10, rules.Rule(paths=("/search", "/login")), ("/static/", "/img/"))
    live.w.kept.together(live.w.save_items)
    live.close()
    live.open()
    [back] = live.w.page.items
    assert back["alert"] is not a and back["alert"] == a and {k: back[k] for k in watch.SAME} == {k: item[k] for k in watch.SAME}
    assert back["alert"].rule.sql() == a.rule.sql() and back["alert"].limit.sql() == a.limit.sql() and part.sql() == back["alert"].stages[0].sql()
