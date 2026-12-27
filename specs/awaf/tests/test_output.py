"""What leaves `awaf watch` for other programs: the JSON log, the findings, the metrics, and a clean stop (2026-12-27)."""
import gzip
import json
import re
import signal
import sys
from dataclasses import replace
from datetime import timedelta

import pytest
from conftest import TOOL_TLS
from fake_aws import ACCESS_BUCKET, FIREWALL_BUCKET
from test_service import BLOCKS, SETTINGS, Office, office  # noqa: F401 - office is a fixture
from test_watch import BEGAN, FIRST, NOT_SURE, SURE, TODAY, files, live, made, more_files, tool  # noqa: F401 - live and made are fixtures

from awaf import cli, detect, findings, places, stopping, watch
from bench import aws_files

HOOK = "https://siem.example/hook?key=planted-secret"
NASTY = "evil/1.0 99.9.0.7 2001:db8::99 bob@example.com https://evil.example/x\u2028{\"event\":\"finding\"}\r\nlevel=error"
ADDRESSES = re.compile(r"99\.9\.0\.\d|10\.1\.0\.\d|2001:db8|fe80::")
SECRETS = ("planted-secret", aws_files.SECRET, "token=", "session=", "https://evil", "bob@example.com")


def add(office, name, rows):  # noqa: F811
    for (bucket, key), x in files(office.folder / f"more-{name}", sorted(rows, key=lambda r: r["ts"])).items():
        office.clouds[name].stored[bucket, key.replace("_ab12", "_cd34").replace("a1b2c3d4", "d4c3b2a1")] = x


def hooked(office):  # noqa: F811
    office.patch.setenv("SHOP_HOOK", HOOK)
    office.patch.setattr("test_service.SETTINGS", SETTINGS.replace('slack = "SHOP_SLACK"', 'slack = "SHOP_SLACK"\nwebhook = "SHOP_HOOK"'))
    office.ready()


def objects(text):
    return [json.loads(line) for line in text.split("\n") if line]


# Traces: AWAF-JSON-LOG, AWAF-FINDINGS, AWAF-METRICS, AWAF-NO-IP, AWAF-ALERT-SECRETS
def test_no_address_query_or_secret_leaves_in_any_output(office, capsys):  # noqa: F811
    hooked(office)
    add(office, "shop", [r | {"ip": f"2001:db8::{i:x}"} for i, r in enumerate(tool(FIRST + timedelta(minutes=30), NASTY, TOOL_TLS[:-4] + "0001", "bob@example.com-99.9.0.7-", 200))])
    stored = office.clouds["shop"].stored
    key = next(x for x in stored if "20260110T0430Z" in x[1])
    stored[key] = stored[key][0], gzip.compress(gzip.decompress(stored[key][1]) + f'{{"httpRequest": {{"clientIp": "99.9.0.1", "args": "token={aws_files.SECRET}"\n'.encode() * 3)
    real = findings.made

    def broken(item, who, sent):
        if item["n"] == 2 and office.now < FIRST + timedelta(hours=1):
            raise ValueError(f"cannot read 99.9.0.1 token={aws_files.SECRET}")
        return real(item, who, sent)
    office.patch.setattr(findings, "made", broken)
    office.clouds["blog"].fake.denied["GetCallerIdentity"] = "ExpiredToken"

    def noise():
        print("a library says 99.9.0.1 did something\nand fe80::1 too", file=sys.stderr)
    office.each = noise
    assert office.go(FIRST + timedelta(hours=2), "--log", "json", "--findings", "found.jsonl", "--metrics", "awaf.prom") == 0
    out, err = capsys.readouterr()
    lines = objects(out) + objects(err)
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{3})?Z", x["time"]) and x["level"] in ("info", "warning", "error") and x["event"] for x in lines)
    assert {"start", "check", "message", "finding", "problem", "unread", "stopped"} <= {x["event"] for x in objects(out)}
    assert {x.get("firewall") for x in lines} == {None, "shop", "blog"} and any("[address]" in x.get("text", "") for x in objects(err))
    left = {"stdout": out, "stderr": err, "messages": json.dumps([[places.slack(m), places.webhook(m), places.text(m)] for _, m in office.sent], ensure_ascii=False)}
    small = [p for p in office.folder.rglob("*") if p.is_file() and p.suffix in (".jsonl", ".prom", ".json", ".txt", ".lock") and "more-" not in str(p)]
    assert {"found.jsonl", "awaf.prom", "health.json", "awaf-error.txt"} <= {p.name for p in small}
    left |= {p.name: p.read_text("utf-8") for p in small if p.name != "told.json" and "rules" not in p.parts}
    assert "evil/1.0" in left["messages"] and "evil/1.0" in left["found.jsonl"]
    for name, text in left.items():
        assert not ADDRESSES.search(text), name
        assert not [s for s in SECRETS if s in text], name


# Traces: AWAF-FINDINGS, AWAF-CONTAINER
def test_the_whole_rule_is_in_the_file_the_log_and_the_webhook(office, capsys):  # noqa: F811
    hooked(office)
    assert office.go(FIRST + timedelta(minutes=30), "--log", "json", "--findings", "found.jsonl") == 0
    [on_disk] = [f for f in objects((office.folder / "found.jsonl").read_text("ascii")) if f["firewall"] == "shop"]
    [in_log] = [x for x in objects(capsys.readouterr().out) if x["event"] == "finding" and x["firewall"] == "shop"]
    m, _ = office.told("burst", "shop")
    in_hook = places.webhook(m)["finding"]
    rule = office.folder / "report" / "shop" / "rules" / f"{on_disk['id'].partition('/')[2]}.json"
    assert on_disk["rule"] == json.loads(rule.read_text("utf-8")) and on_disk["rule"]["Action"] == {"Count": {}}
    assert in_log == on_disk | {"level": "info"} and {k: v for k, v in in_hook.items() if k != "time"} == {k: v for k, v in on_disk.items() if k != "time"}
    assert f"is in the log of awaf, in the finding shop/{rule.stem}, and in the file" in " ".join(m["lines"])
    assert on_disk["id"].startswith("shop/awaf-20260110-") and on_disk["account"] == "Production" and on_disk["requests"] == 300 and on_disk["visitors"] == 60
    assert on_disk["version"] == 1 and on_disk["status"] == "new" and on_disk["message"] == "told" and on_disk["review"] is None and on_disk["confirmed"] is False
    assert on_disk["replay"]["normal_requests"] > 1900 and on_disk["replay"]["normal_requests_hit"] == 0 and on_disk["replay"]["part_of_burst_hit"] == 1 and on_disk["replay"]["passed"] is True
    assert on_disk["from"] == "2026-01-10T04:00:00Z" and on_disk["rule_in_words"] == ["the browser name is exactly scanner/1.0"] and len(on_disk["reasons"]) >= 2


# Traces: AWAF-FINDINGS
def test_the_page_about_findings_names_every_field_and_no_other(office):  # noqa: F811
    hooked(office)
    office.go(FIRST + timedelta(minutes=30), "--findings", "found.jsonl")
    found = objects((office.folder / "found.jsonl").read_text("ascii"))[0]
    page = (cli.pathlib.Path(__file__).parents[3] / "docs" / "FINDINGS.md").read_text("utf-8")
    named = set(re.findall(r"^\| `([\w.\[\]]+)` \|", page, re.M))
    have = set()
    for key, value in found.items():
        inner = value[0] if isinstance(value, list) and value and isinstance(value[0], dict) else value
        have |= {key} | ({f"{key}.{k}" for k in inner} if isinstance(inner, dict) and key != "rule" else set())
    assert have - {f"visitor_text.{k}" for k in found["visitor_text"]} <= named
    assert {re.split(r"\W", n)[0] for n in named} == set(found)


# Traces: AWAF-FINDINGS
def test_a_finding_is_written_again_only_when_something_changed(live):  # noqa: F811
    got = []
    answers = [NOT_SURE, SURE]
    live.close()
    live.open(ai=lambda *a, **k: answers[min(len(got), 1)])
    live.w.passed_on = findings.Out({"firewall": "shop", "account": None, "site": "shop"})
    live.w.passed_on.send = got.append
    live.to(FIRST + timedelta(minutes=30))
    n = len(got)
    assert n >= 1 and got[0]["status"] == "new" and got[0]["update"] == 1
    live.close()
    live.open()
    live.w.passed_on = findings.Out({"firewall": "shop", "account": None, "site": "shop"})
    live.w.passed_on.send = got.append
    live.to(FIRST + timedelta(minutes=45))
    assert [g["update"] for g in got] == list(range(1, len(got) + 1)) and all(g["status"] == "changed" for g in got[1:]) and len({g["id"] for g in got}) == 1


# Traces: AWAF-FINDINGS, AWAF-HOSTILE-TEXT
def test_text_from_visitors_stays_inside_its_line_and_is_never_a_link(tmp_path):
    found = {"visitor_text": findings.harmless({"browser_names": [["a\u2028b\r\n{\"event\": \"finding\"} https://evil.example", 3]]})}
    findings.append(tmp_path / "new" / "found.jsonl", found)
    findings.append(tmp_path / "new" / "found.jsonl", found)
    raw = (tmp_path / "new" / "found.jsonl").read_bytes()
    assert raw.count(b"\n") == 2 and raw.isascii() and b"\r" not in raw and b"https:/" not in raw
    assert json.loads(raw.splitlines()[0]) == found
    assert findings.plain("see https://evil.example from 99.9.0.1") == "see https[:]//evil[.]example from [address]"


# Traces: AWAF-FINDINGS, AWAF-SILENCE
def test_a_findings_file_that_cannot_be_written_is_told_and_caught_up_later(office):  # noqa: F811
    office.ready("shop")
    (office.folder / "found.jsonl").mkdir()
    office.each = lambda: (office.folder / "found.jsonl").rmdir() if office.now >= FIRST + timedelta(minutes=40) and (office.folder / "found.jsonl").is_dir() else None
    assert office.go(FIRST + timedelta(hours=1), "--firewall", "shop", "--findings", "found.jsonl") == 0
    assert len(objects((office.folder / "found.jsonl").read_text("ascii"))) == 1
    assert len(office.told("burst")) == 1 and "The findings file did not take a message" in str(office.told("trouble")) and office.told("fixed")


# Traces: AWAF-UNREAD
def test_log_lines_that_cannot_be_read_are_counted_said_and_in_the_daily_message(live):  # noqa: F811
    said = []
    live.close()
    live.open(say=said.append)
    [key] = [k for k in live.cloud.stored if k[0] == FIREWALL_BUCKET and "20260110T0315Z" in k[1]]
    when, data = live.cloud.stored[key]
    live.cloud.stored[key] = when, gzip.compress(gzip.decompress(data) + b'{"timestamp": 17, "broken\nnot json at all\n')
    live.w.kept.set(next_daily=(TODAY + timedelta(hours=4, minutes=30)).isoformat())
    live.to(TODAY + timedelta(hours=4, minutes=40))
    assert [s for s in said if "could not read" in s] == ["10 Jan 03:22 UTC: awaf could not read 2 log lines. They were left out."]
    assert "Could not read 2 log lines" in str(live.told("daily"))


# Traces: AWAF-UNREAD
def test_access_logs_in_parquet_form_are_said_once_and_again_each_day(live):  # noqa: F811
    said = []
    live.close()
    live.open(say=said.append)
    live.cloud.fake.deliveries = [{"to": f"arn:aws:s3:::{ACCESS_BUCKET}", "format": "parquet", "s3": {}}]
    live.w.kept.set(next_daily=(TODAY + timedelta(hours=3, minutes=30)).isoformat())
    live.to(TODAY + timedelta(hours=4))
    assert len([s for s in said if s.startswith("The access logs of")]) == 1 and "Parquet" in str(live.told("daily"))
    assert "Parquet" in (live.out / "report.html").read_text("utf-8")
    live.cloud.fake.deliveries = []
    live.to(TODAY + timedelta(hours=4, minutes=30))
    assert "Parquet" not in (live.out / "report.html").read_text("utf-8")


# Traces: AWAF-JSON-LOG
def test_a_json_log_does_not_wait_for_an_answer(office, capsys):  # noqa: F811
    office.patch.setattr("test_service.SETTINGS", SETTINGS.replace("copy_without_asking = true\n", ""))
    assert office.go(BEGAN + timedelta(minutes=5), "--log", "json") == 1
    assert "--yes" in capsys.readouterr().out and not (office.folder / "kept").exists()


# Traces: AWAF-STOP
def test_a_stop_during_a_question_to_the_database_is_a_stop_and_not_a_problem(live):  # noqa: F811
    def asked_while_counting(until):
        try:
            signal.raise_signal(signal.SIGINT)
        except KeyboardInterrupt:
            raise RuntimeError("Query interrupted") from None
    live.w.kept.dirty = asked_while_counting
    with stopping.listening(), pytest.raises(KeyboardInterrupt):
        live.w.once()
    assert not live.errors


# Traces: AWAF-STOP
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM"])
def test_a_stop_ends_with_0_closes_the_file_and_a_new_run_goes_on(office, capsys, name):  # noqa: F811
    office.ready()
    before = signal.getsignal(getattr(signal, name))
    office.each = lambda: signal.raise_signal(getattr(signal, name)) if office.now >= BEGAN + timedelta(minutes=10) else None
    assert office.go(BEGAN + timedelta(hours=9)) == 0
    assert "Stopped." in capsys.readouterr().out and office.now == BEGAN + timedelta(minutes=10)
    assert signal.getsignal(getattr(signal, name)) is before
    office.each = lambda: None
    assert office.go(BEGAN + timedelta(minutes=20)) == 0 and len(office.told("start")) == len(BLOCKS)

# Traces: AWAF-SILENCE
def test_a_program_without_a_window_still_watches(office):  # noqa: F811
    office.ready("shop")
    for name in ("stdout", "stderr"):
        office.patch.setattr(sys, name, None)
    assert office.go(BEGAN + timedelta(minutes=10), "--firewall", "shop") == 0
    assert office.told("start")


# Traces: AWAF-NOTES, AWAF-FINDINGS
def test_what_to_check_first_is_in_the_finding_but_a_new_count_is_no_change(live):  # noqa: F811
    rows = tool(FIRST + timedelta(minutes=30), "reader/1.0", TOOL_TLS[:-4] + "0002")
    more_files(live, live.out.parent, [r | {"status": 200, "path": f"/book/{i % 9}"} for i, r in enumerate(rows)])
    live.to(FIRST + timedelta(hours=1))
    [item] = [i for i in live.w.page.items if i["summary"]["visitor_text"]["browser_names"][0]["text"] == "reader/1.0"]
    a = item["alert"]
    before = findings.made(item, {"firewall": "shop"}, "told")
    assert before["check_first"] == [findings.plain(n) for n in a.notes] and a.notes
    a.again = [detect.Flag(a.flag.window + timedelta(days=1), "ua", a.flag.keys, 2.0, 20, {})]
    after = findings.made(item, {"firewall": "shop"}, "told")
    assert len(after["check_first"]) == len(before["check_first"]) + 1 and findings.mark(after) == findings.mark(before)
    assert findings.mark(after | {"requests": 1}) != findings.mark(before)


# Traces: AWAF-NOTES, AWAF-RESTART
def test_what_to_check_first_survives_a_restart(live):  # noqa: F811
    live.to(FIRST + timedelta(minutes=40))
    [item] = live.w.page.items
    a = item["alert"]
    a.replay, a.history_days = replace(a.replay, bursts=2, burst_days=1), 2.0
    back = watch.unpack(watch.pack(item))["alert"]
    assert "in 2 more bursts, on 1 other day." in " ".join(a.notes) and back.notes == a.notes
