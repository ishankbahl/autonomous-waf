# Every command with no AI at all: its whole job is done, and nothing is said that was not checked (2026-12-27). Traces: AWAF-NO-AI-NEEDED
import argparse
import json
import re
import socket
import subprocess
from datetime import timedelta

import pytest
from test_aws_logs import visits, write
from test_bedrock import server  # noqa: F401 - fixture
from test_watch import BEGAN, FIRST, live, made, typed  # noqa: F401 - fixture

from awaf import cli, health, places

COMMANDS = {"demo", "sample-logs", "start", "watch", "alerts", "questions", "permissions", "rules", "settings", "health"}
# Words that only an AI's answer may put next to a burst.
CLAIMS = re.compile(r"attack confirmed|likely attack|confirmed \d+ of|the ai reviewers say", re.I)


@pytest.fixture
def cut_off(monkeypatch, tmp_path):
    """No program can be started and nothing can be reached."""
    def refuse(*args, **kw):
        raise AssertionError("awaf tried to start a program or open a connection")
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def text_of(page):
    return re.sub(r"\s+", " ", re.sub(r"<(style|script).*?</\1>|<[^>]+>", " ", page, flags=re.S))


def files_in(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.suffix in (".json", ".csv")}


def check_folder(out, bursts, printed):
    page = (out / "report.html").read_text("utf-8")
    made_files, said = files_in(out), text_of(page)
    rules = [n for n in made_files if n.startswith("rules/")]
    assert len([n for n in made_files if n.startswith("requests/")]) == bursts and rules
    for name in rules:
        assert json.loads(made_files[name])["Action"] == {"Count": {}}
    assert all(name in page for name in made_files)
    assert "Not confirmed. No AI looked at these, so some may be normal traffic." in said.replace(" .", ".")
    assert "to have them checked. That sends a short summary of each burst to Anthropic." in said
    assert "Not confirmed: no AI looked at them, so some may be normal traffic." in printed
    assert not CLAIMS.search(said) and not CLAIMS.search(printed)
    return made_files


def test_turning_the_ai_on_says_who_gets_the_summary():
    anthropic, amazon = cli.AI_OFF.split("Anthropic")
    assert "--claude-code or --ai, which send a short summary of each burst to" in anthropic
    assert "--bedrock REGION, which sends it to Amazon." in amazon


def test_every_command_is_checked_here():
    [commands] = [a for a in cli.parser()._actions if isinstance(a, argparse._SubParsersAction)]
    assert set(commands.choices) == COMMANDS, "a new command needs a test in this file that it is complete with the AI off"


def test_the_demo_is_complete(cut_off, capsys):
    assert cli.main(["demo", "--no-open"]) == 0
    check_folder(cut_off / "awaf-demo", 4, capsys.readouterr().out)


def test_a_folder_of_logs_is_complete(cut_off, capsys):
    rows = visits()
    at = rows[-1]["ts"] - timedelta(hours=2)
    rows += [dict(rows[0], ts=at + timedelta(seconds=i), ip=f"99.9.0.{i % 40}", ua="probe/2.0", path=f"/old{i % 90}.php", status=404) for i in range(400)]
    write(cut_off / "logs", sorted(rows, key=lambda r: r["ts"]))
    assert cli.main(["start", str(cut_off / "logs"), "--yes", "--no-open"]) == 0
    check_folder(cut_off / "awaf-report", 1, capsys.readouterr().out)


def test_the_ai_changes_no_rule_and_no_request_file(server, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo", "--no-open", "--out", "without"]) == 0
    assert server.asked == []
    assert cli.main(["demo", "--no-open", "--out", "with", "--bedrock", "us-west-2"]) == 0
    assert len(server.asked) == 16
    assert files_in(tmp_path / "without") == files_in(tmp_path / "with")


def test_watching_sends_every_burst_and_says_nobody_checked_it(typed, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("a program was started"))
    assert typed.go(BEGAN, "--yes", "--no-ai", "--once") == 0
    [start] = typed.sent
    said = " ".join(start["lines"])
    assert "sends a message here when it finds an unusual burst" in said and "No AI is on, so every unusual burst is sent, marked as not confirmed." in said
    assert typed.go(FIRST + timedelta(minutes=30), "--yes", "--once") == 0
    [burst] = [m for m in typed.sent if m["kind"] == "burst"]
    assert "No AI checked this, so it may be normal traffic." in burst["lines"]
    assert not CLAIMS.search(json.dumps(typed.sent)) and not CLAIMS.search(capsys.readouterr().out)
    said = text_of((typed.folder / "awaf-live" / "report.html").read_text("utf-8"))
    assert "No AI looked at these, so some may be normal traffic." in said and not CLAIMS.search(said)


def test_a_quiet_day_does_not_claim_there_was_no_attack(live):  # noqa: F811
    live.w.kept.set(next_daily=(BEGAN + timedelta(minutes=10)).isoformat())
    live.to(BEGAN + timedelta(minutes=15))
    [daily] = live.told("daily")
    assert live.told("burst") == [] and daily["lines"][0].endswith("since the last daily message. No new unusual bursts.")


def test_what_a_rule_did_needs_no_ai(cut_off, capsys):
    rows = visits(days=5)
    rows[-1]["counted"] = ["awaf-20260104-1-3f9a2c11"]
    write(cut_off / "logs", rows, shape=None)
    assert cli.main(["rules", "logs"]) == 0
    printed = capsys.readouterr().out
    assert "awaf-20260104-1-3f9a2c11 (only counts)" in printed and "Next: Keep counting until" in printed and not CLAIMS.search(printed)


def test_alerts_permissions_and_questions_need_no_ai(cut_off, monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(places, "chosen", lambda: {"slack": "x"})
    monkeypatch.setattr(places, "send", lambda place, x, m: sent.append(m))
    assert cli.main(["alerts", "--test"]) == 0 and [m["kind"] for m in sent] == ["test"]
    capsys.readouterr()
    assert cli.main(["permissions"]) == 0
    policy = capsys.readouterr().out
    assert "s3:GetObject" in policy and "bedrock" not in policy
    assert cli.main(["questions"]) == 0
    assert "This sends nothing." in capsys.readouterr().out


def test_a_settings_file_and_health_need_no_ai(typed, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr(health, "utc_now", lambda: BEGAN)
    file = typed.folder / "awaf.toml"
    file.write_text('[[firewall]]\nname = "shop"\nweb_acl = "shop-acl"\n', encoding="utf-8")
    assert cli.main(["settings", str(file)]) == 0 and "is fine. It watches" in capsys.readouterr().out
    assert typed.go(BEGAN, "--yes", "--once") == 0
    capsys.readouterr()
    assert cli.main(["health"]) == 0 and "fine. Its logs were last read 0 minutes ago." in capsys.readouterr().out
