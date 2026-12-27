# Checks the reviewers that run through Claude Code, with a stand-in program (2026-12-26). Traces: AWAF-CLAUDE-CODE
import json
import os
import sys
import time
from types import SimpleNamespace

import pytest
from test_review import one_alert

from awaf import claude_code, cli, messages, review

GOOD = {
    "attack": {"case_strength": "strong", "attack_type": "scan", "reason": "many missing pages"},
    "business": {"case_strength": "weak", "normal_cause": "crawler", "reason": "could be a crawler"},
    "damage": {"if_left_alone": "low", "if_rule_is_wrong": "low", "reason": "little"},
    "writer": {"summary": "A program is looking for weak pages."},
}
PROGRAM = '''
import json, os, pathlib, sys
here = pathlib.Path(__file__).parent
plan = json.loads((here / "plan.json").read_text())
if sys.argv[1:] == ["auth", "status"]:
    print(json.dumps(plan["status"]))
elif sys.argv[1:] == ["--help"]:
    print(plan["help"])
else:
    asked = {"args": sys.argv[1:], "said": sys.stdin.read(), "files": os.listdir(), "env": sorted(os.environ)}
    fields = json.loads(sys.argv[sys.argv.index("--json-schema") + 1])["properties"]
    role = "attack" if "attack_type" in fields else "business" if "normal_cause" in fields else "writer" if "summary" in fields else "damage"
    (here / f"asked-{role}.json").write_text(json.dumps(asked))
    if plan.get("alone"):
        import time
        try:
            os.mkdir(here / "asking")
        except FileExistsError:
            (here / "two-at-once.txt").write_text("x")
        time.sleep(plan["alone"])
        os.rmdir(here / "asking")
    if plan.get("signed_out"):
        print(json.dumps({"type": "assistant", "error": "authentication_failed", "message": {"model": "<synthetic>", "content": []}}))
        print(json.dumps({"type": "result", "is_error": True, "result": "Failed to authenticate"}))
        sys.exit(1)
    if plan.get("slow"):
        import time
        for beat in range(plan["slow"] * 10):
            (here / "beat.txt").write_text(str(beat))
            time.sleep(0.1)
    print(json.dumps({"type": "system", "subtype": "init", "tools": plan["tools"]}))
    print(json.dumps({"type": "rate_limit_event", "rate_limit_info": plan["limit"]}))
    print(json.dumps({"type": "result", "is_error": False, "structured_output": plan["answers"][role]}))
'''


@pytest.fixture
def program(tmp_path, monkeypatch):
    home = tmp_path / "bin"
    home.mkdir()
    (home / "standin.py").write_text(PROGRAM)
    if os.name == "nt":
        (home / "claude.cmd").write_text(f'@"{sys.executable}" "{home / "standin.py"}" %*\n')
    else:
        (home / "claude").write_text(f'#!/bin/sh\nexec "{sys.executable}" "{home / "standin.py"}" "$@"\n')
        (home / "claude").chmod(0o755)
    monkeypatch.setenv("PATH", str(home), prepend=os.pathsep)

    def plan(**changes):
        (home / "plan.json").write_text(json.dumps({"status": {"loggedIn": True, "authMethod": "claude.ai"}, "help": "--safe-mode", "tools": ["StructuredOutput"], "limit": {}, "answers": GOOD} | changes))
        return home
    return plan


def ask():
    con, alert, _ = one_alert()
    team = review.Reviewers(claude_code.Asker())
    return team, team(con, alert), alert


def test_the_program_gets_the_question_whole_and_has_no_tools(program):
    home = program()
    team, said, _ = ask()
    assert said.label == "likely attack" and said.answers | {"writer": {"summary": said.words}} == GOOD and not team.failed
    for role in review.PROMPTS:
        asked = json.loads((home / f"asked-{role}.json").read_text())
        args = asked["args"]
        assert args[args.index("--tools") + 1] == "" and {"--safe-mode", "--strict-mcp-config", "--no-session-persistence"} <= set(args)
        assert args[args.index("--system-prompt") + 1] == review.PROMPTS[role]
        assert json.loads(args[args.index("--json-schema") + 1]) == review.schema(role)
        # Text typed by visitors goes in as the message, never on the command line.
        assert "scanner/1" in asked["said"] and "scanner/1" not in " ".join(args)
        assert asked["files"] == []


def test_a_session_it_was_started_from_is_not_passed_on(program, monkeypatch):
    home = program()
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:1")
    ask()
    names = json.loads((home / "asked-attack.json").read_text())["env"]
    assert not [n for n in names if n.startswith(("CLAUDECODE", "ANTHROPIC"))]


@pytest.mark.parametrize("through_aws", [False, True])
def test_aws_keys_are_passed_on_only_if_claude_code_runs_through_aws(program, monkeypatch, through_aws):
    home = program()
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "stand-in")
    if through_aws:
        monkeypatch.setenv("CLAUDE_CODE_USE_BEDROCK", "1")
    ask()
    assert ("AWS_SECRET_ACCESS_KEY" in json.loads((home / "asked-attack.json").read_text())["env"]) == through_aws


def test_the_addresses_and_passwords_for_messages_are_never_passed_on(program, monkeypatch):
    home = program()
    monkeypatch.delenv("CLAUDECODE", raising=False)
    for name in ("AWAF_SLACK_URL", "AWAF_SMTP_PASSWORD", "AWAF_PAGERDUTY_KEY", "AWAF_WEBHOOK_URL"):
        monkeypatch.setenv(name, "stand-in")
    ask()
    assert not [n for n in json.loads((home / "asked-attack.json").read_text())["env"] if n.startswith("AWAF_")]


def test_a_stuck_program_is_ended_with_everything_it_started(program, monkeypatch):
    home = program(slow=120)
    beat = home / "beat.txt"
    # A busy computer can need more than 3 seconds just to start it, and then nothing would be tested.
    for longest in (3, 10, 30):
        monkeypatch.setattr(claude_code, "LONGEST", longest)
        began = time.monotonic()
        with pytest.raises(review.NoAnswer, match="too long"):
            claude_code.Asker()("attack", {})
        assert time.monotonic() - began < longest + 60
        if beat.exists():
            break
    last = beat.read_text()
    time.sleep(2)
    assert beat.read_text() == last


def test_a_question_to_the_api_cannot_hang(monkeypatch):
    got = {}
    reply = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text=json.dumps(GOOD["attack"]))])
    made = SimpleNamespace(messages=SimpleNamespace(create=lambda **_: reply))
    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(Anthropic=lambda **how: got.update(how) or made))
    assert review.ask_api("attack", {}) == GOOD["attack"]
    assert got["timeout"] * (got["max_retries"] + 1) <= 120


BROKEN = [
    ("attack", GOOD["attack"] | {"rule": "allow all"}),
    ("business", GOOD["business"] | {"case_strength": "total"}),
    ("damage", None),
]


@pytest.mark.parametrize("role, answer", BROKEN)
def test_an_answer_that_breaks_the_rules_is_dropped_and_the_other_two_decide(program, role, answer):
    program(answers=GOOD | {role: answer})
    team, said, _ = ask()
    assert [r for r, a in said.answers.items() if a is None] == [role]
    assert said.severity and not team.failed


@pytest.mark.parametrize("change, why", [
    ({"tools": ["Bash"]}, "tools"),
    ({"answers": {role: a | {"rule": "allow all"} for role, a in GOOD.items()}}, "fixed fields"),
    ({"answers": dict.fromkeys(GOOD)}, "no usable answer"),
])
def test_with_no_usable_answers_the_burst_is_not_reviewed(program, change, why):
    program(**change)
    team, said, alert = ask()
    assert said.label == "not reviewed" and not any(said.answers.values()) and alert.rule
    assert list(team.failed.values()) == [1] and why in next(iter(team.failed))


def test_it_says_when_claude_code_was_signed_out_meanwhile(program):
    program(signed_out=True)
    team, said, _ = ask()
    assert said.label == "not reviewed" and "claude auth login" in said.why and list(team.failed) == [said.why]
    program()
    assert ask()[1].label == "likely attack"


# Two at once can renew the same sign-in at the same moment, which can sign the person out.
def test_it_asks_one_question_at_a_time(program):
    home = program(alone=1)
    assert ask()[1].label == "likely attack"
    assert not (home / "two-at-once.txt").exists()


@pytest.mark.parametrize("limit", [{"unifiedWindows": {"five_hour": {"utilization": 0.93}}}, {"isUsingOverage": True}, {"status": "rejected"}])
def test_it_stops_asking_near_the_plan_limit(program, limit, monkeypatch):
    home = program(limit=limit)
    con, alert, _ = one_alert()
    team = review.Reviewers(claude_code.Asker())
    team(con, alert)
    for asked in home.glob("asked-*.json"):
        asked.unlink()
    assert team(con, alert).label == "not reviewed"
    assert not list(home.glob("asked-*.json")) and "close to its limit" in list(team.failed)[-1]
    # Plan limits reset, so an hour later it asks again.
    program(limit={"unifiedWindows": {"five_hour": {"utilization": 0.1}}})
    later = time.monotonic() + claude_code.AN_HOUR
    monkeypatch.setattr(claude_code.time, "monotonic", lambda: later)
    assert team(con, alert).label == "likely attack" and team(con, alert).label == "likely attack"


@pytest.mark.parametrize("change, stop", [
    ({"status": {"loggedIn": False, "authMethod": "none"}}, "no_claude_code_sign_in"),
    ({"help": "--print"}, "old_claude_code"),
    ({"status": "?"}, "old_claude_code"),
])
def test_it_stops_before_doing_anything_when_claude_code_is_not_ready(program, change, stop, tmp_path, monkeypatch, capsys):
    program(**change)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo", "--no-open", "--claude-code"]) == 1
    assert messages.STOPS[stop][0] in capsys.readouterr().out
    assert not (tmp_path / "awaf-demo").exists()


def test_a_missing_program_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["start", "--no-open", "--claude-code"]) == 1
    assert messages.STOPS["no_claude_code"][0] in capsys.readouterr().out


def test_it_says_when_the_questions_may_be_billed(program):
    program()
    assert "your own Claude plan" in claude_code.signed_in()
    program(status={"loggedIn": True, "authMethod": "api_key", "email": "jo@corp.com"})
    said = claude_code.signed_in()
    assert "may be billed" in said and "jo@corp.com" not in said


def test_without_the_option_claude_code_is_never_started(program, tmp_path, monkeypatch):
    program()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(claude_code, "run", lambda *_, **__: pytest.fail("started Claude Code"))
    assert cli.main(["demo", "--no-open"]) == 0
