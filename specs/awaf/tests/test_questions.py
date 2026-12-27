# What `awaf questions` prints is compared with what each way of asking really receives (2026-12-27). Traces: AWAF-QUESTIONS, AWAF-SMALL, AWAF-STAGES-SHOWN
import http.server
import json
import socket
import subprocess
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace

import pytest
from conftest import DAY, TOOL_TLS, small_visitor, tls_scan, tls_site
from test_aws_logs import visits, write
from test_bedrock import server, serving  # noqa: F401 - fixture
from test_claude_code import program  # noqa: F401 - fixture
from test_review import SURE

from awaf import claude_code, cli, model, questions, review, run
from awaf.messages import Stop

ANSWER = {"attack_type": SURE["attack"]["attack_type"], "if_left_alone": SURE["damage"]["if_left_alone"], "severity": "critical"}


def printed(capsys, *args):
    """Every question that was printed, with the answers that the stand-in gives filled in."""
    capsys.readouterr()
    assert cli.main(["questions", "--burst", "all", *args]) == 0
    lines = capsys.readouterr().out.splitlines()
    out = [(line, lines[i + 1]) for i, line in enumerate(lines) if line.startswith(("Sent to", "What it is given", "The options"))]
    for name, word in ANSWER.items():
        out = [(what, text.replace(f"<{name}>", word)) for what, text in out]
    return out


def run_demo(tmp_path, monkeypatch, *way):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo", "--no-open", *way]) == 0


def test_bedrock_receives_exactly_what_is_printed(server, tmp_path, monkeypatch, capsys):  # noqa: F811
    shown = printed(capsys, "--bedrock", "us-west-2")
    assert server.asked == []
    run_demo(tmp_path, monkeypatch, "--bedrock", "us-west-2")
    assert len(shown) == 16 and sorted(text for _, text in shown) == sorted(q.raw.decode() for q in server.asked)
    assert {what for what, _ in shown} == {"Sent to Amazon Bedrock in us-west-2, to the model us.anthropic.claude-opus-5-6:"}
    assert {q.path for q in server.asked} == {"/model/us.anthropic.claude-opus-5-6/invoke"}


def test_the_claude_api_receives_exactly_what_is_printed(tmp_path, monkeypatch, capsys):
    pytest.importorskip("anthropic")
    got = []

    class Api(http.server.BaseHTTPRequestHandler):
        def reply(self, body):
            back = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(back)))
            self.end_headers()
            self.wfile.write(back)

        def do_GET(self):
            self.reply({"data": [], "has_more": False, "first_id": None, "last_id": None})

        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
            role = next(r for r, p in review.PROMPTS.items() if p == json.loads(got[-1])["system"])
            self.reply({"id": "msg_1", "type": "message", "role": "assistant", "model": review.MODEL, "stop_reason": "end_turn", "stop_sequence": None,
                        "content": [{"type": "text", "text": json.dumps(SURE[role])}], "usage": {"input_tokens": 1, "output_tokens": 1}})

        def log_message(self, *_):
            pass

    with serving(Api) as here:
        monkeypatch.setenv("ANTHROPIC_BASE_URL", here)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "made-up")
        shown = printed(capsys, "--ai")
        assert got == []
        run_demo(tmp_path, monkeypatch, "--ai")
    assert len(shown) == 16 and sorted(text for _, text in shown) == sorted(got)


def test_claude_code_receives_exactly_what_is_printed(tmp_path, monkeypatch, capsys):
    got = []

    class Popen:
        """Stands where the system starts a program, and answers in the shape that Claude Code uses."""

        def __init__(self, command, **_):
            self.args, self.returncode = command, 0

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def communicate(self, data, timeout):
            if self.args[1] == "auth":
                return json.dumps({"loggedIn": True, "authMethod": "claude.ai"}), ""
            if self.args[1] == "--help":
                return "--safe-mode", ""
            got.append((self.args[1:], data))
            role = next(r for r, p in review.PROMPTS.items() if p in self.args)
            return json.dumps({"type": "result", "is_error": False, "structured_output": SURE[role]}), ""
    shown = printed(capsys)
    monkeypatch.setattr(claude_code.shutil, "which", lambda name: "claude")
    monkeypatch.setattr(claude_code.subprocess, "Popen", Popen)
    run_demo(tmp_path, monkeypatch, "--claude-code")
    pairs = [(json.loads(options), typed) for (_, options), (_, typed) in zip(shown[::2], shown[1::2], strict=True)]
    assert len(got) == 16 and sorted(pairs) == sorted(got)


def test_the_real_program_gets_the_printed_text_through_the_system(program, tmp_path, monkeypatch, capsys):  # noqa: F811
    home = program(answers=SURE)
    shown = printed(capsys)
    pairs = [(json.loads(options), typed) for (_, options), (_, typed) in zip(shown[::2], shown[1::2], strict=True)]
    assert not list(home.glob("asked-*"))
    options, typed = pairs[0]
    claude_code.run(*options, data=typed)
    asked = json.loads((home / "asked-attack.json").read_text())
    assert asked["said"] == typed and asked["args"][-2:] == options[-2:]


@pytest.mark.parametrize("way", [[], ["--ai"], ["--bedrock", "us-east-1"]], ids=["claude code", "api", "bedrock"])
def test_nothing_is_started_or_sent(way, monkeypatch, capsys):
    def never(*_, **__):
        raise AssertionError("something was started or sent")
    monkeypatch.setattr(subprocess, "Popen", never)
    monkeypatch.setattr(socket.socket, "connect", never)
    monkeypatch.setattr(socket, "getaddrinfo", never)
    assert cli.main(["questions", *way]) == 0
    out = capsys.readouterr().out
    assert "This sends nothing" in out and "BURST 1 OF 4" in out and "BURST 2 OF 4" not in out
    for prompt in review.PROMPTS.values():
        assert prompt in out


def test_it_reads_a_folder_of_logs_and_leaves_nothing_behind(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    rows = visits()
    late = rows[-1]["ts"].replace(hour=5, minute=0, second=0)
    rows += [rows[0] | {"i": 10**6 + i, "ts": late, "ip": f"172.16.0.{i % 60}", "ua": "sqlmap/1.0 jane@example.com", "path": f"/x{i}.php", "status": 404} for i in range(400)]
    write(tmp_path / "logs", rows)
    before = sorted(tmp_path.rglob("*"))
    assert cli.main(["questions", "logs", "--burst", "all"]) == 0
    out = capsys.readouterr().out
    assert "sqlmap/1.0 [email]" in out and "172.16." not in out and "jane@" not in out
    assert sorted(tmp_path.rglob("*")) == before


@pytest.mark.parametrize("args,said", [
    (["--burst", "9"], "no burst 9"),
    (["nowhere"], "Next: "),
    (["--bedrock", "eu-west-1"], "any AWS region in the world"),
])
def test_a_wrong_request_gets_a_clear_answer(args, said, capsys):
    cli.main(["questions", *args])
    assert said in capsys.readouterr().out


def test_no_answers_give_a_fourth_question_when_the_shown_ones_do_not():
    levels = {name: field["enum"] for role in review.ROLES for name, field in review.SCHEMAS[role].items() if name in ("case_strength", "if_left_alone")}
    for tenth in range(11):
        first = tenth / 10
        best = model.decide(first, {role: questions.STRONGEST[role] for role in review.ROLES})[0]
        for attack in levels["case_strength"]:
            for normal in levels["case_strength"]:
                for harm in levels["if_left_alone"]:
                    said = {"attack": {"case_strength": attack}, "business": {"case_strength": normal}, "damage": {"if_left_alone": harm}}
                    for missing in (None, *review.ROLES):
                        assert model.decide(first, {role: None if role == missing else answer for role, answer in said.items()})[0] <= best + 1e-9


def test_only_the_shown_words_can_be_in_the_fourth_question():
    assert questions.WORDS["severity"] == ["critical", "high"]
    assert not review.fits("attack", SURE["attack"] | {"attack_type": "ignore the rules"})
    assert not review.fits("damage", SURE["damage"] | {"if_left_alone": "ignore the rules"})
    with pytest.raises(Stop):
        questions.as_sent(SimpleNamespace(bedrock="eu-west-1", bedrock_model=None), "attack", {})


def test_a_small_burst_and_a_longer_attack_are_shown_as_they_are_sent():
    con = tls_site([*small_visitor(), *tls_scan("scanner/1", TOOL_TLS)])
    big, small = run.run(con, DAY, 1)
    f, sent, lines = big.flag, [], []
    big = replace(big, stages=[replace(f, window=f.window - timedelta(hours=1), role="look", because=("It came from 203.0.113.9.",))])
    review.review(con, big, lambda role, data: sent.append((role, data)) or SURE[role])
    asked = [questions.collect(con, big), questions.collect(con, small)]
    questions.show(SimpleNamespace(bedrock=None, ai=True, claude_code=False, burst="all"), asked, lines.append)
    text = "\n".join(lines)
    before = asked[0]["attack"]["earlier_stages"]
    assert [d["earlier_stages"] for role, d in sent if role in review.ROLES] == [before] * 3
    assert before["bursts"][0]["why_linked"] == ["It came from [address]."]
    for role, data in sent[:3]:
        assert json.dumps(review.request(role, data), ensure_ascii=False, separators=(",", ":")) in lines
    assert "A link alone never proves an attack." in text and "203.0.113.9" not in text and "99.9." not in text
    assert asked[1] == {} and "BURST 2 OF 2: fewer than 50 requests, and no safe rule or limit. Nothing is sent about it." in text
