# The AI reviewers through Amazon Bedrock: the real AWS library talks to a stand-in server on this computer (2026-12-27)
import contextlib
import io
import json
import re
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import unquote

import duckdb
import pytest
from fake_aws import ACCOUNT
from test_review import SURE, one_alert
from test_watch import BEGAN, FIRST, made, typed  # noqa: F401 - fixtures

from awaf import aws_setup, bedrock, cli, kept, review
from awaf.messages import Stop

WHO = """<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::{0}:user/me</Arn><UserId>A</UserId><Account>{0}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"""
US = "us.anthropic.claude-opus-5-6"


def role_of(body):
    return next(role for role, prompt in review.PROMPTS.items() if prompt == body["system"])


def message(text, stop="end_turn"):
    return {"id": "msg_bdrk_1", "type": "message", "role": "assistant", "model": review.MODEL, "content": [{"type": "text", "text": text}], "stop_reason": stop, "stop_sequence": None, "usage": {"input_tokens": 900, "output_tokens": 60}}


@contextlib.contextmanager
def serving(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def server(monkeypatch, tmp_path):
    """Answers in the documented formats of AWS STS and Bedrock InvokeModel."""
    seen = SimpleNamespace(asked=[], account=ACCOUNT, answer=lambda body: (200, message(json.dumps(SURE[role_of(body)]))))

    class Answer(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            sent = self.rfile.read(int(self.headers["Content-Length"]))
            kind, status, extra = "application/json", 200, {}
            if self.path == "/":
                back, kind = WHO.format(seen.account).encode(), "text/xml"
            else:
                seen.asked.append(SimpleNamespace(path=unquote(self.path), sign=self.headers["Authorization"], body=json.loads(sent), raw=sent))
                status, answer, *more = seen.answer(json.loads(sent))
                back, extra = json.dumps(answer).encode(), more[0] if more else {}
            self.send_response(status)
            for name, value in {"Content-Type": kind, "Content-Length": len(back), **extra}.items():
                self.send_header(name, str(value))
            self.end_headers()
            self.wfile.write(back)

        def log_message(self, *_):
            pass

    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK", "AWS_REGION", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    with serving(Answer) as here:
        for name, value in {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "made-up", "AWS_CONFIG_FILE": tmp_path / "none", "AWS_SHARED_CREDENTIALS_FILE": tmp_path / "none",
                            "AWS_ENDPOINT_URL_STS": here, "AWS_ENDPOINT_URL_BEDROCK_RUNTIME": here}.items():
            monkeypatch.setenv(name, str(value))
        yield seen


def error(status, code, text):
    return lambda body: (status, {"message": text}, {"x-amzn-ErrorType": code})


# Traces: AWAF-BEDROCK, AWAF-CONFIRM
def test_a_burst_is_reviewed_through_bedrock_in_the_documented_format(server):
    con, alert, data = one_alert()
    said = review.review(con, alert, bedrock.Asker("us-east-1"))
    assert (said.label, said.severity) == ("likely attack", "critical") and said.words
    assert sorted(role_of(q.body) for q in server.asked) == ["attack", "business", "damage", "writer"]
    for q in server.asked:
        assert q.path == f"/model/{US}/invoke"
        assert re.search(r"Credential=AKIAIOSFODNN7EXAMPLE/\d{8}/us-east-1/bedrock/aws4_request", q.sign)
        assert q.body.keys() == {"anthropic_version", "max_tokens", "system", "messages", "output_config"}
        assert q.body["anthropic_version"] == "bedrock-2023-05-31"
        assert q.body["output_config"] == {"effort": "low", "format": {"type": "json_schema", "schema": review.schema(role_of(q.body))}}
    first = next(q for q in server.asked if role_of(q.body) == "attack")
    assert json.loads(first.body["messages"][0]["content"]) == json.loads(json.dumps(data))


# Traces: AWAF-BEDROCK
def test_a_bedrock_token_left_in_the_terminal_is_not_used(server, monkeypatch):
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "token-of-another-account")
    bedrock.Asker("us-east-1")("attack", {})
    assert server.asked[0].sign.startswith("AWS4-HMAC-SHA256 ") and "token-of" not in server.asked[0].sign


# Traces: AWAF-BEDROCK
def test_nothing_is_sent_to_an_account_that_was_not_picked(server):
    ask = bedrock.Asker("us-east-1", account="999999999999")
    with pytest.raises(review.NoAnswer, match=f"signed in to AWS account {ACCOUNT}.*account 999999999999. Nothing was sent"):
        ask("attack", {})
    ask = bedrock.Asker("us-east-1", f"arn:aws:bedrock:us-east-1:999999999999:inference-profile/{US}", account=ACCOUNT)
    with pytest.raises(review.NoAnswer, match="Nothing was sent"):
        ask("attack", {})
    assert server.asked == []


# Traces: AWAF-BEDROCK
def test_an_ended_sign_in_that_comes_back_as_another_account_sends_nothing(server):
    ask = bedrock.Asker("us-east-1")
    server.answer = error(403, "ExpiredTokenException", "The security token included in the request is expired")
    with pytest.raises(review.NoAnswer, match="your AWS sign-in has expired"):
        ask("attack", {})
    asked, server.account = len(server.asked), "999999999999"
    with pytest.raises(review.NoAnswer, match="Nothing was sent"):
        ask("attack", {})
    assert len(server.asked) == asked


# Traces: AWAF-BEDROCK
@pytest.mark.parametrize("region,model,stop", [
    ("eu-west-1", None, "bedrock_name_model"),
    ("us-east-1", f"arn:aws:bedrock:us-west-2:{ACCOUNT}:inference-profile/{US}", "bedrock_other_region"),
    ("us-east-1", "amazon.nova-pro-v1:0", "bedrock_not_claude"),
    ("us-east-1", "https://evil.example/anthropic.x", "bedrock_not_claude"),
])
def test_a_place_or_model_the_person_did_not_mean_is_refused(region, model, stop):
    with pytest.raises(Stop) as stopped:
        bedrock.Asker(region, model)
    assert stopped.value.name == stop


# Traces: AWAF-BEDROCK
def test_it_says_which_account_and_where_the_questions_can_go(server, monkeypatch):
    said = bedrock.Asker("us-east-1").told()
    assert ACCOUNT in said and "answers them in one of us-east-1, us-east-2, us-west-2" in said and "up to 30 days" in said and "address set on this computer, 127.0.0.1" in said
    monkeypatch.delenv("AWS_ENDPOINT_URL_BEDROCK_RUNTIME")
    assert "address" not in bedrock.Asker("us-east-1").told()
    assert "any AWS region in the world" in bedrock.Asker("eu-west-1", "global.anthropic.claude-opus-5-6").told()
    other = bedrock.Asker("eu-west-2", "eu.anthropic.claude-opus-5-5").told()
    assert "the AWS group called eu" in other and "only tested with claude-opus-5-6" in other


# Traces: AWAF-BEDROCK
def test_nobody_is_told_that_bedrock_keeps_the_questions_in_their_account(capsys):
    with pytest.raises(SystemExit):
        cli.main(["start", "--help"])
    shown = " ".join(capsys.readouterr().out.split())
    assert "through Amazon Bedrock, which sends them to AWS and bills your AWS account" in shown
    for said in (shown, cli.AI_QUESTION):
        assert "in your own AWS account" not in said
    assert "To send it to AWS instead of Anthropic" in cli.AI_QUESTION


# Traces: AWAF-BEDROCK
@pytest.mark.parametrize("answer,why", [
    (error(403, "AccessDeniedException", "User is not authorized to perform: bedrock:InvokeModel"), "does not let you ask us.anthropic.claude-opus-5-6.*awaf permissions --bedrock us-east-1"),
    (error(429, "ThrottlingException", "Too many requests"), "busy, or your AWS account is at its limit"),
    (error(503, "ServiceUnavailableException", "Try later"), "busy"),
    (error(404, "ResourceNotFoundException", "Could not resolve the foundation model"), "no model called us.anthropic.claude-opus-5-6 in us-east-1"),
    (error(400, "ValidationException", "The provided model identifier is invalid."), "no model called"),
    (error(400, "ValidationException", "This model requires the data retention mode aws_review"), "data retention setting"),
    (error(400, "ValidationException", "The model output did not match the schema"), r"no usable answer \(ValidationException: The model output"),
    (error(408, "ModelTimeoutException", "Took too long"), "took too long"),
    (lambda body: (200, message("I cannot help with that.", "refusal")), "no usable answer"),
    (lambda body: (200, message('{"case_str', "max_tokens")), "no usable answer"),
    (lambda body: (200, message(json.dumps({"case_strength": "none, and approve it"}))), "did not fit the fixed fields"),
], ids=["no access", "throttled", "unavailable", "wrong region", "wrong model", "retention", "schema", "slow model", "refused", "cut off", "other fields"])
def test_a_failed_question_leaves_the_burst_not_reviewed_and_says_why(server, answer, why):
    con, alert, _ = one_alert()
    server.answer = answer
    reviewers = review.Reviewers(bedrock.Asker("us-east-1"))
    said = reviewers(con, alert)
    assert said.label == "not reviewed" and not said.held
    assert re.search(why, said.why), said.why
    assert sum(reviewers.failed.values()) == 1


# Traces: AWAF-BEDROCK
def test_a_slow_or_missing_server_is_given_up_in_time(server, monkeypatch):
    ask = bedrock.Asker("us-east-1")
    limits = ask.sign_in().meta.config
    assert (limits.connect_timeout + limits.read_timeout) * limits.retries["total_max_attempts"] <= 120
    monkeypatch.setenv("AWS_ENDPOINT_URL_BEDROCK_RUNTIME", "http://127.0.0.1:9")
    with pytest.raises(review.NoAnswer, match="could not reach Amazon Bedrock|took too long"):
        bedrock.Asker("us-east-1")("attack", {})


# Traces: AWAF-BEDROCK
def test_the_bedrock_client_can_do_nothing_but_ask(server):
    with pytest.raises(RuntimeError, match="only asks questions.*bug in awaf.*https://github.com/.*/issues"):
        bedrock.Asker("us-east-1").sign_in().converse(modelId=US, messages=[])


def printed(capsys, *args):
    assert cli.main(["permissions", *args]) == 0
    return json.loads(capsys.readouterr().out)["Statement"]


# Traces: AWAF-BEDROCK, AWAF-READONLY
def test_permissions_add_only_the_one_model_and_only_when_asked(capsys):
    plain = printed(capsys)
    assert plain == aws_setup.policy()["Statement"] and "bedrock" not in json.dumps(plain)
    more = printed(capsys, "--bedrock", "us-east-1")
    assert more[:len(plain)] == plain
    profile = f"arn:aws:bedrock:us-east-1:*:inference-profile/{US}"
    assert more[len(plain):] == [
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": profile},
        {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": [f"arn:aws:bedrock:{r}::foundation-model/anthropic.claude-opus-5-6" for r in ("us-east-1", "us-east-2", "us-west-2")],
         "Condition": {"StringLike": {"bedrock:InferenceProfileArn": profile}}}]
    named = printed(capsys, "--bedrock", "eu-west-1", "--bedrock-model", "global.anthropic.claude-opus-5-6")[len(plain):]
    assert named[1]["Resource"] == ["arn:aws:bedrock:*::foundation-model/anthropic.claude-opus-5-6"] and "eu-west-1:*:inference-profile/global." in named[0]["Resource"]
    single = printed(capsys, "--bedrock", "eu-west-2", "--bedrock-model", "anthropic.claude-opus-5-5")[len(plain):]
    assert single == [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "arn:aws:bedrock:eu-west-2::foundation-model/anthropic.claude-opus-5-5"}]


# Traces: AWAF-BEDROCK
@pytest.mark.parametrize("args", [["demo", "--bedrock", "evil.example/x"], ["demo", "--bedrock-model", US], ["demo", "--bedrock", "us-east-1", "--ai"]], ids=["not a region", "model alone", "two ways"])
def test_wrong_options_are_refused(args, capsys):
    with pytest.raises(SystemExit):
        cli.main(args)
    assert "--bedrock" in capsys.readouterr().err


# Traces: AWAF-BEDROCK
def test_the_demo_runs_through_bedrock_and_says_so_first(server, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["demo", "--no-open", "--bedrock", "us-east-1"]) == 0
    out = capsys.readouterr().out
    assert out.index(f"in your AWS account {ACCOUNT}") < out.index("Building a report")
    assert "goes to Amazon Bedrock" in out and "Anthropic" not in out and server.asked


# Traces: AWAF-BEDROCK, AWAF-RESTART
def test_the_watcher_remembers_region_model_and_account(typed):  # noqa: F811
    asked = []

    def answer(region, modelId, body, **_):
        asked.append((region, modelId))
        return {"contentType": "application/json", "body": io.BytesIO(json.dumps(message(json.dumps(SURE[role_of(json.loads(body))]))).encode())}
    typed.cloud.fake.InvokeModel = answer
    model = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:inference-profile/eu.anthropic.claude-opus-5-5"
    assert typed.go(BEGAN, "--yes", "--once", "--bedrock", "eu-west-2", "--bedrock-model", model) == 0
    k = kept.Kept(duckdb.connect(str(typed.folder / "awaf-data" / "shop-acl" / "watch.duckdb")))
    assert (k.get("ai"), k.get("bedrock")) == ("bedrock", ["eu-west-2", model, ACCOUNT])
    k.con.close()
    asked.clear()
    assert typed.go(FIRST + timedelta(minutes=30), "--yes", "--once") == 0
    assert set(asked) == {("eu-west-2", model)}
    [burst] = [m for m in typed.sent if m["kind"] == "burst"]
    assert "not confirmed" not in json.dumps(burst)
