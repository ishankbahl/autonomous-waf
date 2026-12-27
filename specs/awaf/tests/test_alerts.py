# Traces: AWAF-ALERT, AWAF-ALERT-SECRETS, AWAF-HOSTILE-TEXT, AWAF-NO-IP, AWAF-SMALL, AWAF-LIMIT-ADVICE, AWAF-STAGES-SHOWN
import email
import json
import re
import socketserver
import threading
from dataclasses import replace
from datetime import datetime, timedelta
from email import policy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import CHROME, TOOL_TLS, fast_visitors, small_visitor, tls_scan
from test_report import build

from awaf import alerts, cli, places, report
from awaf.messages import Stop
from awaf.review import Verdict

NOW = datetime(2026, 1, 9, 12, 0)
SITE = "shop.example"
SLACK_SECRET, WEB_SECRET, KEY = "T000/B000/secretslack", "secretweb", "0123456789abcdef0123456789abcdef"
SURE = Verdict("likely attack", "high", words="A program looks for old pages. It is at evil.example.", answers={})
NOT_SURE = Verdict("likely normal")
UNCLEAR = Verdict("unclear", "medium", 0.6)
FAILED = Verdict("not reviewed", why="the daily limit of 50 AI checks is used up")
HOSTILE = "Bad/1 <!channel> <https://evil.example|click> @here *bold* www.evil.example 203.0.113.77 eve@evil.example"


def items(tmp_path, ua="scanner/1", verdict=None, path=lambda i: f"/old{i}.php"):
    r, _ = build(tmp_path, tls_scan(ua, TOOL_TLS, path=path), ai=verdict and (lambda con, alert: verdict))
    return r.items


def one(tmp_path, **kw):
    return alerts.burst(items(tmp_path, **kw)[0], SITE, tmp_path, NOW)


class Web(BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.got.append((self.path, dict(self.headers), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        code, headers, body = self.server.answers.pop(0) if self.server.answers else (200, {}, b"ok")
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Mail(socketserver.StreamRequestHandler):
    def handle(self):
        def reply(line):
            self.wfile.write(line.encode() + b"\r\n")
        reply("220 test")
        while line := self.rfile.readline().decode().strip():
            word = line.split()[0].upper()
            if word == "DATA":
                reply("354 go on")
                body = b""
                while (part := self.rfile.readline()) != b".\r\n":
                    body += part
                self.server.got.append(body)
                reply("250 ok")
            elif word == "AUTH":
                reply(self.server.auth)
            elif word == "RCPT" and any(name in line for name in self.server.refuse):
                reply("550 no such person")
            elif word == "EHLO":
                reply("250-test")
                reply("250 AUTH PLAIN")
            elif word == "QUIT":
                return reply("221 bye")
            else:
                reply("250 ok")


def serve(server):
    server.daemon_threads = True
    server.got = []
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return server


@pytest.fixture
def web():
    server = serve(ThreadingHTTPServer(("127.0.0.1", 0), Web))
    server.answers, server.url = [], f"http://127.0.0.1:{server.server_port}/"
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def mail():
    server = serve(socketserver.ThreadingTCPServer(("127.0.0.1", 0), Mail))
    server.auth, server.port, server.refuse = "235 ok", server.server_address[1], []
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(autouse=True)
def home(tmp_path_factory, monkeypatch):
    path = tmp_path_factory.mktemp("home") / ".awaf" / "alerts.json"
    monkeypatch.setattr(places, "file", lambda: path)
    for names in places.FROM_ENVIRONMENT.values():
        for name in names.values():
            monkeypatch.delenv(name, raising=False)
    return path


def test_a_confirmed_burst_says_what_why_how_serious_and_what_the_rule_would_hit(tmp_path):
    m = one(tmp_path, verdict=SURE)
    text = "\n".join(m["lines"])
    assert (m["title"], m["severity"], m["confirmed"]) == (f"Attack confirmed on {SITE}: 120 requests in 10 minutes", "high", True)
    assert "The AI reviewers say: likely attack, severity high." in text and "A program looks for old pages." in text
    assert "it would have hit 0 of " in text and "normal requests" in text
    assert "Nothing was blocked." in text and str(tmp_path / "report.html") in text


@pytest.mark.parametrize("verdict,words", [(None, "No AI checked this"), (FAILED, "The AI could not check this one (the daily limit of 50 AI checks is used up), so it may be normal traffic. Look at the report before you act.")])
def test_a_burst_the_ai_did_not_check_is_marked_as_not_confirmed(tmp_path, verdict, words):
    m = one(tmp_path, verdict=verdict)
    assert "not confirmed" in m["title"] and (m["severity"], m["confirmed"]) == ("medium", False)
    assert words in "\n".join(m["lines"])


def test_text_from_visitors_makes_no_link_mention_or_format(tmp_path):
    m = one(tmp_path, ua=HOSTILE, verdict=SURE, path=lambda i: "/go/http://evil.example/@here")
    sent = places.slack(m)
    for text in (json.dumps(m), json.dumps(sent), json.dumps(places.pagerduty(m, KEY)), json.dumps(places.webhook(m))):
        assert not re.search(r"evil\.example|://|@here|@evil|<!|<http|203\.0\.113", text)
        assert not re.search(r"\b(?:99\.9|10\.1)\.\d+\.\d+\b", text)
    assert "evil[.]example" in json.dumps(m)
    assert {b["text"]["type"] for b in sent["blocks"]} == {"plain_text"}


def test_long_text_stays_within_what_each_service_takes(tmp_path):
    m = one(tmp_path, ua="x" * 5000) | {"title": "t" * 2000, "lines": ["y" * 9000]}
    header, body = places.slack(m)["blocks"]
    assert len(header["text"]["text"]) == 150 and len(body["text"]["text"]) == 3000
    assert len(places.pagerduty(m, KEY)["payload"]["summary"]) == 1024


def test_the_daily_message_lists_what_the_ai_did_not_confirm(tmp_path):
    held = [alerts.brief(i) for i in items(tmp_path, verdict=NOT_SURE)]
    m = alerts.daily({"requests": 34567, "sent": 0, "held": held, "lines": [], "open": []}, SITE, tmp_path, NOW)
    text = "\n".join(m["lines"])
    assert m["title"] == f"Still watching {SITE}" and "Read 34,567 new requests" in text and "No attacks to report" in text
    assert "1 unusual burst not confirmed by the AI" in text and "burst 1 at 08 Jan 05:00 UTC, 120 requests" in text and "(likely normal)" in text


def copier(tmp_path, verdict=UNCLEAR, clients=1, status=200):
    """The burst of a program that reads 120 different pages."""
    r, _ = build(tmp_path, tls_scan("copier/1", TOOL_TLS, clients=clients, path=lambda i: f"/book/{i}", status=status), ai=lambda con, alert: verdict)
    [item] = r.items
    return item


def asked(tmp_path, items):
    m = alerts.daily({"requests": 900, "sent": 0, "held": [alerts.brief(i) for i in items], "yours": items, "lines": [], "open": []}, SITE, tmp_path, NOW)
    return m["lines"]


# Traces: AWAF-CONFIRM, AWAF-NO-IP
def test_the_daily_message_asks_the_owner_about_an_address_that_only_reads(tmp_path):
    item = copier(tmp_path)
    assert report.yours(item)
    first, question, then, held, _ = asked(tmp_path, [item])
    assert question == "Is this yours? 1 IP address read 120 different pages in 10 minutes, starting at 08 Jan 05:00 UTC, and most of them worked (burst 1)."
    assert "somebody may be copying your site" in then and "What was asked for" in then
    assert "not confirmed by the AI" in held
    assert "99.9." not in str(question + then + held)


# Traces: AWAF-CONFIRM
def test_the_daily_message_asks_about_three_bursts_and_names_the_rest(tmp_path):
    item = copier(tmp_path, clients=4)
    lines = asked(tmp_path, [item | {"n": n} for n in range(1, 6)])
    assert [line[-10:] for line in lines if line.startswith("Is this yours? 4 IP addresses read 120 different pages")] == ["(burst 1).", "(burst 2).", "(burst 3)."]
    assert "2 more bursts look like this: 4, 5." in lines and str(lines).count("copying your site") == 1
    assert "1 more burst looks like this: 4." in asked(tmp_path, [item | {"n": n} for n in range(1, 5)])


# Traces: AWAF-CONFIRM, AWAF-RESTART
def test_the_owner_is_only_asked_about_unclear_bursts_that_only_read(tmp_path):
    assert not report.yours(copier(tmp_path / "normal", NOT_SURE))
    assert not report.yours(copier(tmp_path / "failed", status=404))
    item = copier(tmp_path / "old")
    saved = json.loads((Path(__file__).parent / "saved_by_0_2_0.json").read_text("utf-8"))
    reads = saved["summary"] | {"different_visitors": 1, "share_that_failed": 0.0}
    assert report.yours(item) and not report.yours(item | {"summary": reads}) and not report.yours(item | {"review": None})


# Traces: AWAF-ALERT
def test_the_daily_message_gives_a_slow_burst_the_start_time_of_the_report(tmp_path):
    item = copier(tmp_path)
    a = item["alert"]
    slow = item | {"alert": replace(a, flag=replace(a.flag, since=a.flag.window - timedelta(hours=3)))}
    _, question, _, held, _ = asked(tmp_path, [slow])
    assert "in 3 hours, starting at 08 Jan 02:00 UTC" in question and "burst 1 at 08 Jan 02:00 UTC" in held


def test_slack_and_webhook_get_the_message(web, tmp_path):
    m = one(tmp_path, verdict=SURE)
    places.send("slack", {"url": web.url + SLACK_SECRET}, m)
    places.send("webhook", {"url": web.url + WEB_SECRET}, m)
    (at, _, slack), (_, headers, hook) = web.got
    assert at == "/" + SLACK_SECRET and slack["blocks"][0]["text"]["text"] == m["title"]
    assert headers["Content-Type"] == "application/json"
    assert (hook["type"], hook["site"], hook["confirmed"], hook["severity"]) == ("burst", SITE, True, "high")


def test_pagerduty_opens_one_incident_a_trouble_and_closes_it(tmp_path):
    begin, end = alerts.trouble("logs", "no new logs", "Look.", SITE, NOW), alerts.fixed("logs", "no new logs", SITE, NOW + timedelta(hours=1))
    a, b = places.pagerduty(begin, KEY), places.pagerduty(end, KEY)
    assert (a["event_action"], b["event_action"]) == ("trigger", "resolve") and a["dedup_key"] == b["dedup_key"]
    assert a["payload"]["severity"] == "error" and a["routing_key"] == KEY
    assert not places.wants("pagerduty", "daily") and places.wants("slack", "daily") and places.wants("pagerduty", "burst")
    assert places.wants("pagerduty", alerts.missed(NOW, NOW + timedelta(hours=1), SITE, NOW)["kind"])


@pytest.mark.parametrize("answer,why,wait", [
    ((429, {"Retry-After": "30"}, b""), "Slack is too busy", 30), ((429, {}, b""), "Slack is too busy", 60), ((429, {"Retry-After": "999999"}, b""), "Slack is too busy", 3600),
    ((404, {}, b"no_service"), "Slack answered 404 (no_service)", None), ((500, {}, b"<b>oops secretslack</b>"), "Slack answered 500", None),
    ((302, {"Location": "/elsewhere"}, b""), "Slack answered with a redirect, which is not followed", None),
])
def test_a_place_that_refuses_says_why_without_its_address(web, answer, why, wait):
    web.answers.append(answer)
    with pytest.raises(places.Failed) as e:
        places.send("slack", {"url": web.url + SLACK_SECRET}, alerts.test(NOW))
    assert (str(e.value), e.value.wait) == (why, wait) and len(web.got) == 1


def test_a_place_that_is_not_there_fails_without_its_address(web):
    web.shutdown()
    web.server_close()
    with pytest.raises(places.Failed) as e:
        places.send("webhook", {"url": web.url + WEB_SECRET}, alerts.test(NOW))
    assert str(e.value) == "Your https address could not be reached" and e.value.__cause__ is None and e.value.__suppress_context__


def test_email_goes_through_the_users_own_mail_server(mail, tmp_path):
    x = places.check("email", {"host": "127.0.0.1", "port": str(mail.port), "user": "me", "password": "secretmail", "from": "awaf@shop.example", "to": "a@shop.example, b@shop.example"})
    places.send("email", x, one(tmp_path, ua="Bad/1\r\nBcc: eve@evil.example", verdict=SURE))
    got = email.message_from_bytes(mail.got[0], policy=policy.default)
    assert got["Subject"] == f"Attack confirmed on {SITE}: 120 requests in 10 minutes" and got["To"] == "a@shop.example, b@shop.example"
    assert got["Bcc"] is None and got.get_content_type() == "text/plain" and "Nothing was blocked." in got.get_content()


def test_mail_that_reaches_only_some_people_says_so_and_counts_as_sent(mail):
    x = {"host": "127.0.0.1", "port": mail.port, "user": "", "password": "", "from": "a@shop.example", "to": "good@shop.example, gone@shop.example"}
    mail.refuse, said = ["gone@"], []
    with pytest.raises(places.Failed) as e:
        places.send("email", x, alerts.test(NOW))
    assert (str(e.value), e.value.arrived) == ("The mail server refused 1 of the addresses, the others got the message", True) and len(mail.got) == 1
    assert not places.try_out({"email": x}, alerts.test(NOW), said.append) and "not sent" not in said[0] and "refused 1 of" in said[0]
    mail.refuse = ["good@", "gone@"]
    with pytest.raises(places.Failed, match="^The mail server refused the address it should send to$") as e:
        places.send("email", x, alerts.test(NOW))
    assert not e.value.arrived


def test_a_wrong_mail_password_says_so_without_the_password(mail):
    mail.auth = "535 no secretmail"
    x = {"host": "127.0.0.1", "port": mail.port, "user": "me", "password": "secretmail", "from": "a@shop.example", "to": "b@shop.example"}
    with pytest.raises(places.Failed, match="^The mail server refused the user name or password$"):
        places.send("email", x, alerts.test(NOW))


@pytest.mark.parametrize("place,x", [
    ("webhook", {"url": "http://shop.example/hook"}), ("webhook", {"url": "https://user:pw@shop.example/"}), ("webhook", {"url": "https://shop.example/a\nb"}), ("webhook", {"url": "ftp://shop.example"}),
    ("webhook", {"url": "https://[bad"}), ("webhook", {}), ("slack", {"url": "https://hooks.slack.com.evil.example/x"}), ("slack", {"url": "https://evilslack.com/x"}),
    ("pagerduty", {"key": "short"}), ("pagerduty", {"key": KEY, "host": "evil.example"}), ("email", {"host": "smtp.example.com", "from": "a@b.example", "to": "nobody"}),
    ("email", {"host": "smtp.example.com", "from": "a@b.example", "to": "c@d.example\r\nBcc: x@y.example"}),
])
def test_an_unsafe_address_is_refused_without_repeating_it(place, x):
    with pytest.raises(ValueError) as e:
        places.check(place, x)
    assert not any(v in str(e.value) for v in x.values() if v)


def test_settings_from_the_environment_win(monkeypatch):
    places.save({"slack": {"url": "https://hooks.slack.com/old"}, "pagerduty": {"key": KEY, "host": "events.eu.pagerduty.com"}})
    monkeypatch.setenv("AWAF_SLACK_URL", "https://hooks.slack.com/new")
    monkeypatch.setenv("AWAF_PAGERDUTY_KEY", KEY[::-1])
    assert places.chosen() == {"slack": {"url": "https://hooks.slack.com/new"}, "pagerduty": {"key": KEY[::-1], "host": "events.eu.pagerduty.com"}}


@pytest.mark.parametrize("text", ["{", "[]", '{"slack": 1}', '{"slack": {"url": "http://hooks.slack.com/secretslack"}}'])
def test_a_broken_settings_file_stops_without_showing_it(home, text):
    home.parent.mkdir()
    home.write_text(text, encoding="utf-8")
    with pytest.raises(Stop) as e:
        places.saved()
    assert e.value.name == "bad_alert_file" and "secretslack" not in e.value.what + e.value.next


def answers(monkeypatch, *typed, hidden=()):
    typed, hidden = list(typed), list(hidden)

    def answer(*_):
        if not typed:
            raise EOFError
        return typed.pop(0)
    monkeypatch.setattr("builtins.input", answer)
    monkeypatch.setattr(places.getpass, "getpass", lambda *_: hidden.pop(0))
    monkeypatch.setattr(places.sys.stdin, "isatty", lambda: True, raising=False)


def test_setting_up_a_place_saves_it_tests_it_and_never_shows_the_secret(web, home, monkeypatch, capsys):
    answers(monkeypatch, "4", "1", "7", hidden=[web.url + WEB_SECRET])
    assert cli.main(["alerts"]) == 0
    assert places.saved() == {"webhook": {"url": web.url + WEB_SECRET}}
    assert web.got[0][2]["type"] == "test"
    shown = capsys.readouterr()
    assert WEB_SECRET not in shown.out + shown.err and "Saved in" in shown.out and "Your https address: sent" in shown.out


def test_a_wrong_address_is_not_saved_and_a_place_can_be_removed(monkeypatch, capsys):
    places.save({"webhook": {"url": "https://shop.example/" + WEB_SECRET}})
    answers(monkeypatch, "1", "6", "1", hidden=["https://evil.example/" + SLACK_SECRET])
    assert cli.main(["alerts"]) == 0
    shown = capsys.readouterr().out
    assert places.saved() == {} and "That was not saved: it is not on slack.com." in shown
    assert SLACK_SECRET not in shown and WEB_SECRET not in shown


# Traces: AWAF-MESSAGES
@pytest.mark.parametrize("args", [["alerts", "foo"], ["alerts", "--tset"], ["health", "foo"], ["watch", "foo"]], ids=" ".join)
def test_a_mistyped_word_is_named_and_does_not_crash(args, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(args)
    assert stop.value.code == 2 and args[1] in capsys.readouterr().err


def test_the_test_command_tells_which_place_failed(web, monkeypatch, capsys):
    monkeypatch.setenv("AWAF_WEBHOOK_URL", web.url + WEB_SECRET)
    assert cli.main(["alerts", "--test"]) == 0
    web.answers.append((500, {}, b""))
    assert cli.main(["alerts", "--test"]) == 1
    shown = capsys.readouterr().out
    assert "Your https address: not sent. Your https address answered 500." in shown and WEB_SECRET not in shown


def test_no_place_and_no_terminal_say_what_to_do(monkeypatch, capsys):
    monkeypatch.setattr(places.sys.stdin, "isatty", lambda: False, raising=False)
    assert cli.main(["alerts", "--test"]) == 1 and cli.main(["alerts"]) == 1
    said = "".join(capsys.readouterr())
    assert "awaf alerts" in said and "docs/WATCH.md" in said and "README" not in said


@pytest.mark.skipif("os.name == 'nt'", reason="Windows keeps the home folder private in another way")
def test_only_the_user_can_read_the_settings_file(home):
    places.save({"slack": {"url": "https://hooks.slack.com/x"}})
    assert home.stat().st_mode & 0o777 == 0o600


# Traces: AWAF-HOSTILE-TEXT
@pytest.mark.parametrize("text, shown", [
    ("Chrome/140.0.0.0 Safari/537.36", "Chrome/140.0.0.0 Safari/537.36"),
    ("curl/8.5.evil.example", "curl/8[.]5[.]evil[.]example"),
    ("evil.example/1.2", "evil[.]example/1.2"),
    ("/old.php", "/old.php"),
])
def test_version_numbers_stay_readable_and_links_do_not(text, shown):
    assert alerts.unlinked(text) == shown


def changed(tmp_path, rows, change, **kw):
    """The message for a burst after `change`, which gets the alert and gives another one."""
    r, _ = build(tmp_path, rows, **kw)
    item = r.add(r.logs.con, change(r.items[0]["alert"]))
    return "\n".join(alerts.burst(item, SITE, tmp_path, NOW)["lines"])


def test_a_suggested_limit_is_said_in_plain_words(tmp_path):
    r, _ = build(tmp_path, fast_visitors())
    text = "\n".join(alerts.burst(r.items[0], SITE, tmp_path, NOW)["lines"])
    assert "A limit that would count this traffic: more than 50 requests in 5 minutes from one address, only where the method is GET; the page is /search." in text
    assert "0 of 30,240 normal requests (0%) would have been over it. The visitors who went over it sent 98% of this burst." in text
    assert str(tmp_path / "rules" / f"{r.items[0]['name']}.json") in text and "No safe rule" not in text


@pytest.mark.parametrize("rows, words", [
    (fast_visitors(), "The visitors who went over it sent 55% of this burst, so it slows down only a part of it."),
    (tls_scan("scanner/1", TOOL_TLS), "and 55% of this burst, so it covers only a part of it.")])
def test_a_rule_or_limit_for_half_of_a_burst_says_so(tmp_path, rows, words):
    assert words in changed(tmp_path, rows, lambda a: replace(a, replay=replace(a.replay, covers=0.55)))


def test_a_burst_with_no_safe_rule_says_why(tmp_path):
    text = changed(tmp_path, fast_visitors(), lambda a: replace(a, limit=None, replay=replace(a.replay, covers=0.9, normal_hits=3024)))
    assert "No safe rule or limit. The closest one we tried would have hit 90% of this burst, but also 3,024 of 30,240 normal requests (10%)." in text
    assert "To paste it" not in text


def longer(a, parts):
    """The burst as the newest part of an attack that began the evening before."""
    f, roles = a.flag, ("look", "guess", "use")
    old = [replace(f, window=f.window - timedelta(hours=9 - i), n=100 + i, role=roles[i % 3], because=(f"It used the name {HOSTILE}.",)) for i in range(parts)]
    return replace(a, flag=replace(f, role="use", because=("It has the same connection fingerprint.",)), stages=old[::-1])


def test_a_part_of_a_longer_attack_says_when_the_attack_began(tmp_path):
    text = changed(tmp_path, tls_scan("scanner/1", TOOL_TLS), lambda a: longer(a, 2))
    assert "This looks like a part of the attack from Wednesday 07 January, 20:00 UTC. This is a likely link, not proof that it is one attacker. Its parts so far:" in text
    first, second, third = (text.index(x) for x in ("- 07 Jan 20:00 to 20:10, looking around: 100 requests", "- 07 Jan 21:00 to 21:10, guessing: 101 requests", "- 05:00 to 05:10, using what it found, this burst: 120 requests. Why it belongs: It has the same connection fingerprint"))
    assert first < second < third
    assert not re.search(r"evil\.example|://|@here|<!|<http|203\.0\.113|99\.9\.", text)


def test_only_the_last_parts_of_a_long_attack_are_listed(tmp_path):
    text = changed(tmp_path, tls_scan("scanner/1", TOOL_TLS), lambda a: longer(a, 7))
    assert "from Wednesday 07 January, 20:00 UTC" in text and "The last 5 of its 8 parts:" in text
    assert text.count(" requests. Why it belongs") == 5 and "102 requests" not in text and "103 requests" in text


def test_small_bursts_are_named_in_the_daily_message_and_promised_no_message(tmp_path):
    r, _ = build(tmp_path, small_visitor())
    [item] = r.items
    text = "\n".join(alerts.daily({"requests": 900, "sent": 0, "held": [], "small": [alerts.brief(item)], "lines": [], "open": []}, SITE, tmp_path, NOW)["lines"])
    assert "Nothing was sent." in text and "1 small burst with no safe rule or limit, so not sent: burst 1 at 08 Jan 09:00 UTC, 40 requests, one visitor. See the end of the report." in text
    for ai in (True, False):
        assert "A burst of fewer than 50 requests with no safe rule or limit is not sent." in "\n".join(alerts.started(SITE, tmp_path, NOW, NOW, ai)["lines"])


# Traces: AWAF-NOTES, AWAF-ALERT, AWAF-NO-IP
def test_what_to_check_first_is_in_the_message(tmp_path):
    rows = tls_scan(CHROME.format(140), TOOL_TLS, n=120, clients=40, path=lambda i: f"/item/{i % 40}", status=200)
    lines = alerts.burst(build(tmp_path, rows)[0].items[0], SITE, tmp_path, NOW)["lines"]
    [note] = [x for x in lines if x.startswith("Check first: ")]
    assert note.endswith("This can be a new page, form or app of your own site, so check that first.")
    assert any(x.startswith("No safe rule or limit. A rule for this traffic would have hit 0 of 30,240 normal requests, but we don't suggest it") for x in lines)
    assert not any(row[1] in x for row in rows for x in lines)
    assert not any("Check first" in x for x in one(tmp_path)["lines"])
