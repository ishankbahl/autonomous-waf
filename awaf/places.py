# Where alerts go: the settings kept on this computer, and sending to Slack, PagerDuty, email or an https address (2026-12-26)
import contextlib
import getpass
import http.client
import json
import os
import pathlib
import re
import smtplib
import ssl
import sys
import urllib.error
import urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid, parseaddr
from urllib.parse import urlsplit

from .messages import Stop

NAMES = {"slack": "Slack", "pagerduty": "PagerDuty", "email": "Email", "webhook": "Your https address"}
LOCAL = ("localhost", "127.0.0.1")
PAGERDUTY = ("events.pagerduty.com", "events.eu.pagerduty.com")
SEVERITY = {"critical": "critical", "high": "error", "medium": "warning", "low": "info", "info": "info"}
TIMEOUT = 10
FROM_ENVIRONMENT = {
    "slack": {"url": "AWAF_SLACK_URL"}, "pagerduty": {"key": "AWAF_PAGERDUTY_KEY", "host": "AWAF_PAGERDUTY_HOST"}, "webhook": {"url": "AWAF_WEBHOOK_URL"},
    "email": {k: f"AWAF_SMTP_{k.upper()}" for k in ("host", "port", "user", "password", "from", "to")},
}


class Failed(Exception):
    def __init__(self, why, wait=None, arrived=False):
        super().__init__(why)
        self.wait, self.arrived = wait, arrived


def file():
    return pathlib.Path.home() / ".awaf" / "alerts.json"


# Says what is wrong with an address without repeating it, because the address itself is a secret.
def check_address(url, slack=False):
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname or "", parts.port
    except ValueError:
        raise ValueError("it is not a web address") from None
    if re.search(r"[^\x21-\x7e]", url) or not host:
        raise ValueError("it is not a web address")
    if parts.scheme != "https" and not (parts.scheme == "http" and host in LOCAL):
        raise ValueError("it does not start with https://")
    if "@" in parts.netloc:
        raise ValueError("it has a user name in front of the site")
    if slack and host not in LOCAL and not host.endswith((".slack.com", ".slack-gov.com")):
        raise ValueError("it is not on slack.com")
    return url


def check_email(text):
    found = [parseaddr(part)[1] for part in text.split(",")]
    if not all(re.fullmatch(r"[^\s@,<>]+@[^\s@,<>]+", one) for one in found):
        raise ValueError("it is not an email address")
    return ", ".join(found)


def check(place, x):
    if place in ("slack", "webhook"):
        return {"url": check_address(x.get("url", ""), place == "slack")}
    if place == "pagerduty":
        if not re.fullmatch(r"[A-Za-z0-9]{32}", x.get("key", "")):
            raise ValueError("an integration key has 32 letters and digits")
        if (host := x.get("host") or PAGERDUTY[0]) not in PAGERDUTY:
            raise ValueError(f"the host is {PAGERDUTY[0]} or {PAGERDUTY[1]}")
        return {"key": x["key"], "host": host}
    if not re.fullmatch(r"[\w.-]+", x.get("host", "")) or not str(x.get("port") or 587).isdigit():
        raise ValueError("the mail server needs a name and a port number")
    sender, to = check_email(x.get("from", "")), check_email(x.get("to", ""))
    return {"host": x["host"], "port": int(x.get("port") or 587), "user": x.get("user", ""), "password": x.get("password", ""), "from": sender, "to": to}


def saved():
    try:
        found = json.loads(file().read_text(encoding="utf-8"))
        return {p: check(p, found[p]) for p in NAMES if found.get(p)}
    except FileNotFoundError:
        return {}
    except (ValueError, TypeError, AttributeError, OSError):
        raise Stop("bad_alert_file", file=file()) from None


def save(places):
    path = file()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    half = path.with_suffix(".part")
    half.unlink(missing_ok=True)
    with os.fdopen(os.open(half, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        json.dump(places, out, indent=2)
    os.replace(half, path)


# What is set in the environment wins, so a server can keep its secrets somewhere else.
def chosen():
    places = saved()
    for place, names in FROM_ENVIRONMENT.items():
        found = {k: os.environ[name].strip() for k, name in names.items() if os.environ.get(name)}
        if found:
            try:
                places[place] = check(place, places.get(place, {}) | found)
            except ValueError as wrong:
                raise Stop("bad_alert_setting", names=" and ".join(names[k] for k in found), why=wrong) from None
    return places


def short(text, limit):
    return text if len(text) <= limit else text[:limit - 3] + "..."


def text(m):
    return "\n".join(m["lines"])


def slack(m):
    escaped = m["title"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    def block(kind, words, limit):
        return {"type": kind, "text": {"type": "plain_text", "text": short(words, limit), "emoji": False}}

    return {"text": escaped, "blocks": [block("header", m["title"], 150), block("section", text(m), 3000)], "unfurl_links": False, "unfurl_media": False}


def pagerduty(m, key):
    body = {"summary": short(m["title"], 1024), "source": short(m["site"], 255), "severity": SEVERITY.get(m["severity"], "warning"), "custom_details": {"details": text(m)}}
    return {"routing_key": key, "event_action": "resolve" if m["kind"] == "fixed" else "trigger", "dedup_key": m["key"][:255], "client": "awaf", "payload": body}


def webhook(m):
    return {"type": m["kind"], "name": m["key"], "site": m["site"], "title": m["title"], "text": text(m), "severity": m["severity"], "confirmed": m["confirmed"], "time": m["time"]} | ({"finding": m["finding"]} if "finding" in m else {})


def email(m, x):
    out = EmailMessage()
    out["Subject"], out["From"], out["To"] = short(" ".join(m["title"].split()), 200), x["from"], x["to"]
    out["Date"], out["Message-ID"] = formatdate(), make_msgid(domain=x["from"].rpartition("@")[2])
    out.set_content("\n\n".join(m["lines"]) + "\n")
    return out


# A redirect could send the message, or the key in the address, to someone else.
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def wait_for(headers):
    asked = headers.get("Retry-After", "") if headers else ""
    return min(int(asked), 3600) if asked.isdigit() else 60


# No error text here may hold the address, because for Slack and webhooks the address is the secret.
def post(name, url, body):
    # check_address() lets through only https, and http on this computer.
    request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "awaf"})  # noqa: S310
    try:
        with urllib.request.build_opener(NoRedirect).open(request, timeout=TIMEOUT) as reply:
            reply.read(1000)
    except urllib.error.HTTPError as e:
        said = ""
        with e, contextlib.suppress(OSError, http.client.HTTPException):
            said = e.read(200).decode("utf-8", "replace").strip()
        if e.code == 429:
            raise Failed(f"{name} is too busy", wait_for(e.headers)) from None
        if 300 <= e.code < 400:
            raise Failed(f"{name} answered with a redirect, which is not followed") from None
        raise Failed(f"{name} answered {e.code}" + (f" ({said})" if name == "Slack" and re.fullmatch(r"[a-z_]{1,60}", said) else "")) from None
    except (OSError, http.client.HTTPException, ValueError):
        raise Failed(f"{name} could not be reached") from None


def post_email(x, m):
    try:
        safe = ssl.create_default_context()
        made = smtplib.SMTP_SSL(x["host"], x["port"], timeout=TIMEOUT, context=safe) if x["port"] == 465 else smtplib.SMTP(x["host"], x["port"], timeout=TIMEOUT)
        with made as server:
            if x["port"] != 465 and x["host"] not in LOCAL:
                server.ehlo()
                if not server.has_extn("starttls"):
                    raise Failed("The mail server does not offer a secure connection")
                server.starttls(context=safe)
            if x["user"]:
                server.login(x["user"], x["password"])
            refused = server.send_message(email(m, x))
        if refused:
            raise Failed(f"The mail server refused {len(refused)} of the addresses, the others got the message", arrived=True)
    except smtplib.SMTPAuthenticationError:
        raise Failed("The mail server refused the user name or password") from None
    except smtplib.SMTPRecipientsRefused:
        raise Failed("The mail server refused the address it should send to") from None
    except smtplib.SMTPResponseException as e:
        raise Failed(f"The mail server answered {e.smtp_code}") from None
    except (OSError, smtplib.SMTPException, ValueError):
        raise Failed("The mail server could not be reached") from None


# PagerDuty opens an incident for each message, so it only gets what someone should act on.
def wants(place, kind):
    return place != "pagerduty" or kind in ("burst", "more", "missed", "trouble", "fixed", "test")


def send(place, x, m):
    if place == "slack":
        post("Slack", x["url"], slack(m))
    elif place == "pagerduty":
        post("PagerDuty", f"https://{x['host']}/v2/enqueue", pagerduty(m, x["key"]))
    elif place == "email":
        post_email(x, m)
    else:
        post("Your https address", x["url"], webhook(m))


def typed(question):
    return input(question).strip()


def hidden(question):
    return getpass.getpass(question).strip()


def ask_slack(ask):
    return {"url": hidden("Paste the address Slack gave you for your incoming webhook (nothing is shown while you paste), then press Enter: ")}


def ask_pagerduty(ask):
    eu = ask("Where is your PagerDuty account?", ["In the US, or I am not sure", "In the EU (your PagerDuty address has .eu. in it)"], EOFError())
    return {"host": PAGERDUTY[eu], "key": hidden("Paste the integration key of an Events API v2 integration (nothing is shown while you paste), then press Enter: ")}


def ask_email(ask):
    x = {"host": typed("Name of your mail server, such as smtp.example.com: "), "port": typed("Its port (press Enter for 587): "), "from": typed("Send from this address: ")}
    x |= {"to": typed("Send to this address (or several, with commas): "), "user": typed("User name for the mail server (press Enter if it needs none): ")}
    return x | {"password": hidden("Its password (nothing is shown while you type): ") if x["user"] else ""}


def ask_webhook(ask):
    return {"url": hidden("Paste the https address that should get the alerts (nothing is shown while you paste), then press Enter: ")}


ASK = {"slack": ask_slack, "pagerduty": ask_pagerduty, "email": ask_email, "webhook": ask_webhook}


def try_out(places, m, say):
    ok = True
    for place, x in places.items():
        try:
            send(place, x, m)
            say(f"{NAMES[place]}: sent. Check that it arrived." + (" It opened a small incident there, which you can resolve." if place == "pagerduty" else ""))
        except Failed as why:
            ok = False
            say(f"{NAMES[place]}: {'' if why.arrived else 'not sent. '}{why}.")
    return ok


def menu(ask, say, test):
    if not sys.stdin.isatty():
        raise Stop("no_terminal")
    while True:
        places = saved()
        kinds = list(NAMES)
        options = [f"{NAMES[p]}{' (set up, choose it to change it)' if p in places else ''}" for p in kinds] + ["Send a test message", "Remove one", "Done"]
        pick = ask("Where should the alerts go?", options, EOFError())
        if pick < len(kinds):
            place = kinds[pick]
            try:
                x = check(place, ASK[place](ask))
            except ValueError as wrong:
                say(f"\nThat was not saved: {wrong}.\n")
                continue
            save(places | {place: x})
            say(f"\nSaved in {file()}, which only you can read.")
            if ask("Send a test message there now?", ["Yes", "No"], EOFError()) == 0:
                try_out({place: x}, test, say)
        elif options[pick] == "Done":
            return
        elif not places:
            say("\nNothing is set up yet.\n")
        elif options[pick] == "Remove one":
            there = list(places)
            gone = ask("Which one?", [NAMES[p] for p in there] + ["None of them"], EOFError())
            save({p: x for i, (p, x) in enumerate(places.items()) if i != gone})
        else:
            try_out(places, test, say)
