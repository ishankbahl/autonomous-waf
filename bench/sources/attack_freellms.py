# Turns the web logs of two AI service honeypots into campaigns (2026-12-27)
import gzip
import json
import pathlib
import re
import sys
from datetime import UTC, datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import attack_common as c

GUESS = re.compile(r'^\S+ - "([A-Z]+) (\S+) HTTP/[\d.]+" (\d{3})$')


def lines(raw, name):
    for line in gzip.open(pathlib.Path(raw) / name, "rt", encoding="utf8", errors="replace"):
        try:
            yield json.loads(line.split(" ", 1)[1])
        except (ValueError, IndexError):
            continue


def utc(text):
    t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return t.astimezone(UTC).replace(tzinfo=None) if t.tzinfo else t


def visits(raw):
    for x in lines(raw, "freellms-access.jsonl.gz"):
        if x.get("method") and x.get("uri"):
            yield {"ts": utc(x["_ts"]), "client": x["source_ip"], "ua": x.get("user_agent") or "-", "method": x["method"], "path": c.clean(x["uri"]), "status": x.get("status")}
    for name in ("nginx-access.jsonl.gz", "nginx-admin-access.jsonl.gz"):
        yield from (r for _, r in c.combined(x["msg"] for x in lines(raw, name) if x.get("msg")))


def guesses(raw):
    for x in lines(raw, "gateway-nov8.gz"):
        m = GUESS.match(str(x.get("message", "")))
        if m and c.clean(m[2]) == "/v1/models" and m[3] == "401":
            yield {"ts": utc(x["timestamp"]), "client": None, "ua": None, "method": m[1], "path": "/v1/models", "status": 401, "tool": "API key guesser, name not recorded", "kind": "password guessing",
                   "label_from": "dataset: its notes describe this key guessing; the log keeps no User-Agent and no address"}


def found(raw):
    why = "our rule: honeypot visitors, same User-Agent, gaps under 1 hour; password guessing when over half of the requests post to a login page"
    # The owners replaced their own addresses with a placeholder.
    visitors = (r for r in visits(raw) if "OPERATOR" not in str(r["client"]) and r["client"] != "127.0.0.1")
    yield from c.honeypot(visitors, why)
    # Smaller runs of refused calls may be anybody, so only the two large bursts count as the described campaign.
    yield from (run for run in c.runs(guesses(raw), key=lambda r: "guess") if len(run) > 1000)


c.write("freellms", found(sys.argv[1]), sys.argv[2])
