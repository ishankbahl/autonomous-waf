"""Each burst as one JSON object for other tools. The form is described in docs/FINDINGS.md (2026-12-27)."""
import hashlib
import json
import pathlib

from . import alerts, places, report, review

VERSION, PLACE = 1, "findings"


def at(when):
    return f"{when:%Y-%m-%dT%H:%M:%SZ}"


def plain(text):
    return alerts.unlinked(review.clean(text, 500))


# A web address in a visitor's text must not turn into a link in the tool that shows it.
def harmless(x):
    if isinstance(x, dict):
        return {k: harmless(v) for k, v in x.items()}
    return [harmless(v) for v in x] if isinstance(x, list) else alerts.unlinked(x) if isinstance(x, str) else x


def advice(item):
    a, r = item["alert"], item["alert"].replay
    if not a.advice:
        why = f"The rule from burst {item['older']} counts this too." if item["older"] else report.no_advice(a)
        return {"rule": None, "rule_kind": None, "rule_in_words": [], "no_rule_because": plain(why), "replay": tried(a, r)}
    words = report.spoken(a.rule, alerts.seen) if a.rule else [report.most(a.limit), *report.spoken(a.limit.on, alerts.seen)]
    return {"rule": json.loads(item["aws"]), "rule_kind": "match" if a.rule else "limit", "rule_in_words": [plain(w) for w in words], "no_rule_because": None, "replay": tried(a, r)}


def tried(alert, r):
    if not r:
        return None
    return {"days_before": round(alert.history_days, 1), "normal_requests": r.normal_requests, "normal_requests_hit": r.normal_hits, "good_bot_requests_hit": r.good_bot_hits, "part_of_burst_hit": round(r.covers, 4), "passed": bool(r.passed)}


def part(flag, alert):
    return {"from": at(report.begins(flag)), "to": at(report.ends(flag)), "requests": flag.n, "what": review.DOING.get(flag.role, "another part"), "this_burst": flag is alert.flag, "why": [plain(w) for w in flag.because]}


def made(item, who, sent):
    """Everything about one burst that is safe to pass on. No visitor address is in it."""
    alert, said = item["alert"], item["review"]
    f = alert.flag
    return {
        "id": f"{who['firewall']}/{item['name']}", **who, "number": item["n"], "from": at(report.begins(f)), "to": at(report.ends(f)),
        "requests": f.n, "visitors": f.facts["clients"], "what": plain(alerts.about(f)), "reasons": [plain(r) for r in report.reasons(f)], "check_first": [plain(n) for n in alert.notes],
        "confirmed": bool(said) and said["label"] == "likely attack", "message": sent,
        "review": {"label": said["label"], "severity": said["severity"], "words": plain(said["words"] or ""), "reasons": [plain(r) for r in said["reasons"]]} if said else None,
        **advice(item), "stages": [part(p, alert) for p in report.stages(alert)], "visitor_text": harmless(item["summary"]["visitor_text"])}


def who(kept):
    """For a run without a settings file, the name is the one from the web ACL's own address."""
    return {"firewall": plain((kept.get("firewall") or "").split("/")[-2:][0]), "account": kept.get("account"), "site": plain(kept.get("site"))}


class Out:
    """Where findings go: a file, the JSON log, or both."""

    def __init__(self, who, file=None, log=None):
        self.who, self.file, self.log = who, file, log

    def send(self, found):
        found = {k: v for k, v in found.items() if k != "kind"}
        if self.file:
            try:
                append(self.file, found)
            except OSError as e:
                raise places.Failed(e.strerror or type(e).__name__) from None
        if self.log:
            self.log.finding(found)


# A daily job makes `check_first` count one more each time, and that alone is no news.
def mark(found):
    found = {k: v for k, v in found.items() if k != "check_first"}
    return hashlib.sha256(json.dumps(found, sort_keys=True, default=str).encode()).hexdigest()[:16]


def whole(found, update, when):
    return {"event": "finding", "version": VERSION, "time": at(when), "status": "new" if update == 1 else "changed", "update": update} | found


# The file is opened anew for each line, so a tool that moves or empties old logs can do so at any time.
def append(path, found):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="ascii", newline="\n") as file:
        file.write(json.dumps(found, ensure_ascii=True, default=str) + "\n")
