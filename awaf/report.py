# Builds the local report page, the rule files and the counts-only scores (2026-12-25)
import base64
import csv
import hashlib
import html
import json
import os
import pathlib
import re
from dataclasses import replace
from datetime import timedelta
from importlib import resources

from . import __version__, aws_logs, aws_rules, compare, detect, model, proxies, review, rules, run, terraform

KINDS = {
    "client": "one visitor", "ua": "one browser name", "tmpl": "one kind of page", "ua_tmpl": "one browser name on one kind of page",
    "method_tmpl": "one kind of page with one method", "ja4": "one connection fingerprint", "ja4_tmpl": "one connection fingerprint on one kind of page",
}
RISKY_START = ("=", "+", "-", "@", "\t", "\r")
CSV_ROWS = 2000
FEW = 5


def escape(text):
    return html.escape("".join(ch if ch.isprintable() or ch == "\n" else "?" for ch in text))


def rough(n):
    n = int(n)
    return n if n < 100 else int(float(f"{n:.1e}"))


def percent(share):
    if share == 0:
        return "0%"
    return "less than 0.001%" if share < 0.00001 else f"{share * 100:.3g}%"


def count(n, one, many=None):
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def kind(flag):
    return KINDS.get(flag.kind, "requests that belong together")


def begins(flag):
    return flag.since or flag.window


def ends(flag):
    return flag.window + detect.TEN


def length(minutes):
    return count(round(minutes / 60), "hour") if minutes >= 90 else count(minutes, "minute")


# Only the owner can say whose tool this was. A burst saved by an older version lacks these numbers.
def yours(item):
    said, data = item["review"], item["summary"]
    return bool(said) and said["label"] == "unclear" and "visitors" in data and model.only_reads(data)


# The same, but its answer codes have not come yet.
def yours_later(item):
    said, data = item["review"], item["summary"]
    return bool(said) and said["label"] == "unclear" and "visitors" in data and model.lacks_codes(data)


def no_codes(item):
    known = item["alert"].codes
    if known is None or not item["review"]:
        return []
    came = f"only {known:.0%} of them came" if known >= 0.005 else "they did not come"
    return [f"awaf waited for the answer codes (such as 200 or 404) from your access logs, but {came} in time for the AI check. So it was not known how many of these requests worked."]


def copied(item, when=""):
    data, flag = item["summary"], item["alert"].flag
    return f"{count(data['different_visitors'], 'IP address', 'IP addresses')} read {data['different_pages']:,} different pages in {length(review.lasted(flag))}{when}, and most of them worked"


def compared(flag):
    """The days before, over the length of time that was really counted."""
    peak, counted = round(flag.facts["peak"]), flag.peak_minutes
    if flag.since and counted == 10:
        return f"In the days before, hardly any visitor sent more than {max(1, peak):,} in 10 minutes."
    return f"The busiest { {60: 'hour', 1440: 'day'}.get(counted, length(counted))} like this in the days before had {peak:,}." if peak else "There was nothing like it in the days before."


def reasons(flag):
    f, out, lasted = flag.facts, [], length(review.lasted(flag))
    if flag.since and flag.peak_minutes > 10:
        out.append(f"{flag.n:,} requests spread over {lasted}, too few at a time to stand out in any 10 minutes. {compared(flag)}")
    elif flag.since or flag.n > 2 * f["peak"]:
        out.append(f"{flag.n:,} requests in {lasted}. {compared(flag)}")
    if f.get("probes", 0) >= detect.DEFAULTS["probes"]:
        out.append(f"{f['probes']:,.0f} different pages it asked for failed, and nobody asked for them in the days before.")
    if f["unseen"] >= 0.2:
        out.append(f"{f['unseen']:.0%} went to pages nobody asked for in the days before.")
    if f["errors"] >= 0.2:
        worked = flag.n - round(f["errors"] * flag.n)
        out.append(f"{f['errors']:.0%} failed (status 400 or higher)." + (f" {worked:,} did not fail, so look at {'that one' if worked == 1 else 'those'} first." if worked else ""))
    if f["newagent"]:
        out.append("The browser name or connection fingerprint was new to this site.")
    return out or ["The mix of volume, pages and failures was unusual for this site."]


def stood_out(flag):
    page = flag.keys.get("tmpl")
    star = " (* stands for a number or a long id)" if page and "*" in page else ""
    return kind(flag) + (f", <code>{escape(review.clean(page))}</code>{star}" if page else "")


# Listed in the report and the daily message, and nobody is sent a message for it. After a restart only the number of the older burst is left.
def small(item):
    return item["alert"].small and not item["older"]


def stages(alert):
    """Every part of a longer attack in order of time, this burst included."""
    return sorted([alert.flag, *alert.stages], key=lambda f: (begins(f), f.window)) if alert.stages else []


def stage_line(flag, alert, show):
    """One part of a longer attack: when, what it did, how big it was, and why it belongs."""
    day = "" if begins(flag).date() == begins(alert.flag).date() else f"{begins(flag):%d %b} "
    what = review.DOING.get(flag.role, "another part") + (", this burst" if flag is alert.flag else "")
    why = "; ".join(show(w.rstrip(".")) for w in flag.because)
    return f"{day}{begins(flag):%H:%M} to {ends(flag):%H:%M}, {what}: {count(flag.n, 'request')}" + (f". Why it belongs: {why}" if why else "")


LINK = "This is a likely link, not proof that it is one attacker."


# AWS names a site by account number and id, which nobody recognizes.
def site_name(site):
    name = aws_logs.short_site(site)
    if re.fullmatch(r"E[A-Z0-9]{9,}", name):
        return f"CloudFront distribution {name}"
    balancer = re.fullmatch(r"app/([^/]+)/\w+", name)
    return f"load balancer {balancer[1]}" if balancer else name


def some(values, show, last="or"):
    shown = [show(v) for v in values[:FEW]]
    if len(values) > FEW:
        return ", ".join(shown) + f" {last} {len(values) - FEW} more"
    return ", ".join(shown[:-1]) + (f" {last} " if len(shown) > 1 else "") + shown[-1]


PIECE = {"starts": "starts with", "ends": "ends with", "has": "contains", "is": "is"}


def spoken(rule, show):
    """What a rule looks for, in words. `show` makes text from a visitor safe for where it goes."""
    parts = []
    if rule.ja4 is not None:
        parts.append(f"the connection fingerprint is {show(rule.ja4)}")
    if rule.ua is not None:
        parts.append("the browser name is missing" if rule.ua == "-" else f"the browser name is exactly {show(rule.ua)}")
    if rule.method is not None:
        parts.append(f"the method is {show(rule.method)}")
    if rule.paths:
        parts.append(f"the page is {some(rule.paths, show)}")
    if rule.prefix is not None:
        parts.append(f"the page starts with {show(rule.prefix)}")
    if rule.parts:
        found = [(PIECE[how], [text for h, text in rule.parts if h == how]) for how in PIECE]
        parts.append("the page " + ", or ".join(f"{words} {some(texts, show)}" for words, texts in found if texts))
    if rule.listed:
        names = f"one of {len(rule.listed)} well-known names" if len(rule.listed) > 1 else "a well-known name"
        parts.append(f"the page has {names} of files that should never be public, such as {some(rule.listed[:3], show)}")
    if rule.asn is not None:
        parts.append(f"the visitor's network number (ASN) is {show(str(rule.asn))}")
    return parts


def starred(rule):
    return any("*" in x for x in (*rule.paths, rule.prefix or "", *(text for _, text in rule.parts)))


def most(limit):
    return f"more than {limit.most:,} requests in {count(limit.minutes, 'minute')} from one address{f' in the {limit.header} header' if limit.header else ''}"


def outside(limit, show):
    return f"Pages under {some(limit.outside, show, 'and')} are not counted." if limit.outside else ""


def tried(alert):
    """How the suggested rule or limit did on the days before, and on this burst."""
    r = alert.replay
    before = f"On the {alert.history_days:.0f} days before, "
    if alert.limit:
        return (f"{before}{r.normal_hits:,} of {r.normal_requests:,} normal requests ({percent(r.share)}) would have been over it. "
                f"The visitors who went over it sent {r.covers:.0%} of this burst{', so it slows down only a part of it' if r.covers < rules.MIN_COVER else ''}.")
    return (f"{before}it would have hit {r.normal_hits:,} of {r.normal_requests:,} normal requests ({percent(r.share)}), and {r.covers:.0%} of this burst"
            f"{', so it covers only a part of it' if r.covers < rules.MIN_COVER else ''}.")


def like_readers(alert):
    """A rule passed and covers the burst, so it was only kept back because it could count the site's own readers."""
    r = alert.replay
    return bool(r) and not alert.advice and r.passed and r.covers >= rules.MIN_COVER


def no_advice(alert):
    """Why there is nothing to paste: the figures of the closest rule or limit we tried."""
    r = alert.replay
    if not r:
        return "Everything we tried would have missed most of this traffic, or could not be checked against enough normal traffic."
    if not r.normal_requests:
        return "There was no normal traffic in the days before to try one on."
    if like_readers(alert):
        return (f"A rule for this traffic would have hit {r.normal_hits:,} of {r.normal_requests:,} normal requests, but we don't suggest it: these visitors look like normal readers, "
                "with the name of a browser, a few requests each and nearly all of them answered normally. Such a rule could count your real visitors from now on. "
                "If you started nothing new on your site then, it can still be an attack, such as password guessing from many addresses, so look at its requests.")
    if r.passed:
        return f"The closest one we tried would have hit only {r.covers:.0%} of this burst."
    if r.worst_page_share > rules.MAX_PAGE_SHARE:
        return (f"The closest one we tried would have hit {r.covers:.0%} of this burst, but also {r.worst_page_share:.0%} of the normal, answered requests to one page, or to small pages together, that your visitors use. "
                "Turned into a block, it would keep them away from there.")
    bots = f", and {count(r.good_bot_hits, 'request')} from known good bots such as search engines" if r.good_bot_hits else ""
    return f"The closest one we tried would have hit {r.covers:.0%} of this burst, but also {r.normal_hits:,} of {r.normal_requests:,} normal requests ({percent(r.share)}){bots}."


class Report:
    def __init__(self, logs, folder, demo=False, ai=None, live=None):
        """`live` is when `awaf watch` started: the page then keeps growing instead of starting empty."""
        self.logs, self.folder, self.demo, self.ai, self.live = logs, pathlib.Path(folder), demo, ai, live
        self.items, self.updated, self.unsaved = [], None, {}
        self.can_compare = logs.facts["status_share"] > 0
        if live:
            self.put_network_rule()
            return
        # An old page next to new rules would mix two runs, also when this run is cut off.
        for sub in ("rules", "requests"):
            (self.folder / sub).mkdir(parents=True, exist_ok=True)
        (self.folder / "report.html").unlink(missing_ok=True)
        for sub in ("rules", "requests"):
            for old in (self.folder / sub).glob("awaf-*"):
                old.unlink()
        self.put_network_rule()
        if self.can_compare:
            compare.block(logs.con)

    def put_network_rule(self):
        if any(n["name"] == "no_networks" for n in self.logs.notes):
            self.save_rule(aws_rules.LOG_NETWORKS["Name"], json.dumps(aws_rules.LOG_NETWORKS, indent=2))

    # In live use, a full disk or a file that is open in Excel must not stop the messages, so the file is tried again later.
    def save(self, path, write):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            write(path)
            self.unsaved.pop(path, None)
        except OSError:
            if not self.live:
                raise
            self.unsaved[path] = write

    def save_rule(self, name, text):
        for end, words in (("json", text), ("tf", terraform.file_text(json.loads(text)))):
            self.save(self.folder / "rules" / f"{name}.{end}", lambda path, words=words: path.write_text(words, encoding="utf-8", newline="\n"))

    def add(self, con, alert, n=None):
        f, n = alert.flag, n or len(self.items) + 1
        name = f"awaf-{f.window:%Y%m%d}-{n}"
        item = {"n": n, "name": name, "alert": alert, "summary": review.summary(con, alert), "stopped": None, "aws": None, "tls_seen": None, "review": None, "older": None, "no_limit": proxies.no_limit(self.logs.facts)}
        self.simple_limit(con, item)
        self.put_rule(con, item)
        if alert.older:
            item["older"] = next((i["n"] for i in self.items if i["alert"] is alert.older), None)
        self.save_requests(con, f, name)
        # Nobody is sent a small burst, so there is nothing for the AI to confirm.
        if self.ai and not small(item):
            said = self.ai(con, alert)
            alert.held = said.held
            item["review"] = {"label": said.label, "severity": said.severity, "words": said.words, "reasons": said.reasons, "why": said.why}
        self.items.append(item)
        return item

    def simple_limit(self, con, item):
        f = item["alert"].flag
        if not self.can_compare:
            return
        if self.live:
            start = begins(f) - timedelta(hours=compare.HOURS, minutes=compare.MINUTES)
            compare.block(con, f"(SELECT * FROM events WHERE ts >= TIMESTAMP '{start}' AND ts < TIMESTAMP '{ends(f)}')")
        item["stopped"] = compare.stopped(con, f)

    def put_rule(self, con, item):
        alert, name = item["alert"], item["name"]
        if not alert.advice:
            return
        if alert.limit and proxies.key(self.logs.facts) == proxies.HEADER:
            alert.limit = replace(alert.limit, header=proxies.HEADER)
        item["aws"] = json.dumps(aws_rules.as_aws(alert.advice, name, item["n"]), indent=2)
        self.save_rule(name, item["aws"])
        if alert.rule and alert.rule.ja4:
            window = alert.flag.window
            item["tls_seen"] = con.execute("SELECT count(*) FROM events WHERE ja4 = ? AND ts >= ? AND ts < ?", [alert.rule.ja4, window - timedelta(days=detect.BASE_DAYS), window]).fetchone()[0]

    def refresh(self, con, item, flag):
        """Newer logs changed the numbers of a burst that is already in the report."""
        item["alert"].flag = flag
        item["summary"] = review.summary(con, item["alert"])
        self.simple_limit(con, item)
        self.save_requests(con, flag, item["name"])

    def drop(self, items):
        self.items = [i for i in self.items if i not in items]
        for i in items:
            for file in (self.folder / "rules" / f"{i['name']}.json", self.folder / "rules" / f"{i['name']}.tf", self.folder / "requests" / f"{i['name']}.csv"):
                self.unsaved.pop(file, None)
                self.save(file, lambda path: path.unlink(missing_ok=True))

    # Bursts to look at, the ones the AI did not confirm, and the small ones.
    def sorted_out(self):
        little, held = [i for i in self.items if small(i)], [i for i in self.items if i["alert"].held]
        return [i for i in self.items if i not in little and i not in held], held, little

    def save_requests(self, con, flag, name):
        table, cond, vals = detect.inside(flag)
        rows = con.execute(f"SELECT strftime(ts, '%Y-%m-%d %H:%M:%S'), client, method, path, status, ua, ja4 FROM {table} WHERE {cond} ORDER BY ts LIMIT {CSV_ROWS}", vals).fetchall()

        def write(path):
            with open(path, "w", encoding="utf-8-sig", newline="") as out:
                w = csv.writer(out)
                w.writerow(["time_utc", "visitor", "method", "page", "status", "browser_name", "connection_fingerprint"])
                # Visitors choose these texts, and a spreadsheet would run one that starts like a formula.
                w.writerows([["" if v is None else "'" + v if isinstance(v, str) and v.startswith(RISKY_START) else v for v in r] for r in rows])
        self.save(self.folder / "requests" / f"{name}.csv", write)

    def scores(self):
        x = self.logs.facts
        out = {
            "made_by": f"awaf {__version__}", "demo": self.demo, "days_checked": self.logs.days, "days_of_history": min(7, x["days_of_logs"] - 1),
            "requests_about": rough(x["requests"]), "firewall_logs": x["firewall_logs"], "share_with_status": round(x["status_share"], 2),
            "share_with_fingerprint": round(x["fingerprint_share"], 2), "behind_proxy": x["behind_proxy"], "joined_by_id": x["joined_by_id"],
            "notes": [n["name"] for n in self.logs.notes], "live": bool(self.live), "limit_only_visitors": self.limit_only[0] if self.can_compare and not self.live else None, "alerts": [],
        }
        for i in self.items:
            a, f = i["alert"], i["alert"].flag
            out["alerts"].append({
                "number": i["n"], "day": (f.window - self.logs.first_day).days + 1, "about": kind(f), "minutes": review.lasted(f), "small": small(i), "score": round(f.score, 2),
                "requests_about": rough(f.n), "came_back": len(a.again), "visitors_about": rough(f.facts["clients"]), "share_failed": round(f.facts["errors"], 2),
                "share_limit_stops": None if i["stopped"] is None else round(i["stopped"] / f.n, 2),
                "rule_uses": sorted(k for k, v in a.rule.as_dict().items() if v) if a.rule else None,
                "limit_requests": a.limit.most if a.limit else None, "limit_minutes": a.limit.minutes if a.limit else None,
                "limit_uses": sorted(a.limit.on.as_dict()) + ["outside"] * bool(a.limit.outside) if a.limit else None,
                "share_rule_covers": round(a.replay.covers, 2) if a.advice else None,
                "rule_hits_normal": a.replay.normal_hits if a.advice else None, "normal_requests_about": rough(a.replay.normal_requests) if a.advice else None,
                "other_stages": len(a.stages), "stage": f.role or None,
                "ai_says": i["review"]["label"] if i["review"] else None, "mark": None,
            })
        out["would_use"] = None
        return out

    def write(self, now=None):
        self.updated = now
        if self.can_compare and not self.live:
            start = self.logs.first_day
            self.limit_only = compare.only_limit(self.logs.con, [f for i in self.items for f in (i["alert"].flag, *i["alert"].again)], start, start + timedelta(days=self.logs.days))
        page, html = self.folder / "report.html", self.html()

        def write(path):
            new = path.with_suffix(".new")
            new.write_text(html, encoding="utf-8", newline="\n")
            os.replace(new, path)
        for path, again in list(self.unsaved.items()):
            self.save(path, again)
        self.save(page, write)
        return page

    def html(self):
        files = resources.files(__package__) / "page"
        style, script = ((files / n).read_text(encoding="utf-8").replace("\r\n", "\n") for n in ("report.css", "report.js"))

        def digest(text):
            return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"

        base = json.dumps(self.scores()).replace("<", "\\u003c")
        # The key must stay the same while a live page grows, or the marks set so far are lost.
        key = hashlib.sha256((f"{self.logs.site} {self.live}" if self.live else base + str(self.logs.first_day)).encode()).hexdigest()[:16]
        body = "\n".join([self.live_top() if self.live else self.top(), self.noted(), *self.cards(), self.steps(), "" if self.live else self.limit(), self.finish()])
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src {digest(style)}; script-src {digest(script)}; base-uri 'none'; form-action 'none'">
<title>Unusual traffic report</title><style>{style}</style></head>
<body data-key="{key}"><main>
{body}
</main><script type="application/json" id="base">{base}</script><script>{script}</script></body></html>
"""

    def top(self):
        days, total, ruled = self.logs.days, len(self.items), sum(1 for i in self.items if i["aws"])
        first, last = self.logs.first_day, self.logs.first_day + timedelta(days=days - 1)
        when = f"{first:%d %b %Y}" if days == 1 else f"{first:%d %b} to {last:%d %b %Y}"
        one = self.advice()
        site = "a university library (demo)" if self.demo else site_name(self.logs.site)
        learned = min(detect.BASE_DAYS, self.logs.facts["days_of_logs"] - days)
        learn = f"<p>The {count(learned, 'day')} before that {'was' if learned == 1 else 'were'} only used to learn what is normal here, so {'its' if learned == 1 else 'their'} bursts are not listed.</p>"
        back = sum(len(i["alert"].again) for i in self.items)
        again = f"<p>{count(back, 'other burst')} {'is' if back == 1 else 'are'} not listed, because {one} below already counts {'it' if back == 1 else 'them'} or the same thing was reported less than a day before.</p>" if back else ""
        said = "Nothing unusual was found." if not total else f"{count(total, 'unusual burst')} of traffic. " + (f"None has {one} to try." if not ruled else f"{ruled} of them {'has' if ruled == 1 else 'have'} {one} to try." if ruled < total else f"It has {one} to try." if total == 1 else f"Each has {one} to try.")
        demo = '<p class="note">This is the demo. The traffic is a cut-down, changed copy of a real library\'s public web logs. The connection fingerprints and some of the attacks were added by us.</p>' if self.demo else ""
        ask = "" if not total else '<p>For each one, say if it was a real attack. Then press <a href="#send">Save scores</a> at the end.</p>'
        # Scores this close are a tie, so the bigger burst goes first.
        shown, held, _ = self.sorted_out()
        top = sorted(shown, key=lambda i: (-round(i["alert"].flag.score), -i["alert"].flag.n))[:3] if len(shown) > 5 else []
        links = [f'<a href="#a{i["n"]}">{i["n"]}</a>' for i in sorted(top, key=lambda i: i["n"])]
        first_ones = f"<p>They are in date order{', the confirmed ones first' if held else ''}. Short on time? Start with {', '.join(links[:-1])} and {links[-1]}, the biggest of those that stood out most.</p>" if top else ""
        tls = "<p>A connection fingerprint shows which program made the secure connection. A script that pretends to be Chrome still has its own fingerprint.</p>" if any(i["alert"].rule and i["alert"].rule.ja4 for i in self.items) else ""
        return f"""<header><h1>{said}</h1>
<p class="sub">{escape(site)}, {when} (UTC). The logs have {self.logs.facts['requests']:,} requests over {count(self.logs.facts['days_of_logs'], 'day')}.</p>{demo}{self.confirmed()}{learn}{again}
<p>This tool cannot change anything in AWS. {self.counts_only()}</p>{tls}{ask}{first_ones}</header>"""

    def advice(self):
        return "a rule or a limit" if any(i["alert"].limit for i in self.items) else "a rule"

    def counts_only(self):
        return f"The rules {'and limits ' if any(i['alert'].limit for i in self.items) else ''}below only count requests, they do not block them."

    def live_top(self):
        total, ruled = len(self.items), sum(1 for i in self.items if i["aws"])
        past = f"the past {self.logs.days} days" if self.logs.days > 1 else "the past day"
        said = f"{count(total, 'unusual burst')} in {past}, {ruled} with {self.advice()} to try." if total else "Nothing unusual so far."
        ask = "" if not total else '<p>The newest are first. For each one, say if it was a real attack. Your browser remembers your answers. To share them, press <a href="#send">Save scores</a> at the end.</p>'
        return f"""<header><h1>{said}</h1>
<p class="sub">{escape(site_name(self.logs.site))}, watched since {self.live:%d %b %Y at %H:%M} (UTC). Last updated {self.updated:%d %b at %H:%M} (UTC). Reload the page to see what is new.</p>{self.confirmed()}
<p>This tool cannot change anything in AWS. {self.counts_only()}</p>{ask}</header>"""

    def cards(self):
        shown, held, little = self.sorted_out()
        if self.live:
            shown, held, little = shown[::-1], held[::-1], little[::-1]
        out = [self.card(i) for i in shown]
        if held:
            out.append(f'<section id="held"><h2>Not confirmed by the AI ({len(held)})</h2><p>The AI reviewers did not think {"this was an attack" if len(held) == 1 else "these were attacks"}. They can be wrong, so have a quick look.</p></section>')
        out += [self.card(i) for i in held]
        if little:
            out.append(f'''<section id="small"><h2>Small bursts ({len(little)})</h2><p>Each has fewer than {run.SMALL} requests, and we found no safe rule or limit for {"it" if len(little) == 1 else "them"}. {"No message was sent, and no AI looked." if self.live else "No AI looked at these." if self.ai else ""} Open one to see what it asked for.</p></section>''')
        return out + [self.card(i, little=True) for i in little]

    def confirmed(self):
        if not self.items:
            return ""
        if not self.ai:
            how = "Stop <code>awaf watch</code> and run it again with <code>--claude-code</code> to have the next ones checked." if self.live else "Run it again with <code>--claude-code</code> to have them checked."
            return f"<p><b>Not confirmed.</b> No AI looked at these, so some may be normal traffic. {how} That sends a short summary of each burst to Anthropic.</p>"
        shown, held, little = self.sorted_out()
        if not shown and not held:
            return ""
        missed = sum(1 for i in shown if not i["review"] or i["review"]["label"] == review.NOT_REVIEWED)
        sure = len(shown) - missed
        text = f"The AI reviewers confirmed {sure} of {len(shown) + len(held)} as {'an attack' if sure == 1 else 'attacks'}."
        text += f" {missed} could not be checked, so {'it is' if missed == 1 else 'they are'} listed with the confirmed ones." if missed else ""
        text += f' {"The other one is" if len(held) == 1 else f"The other {len(held)} are"} <a href="#held">further down</a>.' if held else ""
        text += f' {count(len(little), "small burst")} {"was" if len(little) == 1 else "were"} not checked and {"is" if len(little) == 1 else "are"} <a href="#small">at the end</a>.' if little else ""
        return f"<p>{text}</p>"

    def noted(self):
        if not self.logs.notes:
            return ""
        rows = "".join(f"<li><b>{escape(n['what'])}</b> {escape(n['next'])}</li>" for n in self.logs.notes)
        return f'<section><h2>Good to know about these logs</h2><ul>{rows}</ul></section>'

    def table(self, title, rows, total):
        cells = "".join(f"<tr><td>{escape(r['text']) if r['text'] != '-' else '<i>missing</i>'}</td><td>{r['requests']:,}</td></tr>" for r in rows)
        rest = total - sum(r["requests"] for r in rows)
        cells += f"<tr><td><i>all others</i></td><td>{rest:,}</td></tr>" if rest else ""
        return f"<table><thead><tr><th>{title}</th><th>Requests</th></tr></thead><tbody>{cells}</tbody></table>"

    def card(self, i, little=False):
        a, f, s = i["alert"], i["alert"].flag, i["summary"]
        why = "".join(f"<li>{escape(r)}</li>" for r in reasons(f))
        first = f"<p><b>Check first:</b> {escape(' '.join(a.notes))}</p>" if a.notes else ""
        t = s["visitor_text"]
        seen = self.table("Page", t["pages"], f.n) + self.table("Browser name", t["browser_names"], f.n) + self.table("Method", t["methods"], f.n)
        if self.can_compare:
            seen += self.table("Status", s["status_codes"], f.n)
        saved = f"The first {CSV_ROWS:,} of the {f.n:,} requests" if f.n > CSV_ROWS else "The requests themselves"
        marks = "".join(f'<label><input type="radio" name="mark-{i["n"]}" value="{v}"> {w}</label>' for v, w in (("real", "Real attack"), ("not_real", "Not an attack"), ("not_sure", "Not sure")))
        size = f"{count(f.n, 'request')} from {count(f.facts['clients'], 'visitor')} in {length(review.lasted(f))}."
        head, foot = (f"<details><summary><b>{i['n']}. {begins(f):%A %d %B, %H:%M} UTC</b>, {count(f.n, 'request')}</summary>", "</details>") if little else (f"<h2>{i['n']}. {begins(f):%A %d %B, %H:%M} UTC</h2>", "")
        return f"""<article id="a{i['n']}"{' class="small"' if little else ''}>{head}
<p class="sub">{size} What stood out: {stood_out(f)}.</p>
{self.timeline(a)}<ul>{why}</ul>{first}{self.came_back(a)}{self.said(i)}
<details><summary>What was asked for</summary><div class="tables">{seen}</div>
<p>{saved}, with visitor addresses, are in <code>requests/{i['name']}.csv</code> next to this page. Keep that file to yourself.</p></details>
{self.rule(i)}
<fieldset><legend>Was this a real attack?</legend>{marks}</fieldset>{foot}</article>"""

    def timeline(self, a):
        parts = stages(a)
        if not parts:
            return ""
        rows = "".join(f"<li>{self.linked(f)}{stage_line(f, a, lambda text: escape(review.clean(text)))}.</li>" for f in parts)
        return f"<h3>{len(parts)} parts of one longer attack</h3><ol class=\"parts\">{rows}</ol><p class=\"sub\">{LINK}</p>\n"

    # A part that is on this page as a burst of its own gets a link to it.
    def linked(self, flag):
        n = next((i["n"] for i in self.items if (i["alert"].flag.window, i["alert"].flag.keys) == (flag.window, flag.keys)), None)
        return f'<a href="#a{n}">Burst {n}</a>, ' if n else ""

    def came_back(self, a):
        if not a.again:
            return ""
        n, last = len(a.again), max(f.window for f in a.again)
        one = "rule" if a.rule else "limit"
        when = f"{'on' if n == 1 else 'the last on'} {last:%d %B at %H:%M}"
        if self.live:
            return f"<p>{f'The {one} below also counts' if a.advice else 'The same thing also came in'} {count(n, 'other burst')}, {when}. You got no separate message about {'it' if n == 1 else 'them'}.</p>"
        why = f"The {one} below would have counted" if a.advice else "The same thing came back in"
        return f"<p>{why} {count(n, 'other burst')} too, {when}. {'It is' if n == 1 else 'They are'} not listed.</p>"

    def said(self, i):
        out = ""
        if i["stopped"] is not None:
            share = i["stopped"] / i["alert"].flag.n
            out = "<p>A simple failed-request limit would have stopped " + ("none of it." if not i["stopped"] else f"{share:.0%} of it." if share >= 0.01 else "less than 1% of it.")
            out += f" It keeps blocking a visitor for {compare.HOURS} hours, so it also stops requests that did not fail." if share > i["alert"].flag.facts["errors"] + 0.01 else ""
            out += "</p>"
        if i["review"]:
            reasons_ = "".join(f"<li>{escape(r)}</li>" for r in i["review"]["reasons"])
            level = f", severity {i['review']['severity']}" if i["review"]["severity"] in model.ALERT else ""
            words = f"<p>{escape(i['review']['words'])}</p>" if i["review"]["words"] else ""
            out = f"<p>The AI reviewers say: <b>{escape(i['review']['label'])}</b>{level}.</p>{words}<ul>{reasons_}</ul>{''.join(f'<p>{x}</p>' for x in no_codes(i))}" + out
        if yours(i):
            out = f"<p><b>Is this yours?</b> {copied(i)}. If it isn't a tool that you or a partner runs, somebody may be copying your site.</p>" + out
        return out

    def rule(self, i):
        a = i["alert"]
        if not i["aws"] and i["older"]:
            old = next((x["alert"] for x in self.items if x["n"] == i["older"]), None)
            link = f'<a href="#a{i["older"]}">burst {i["older"]}</a>' if old else f"burst {i['older']}, which is no longer on this page,"
            why = ""
            if old and a.flag.window - old.flag.window > timedelta(days=detect.BASE_DAYS):
                why = f" It is listed again because that was more than {detect.BASE_DAYS} days before."
            elif old and a.flag.n > run.BIGGER * old.flag.n:
                why = f" It is listed again because it is more than {run.BIGGER} times as big."
            word = "limit" if old and old.limit else "rule"
            return f"<p><b>No new {word} needed.</b> The {word} from {link} counts this too.{why}</p>"
        if not i["aws"]:
            one = a.flag.facts["clients"] == 1
            then = f"If this was an attack, you can block that one address in AWS WAF with an IP set. The address is in <code>requests/{i['name']}.csv</code>.{proxies.IP_SET.get(self.logs.facts.get('proxy'), '')}" if one else f"{'' if like_readers(a) else 'If this was an attack, we know of no step that would leave your normal visitors alone. '}The requests are in <code>requests/{i['name']}.csv</code>."
            return f"<p><b>No safe rule or limit.</b> {' '.join(filter(None, [no_advice(a), i['no_limit'], then]))}</p>"

        def show(text):
            return f"<code>{escape(text)}</code>"
        on = a.rule or a.limit.on
        parts = "".join(f"<li>{words}</li>" for words in spoken(on, show))
        star = "<p class=\"sub\">* stands for a number or a long id.</p>" if starred(on) else ""
        warn = ""
        if i["tls_seen"] == 0:
            warn = '<p class="note">This connection fingerprint was never seen here in the days before. It can be an attacker\'s program, but a new browser version or a new app looks the same.</p>'
        if on.ua == "-":
            warn += '<p class="note">AWS does not say how it treats a missing browser name. Check that the count goes up before you rely on this rule.</p>'
        if a.rule:
            head = f"<h3>A rule that counts this traffic</h3><p>{'It counts a request when all of these are true' if parts.count('<li>') > 1 else 'It counts a request when'}:</p><ul>{parts}</ul>{star}"
        else:
            where = f"<p>It looks only at requests where:</p><ul>{parts}</ul>{star}" if parts else ""
            warn += '<p class="note">People who share one address, such as an office or a school, are counted together. Watch the count for a few days before you do more with it.</p>'
            if a.limit.header:
                warn += f'<p class="note">Cloudflare puts the visitor\'s address in the {a.limit.header} header. Keep your site closed to everybody else, with Cloudflare Tunnel or with Authenticated Origin Pulls and your own certificate. Somebody who reaches it another way can make up that address.</p>'
            head = f"<h3>A limit that counts this traffic</h3><p>It counts requests over the limit: <b>{most(a.limit)}</b>.</p>{where}<p>{outside(a.limit, show)}</p>"
        word = "Rule" if a.rule else "Limit"
        return f"""{head}
<p>{tried(a)}</p>{warn}
<details><summary>{word} for AWS WAF</summary><p>It only counts. <a href="#try">How to try it</a> is below. It is also saved as <code>rules/{i['name']}.json</code>, and as Terraform code in <code>rules/{i['name']}.tf</code>.</p>
<button type="button" class="copy">Copy</button><pre>{escape(i['aws'])}</pre></details>"""

    def steps(self):
        if not any(i["aws"] for i in self.items):
            return ""
        return """<section id="try"><h2>How to try a rule or a limit</h2><ol>
<li>Copy the AWS rule from its burst above. AWS calls a limit a rate-based rule.</li>
<li>In the AWS console, open AWS WAF and choose your web ACL. The newer console calls it a protection pack. Web ACLs for CloudFront are listed as global, in US East (N. Virginia).</li>
<li>Go to its rules, add a custom rule, choose the JSON editor and paste the rule.</li>
<li>Each rule in a web ACL needs its own <code>Priority</code> number, and AWS checks the lowest first. Pick a free number, if you can lower than your other rules, so that this one sees every request. A web ACL can hold 10 limits.</li>
<li>Keep the action on Count and save. Nothing is blocked.</li>
<li>Later, open the web ACL's sampled requests and choose the rule by name. It shows some of the requests from the last 3 hours that the rule counted. The full count is in CloudWatch, as <code>CountedRequests</code> under the rule's name.</li>
<li>Look at the pages and browsers in there on a few different days. If you see pages that your real visitors use, or a service you know, delete the rule.</li>
<li>If you would be happy to lose everything it counted, you can change its action in AWS. Challenge checks that the visitor is a real browser, and costs extra. It also stops apps and programs that call your site, because they cannot pass the check. Block stops everything the rule matches. If something then goes wrong, set it back to Count. Not sure? Leave it on Count.</li>
</ol></section>"""

    def limit(self):
        head = "<section><h2>Compared with a simple limit</h2>"
        if not self.can_compare:
            return head + "<p>These logs do not say which requests failed, so there is nothing to compare with.</p></section>"
        caught = sum(1 for i in self.items if i["stopped"])
        total, rows = self.limit_only
        text = f"<p>The usual simple defence blocks a visitor for {compare.HOURS} hours after more than {compare.LIMIT} failed requests in {compare.MINUTES} minutes. "
        text += f"It would have stopped at least part of {caught} of the {count(len(self.items), 'burst')} above.</p>" if self.items else "</p>"
        text += f"<p>It would also have blocked {count(total, 'visitor')} that this tool did not flag at all.</p>" if total else "<p>It would not have blocked anyone that this tool did not flag.</p>"
        if rows:
            cells = "".join(f"<tr><td>{r['at']:%d %b %H:%M}</td><td>{r['requests']:,}</td><td>{r['failed']:,}</td><td>{escape(review.clean(r['browser']))}</td><td>{escape(review.clean(r['page']))}</td></tr>" for r in rows)
            which = "That visitor" if total == 1 else "Those visitors" if total == len(rows) else f"The {len(rows)} busiest of them"
            text += f"<table class=\"wide\"><caption>{which}, without addresses. If one was an attack, this tool missed it.</caption><thead><tr><th>From (UTC)</th><th>Requests</th><th>Failed</th><th>Browser name</th><th>Page asked for most</th></tr></thead><tbody>{cells}</tbody></table>"
        return head + text + "</section>"

    def finish(self):
        use = "".join(f'<label><input type="radio" name="use" value="{v}"> {w}</label>' for v, w in (("yes", "Yes"), ("maybe", "Maybe"), ("no", "No")))
        return f"""<section id="send"><h2>Send back your scores</h2>
<fieldset><legend>Would you keep using this?</legend>{use}</fieldset>
<p id="left" aria-live="polite"></p>
<button type="button" id="save">Save scores</button>
<p>This saves <code>scores.json</code> in your downloads. It has counts and your answers, and no addresses, pages, browser names or site name. It goes nowhere until you send it yourself.</p>
<details><summary>See everything in the file</summary><pre id="preview"></pre></details></section>"""
