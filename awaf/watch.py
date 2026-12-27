"""`awaf watch`: checks the newest logs every 5 minutes and tells the person when an attack starts (2026-12-26)."""
import json
import pathlib
import shutil
import time
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta

from . import alerts, aws_logs, aws_rules, aws_setup, detect, findings, output, places, proxies, report, review, rules, run, stopping
from .kept import ITEM_DAYS, TEN, damaged, midnight
from .messages import Stop
from .waiting import Waits

EVERY, HOUR, LATE = timedelta(minutes=5), timedelta(hours=1), timedelta(days=1)
OFF, GIVE_UP = timedelta(minutes=30), timedelta(days=1)
ACCESS_SILENT = timedelta(hours=25)
FETCH_DAYS = 8
BURSTS_AN_HOUR, AI_A_DAY = 6, 50
AI_A_CHECK = 240
RETRY = "It tries again every 5 minutes."
PERMISSIONS = "Run `awaf permissions` to see what it needs to read. " + RETRY
SIGN_IN = "Sign in to AWS again on the computer that runs `awaf watch`. It carries on by itself."
NEEDS_SIGN_IN = ("no_sign_in", "sign_in_expired", "no_profile", "no_profiles", "wrong_account")


@dataclass
class Problem:
    name: str
    what: str
    then: str = RETRY


# A full disk or a closed window must not stop the messages.
def quietly(do):
    def done(*args, **kw):
        try:
            return do(*args, **kw)
        except (OSError, ValueError):
            return None
    return done


def utc_now():
    return datetime.now(UTC).replace(tzinfo=None)


# Nobody is there to answer a question while it is watching.
def never(question, options, otherwise):
    raise otherwise


class Login:
    def __init__(self, profile, account, firewall):
        self.profile, self.account, self.firewall = profile, account, firewall
        self.found, self.day = None, None

    def __call__(self, now):
        if not self.found or self.day != now.date():
            aws, account = aws_setup.sign_in(self.profile, never)
            if account != self.account:
                raise Stop("wrong_account", now=account, account=self.account)
            self.found = aws, account, aws_setup.pick_firewall(aws_setup.firewalls(aws, account), self.firewall, never)
            self.day = now.date()
        return self.found

    def drop(self):
        self.found = None


class Later:
    """Starts the AI when the first burst needs it, so a failed AI sign-in never stops the watching."""

    def __init__(self, make):
        self.make, self.ask = make, None

    def __call__(self, con, alert):
        try:
            self.ask = self.ask or self.make()
        except Stop as stop:
            return review.Verdict(review.NOT_REVIEWED, why=stop.what)
        return self.ask(con, alert)


def pack_flag(flag):
    return asdict(flag) | {"window": flag.window.isoformat(), "since": flag.since and flag.since.isoformat()}


# JSON turns tuples into lists. Versions before 0.3 saved fewer fields.
def unpack_flag(x):
    since, match = x.get("since"), x.get("match")
    return detect.Flag(**(x | {
        "window": datetime.fromisoformat(x["window"]), "since": datetime.fromisoformat(since) if since else None,
        "because": tuple(x.get("because", ())), "match": (match[0], list(match[1])) if match else None}))


def unpack_rule(x):
    return rules.Rule(**(x | {"paths": tuple(x["paths"]), "parts": tuple(tuple(p) for p in x.get("parts", ())), "listed": tuple(x.get("listed", ()))}))


def pack_replay(rep):
    return {k: v for k, v in asdict(rep).items() if k != "refused" or v}


def unpack_replay(x):
    return rules.Replay(**(x | ({"refused": unpack_rule(x["refused"])} if x.get("refused") else {})))


def unpack_limit(x):
    return rules.Limit(**(x | {"on": unpack_rule(x["on"]), "outside": tuple(x["outside"])}))


SAME = ("n", "name", "summary", "stopped", "aws", "tls_seen", "review", "older")


def pack(item):
    a = item["alert"]
    return json.dumps({k: item[k] for k in SAME} | {
        "flag": pack_flag(a.flag), "again": [pack_flag(f) for f in a.again], "stages": [pack_flag(f) for f in a.stages],
        "rule": asdict(a.rule) if a.rule else None, "limit": asdict(a.limit) if a.limit else None,
        "replay": pack_replay(a.replay) if a.replay else None, "history_days": a.history_days, "held": a.held} | ({} if a.codes is None else {"codes": a.codes}), default=float)


def unpack(text):
    x = json.loads(text)
    flag = unpack_flag(x["flag"])
    alert = run.Alert(
        flag.window + TEN, flag, unpack_rule(x["rule"]) if x["rule"] else None, unpack_replay(x["replay"]) if x["replay"] else None, x["history_days"],
        unpack_limit(x["limit"]) if x.get("limit") else None, [unpack_flag(f) for f in x["again"]], held=x["held"], stages=[unpack_flag(f) for f in x.get("stages", ())], codes=x.get("codes"))
    return {k: x[k] for k in SAME} | {"alert": alert}


# What happens to a burst: a message now, or a line in the daily message.
def way(item):
    return "held" if item["alert"].held else "small" if report.small(item) else "told"


# The longest quiet time of the past week, in minutes, so a small site is not called silent every night.
def longest_gap(con):
    return con.execute("""SELECT coalesce(max(epoch(t - before)) / 60, 0) FROM (SELECT t, lag(t) OVER (ORDER BY t) AS before
        FROM (SELECT DISTINCT time_bucket(INTERVAL 5 MINUTE, ts) AS t FROM events))""").fetchone()[0]


class Watcher:
    def __init__(self, open_kept, login, folder, out, find_places, ai=None, now=utc_now, clock=time.monotonic, sleep=stopping.sleep, say=print, on_error=lambda e: None,
                 label=None, log=None, passed_on=None, told=lambda kept: None, count=lambda name, by=1: None, mends=False):
        self.open_kept, self.login, self.new, self.out = open_kept, login, pathlib.Path(folder) / "new", pathlib.Path(out).resolve()
        self.find_places, self.ai, self.now, self.clock, self.sleep, self.say, self.on_error = find_places, ai, now, clock, sleep, quietly(say), quietly(on_error)
        self.label, self.log, self.passed_on, self.told, self.count, self.mends = label, log or output.Log(self.say), passed_on, told, count, mends
        self.places, self.kept, self.shouted = find_places(), open_kept(), None
        self.base_day: datetime | None = None
        self.base_made: datetime | None = None
        self.load()

    def load(self):
        k, self.seen = self.kept, {}
        start = k.time("start")
        self.site = review.clean(self.label or report.site_name(k.get("site")))
        self.who = self.passed_on.who if self.passed_on else findings.who(k)
        logs = aws_logs.Logs(k.con, k.get("site"), midnight(start), 1, k.get("notes", []), k.get("facts"))
        self.page = report.Report(logs, self.out, ai=self.careful if self.ai else None, live=start)
        self.saved = dict(k.con.execute("SELECT n, value FROM alerts ORDER BY n").fetchall())
        self.page.items = [unpack(text) for text in self.saved.values()]
        self.alerts = [i["alert"] for i in self.page.items]
        by_number = {i["n"]: i["alert"] for i in self.page.items}
        for item in self.page.items:
            item["alert"].older = by_number.get(item["older"])
            item["no_limit"] = proxies.no_limit(logs.facts)
            if item["aws"] and not (self.out / "rules" / f"{item['name']}.json").exists():
                self.page.save_rule(item["name"], item["aws"])
        self.number, self.waits = k.get("number", 0), Waits(k, pack_flag, unpack_flag)
        if not (self.base_day and self.base_made and k.put_back(self.base_day, self.base_made)):
            self.base_day, self.base_made = None, start

    # For a run that closes the database between two checks. What is normal takes minutes to work out on a busy site.
    def put_by(self):
        if self.base_day and self.kept.time("normal_made") != self.base_made:
            self.kept.put_by(self.base_day, self.base_made)

    def loop(self):
        while True:
            began = self.clock()
            self.once()
            self.sleep(max(0, EVERY.total_seconds() - (self.clock() - began)))

    def once(self):
        """One check. True when nothing got in its way."""
        now = self.now().replace(microsecond=0)
        try:
            self.check(now)
        except Exception as error:  # noqa: BLE001 - the watching must go on, and people are told
            stopping.check()
            self.recover(error, now)
        return not any(self.seen.values())

    def check(self, now):
        self.at, self.seen, self.ai_time, self.closed = now, {"unexpected": None}, 0, None
        self.settings()
        if not self.kept.get("hello"):
            self.kept.together(self.hello, now)
        self.time_off(now)
        read = self.fetch(now)
        self.count("read", read)
        found = self.score(now)
        self.more(now)
        self.silence(now)
        self.tidy(now)
        self.write(now)
        self.daily(now)
        self.deliver(now)
        self.kept.together(self.settle, now)
        self.deliver(now)
        if not any(self.seen.values()):
            self.log("check", f"{now:%d %b %H:%M} UTC: read {read:,} new requests. {report.count(found, 'new burst') if found else 'Nothing new'}.", read=read, bursts=found, newest_log=self.kept.get("newest_firewall"))
        elif self.log.lines:
            self.log("check", "This check ran into a problem: " + " ".join(p.what for p in self.seen.values() if p), "warning", read=read, bursts=found, newest_log=self.kept.get("newest_firewall"))

    def settings(self):
        try:
            self.places, self.seen["settings"] = self.find_places(), None
        except Stop as stop:
            self.seen["settings"] = Problem(stop.name, stop.what, "Run `awaf alerts` to set the places up again. Until then the last good settings are used.")

    def hello(self, now):
        self.tell(alerts.started(self.site, self.out, now, self.kept.time("next_daily"), bool(self.ai)))
        self.kept.set(hello=True)

    def time_off(self, now):
        last = self.kept.time("last_check")
        if last and now - last > OFF:
            self.bump("off", round((now - last).total_seconds() / 60))
        self.kept.set(last_check=now)

    def tell(self, m, but=None):
        self.log("message", f"\n{m['title']}\n{places.text(m)}\n", kind=m["kind"], severity=m["severity"])
        for place in self.places:
            if place != but and places.wants(place, m["kind"]):
                self.kept.post(place, m, self.at)

    def bump(self, name, by=1):
        stats = self.kept.get("stats", {})
        self.kept.set(stats=stats | {name: stats.get(name, type(by)()) + by})

    def fetch(self, now):
        k, before = self.kept, self.kept.get("read", 0)
        fetched, today = k.time("fetched") or now, now.date()
        first = max(min(today, fetched.date()) - timedelta(days=1), today - timedelta(days=FETCH_DAYS))
        days = [first + timedelta(days=n) for n in range((today - first).days + 1)]
        shutil.rmtree(self.new, ignore_errors=True)
        try:
            aws, account, firewall = self.login(now)
            no_firewall, self.closed, left_out = aws_setup.fetch_new(aws, account, firewall, aws_logs.short_site(k.get("site")), days, now.replace(tzinfo=UTC), self.new, k.loaded())
        except Stop as stop:
            self.cannot_read(stop)
            return 0
        self.seen |= {"disk": None, "aws": None}
        if no_firewall:
            self.cannot_read(no_firewall)
        bad = k.add(self.new, today)
        shutil.rmtree(self.new, ignore_errors=True)
        if bad:
            self.bump("damaged", len(bad))
        if k.unread:
            self.bump("lines", k.unread)
        self.unread(len(bad), k.unread, left_out, now)
        k.set(fetched=now)
        return k.get("read", 0) - before

    def cannot_read(self, stop):
        self.login.drop()
        then = SIGN_IN if stop.name in NEEDS_SIGN_IN else PERMISSIONS if stop.name == "no_permission" else RETRY
        self.seen["disk" if stop.name == "disk_full" else "aws"] = Problem(stop.name, stop.what, then)

    def unread(self, files, lines, left_out, now):
        self.count("files", files)
        self.count("lines", lines)
        if files or lines:
            what = " and ".join(report.count(n, word) for n, word in ((files, "log file"), (lines, "log line")) if n)
            self.log("unread", f"{now:%d %b %H:%M} UTC: awaf could not read {what}. {'It was' if files + lines == 1 else 'They were'} left out.", "warning", files=files, lines=lines)
        notes = self.page.logs.notes
        new = [n for n in left_out if n not in notes]
        for n in new:
            self.log("left_out", f"{n['what']} {n['next']}", "warning")
        if new or not left_out and any(n["name"] == "access_parquet" for n in notes):
            notes[:] = [n for n in notes if n["name"] != "access_parquet"] + left_out
            self.kept.set(notes=notes)

    def score(self, now):
        k, before = self.kept, self.number
        waiting, oldest, done = k.dirty(now - EVERY), now - LATE, k.time("scored_to")
        too_old = [w for w in waiting if w < oldest]
        if too_old:
            k.together(self.skip, too_old, oldest, done, now)
        due = self.waits.over(now, self.codes_come())
        for w in sorted({*waiting, *due}):
            if w >= oldest or w in due:
                try:
                    self.block(w, now)
                except Exception as error:
                    stopping.check()
                    if self.mends and damaged(error):
                        raise
                    # One block that cannot be checked must not hide the attacks after it.
                    problem = self.unexpected(error)
                    self.reopen()
                    self.seen["unexpected"] = problem
        self.count("bursts", self.number - before)
        return self.number - before

    def skip(self, blocks, oldest, done, now):
        self.kept.con.execute("DELETE FROM dirty WHERE w < ?", [oldest])
        missed = [w for w in blocks if not done or w >= done]
        if missed:
            self.tell(alerts.missed(missed[0], missed[-1] + TEN, self.site, now))

    # Late logs also change what is normal, so the baseline is made again, but not more than once an hour.
    def baseline(self, day, now):
        changed = self.kept.time("changed_since")
        if self.base_day != day or changed and changed < day and now - self.base_made >= HOUR:
            bursts = [f for a in self.alerts if not a.held for f in (a.flag, *a.again)]
            self.base = detect.build_baseline(self.kept.con, day, bursts=bursts)
            self.base_day, self.base_made = day, now
            self.kept.set(changed_since=None)
        return self.base

    def block(self, w, now):
        con, base = self.kept.con, self.baseline(midnight(w), now)
        self.page.logs.facts = self.kept.get("facts")
        found, wait = detect.merge(con, detect.score_range(con, w, w + TEN, base)), self.waits.at(w, now, self.codes_come())
        found += wait.lost(con, found, self.same)
        for a in self.alerts:
            a.again = [f for f in a.again if f.window != w]
            if a.flag.window < w:
                a.stages = [f for f in a.stages if f.window != w]
        here, seen, fresh = [i for i in self.page.items if i["alert"].flag.window == w], set(), []  # type: tuple[list, set, list]
        new: dict = {"told": [], "held": [], "small": []}
        for flag in found:
            item = next((i for i in here if (way(i) != "told" or run.covers(i["alert"], flag, run.BIGGER)) and self.same(i["alert"].flag, flag)), None)
            if not item:
                fresh.append(flag)
            elif item["n"] not in seen:
                seen.add(item["n"])
                before = way(item)
                item = self.again(item, flag, base, wait)
                if before not in ("told", way(item)):
                    new[way(item)].append(item)
        fits = aws_rules.fits_for(self.page.logs.facts)
        for a in wait.judge(con, fresh, self.alerts, base["days"], lambda flags: run.judge_all(con, flags, self.alerts, base, fits, run.BIGGER)):
            self.number += 1
            item = self.page.add(con, a, n=self.number)
            new[way(item)].append(item)
        # A part scored again can come back to an alert that had taken it over from an earlier one.
        for a in self.alerts:
            a.stages = list({(f.window, f.kind, *sorted(f.keys.items())): f for f in a.stages}.values())
        self.kept.together(self.save, w, new, now, wait)
        for f in wait.news(self.same):
            self.log("waiting", f"{now:%d %b %H:%M} UTC: a burst of {report.count(f.n, 'request')} from {report.count(f.facts['clients'], 'visitor')} looks like somebody who only reads pages. awaf waits for the answer codes from your access logs, 60 minutes at most, before it asks the AI.")

    # After late logs the same burst can be described a little differently.
    def same(self, old, flag):
        if (old.since is None) != (flag.since is None):
            return False
        table, cond, vals = detect.inside(flag)
        mine, values = old.sql()
        return self.kept.con.execute(f"SELECT coalesce(avg(coalesce({mine}, false)::INT), 0) FROM {table} WHERE {cond}", [*values, *vals]).fetchone()[0] >= 0.5

    def again(self, item, flag, base, wait):
        """A burst that is in the report already, scored again with newer logs."""
        con, a = self.kept.con, item["alert"]
        others = [x.rule for x in self.alerts if x.rule and x is not a]
        # The place in a longer attack was found once and stays.
        flag = replace(flag, role=flag.role or a.flag.role, because=flag.because or a.flag.because)
        if way(item) != "told":
            if a.flag == flag or a.held and flag.n <= 1.2 * a.flag.n and abs(flag.facts["errors"] - a.flag.facts["errors"]) < 0.1:
                # CloudFront's answer codes come later, and the owner's question needs them.
                if a.held and item["summary"].get("share_with_a_known_status", 1) < 0.9:
                    self.page.refresh(con, item, a.flag)
                return item
            before = vars(a).copy()
            a.flag, a.held, a.older = flag, False, None
            self.advise(a, flag, base, others)
            if not a.small and wait.holds(con, a, base["days"]):
                vars(a).update(before)
                return item
            self.page.drop([item])
            item = self.page.add(con, a, n=item["n"])
            self.page.items.sort(key=lambda i: i["n"])
            return item
        if a.flag.keys == flag.keys and a.flag != flag:
            self.page.refresh(con, item, flag)
        if not a.advice and not a.older:
            self.advise(a, flag, base, others)
            if a.advice:
                self.page.put_rule(con, item)
                self.bump("rules", [item["n"]])
        return item

    def advise(self, a, flag, base, others):
        advice, a.replay = rules.suggest(self.kept.con, flag, base, others, aws_rules.fits_for(self.page.logs.facts))
        a.limit = advice if isinstance(advice, rules.Limit) else None
        a.rule = None if a.limit else advice

    def save(self, w, new, now, wait):
        k = self.kept
        wait.save(k)
        k.con.execute("DELETE FROM dirty WHERE w = ?", [w])
        k.set(scored_to=max(w + TEN, k.time("scored_to") or w), number=self.number)
        self.save_items()
        for kind in ("held", "small"):
            if new[kind]:
                self.bump(kind, [i["n"] for i in new[kind]])
        if new["told"]:
            self.announce(new["told"], now)

    def save_items(self):
        for item in self.page.items:
            text = pack(item)
            if self.saved.get(item["n"]) != text:
                self.kept.con.execute("INSERT OR REPLACE INTO alerts VALUES (?, ?, ?)", [item["n"], item["alert"].flag.window, text])
                self.saved[item["n"]] = text
                self.pass_on(item)

    def pass_on(self, item):
        if not self.passed_on:
            return
        found = findings.made(item, self.who, way(item))
        marks, key, mark = self.kept.get("findings", {}), str(item["n"]), findings.mark(found)
        update, last = marks.get(key, [0, None])
        if mark != last:
            self.kept.set(findings=marks | {key: [update + 1, mark]})
            self.kept.post(findings.PLACE, {"kind": "finding"} | findings.whole(found, update + 1, self.at), self.at)

    def announce(self, items, now):
        k = self.kept
        sent = [t for t in k.get("burst_times", []) if datetime.fromisoformat(t) > now - HOUR]
        waiting = k.get("more") or {"since": now.isoformat(), "numbers": []}
        for item in items:
            if len(sent) < BURSTS_AN_HOUR:
                sent.append(now.isoformat())
                found = findings.whole(findings.made(item, self.who, "told"), 1, now)
                self.tell(alerts.burst(item, self.site, self.out, now, found["id"] if self.log.lines else None) | {"finding": found})
            else:
                waiting["numbers"].append(item["n"])
        k.set(burst_times=sent, more=waiting if waiting["numbers"] else None)
        self.bump("sent", len(items))

    def more(self, now):
        k, last = self.kept, self.kept.time("more_told")
        waiting = k.get("more")
        if waiting and (not last or now - last >= HOUR):
            items = [i for i in self.page.items if i["n"] in waiting["numbers"]]

            def tell():
                if items:
                    self.tell(alerts.more(items, datetime.fromisoformat(waiting["since"]), self.site, self.out, now))
                k.set(more=None, more_told=now)
            k.together(tell)

    def careful(self, con, alert):
        """Asks the AI, unless that would cost too much or hold the message up."""
        day, used = self.kept.get("ai_used", ["", 0])
        used = used if day == f"{self.at:%Y-%m-%d}" else 0
        if used >= AI_A_DAY:
            return review.Verdict(review.NOT_REVIEWED, why=f"the limit of {AI_A_DAY} AI checks a day is used up")
        if self.ai_time >= AI_A_CHECK:
            return review.Verdict(review.NOT_REVIEWED, why="there were too many bursts at once to wait for the AI")
        self.kept.set(ai_used=[f"{self.at:%Y-%m-%d}", used + 1])
        began = self.clock()
        said = self.ai(con, alert)
        self.ai_time += self.clock() - began
        failed = said.label == review.NOT_REVIEWED
        self.seen["ai"] = Problem("ai", f"The AI could not check the newest burst ({alerts.unlinked(said.why or 'no reason given')}).", "Bursts are still sent, marked as not confirmed. It asks the AI again for the next one.") if failed else None
        return said

    def access_late(self):
        newest, access = self.kept.time("newest_firewall"), self.kept.time("newest_access")
        return bool(newest and access and newest - access > ACCESS_SILENT)

    def codes_come(self):
        k = self.kept
        return bool(self.ai and k.get("has_access") and k.get("newest_access") and not self.closed and not self.access_late())

    def silence(self, now):
        if "aws" not in self.seen or self.seen["aws"]:
            return
        k = self.kept
        newest, access = k.time("newest_firewall"), k.time("newest_access")
        limit = max(HOUR, timedelta(minutes=3 * k.get("longest_gap", 0)))
        self.seen["logs"] = Problem("logs", f"No firewall logs have come in since {newest:%d %b %H:%M} UTC.", "Check that the site is up, and that logging is still on for this web ACL in AWS. " + RETRY) if newest and now - newest > limit else None
        if k.get("has_access"):
            closed = Problem("closed", f"The access logs cannot be read, so failed requests cannot be seen. {self.closed}", PERMISSIONS) if self.closed else None
            self.seen["access"] = closed or (Problem("access", f"No access logs have come in since {access:%d %b %H:%M} UTC, so failed requests cannot be seen.", "Check that access logs are still on in AWS. " + RETRY) if self.access_late() else None)

    def write(self, now):
        logs = self.page.logs
        logs.first_day = max(midnight(self.page.live), midnight(now) - timedelta(days=ITEM_DAYS - 1))
        logs.days = (midnight(now) - logs.first_day).days + 1
        self.page.write(now)
        stuck = next(iter(self.page.unsaved), None)
        self.seen["report"] = Problem("report", f"The report could not be saved: {stuck}", "Close the file if another program has it open, and check the folder and the free space. " + RETRY) if stuck else None

    def daily(self, now):
        k, due = self.kept, self.kept.time("next_daily")
        if now < due:
            return
        stats, items = k.get("stats", {}), {i["n"]: i for i in self.page.items}
        held, small = ([alerts.brief(items[n]) for n in stats.get(kind, []) if n in items and way(items[n]) == kind] for kind in ("held", "small"))
        unasked = [items[n] for n in dict.fromkeys([*k.get("ask_later", []), *stats.get("held", [])]) if n in items and way(items[n]) == "held"]
        broken = [t["what"] for t in k.get("troubles", {}).values() if t["told"]]
        lines = [f"Still broken: {what}" for what in broken]
        if found := [str(n) for n in stats.get("rules", []) if n in items]:
            lines.append(f"Newer logs made a rule or a limit possible for burst {', '.join(found)}. It is in the report.")
        if stats.get("damaged"):
            lines.append(f"Skipped {report.count(stats['damaged'], 'damaged log file')}.")
        if stats.get("lines"):
            lines.append(f"Could not read {report.count(stats['lines'], 'log line')}. They were left out.")
        lines += [n["what"] for n in self.page.logs.notes if n["name"] == "access_parquet"]
        if stats.get("off"):
            lines.append(f"The watcher was off for {report.length(stats['off'])} in total.")
        while due <= now:
            due += LATE

        def tell():
            self.tell(alerts.daily({"requests": k.get("read", 0) - stats.get("read", 0), "sent": stats.get("sent", 0), "held": held, "yours": [i for i in unasked if report.yours(i)], "small": small, "lines": lines, "open": broken}, self.site, self.out, now))
            k.set(next_daily=due, stats={"read": k.get("read", 0)}, ask_later=[i["n"] for i in unasked if report.yours_later(i)])
        k.together(tell)

    def deliver(self, now):
        self.keep_told()
        waiting = {}
        for n, place, m, tries, added in self.kept.due(now):
            if place not in self.places and not (place == findings.PLACE and self.passed_on):
                self.kept.sent(n)
                continue
            name = places.NAMES.get(place, "The findings file")
            if place not in waiting:
                try:
                    if place == findings.PLACE:
                        self.passed_on.send(m)
                    else:
                        places.send(place, self.places[place], m)
                        self.count(f"sent:{place}")
                    self.kept.sent(n)
                    self.seen.setdefault(f"send:{place}", None)
                    continue
                except places.Failed as failed:
                    self.count(f"failed:{place}")
                    if failed.arrived:
                        self.kept.sent(n)
                        self.seen[f"send:{place}"] = Problem("partly", f"{name}: {str(failed).rstrip('.')}.", "Check the addresses with `awaf alerts`.")
                        continue
                    waiting[place] = timedelta(seconds=failed.wait) if failed.wait else min(EVERY * 2 ** min(tries, 5), HOUR)
                    self.seen[f"send:{place}"] = Problem("send", f"{name} did not take a message: {str(failed).rstrip('.')}.", "It keeps trying for a day. The bursts are in the report too.")
            if now - added >= GIVE_UP:
                self.kept.sent(n)
            else:
                self.kept.again(n, now + waiting[place])
        self.keep_told()

    def keep_told(self):
        try:
            self.told(self.kept)
        except OSError as e:
            self.seen["saved"] = Problem("saved", f"awaf cannot write its small files in {self.new.parent} ({e.strerror}).", "Check the free space and who may write there. Watching goes on.")
        else:
            self.seen.setdefault("saved", None)

    # One bad check is often over by itself, so a problem is told the second time in a row.
    def settle(self, now):
        gone = {f"send:{p}" for p in places.NAMES if p not in self.places} | (set() if self.passed_on else {f"send:{findings.PLACE}"}) | (set() if self.ai else {"ai"})
        troubles = {kind: old for kind, old in self.kept.get("troubles", {}).items() if kind not in gone}
        for kind, problem in self.seen.items():
            old, but = troubles.get(kind) or {"name": None, "times": 0, "told": None, "what": None}, kind.partition(":")[2]
            site = old.get("site") or self.site
            if not problem:
                if old["told"]:
                    self.tell(alerts.fixed(kind, old["what"], site, now))
                troubles.pop(kind, None)
                continue
            times, told, what = old["times"] + 1 if old["name"] == problem.name else 1, old["told"], old["what"]
            if times >= 2 and told != problem.name:
                self.tell(alerts.trouble(kind, problem.what, problem.then, site, now), but=None if problem.name == "partly" else but)
                told, what = problem.name, problem.what
            elif times == 1:
                self.log("problem", f"{now:%d %b %H:%M} UTC: {problem.what} {problem.then}", "warning", kind=kind, name=problem.name)
            # The site stays the one the message was sent with, because an incident is closed by its name.
            troubles[kind] = {"name": problem.name, "times": times, "told": told, "what": what, "now": problem.what, "since": old.get("since") or f"{now:%Y-%m-%dT%H:%M:%S}"} | ({"site": site} if told else {})
        self.kept.set(troubles=troubles)

    def unsent(self):
        """What went wrong at each place that took no message since, and when that began."""
        return [(x["now"], x["since"]) for kind, x in self.kept.get("troubles", {}).items() if kind.startswith("send:") and x.get("since")]

    def tidy(self, now):
        k, today = self.kept, now.date().isoformat()
        if k.get("tidied") == today:
            return
        old = [i for i in self.page.items if i["alert"].flag.window < now - timedelta(days=ITEM_DAYS)]
        self.page.drop(old)
        self.alerts = [i["alert"] for i in self.page.items]
        for item in old:
            self.saved.pop(item["n"], None)
        k.forget_old(now)
        self.waits.forget(k, now - timedelta(days=ITEM_DAYS))
        if k.con.execute("SELECT count(asn) FROM events").fetchone()[0]:
            self.page.logs.notes[:] = [n for n in self.page.logs.notes if n["name"] != "no_networks"]
        gone = {str(i["n"]) for i in old}
        k.set(tidied=today, longest_gap=longest_gap(k.con), notes=self.page.logs.notes, findings={n: mark for n, mark in k.get("findings", {}).items() if n not in gone})

    def unexpected(self, error):
        self.count("errors")
        file = self.on_error(error)
        return Problem(type(error).__name__, f"Something went wrong inside awaf ({type(error).__name__}).", (f"The details are in {file}. " if file else "") + RETRY)

    def reopen(self):
        seen = self.seen
        self.kept.con.close()
        self.kept = self.open_kept()
        self.load()
        self.seen = seen

    def recover(self, error, now):
        if self.mends and damaged(error):
            raise Stop("kept_damaged", folder=self.new.parent) from error
        problem = self.unexpected(error)
        try:
            self.reopen()
            self.at, self.seen = now, {"unexpected": problem}
            self.kept.together(self.settle, now)
            self.deliver(now)
        except Exception as worse:
            stopping.check()
            if self.mends and damaged(worse):
                raise Stop("kept_damaged", folder=self.new.parent) from worse
            if isinstance(worse, Stop):
                problem = Problem(worse.name, worse.what, worse.next)
            self.seen = {"unexpected": problem}
            self.shout(problem, now)

    # The queue is in the database, so when that is broken the message goes out without it.
    def shout(self, problem, now):
        if self.shouted and now - self.shouted < HOUR:
            return
        self.shouted, m = now, alerts.trouble("unexpected", problem.what, problem.then, self.site, now)
        self.log("message", f"\n{m['title']}\n{places.text(m)}\n", kind=m["kind"], severity=m["severity"])
        for place, x in self.places.items():
            try:
                places.send(place, x, m)
                self.count(f"sent:{place}")
            except places.Failed as failed:
                self.count(f"failed:{place}")
                self.log("problem", f"{places.NAMES[place]} did not take the message: {failed}", "warning")
