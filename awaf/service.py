"""Keeps `awaf watch` going for one or more firewalls: they take turns, and one that fails never stops the others (2026-12-27)."""
import argparse
import contextlib
import os
import pathlib
import time
from datetime import timedelta
from typing import Any

import duckdb

from . import alerts, findings, health, lock, metrics, output, places, review, settings, stopping, told
from . import watch as live
from .kept import damaged
from .messages import Stop

DAMAGE = ("kept_damaged", "kept_newer", "kept_breaks")
# While one of these is open, an attack can go by without a message although AWS answers.
UNWATCHED = ("logs", "unexpected")
LONGEST = 1800
clock = time.monotonic


# With a settings file its word counts, also when it no longer names a profile.
def profile(args, kept):
    return args.profile if args.settings else args.profile or kept


class Keeper:
    """One firewall: its folder, its lock, its watcher, and what the outside may know about it."""

    def __init__(self, args, service):
        self.args, self.service = args, service
        self.label, name, account = (getattr(args, key, None) for key in ("label", "name", "account_name"))
        self.about = {"firewall": name} | ({"account": account} if account else {}) if name else {}
        self.log = output.Log(service.say, service.lines, f"{self.label}: " if service.several else "")
        self.folder: Any = None
        self.lock: Any = None
        self.watcher: Any = None
        self.old: Any = None
        self.wait: float | None = None
        self.note: dict[str, Any] = self.names(self.state.name if self.state else args.firewall or "")
        self.mending, self.open_now, self.spoken, self.tried = False, False, False, False

    def names(self, own):
        return {"label": self.label or own, "name": self.about.get("firewall", own), "account": self.about.get("account")}

    @property
    def state(self):
        return pathlib.Path(self.args.state) if getattr(self.args, "state", None) else None

    def places(self):
        return settings.find_places(*self.args.tables) if self.service.settings else places.chosen()

    def hold(self, folder):
        """Makes sure no other run uses this folder. `awaf health` looks at the lock for a moment, so this tries for 2 seconds."""
        folder = pathlib.Path(folder)
        if self.lock:
            return
        for _ in range(20):
            if taken := lock.take(folder):
                break
            time.sleep(0.1)
        else:
            # Numbers that go back to 0 look like a restart to Prometheus.
            self.note["counts"] = health.read(folder).get("counts") or {}
            raise Stop("watch_running", name=folder.name)
        self.lock, self.folder, so_far, old = taken, folder.resolve(), self.note, health.read(folder)
        self.note = old | self.names(folder.name) | {"once": bool(self.args.once)}
        self.note |= {"trouble": (old.get("trouble") or {}) | (so_far.get("trouble") or {}), "waiting": [*(old.get("waiting") or []), *so_far.get("waiting", [])]}
        # Without this, the time before a restart would count as part of the first check.
        self.mark(starting=health.behind(old, live.utc_now()))

    def mark(self, **facts):
        self.note |= {"alive": f"{live.utc_now():%Y-%m-%dT%H:%M:%S}"} | facts
        if self.lock:
            try:
                health.write(self.folder, self.note)
            except OSError as e:
                self.service.trouble("health", f"awaf cannot write {self.folder / health.NAME} ({e.strerror}), so `awaf health` shows old facts. Watching goes on.")

    def count(self, name, by=1):
        counts = self.note.setdefault("counts", {})
        counts[name] = counts.get(name, 0) + by

    def open(self, path):
        k = self.service.open(path, self.args)
        if not k and (path.parent / told.NAME).is_file() and self.note.get("state") not in health.BUSY:
            raise Stop("kept_damaged", folder=path.parent)
        return k

    def busy(self):
        """Called when the past week is copied, which can take hours."""
        self.mark(state="mending" if self.mending else "setting up")
        self.recall()

    def as_before(self, args):
        """The words to set up the same watcher again. The person already agreed to them the first time."""
        self.recall()
        have = (self.old or {}).get("settings")
        if not have:
            return args
        return argparse.Namespace(**vars(args) | {"firewall": have["firewall"], "site": args.site or have.get("asked"), "profile": profile(args, have.get("profile")), "yes": True})

    def recall(self):
        if self.old:
            return
        try:
            self.old = told.read(self.folder)
        except ValueError:
            bad = self.folder / f"told.damaged-{live.utc_now():%Y%m%d-%H%M%S}.json"
            (self.folder / told.NAME).replace(bad)
            self.log("problem", f"The small file with what was already told is damaged. It is now {bad}. Old bursts may be told again.", "warning")

    def give_back(self, kept):
        if self.old and self.old["settings"].get("firewall") == kept.get("firewall"):
            told.give_back(kept, self.old)
            kept.set(**{key: self.old["settings"].get(key) for key in ("ai", "bedrock", "out")})
        self.old = None

    def hooks(self, kept):
        who = findings.who(kept) | self.about
        out = findings.Out(who, self.service.findings, self.log if self.log.lines else None) if self.service.findings or self.log.lines else None
        return {"label": self.label, "log": self.log, "passed_on": out, "told": told.Told(self.folder), "count": self.count, "mends": True}

    def meanwhile(self):
        self.service.others(self)

    def turn(self):
        """One check of this firewall. True when all went well."""
        if self.wait and clock() < self.wait:
            return False
        before = self.log.now_about(self.about)
        try:
            self.send_waiting()
            try:
                fine = self.check()
            except Exception as error:
                stopping.check()
                if not damaged(error) and not (isinstance(error, Stop) and error.name in DAMAGE):
                    raise
                fine = self.mend(error)
            self.mending = False
            self.over("state")
            self.over("start")
            self.wait = None
            return fine
        except Exception as error:
            stopping.check()
            alone = not self.service.settings and not self.service.first
            self.failed(error, alone)
            if alone or isinstance(error, Stop) and error.name == "copy_said_no":
                raise
            return False
        finally:
            self.rest()
            self.log.now_about(before)

    def check(self):
        if not self.watcher:
            if self.state:
                self.hold(self.state)
            if self.service.several:
                self.service.say(f"\n{self.label}")
            self.watcher = self.service.make(self.args, self)
            self.open_now = True
            self.service.started(self.watcher)
        elif not self.open_now:
            k = self.open(self.folder / health.STATE)
            if not k:
                raise Stop("kept_damaged", folder=self.folder)
            self.watcher.kept, self.open_now = k, True
            self.watcher.load()
        fine = self.watcher.once()
        # Not in `rest`, because a check that was cut off has not seen everything.
        self.note["unwatched"] = self.unwatched(self.watcher)
        return fine

    def unwatched(self, w):
        """What each open problem of these kinds is, since when, and how many checks in a row saw it. What this check could not find out stays."""
        found = dict(self.note.get("unwatched") or {})
        for kind in w.seen.keys() & set(UNWATCHED):
            old, problem = found.pop(kind, None) or {"since": f"{w.at:%Y-%m-%dT%H:%M:%S}", "times": 0}, w.seen[kind]
            if problem:
                found[kind] = old | {"what": problem.what, "then": problem.then, "times": old["times"] + 1}
        return found

    def mend(self, error):
        """Moves the damaged file away, reads the past week again, and puts back what was already told."""
        now, last = live.utc_now(), health.when(self.note.get("mended"))
        self.close()
        self.watcher = None
        if last and now - last < live.LATE:
            raise Stop("kept_breaks", folder=self.folder) from error
        self.old = None
        self.recall()
        bad = self.folder / f"watch.damaged-{now:%Y%m%d-%H%M%S}.duckdb"
        for end in (".wal", ""):
            with contextlib.suppress(FileNotFoundError):
                (self.folder / (health.STATE + end)).replace(f"{bad}{end}")
        self.mending = True
        what = "The kept logs were from a newer version of awaf." if isinstance(error, Stop) and error.name == "kept_newer" else "The kept logs on disk were damaged."
        known = "Bursts you were told about are not sent again." if self.old else "What was told before is not known any more, so this starts afresh from now."
        then = f"awaf reads the past week again and goes on by itself. {known} The old file is now {bad}. It holds your visitors' addresses, so delete it when you do not need it."
        self.mark(state="mending", mended=f"{now:%Y-%m-%dT%H:%M:%S}", problems=[what])
        self.told("state", "damaged", what, then, now)
        self.args = argparse.Namespace(**vars(self.args) | {"state": str(self.folder), "firewall": self.args.firewall or self.folder.name, "yes": True})
        return self.check()

    # One failure is often over by itself, so it is told the second time in a row, as inside the watcher.
    def failed(self, error, alone):
        now = live.utc_now()
        if isinstance(error, Stop):
            name, what, then = error.name, error.what, error.next
        else:
            self.count("errors")
            file = self.service.save_error(error)
            name, what, then = type(error).__name__, f"Something went wrong inside awaf ({type(error).__name__}).", f"The details are in {file}." if file else ""
        self.close()
        old = (self.note.get("trouble") or {}).get("start") or {}
        times = old.get("times", 0) + 1 if old.get("name") == name else 1
        # A copy of a whole week should not start again every 5 minutes.
        wait = 0 if self.watcher else min(300 * 2 ** min(times - 1, 3), LONGEST)
        again = f"awaf tries again {'at the next check' if wait <= 300 else f'in {wait // 60} minutes'}."
        self.wait = clock() + wait - 1 if wait else None
        if not alone:
            if times == 1 or not self.spoken or self.log.lines:
                self.spoken = True
                self.log("problem", f"\n{what} {then}{f' {again}' if self.service.first and not self.args.once else ''}\n", "error", name=name)
            if times >= 2 and old.get("told") != name:
                # Without a firewall that is set up, awaf ends after this round.
                ends = "awaf has stopped. Start it again when this is solved."
                after = again if self.service.first else f"If none of the firewalls could be set up, {ends} Otherwise {again}" if self.service.several else ends
                self.told("start", name, what, f"{then} {after}", now, times)
            else:
                self.remember("start", name, old.get("what") if old.get("told") else what, times, old.get("told"))
        self.mark(state="damaged" if name in DAMAGE else "failing", problems=[what])

    def remember(self, kind, name, what, times=1, told=None):
        """Gives the site the first message was sent with, because an incident is closed by its name."""
        known = self.note.get("trouble") or {}
        site = (known.get(kind) or {}).get("site") or self.site()
        self.note["trouble"] = known | {kind: {"name": name, "what": what, "times": times, "told": told} | ({"site": site} if told else {})}
        return site

    def told(self, kind, name, what, then, now, times=1):
        self.tell(alerts.trouble(kind, what, then, self.remember(kind, name, what, times, name), now))

    def over(self, kind):
        old = (self.note.get("trouble") or {}).pop(kind, None)
        if old and old["told"]:
            self.tell(alerts.fixed(kind, old["what"], old.get("site") or self.site(), live.utc_now()))

    def site(self):
        return review.clean(self.label or (self.watcher.site if self.watcher else self.folder.name if self.folder else self.args.firewall or "your site"))

    def tell(self, m):
        """Sends without the database, because that may be the thing that is broken. What does not arrive waits in a small file."""
        self.log("message", f"\n{m['title']}\n{places.text(m)}\n", kind=m["kind"], severity=m["severity"])
        try:
            there = self.places()
        except Stop as stop:
            self.log("problem", str(stop), "error")
            return
        added = f"{live.utc_now():%Y-%m-%dT%H:%M:%S}"
        self.note["waiting"] = [*self.note.get("waiting", []), *([place, m, added] for place in there if places.wants(place, m["kind"]))]
        self.send_waiting()

    def send_waiting(self):
        if not self.note.get("waiting"):
            return
        left, refused, there, now = [], [], self.places(), live.utc_now()
        for place, m, added in self.note["waiting"]:
            if place not in there:
                continue
            try:
                places.send(place, there[place], m)
                self.count(f"sent:{place}")
            except places.Failed as failed:
                self.count(f"failed:{place}")
                what = f"{places.NAMES[place]} did not take a message: {str(failed).rstrip('.')}."
                self.log("problem", what, "warning")
                if not failed.arrived and now - (health.when(added) or now) < live.GIVE_UP:
                    left.append([place, m, added])
                    refused.append(what)
        self.note |= {"waiting": left, "refused": refused}

    def rest(self):
        """After a turn: writes down how it went and, with several firewalls, gives the memory back."""
        w, facts = self.watcher, {}
        if w and self.open_now:
            seen, at, unsent = getattr(w, "seen", {}), getattr(w, "at", None), []
            with contextlib.suppress(duckdb.Error, RuntimeError):
                unsent = w.unsent()
                facts = {"newest": w.kept.get("newest_firewall"), "unsent": min((since for _, since in unsent), default=None)}
                if self.service.several:
                    w.kept.set(notes=w.page.logs.notes)
                    w.put_by()
            if at:
                problems = list(dict.fromkeys([*(p.what for p in seen.values() if p), *(what for what, _ in unsent)]))
                facts |= {"checked": f"{at:%Y-%m-%dT%H:%M:%S}", "problems": problems, "state": "failing" if problems else "ok"}
                if seen.get("aws", 0) is None:
                    facts["good"] = facts["checked"]
            if self.service.several:
                self.close()
        if self.folder:
            facts["size"] = sum(p.stat().st_size for p in self.folder.glob("watch.duckdb*") if p.is_file())
        self.tried = True
        self.mark(**facts, starting=False)
        self.service.write_metrics()

    def close(self):
        if self.watcher and self.open_now:
            # What could not be written is seen at the next opening.
            with contextlib.suppress(duckdb.Error, RuntimeError):
                self.watcher.kept.con.close()
        self.open_now = False

    def end(self):
        self.close()
        if self.lock:
            self.lock.close()


class Service:
    def __init__(self, args, jobs, make, open_kept, say, save_error, lines=None, wanted=None):
        self.args, self.settings, self.make, self.open, self.say, self.save_error, self.lines = args, wanted, make, open_kept, say, save_error, lines
        self.several, self.said = len(jobs) > 1, {}
        self.first: Any = None
        self.began: float | None = None
        self.findings, self.metrics = (getattr(args, name) or getattr(wanted, name, None) for name in ("findings", "metrics"))
        self.log = output.Log(say, lines)
        self.keepers = [Keeper(job, self) for job in jobs]

    def started(self, watcher):
        if not self.first and not self.args.once:
            self.log("start", "It checks every 5 minutes, for as long as this window is open and the computer is awake. Press Ctrl+C to stop.")
        self.first = self.first or watcher

    def trouble(self, kind, text):
        if self.said.get(kind) != text:
            self.said[kind] = text
            self.log("problem", text, "warning")

    def write_metrics(self):
        # Without a folder of its own, this run would write over the numbers of the one that has it.
        if self.metrics and any(k.lock for k in self.keepers):
            try:
                metrics.write(self.metrics, [k.note for k in self.keepers if k.tried])
                self.said.pop("metrics", None)
            except OSError as e:
                self.trouble("metrics", f"awaf cannot write the metrics file {self.metrics} ({e.strerror}). Watching goes on.")

    def others(self, busy):
        """While one firewall is being copied, the others are still checked in time."""
        if self.first and self.began is not None and clock() - self.began >= live.EVERY.total_seconds():
            self.began = clock()
            for keeper in self.keepers:
                if keeper is not busy and keeper.watcher:
                    keeper.turn()
        busy.mark()

    def round(self):
        # Those with saved logs come first, because a first copy can take hours.
        order = sorted(self.keepers, key=lambda k: not k.watcher and not (k.state and (k.state / health.STATE).is_file()))
        went = [keeper.turn() for keeper in order]
        return all(went)

    def run(self):
        if self.several:
            self.log("start", f"Watching {len(self.keepers)} firewalls, one after another.")
        while True:
            self.began, new = clock(), not self.first
            fine = self.round()
            if not self.first:
                self.log("stopped", "None of the firewalls could be set up, so awaf stopped.")
                return 1
            if self.args.once:
                return 0 if fine else 1
            if new and (missing := [k.site() for k in self.keepers if not k.watcher]):
                self.log("start", f"Not set up yet: {', '.join(missing)}. awaf goes on trying by itself.")
            took = 0 if new else clock() - self.began
            if took > live.EVERY.total_seconds():
                self.log("late", f"The last round took {timedelta(seconds=round(took))}. That is longer than 5 minutes, so messages come later. Give awaf more memory, or run it twice with half of the firewalls each.", "warning", seconds=round(took))
            self.first.sleep(max(0, live.EVERY.total_seconds() - took))

    def end(self):
        for keeper in self.keepers:
            keeper.end()


def watch(args, make, open_kept, say, save_error):
    with stopping.listening():
        wanted = settings.load(args.settings, os.environ, args.firewall) if args.settings else None
        jobs = settings.jobs(args, wanted) if wanted else [args]
        as_json = (args.log or (wanted.log if wanted else "text")) == "json"
        if wanted:
            for job in jobs:
                job.memory, job.threads = args.memory or wanted.memory, args.threads or wanted.threads
        if as_json and not all(job.yes for job in jobs):
            raise Stop("json_needs_yes")
        with output.steady(as_json) as lines:
            service = Service(args, jobs, make, open_kept, say, save_error, lines, wanted)
            try:
                return service.run()
            except (Exception, KeyboardInterrupt) as error:
                if stopping.ASKED.is_set() or isinstance(error, KeyboardInterrupt):
                    service.log("stopped", "\nStopped. To go on from here, run `awaf watch` again.")
                    return 0
                if not lines:
                    raise
                service.log("error", str(error) if isinstance(error, Stop) else f"Something went wrong inside awaf ({type(error).__name__}).", "error")
                return 1
            finally:
                service.end()
