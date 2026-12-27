# Runs detection, rule drafting and replay day by day over stored logs (2026-12-25)
from dataclasses import dataclass, field
from datetime import timedelta
from itertools import groupby

from awaf import detect, model, rules

REPEAT_QUIET = timedelta(hours=24)
# In live use, a burst this many times bigger than what people were told is news again.
BIGGER = 5
# A burst under this many requests with no safe advice is listed, and nobody is woken for it.
SMALL = 50
# A longer burst says nothing new when earlier alerts have this share of its requests.
TOLD = 0.9


@dataclass
class Alert:
    at: object
    flag: detect.Flag
    rule: rules.Rule | None
    replay: rules.Replay | None
    history_days: float
    # Suggested when no rule is safe.
    limit: rules.Limit | None = None
    again: list = field(default_factory=list)
    older: object = None
    # The AI did not confirm it, so nobody was told.
    held: bool = False
    # Other stages of the same attack, each a detect.Flag.
    stages: list = field(default_factory=list)
    # The share of answer codes that had come when the wait for them was over. None when that is no news.
    codes: float | None = None

    @property
    def advice(self):
        return self.rule or self.limit

    @property
    def notes(self):
        """What a person should check before believing this alert, in plain sentences without addresses."""
        out, facts, days = [], self.flag.facts, int(self.history_days)
        if days < detect.MIN_DAYS:
            out.append(f"There {'was no full day' if not days else 'was only 1 full day' if days == 1 else f'were only {days} full days'} of traffic to compare with, so this can be ordinary traffic that the log had not shown before.")
        fine, clients = facts.get("fine"), facts.get("clients", 0)
        # Bursts saved by older versions have no share of known codes.
        known = facts.get("known", 1 if fine or facts.get("errors") else 0)
        unknown = fine is not None and fine < rules.FINE and known < 1 - rules.FINE and not (self.rule and self.rule.listed)
        shown = "the log does not say how the site answered" if unknown else "nearly all of the answers that the log shows were normal" if known < rules.FINE else ""
        if fine is not None and (fine >= rules.FINE or unknown) and clients >= detect.DEFAULTS["crowd_from"] and self.flag.n < rules.FEW_EACH * clients:
            out.append(f"Many visitors sent only a few requests each, and {shown or 'nearly all of them got a normal answer'}. This can be a new page, form or app of your own site, so check that first.")
        elif (facts.get("newagent") or facts.get("stranger")) and fine is not None and (fine >= rules.FINE or unknown):
            out.append(f"The name is new to this site, and {shown or 'nearly all of its requests got a normal answer'}. This can be a search engine, a partner or a tool of your own, so find out who it is first.")
        spared = self.replay.own_hits if self.advice and self.replay else 0
        if spared and self.limit:
            out.append(f"In the past week, this limit would have held {spared} answered requests on pages with little use, more than one in ten of what these pages got. That can be the attacker trying things out first, or a small partner of yours. Find out who it is before you let it block.")
        elif spared:
            out.append(f"In the past week, {spared} answered requests that this rule would have stopped came from visitors with the same name or fingerprint as this burst, on pages that hardly anyone else used. That can be the attacker trying things out first, or a small partner of yours. Find out who it is before you let it block.")
        other = len({round((f.window - self.flag.window) / detect.DAY) for f in self.again} - {0})
        bursts, on = len(self.again) + (self.replay.bursts if self.replay else 0), other + (self.replay.burst_days if self.replay else 0)
        if on:
            out.append(f"The same was seen in {bursts} more burst{'s' * (bursts > 1)}, on {on} other day{'s' * (on > 1)}. This can be a daily job of your own site or a partner, so check that first.{' The check against normal traffic can leave these bursts out.' * bool(self.advice)}")
        return out

    @property
    def small(self):
        return self.advice is None and self.older is None and self.flag.n < SMALL


def run(con, first_day, days, params=None, events="events", on_alert=None, fits=None, on_day=lambda done, total: None):
    alerts: list[Alert] = []
    for i in range(days):
        on_day(i, days)
        day = first_day + timedelta(days=i)
        bursts: list = [f for a in alerts if not a.held for f in (a.flag, *a.again)]
        # A burst that began before midnight belongs to two days.
        yesterday = day - detect.DAY
        before = any(f.since and f.since < yesterday <= f.window for f in bursts)
        base = detect.build_baseline(con, day, events, again_from=yesterday - before * detect.DAY if i else None, bursts=bursts)
        base["params"] = {**detect.DEFAULTS, **(params or {})}
        flags = detect.score_range(con, day, day + timedelta(days=1), base, params, events)
        for _, found in groupby(detect.merge(con, flags), key=lambda f: f.window):
            for a in judge_all(con, found, alerts, base, fits, events=events):
                if on_alert:
                    on_alert(con, a)
    on_day(days, days)
    return alerts


# The new alerts of one ten-minute block, the most suspicious first, so the AI looks at those first.
def judge_all(con, flags, alerts, base, fits=None, bigger=None, events="events"):
    # The widest burst goes first, so the smaller ones inside it can join its alert.
    new = [a for f in sorted(flags, key=lambda f: -f.n) if (a := judge(con, f, alerts, base, fits, bigger, events))]
    return sorted(new, key=lambda a: -model.first(a.flag))


# A burst nobody was told about may hide a later one only for a day, and only while that one is not much bigger.
def covers(alert, flag, bigger=None):
    if alert.held:
        return flag.window - alert.flag.window <= REPEAT_QUIET and fastest(flag) <= 2 * fastest(alert.flag)
    return not bigger or fastest(flag) <= bigger * fastest(alert.flag)


# How big a burst was in its busiest ten minutes, so that long and short ones can be compared.
def fastest(flag):
    return flag.facts.get("busiest", flag.n)


# Adds one burst to the alerts: a new alert, or another sighting of one that already covers it (then None is returned).
def judge(con, f, alerts, base, fits=None, bigger=None, events="events"):
    alerts_that_count = [a for a in alerts if not a.held or covers(a, f)]
    drafted = [a for a in alerts_that_count if a.advice and f.window - a.flag.window <= timedelta(days=detect.BASE_DAYS)]
    went_on, told = going_on(con, f, alerts_that_count, drafted, events)
    if told >= TOLD:
        return None
    earlier = covering(con, f, drafted, events) or went_on or repeated(f, alerts_that_count)
    advice = rep = None
    # The start of an attack can be too small for any advice, so ask again each time it is bigger than ever.
    grown = earlier and not earlier.advice and f.n >= 2 * earlier.flag.n and all(f.n > g.n for g in earlier.again)
    if not earlier or grown:
        advice, rep = rules.suggest(con, f, base, [a.rule for a in drafted if a.rule], fits, events)
    if advice:
        # The same advice twice in a day is one alert, even when it stops only a part of the burst.
        earlier = next((a for a in reversed(drafted) if a.advice == advice and f.window - a.flag.window <= REPEAT_QUIET), None)
    elif not earlier and rep and rep.refused:
        earlier = next((a for a in alerts_that_count if turned_down_too(a, f, rep.refused)), None)
    if earlier and any(covers(a, f, bigger) for a in alerts if a is earlier or a.older is earlier):
        earlier.again.append(f)
        return None
    if earlier and earlier.advice:
        a = Alert(f.window + timedelta(minutes=10), f, None, None, base["days"], older=earlier)
        alerts.append(a)
        return a
    if advice and rep:
        rep.bursts, rep.burst_days = seen_before(con, f, advice, alerts_that_count, events)
    limit = advice if isinstance(advice, rules.Limit) else None
    a = Alert(f.window + timedelta(minutes=10), f, None if limit else advice, rep, base["days"], limit=limit)
    if a.rule is None:
        a.older = covering(con, f, [x for x in alerts_that_count if x.advice], events)
    alerts.append(a)
    return a


# How many bursts of the past week that people were told about this advice would have counted too, and on how many other days.
def seen_before(con, flag, advice, alerts, events):
    told = [g for a in alerts for g in (a.flag, *a.again) if detect.TEN <= flag.window - g.window <= detect.BASE_DAYS * detect.DAY]
    if not told:
        return 0, 0
    rules.suspects(con, flag, events, told)
    cond, vals = rules.handled(advice)
    parts = f"SELECT round((epoch(min(ts)) - epoch(?::TIMESTAMP)) / 86400) AS day FROM suspects WHERE part > 0 GROUP BY part HAVING avg(coalesce({cond}, FALSE)::INT) >= {rules.HALF}"
    return con.execute(f"SELECT count(*), count(DISTINCT day) FILTER (day <> 0) FROM ({parts})", [flag.window, *vals]).fetchone()


# The earlier alert whose rule or limit handles most of this burst, when the ones so far already handle nearly all of it.
def covering(con, flag, drafted, events):
    if not drafted:
        return None
    rules.suspects(con, flag, events)
    parts = [rules.handled(a.advice) for a in drafted]
    vals = [v for _, vs in parts for v in vs]
    hit = " OR ".join(s for s, _ in parts)
    each = ", ".join(f"avg(coalesce({s}, false)::INT)" for s, _ in parts)
    share, *shares = con.execute(f"SELECT avg(coalesce({hit}, false)::INT), {each} FROM suspects", vals * 2).fetchone()
    return drafted[shares.index(max(shares))] if share >= rules.MIN_COVER else None


# The alert that a longer burst belongs to, and the share of it that people were told about.
def going_on(con, flag, alerts, drafted, events):
    if not flag.since:
        return None, 0
    rules.suspects(con, flag, events)
    parts = [rules.handled(a.advice) for a in drafted]
    hit, hit_vals = " OR ".join(s for s, _ in parts) or "false", [v for _, vs in parts for v in vs]
    left = con.execute(f"SELECT count(*) FILTER (NOT coalesce({hit}, false)) FROM suspects", hit_vals).fetchone()[0]
    # What the advice so far leaves can be a second attack on the same page. An earlier longer burst held that part too, but its advice says nothing about it.
    second = left >= flag.facts["line"]
    if second:
        con.execute(f"DELETE FROM suspects WHERE coalesce({hit}, false)", hit_vals)
    near = [(a, g) for a in alerts for g in (a.flag, *a.again) if (g.since or g.window) <= flag.window and g.window >= flag.since and not (second and a.advice and g is not a.flag and g.since)]
    if not near:
        return None, 0
    parts = [(f"(w BETWEEN ? AND ? AND {g.sql()[0]})", [g.since or g.window, g.window, *g.sql()[1]]) for _, g in near]
    seen = ", ".join(f"count(*) FILTER ({s})" for s in (" OR ".join(s for s, _ in parts), *(s for s, _ in parts)))
    told, *each = con.execute(f"SELECT {seen} FROM suspects", [v for _, vs in parts for v in vs] * 2).fetchone()
    # Usual forms to the page are in the table too, but are no part of the burst.
    share = told / (min(left, flag.n) if second else flag.n)
    return near[each.index(max(each))][0] if share >= 0.5 else None, share


# Whether the alert is about the same attack at the same time, by the rule that was not safe for either of them.
def turned_down_too(alert, flag, rule):
    if alert.advice or not alert.replay or alert.replay.refused != rule or alert.small and flag.n >= SMALL:
        return False
    return any((g.since or g.window) <= flag.window and g.window >= (flag.since or flag.window) - detect.TEN for g in (alert.flag, *alert.again))


# An alert without advice for the same visitor or name, from the past day, or the past week for a small one. A small one never stands in for a burst worth a message.
def repeated(flag, alerts):
    asked = [(a, flag.window - a.flag.window) for a in alerts if a.advice is None and a.flag.keys == flag.keys]
    if flag.n < SMALL:
        week = timedelta(days=detect.BASE_DAYS)
        same = [a for a, ago in asked if ago <= REPEAT_QUIET or (ago <= week and flag.n <= BIGGER * a.flag.n)]
    else:
        same = [a for a, ago in asked if ago <= REPEAT_QUIET and not a.small]
    return max(same, key=lambda a: a.flag.n, default=None)
