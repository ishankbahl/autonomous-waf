"""Bursts that wait for their answer codes before the AI is asked, as on CloudFront (2026-12-27)."""
from datetime import datetime, timedelta

from . import detect, model, review, run

MOST = timedelta(minutes=60)


class Waits:
    """For each ten minutes with a waiting burst: when it was first found, and the bursts themselves."""

    def __init__(self, kept, pack, unpack):
        self.pack, self.unpack, self.all = pack, unpack, kept.get("waits", {})

    def over(self, now, coming):
        return [datetime.fromisoformat(w) for w, x in self.all.items() if not coming or now - datetime.fromisoformat(x["found"]) >= MOST]

    def at(self, w, now, coming):
        return Block(self, w, now, coming)

    def forget(self, kept, before):
        self.put(kept, {w: x for w, x in self.all.items() if datetime.fromisoformat(w) >= before})

    def put(self, kept, waits):
        if waits != self.all:
            kept.set(waits=waits)
            self.all = waits


class Block:
    """The ten minutes that are being checked. It is open while bursts may still wait."""

    def __init__(self, waits, w, now, coming):
        self.waits, self.key, before = waits, w.isoformat(), waits.all.get(w.isoformat())
        self.old = [waits.unpack(x) for x in before["flags"]] if before else []
        self.found = before["found"] if before else now.isoformat()
        self.open = coming and now - datetime.fromisoformat(self.found) < MOST
        self.flags: list = []
        self.held: list = []

    # Newer logs can change a burst so much that it isn't found again. It still has to be judged.
    def lost(self, con, found, same):
        return [f for f in self.old if has_requests(con, f) and not any(same(f, x) for x in found)]

    def codes(self, con, flag, days):
        """The share of answer codes that is known, when they are all that is missing. None for every other burst."""
        if flag.facts["clients"] > model.FEW or not self.open and not self.old:
            return None
        data = review.summary(con, run.Alert(flag.window + detect.TEN, flag, None, None, days))
        return model.known(data) if model.lacks_codes(data) else None

    def holds(self, con, alert, days):
        """True when this burst has to wait. One that had its hour before doesn't wait again."""
        codes = self.codes(con, alert.flag, days)
        if codes is not None and self.open and alert.codes is None:
            self.flags.append(alert.flag)
            self.held.append(alert.flag)
            return True
        alert.codes = codes
        return False

    def judge(self, con, flags, alerts, days, judge_all):
        """The new alerts among these bursts. The ones that have to wait are remembered and left out."""
        wait = [f for f in flags if self.codes(con, f, days) is not None]
        new = judge_all([f for f in flags if not any(f is x for x in wait)])
        for a in judge_all(wait):
            if not a.small and self.holds(con, a, days):
                alerts[:] = [x for x in alerts if x is not a]
            else:
                new.append(a)
        return new

    def news(self, same):
        """The bursts that began to wait just now."""
        return [f for f in self.held if not any(same(x, f) for x in self.old)]

    def save(self, kept):
        rest = {w: x for w, x in self.waits.all.items() if w != self.key}
        self.waits.put(kept, rest | ({self.key: {"found": self.found, "flags": [self.waits.pack(f) for f in self.flags]}} if self.flags else {}))


def has_requests(con, flag):
    table, cond, vals = detect.inside(flag)
    return con.execute(f"SELECT count(*) > 0 FROM {table} WHERE {cond}", vals).fetchone()[0]
