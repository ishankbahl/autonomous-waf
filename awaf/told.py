"""A second, small copy of what was already told, for when the saved week of logs is damaged (2026-12-27)."""
import json
import pathlib
from datetime import datetime

from . import __version__, files
from .kept import BLOCK

NAME, LAYOUT = "told.json", 1
KEPT = ("firewall", "account", "profile", "asked", "site", "start", "ai", "bedrock", "out", "hello", "next_daily", "stats", "burst_times", "more",
        "more_told", "ai_used", "troubles", "number", "scored_to", "last_check", "read", "findings", "mended", "waits", "ask_later")
AS_BEFORE = tuple(key for key in KEPT if key not in ("firewall", "account", "profile", "asked", "site", "ai", "bedrock", "out"))


class Told:
    """Writes the copy after each check, when something changed."""

    def __init__(self, folder):
        self.path, self.last = pathlib.Path(folder) / NAME, None

    def __call__(self, kept):
        rows = dict(kept.con.execute("SELECT key, value FROM settings").fetchall())
        found = {
            "layout": LAYOUT, "awaf": __version__, "settings": {key: json.loads(rows[key]) for key in KEPT if key in rows},
            "alerts": [[n, w.isoformat(), value] for n, w, value in kept.con.execute("SELECT n, w, value FROM alerts ORDER BY n").fetchall()],
            "waiting": [[place, body, added.isoformat()] for place, body, added in kept.con.execute("SELECT place, body, added FROM outbox ORDER BY id").fetchall()]}
        if found != self.last:
            files.replace_whole(self.path, json.dumps(found))
            self.last = found


def read(folder):
    """The copy, or None when there is none. ValueError when it cannot be used."""
    found = files.read_object(pathlib.Path(folder) / NAME)
    if found and (found.get("layout") != LAYOUT or not isinstance(found.get("settings"), dict)):
        raise ValueError("another version of awaf wrote this")
    return found


def write(folder, settings, alerts=(), waiting=()):
    files.replace_whole(pathlib.Path(folder) / NAME, json.dumps({"layout": LAYOUT, "awaf": __version__, "settings": settings, "alerts": list(alerts), "waiting": list(waiting)}))


def give_back(kept, found):
    """Puts what was told into a state that was just made again."""
    have = found["settings"]

    def work():
        kept.set(**{key: have[key] for key in AS_BEFORE if key in have})
        for n, w, value in found["alerts"]:
            kept.con.execute("INSERT OR REPLACE INTO alerts VALUES (?, ?, ?)", [n, datetime.fromisoformat(w), value])
        for place, body, added in found["waiting"]:
            m, at = json.loads(body), datetime.fromisoformat(added)
            kept.post(place, m, at)
        if since := kept.time("scored_to"):
            kept.set(check_from=since)
            kept.con.execute(f"INSERT OR IGNORE INTO dirty SELECT DISTINCT {BLOCK} AS w FROM events WHERE ts >= ?", [since])
    kept.together(work)
