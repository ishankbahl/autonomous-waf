"""What `awaf watch` says: plain lines for people, or one JSON object on each line for machines (2026-12-27)."""
import contextlib
import io
import json
import sys
from datetime import UTC, datetime

from .review import ADDRESS


def stamp():
    return f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%S.%f}"[:-3] + "Z"


# Escaping everything outside plain ASCII keeps a hidden character from starting a new line in somebody's log tool.
def line(**facts):
    return json.dumps(facts, ensure_ascii=True, default=str) + "\n"


class Lines(io.TextIOBase):
    """Stands in for stdout or stderr. Whatever is printed becomes the text of one JSON line."""

    def __init__(self, to, level="info"):
        self.to, self.level, self.waiting, self.about = to, level, "", {}

    def writable(self):
        return True

    def isatty(self):
        return False

    def write(self, text):
        self.waiting += text
        return len(text)

    def flush(self):
        text, self.waiting = self.waiting.strip(), ""
        if text:
            self.put("note", self.level, text)

    def put(self, event, level, text, **facts):
        if self.waiting:
            self.flush()
        text = ADDRESS.sub("[address]", text.strip())
        self.to.write(line(**{"time": stamp(), "level": level, "event": event} | self.about | {"text": text} | facts))
        self.to.flush()


class Log:
    """Everything the watching says goes through here. Without JSON it is printed as a person would read it."""

    def __init__(self, say, lines=None, before=""):
        self.say, self.lines, self.before = say, lines, before

    def __call__(self, event, text, level="info", **facts):
        if self.lines:
            self.lines.put(event, level, text, **facts)
        else:
            self.say(text if event == "message" else f"{self.before}{text}" if not text.startswith("\n") else f"\n{self.before}{text[1:]}")

    def finding(self, found):
        if self.lines:
            self.lines.to.write(line(**found, level="info"))
            self.lines.to.flush()

    # The lines a library prints in between belong to the firewall that is being checked.
    def now_about(self, about):
        if not self.lines:
            return {}
        before, self.lines.about = self.lines.about, about
        return before


@contextlib.contextmanager
def as_json(wanted):
    """Turns stdout and stderr into JSON lines for a while. Gives the stdout one, or None."""
    if not wanted:
        yield None
        return
    before = sys.stdout, sys.stderr
    out, wrong = Lines(before[0]), Lines(before[1], "error")
    sys.stdout, sys.stderr = out, wrong
    try:
        yield out
    finally:
        out.flush()
        wrong.flush()
        sys.stdout, sys.stderr = before
