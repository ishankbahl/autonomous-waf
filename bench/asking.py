# Keeps every reviewer answer on disk, so a long test can stop and carry on later (2026-12-27)
import hashlib
import json
import pathlib
import threading

from awaf import review


class Answers:
    def __init__(self, path, ask=None, most=None):
        self.path, self.ask, self.most = pathlib.Path(path), ask, most
        self.saved = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
        self.asked, self.missing, self.lock = 0, 0, threading.Lock()

    # Covers the instructions, the fields and the model, so an answer never outlives a change to any of them.
    @staticmethod
    def key(role, data):
        return hashlib.sha256(json.dumps([role, review.request(role, data)]).encode()).hexdigest()

    @property
    def stopped(self):
        return self.ask is None or getattr(self.ask, "stop", False) or (self.most is not None and self.asked >= self.most)

    def __call__(self, role, data):
        if role not in review.ROLES:
            raise review.NoAnswer("only the reviewers are part of this test")
        key = self.key(role, data)
        with self.lock:
            if key in self.saved:
                return self.saved[key]["answer"]
            try:
                if self.stopped:
                    raise review.NoAnswer("no more questions for now")
                self.asked += 1
                answer = self.ask(role, data)
                if not review.fits(role, answer):
                    raise review.NoAnswer("an answer did not fit the fixed fields")
            except Exception:
                self.missing += 1
                raise
            self.saved[key] = {"role": role, "answer": answer}
            self.write()
            return answer

    # Written beside the old file first, so a stop halfway loses nothing.
    def write(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = self.path.with_suffix(".new")
        new.write_text(json.dumps(self.saved, indent=1), encoding="utf-8")
        new.replace(self.path)
