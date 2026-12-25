# Checks that traffic without fingerprints still gives exactly the stage 1 alerts (2026-12-25)
import pathlib
import pickle
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import run
from bench import score

folder, part = sys.argv[1:3]
con, start, end, camps = score.load(folder, part, "5GB", 6)
key = lambda a: (a.flag.window, a.flag.kind, a.flag.keys, a.flag.score, a.flag.n, a.rule and a.rule.as_dict(), a.replay and (a.replay.normal_hits, a.replay.covers))
old = [key(a) for a in pickle.load(open(f"{folder}/{part}.pkl", "rb"))["alerts"]]
new = [key(a) for a in run.run(con, start, (end - start).days)]
print(part, len(old), len(new), "same" if old == new else "DIFFERENT")
print(part, "gone:", [(str(k[0]), k[1], k[4], bool(k[5])) for k in old if k not in new][:30])
print(part, "new:", [(str(k[0]), k[1], k[4], bool(k[5])) for k in new if k not in old][:30])
