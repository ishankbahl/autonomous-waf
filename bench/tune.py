# Tries weights and thresholds on the tuning days only (2026-12-25)
import itertools
import pathlib
import sys
from concurrent.futures import ProcessPoolExecutor

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from bench import score

GRID = list(itertools.product((1.0, 1.5), (1.0,), (1.4, 1.7, 2.0, 2.3)))


def one(job):
    folder, (wv, ws, thr) = job
    con, start, end, camps = score.load(folder, "tune", "3GB", 3)
    alerts, res, normal = score.ours(con, start, end, camps, {"w_volume": wv, "w_size": ws, "threshold": thr})
    rec = [c for c in camps if c["source"] != "generated"]
    gen = [c for c in camps if c["source"] == "generated"]
    tools = {}
    for c in rec:
        tools.setdefault(c["tool"], []).append(res[c["id"]]["caught"])
    bad = sum(a.label is None for a in alerts)
    return (f"{wv:<5}{ws:<5}{thr:<5}{sum(res[c['id']]['caught'] for c in rec):>3}/{len(rec):<5}{sum(res[c['id']]['caught'] for c in gen):>3}/{len(gen):<4}"
            f"{sum(sum(v) / len(v) for v in tools.values()):>5.1f}/{len(tools):<4}{bad / (end - start).days:>7.2f}   {100 * normal['hit_all_rules'] / normal['normal']:.4f}")


if __name__ == "__main__":
    print("vol  size thr  recorded generated tools  false/day  normal%")
    with ProcessPoolExecutor(4) as pool:
        for line in pool.map(one, [(sys.argv[1], g) for g in GRID]):
            print(line, flush=True)
