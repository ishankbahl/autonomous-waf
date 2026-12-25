# Trains the two small models on the tuning days, then scores them once on the held-out days (2026-12-26)
# uv run --no-project --with duckdb --with scikit-learn python bench/train.py table|first|held|second SCRATCH_FOLDER, or check SCRATCH_FOLDER tune|held
import json
import math
import pathlib
import pickle
import re
import sys
import warnings
import zlib
from collections import Counter, defaultdict
from datetime import timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from awaf import detect, model, review
from bench import ai_review, score

warnings.filterwarnings("ignore", category=FutureWarning)
READY, ANSWERS = ROOT / "results/raw/ai-ready.json", ROOT / "results/raw/ai-answers.json"
FOLDER, WEIGHTS = ROOT / "data/mixed", ROOT / "awaf/models.json"
THRESHOLDS = [0.6, 0.8, 1.0, 1.2, 1.4]
# Setup and leak pages this library never had: whoever asks for them is a scanner, label or not.
SCANS = re.compile(r"pma|myadmin|dbadmin|setup\.php|wp-|xmlrpc|\.env|\.git|cgi-bin|shell", re.I)


def scanner(pages, missing):
    return missing >= 0.5 and sum(n for p, n in pages if SCANS.search(p)) >= 0.5 * sum(n for _, n in pages)


def name(flag):
    return flag.window, flag.kind, tuple(sorted(flag.keys.items()))


def table(out):
    con, start, end, camps = score.load(FOLDER, "tune", "4GB", 6)
    rows, merged = [], {t: [] for t in THRESHOLDS}
    for i in range((end - start).days):
        day = start + timedelta(days=i)
        base = detect.build_baseline(con, day)
        flags = detect.score_range(con, day, day + timedelta(days=1), base, {"threshold": THRESHOLDS[0]})
        for f in flags:
            cond, vals = detect.where(f.keys)
            got = con.execute(f"SELECT l.label, count(*) FROM cur LEFT JOIN labels l USING (rid) WHERE w = ? AND {cond} GROUP BY 1", [f.window] + vals).fetchall()
            total, best = sum(n for _, n in got), max(((n, l) for l, n in got if l is not None), default=(0, None))
            pages = con.execute(f"SELECT path, count(*) FROM cur WHERE w = ? AND {cond} GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10", [f.window] + vals).fetchall()
            attack = sum(n for l, n in got if l is not None) >= 0.5 * total
            rows.append({"flag": f, "label": best[1] if attack else None, "scanner": not attack and scanner(pages, f.facts["unseen"])})
        for t in THRESHOLDS:
            merged[t] += [name(f) for f in detect.merge(con, [f for f in flags if f.score >= t])]
        print(day.date(), len(rows), flush=True)
    pickle.dump({"rows": rows, "merged": merged, "camps": camps, "days": (end - start).days}, open(out / "table.pkl", "wb"))


def tool(camps, label):
    return next(c["tool"] for c in camps if c["id"] == label)


def page(flag):
    return flag.keys.get("tmpl") or flag.keys.get("ua") or flag.keys.get("client") or ""


# Every tool counts the same, and so does every 10 minutes of one attack or of one normal page.
def balance(rows, camps):
    import numpy as np
    groups = defaultdict(lambda: defaultdict(list))
    for i, r in enumerate(rows):
        side = "normal" if r["label"] is None else tool(camps, r["label"])
        groups[side][(r["label"], page(r["flag"]) if r["label"] is None else "", r["flag"].window)].append(i)
    w = np.zeros(len(rows))
    for side, bursts in groups.items():
        for ix in bursts.values():
            w[ix] = len(rows) / 2 / len(bursts) / len(ix) / (1 if side == "normal" else len(groups) - 1)
    return w


# The numbers the model uses, plus others that were tried and did not help.
def numbers(flag):
    return model.features(flag) | {
        "new_agent": flag.facts["newagent"],
        "pages_per_request": flag.facts["paths"] / max(flag.n, 1),
        "size": min(1, max(0, math.log(max(flag.n, 1) / 10) / math.log(50))),
        "one_visitor": float(flag.kind == "client"),
        "one_page": float(flag.kind in ("tmpl", "method_tmpl")),
    }


def fit(rows, camps, columns, c):
    from sklearn.linear_model import LogisticRegression
    x = [[numbers(r["flag"])[k] for k in columns] for r in rows]
    m = LogisticRegression(C=c, max_iter=2000).fit(x, [r["label"] is not None for r in rows], sample_weight=balance(rows, camps))
    return {"weights": dict(zip(columns, (round(float(v), 4) for v in m.coef_[0]))), "bias": round(float(m.intercept_[0]), 4)}


# Scores every burst with a model that never saw its tool, or never saw its page.
def unseen_scores(rows, camps, columns, c):
    tools = sorted({tool(camps, r["label"]) for r in rows if r["label"] is not None})
    fold = [zlib.crc32(page(r["flag"]).encode()) % len(tools) if r["label"] is None else tools.index(tool(camps, r["label"])) for r in rows]
    out = {}
    for k in range(len(tools)):
        m = fit([r for r, f in zip(rows, fold) if f != k and not r["scanner"]], camps, columns, c)
        out |= {name(r["flag"]): model.chance(m["weights"], m["bias"], numbers(r["flag"])) for r, f in zip(rows, fold) if f == k}
    return out


# The most attacks a score can keep with no more false alarms than the budget, and the cutoff that does it.
def best_cut(rows, names, scores, camps, budget):
    seen, alarms, below = defaultdict(list), 0, 0
    for n in sorted((n for n in names if rows[n]["label"] is None and not rows[n]["scanner"]), key=lambda n: -scores[n]):
        if any(abs(w - n[0]) <= timedelta(hours=24) for w in seen[n[1:]]):
            continue
        seen[n[1:]].append(n[0])
        alarms += 1
        if alarms > budget:
            below = scores[n]
            break
    kept = {(rows[n]["label"], n[0]): scores[n] for n in sorted(names, key=lambda n: scores[n]) if rows[n]["label"] is not None and scores[n] > below}
    share = defaultdict(list)
    for burst in {(r["label"], n[0]) for n, r in rows.items() if r["label"] is not None}:
        share[tool(camps, burst[0])].append(burst in kept)
    return sum(sum(v) / len(v) for v in share.values()), len(kept), (below + min(kept.values(), default=1)) / 2


def measure(con, start, end, camps, params=None, keep=None, before_merge=False):
    real = detect.merge
    if keep:
        detect.merge = (lambda con, flags: real(con, [f for f in flags if keep(f)])) if before_merge else (lambda con, flags: [f for f in real(con, flags) if keep(f)])
    try:
        alerts, res, normal = score.ours(con, start, end, camps, params)
    finally:
        detect.merge = real
    recorded, tools = [c for c in camps if c["source"] != "generated"], defaultdict(list)
    for c in recorded:
        tools[(c["source"], c["tool"])].append(res[c["id"]]["caught"])
    false = [a for a in alerts if a.label is None]
    scans = [a for a in false if scanner([(p["text"], p["requests"]) for p in a.summary["visitor_text"]["pages"]], a.flag.facts["unseen"])]
    days = (end - start).days
    print(f"  recorded alerted {sum(res[c['id']]['alerted'] for c in recorded)}, caught {sum(res[c['id']]['caught'] for c in recorded)}/{len(recorded)}; by tool {sum(sum(v) / len(v) for v in tools.values()):.2f}/{len(tools)}; "
          f"generated caught {sum(res[c['id']]['caught'] for c in camps if c['source'] == 'generated')}/{len(camps) - len(recorded)}; alerts {len(alerts)}")
    print(f"  false alarms {len(false)} = {len(false) / days:.2f} a day, scanners {len(scans)}, without them {len(false) - len(scans)} = {(len(false) - len(scans)) / days:.2f} a day; "
          f"normal hit all rules {100 * normal['hit_all_rules'] / normal['normal']:.4f}%, attack rules {100 * normal['hit_attack_rules'] / normal['normal']:.4f}%", flush=True)
    return {"alerts": alerts, "res": res, "scanners": [id(a) for a in scans]}


def first(out):
    saved = pickle.load(open(out / "table.pkl", "rb"))
    rows, camps, names = {name(r["flag"]): r for r in saved["rows"]}, saved["camps"], list(numbers(saved["rows"][0]["flag"]))
    formula = {n: r["flag"].score for n, r in rows.items()}
    budget = 4
    print("formula, 1.4", best_cut(rows, saved["merged"][1.4], formula, camps, budget))
    tried = []
    for columns in (names[:5], names[:8], names):
        for c in (0.01, 0.1, 1):
            scores = unseen_scores(saved["rows"], camps, columns, c)
            for t in THRESHOLDS:
                got = best_cut(rows, saved["merged"][t], scores, camps, budget)
                tried.append((round(got[0], 2), -c, -len(columns), t, got[2], columns, scores))
                print(f"{len(columns)} numbers, C {c}, formula {t}: by tool {got[0]:.2f}, attack bursts {got[1]}, cutoff {got[2]:.3f}", flush=True)
    _, c, _, threshold, keep, columns, scores = max(tried, key=lambda x: x[:4])
    chosen = {"threshold": threshold, "keep": round(keep, 3)} | fit([r for r in saved["rows"] if not r["scanner"]], camps, columns, -c)
    print("chosen", -c, chosen)
    if len(columns) > len(model.features(saved["rows"][0]["flag"])):
        sys.exit("A larger set of numbers won: add them to model.features first.")
    WEIGHTS.write_text(json.dumps({"first": chosen}, indent=1) + "\n", encoding="utf-8")
    con, start, end, camps = score.load(FOLDER, "tune", "4GB", 6)
    print("before")
    before = measure(con, start, end, camps)
    print("after, scored by models that never saw the tool or page")
    measure(con, start, end, camps, {"threshold": threshold}, lambda f: scores[name(f)] >= chosen["keep"])
    print("the same, filtering before the merge")
    measure(con, start, end, camps, {"threshold": threshold}, lambda f: scores[name(f)] >= chosen["keep"], True)
    pickle.dump({"alerts": before["alerts"], "first": {n: s for n, s in scores.items()}}, open(out / "tune-cases.pkl", "wb"))


def held(out):
    if (out / "held-cases.pkl").exists():
        sys.exit("The held-out days were already scored once.")
    con, start, end, camps = score.load(FOLDER, "held", "4GB", 6)
    print("before")
    before = measure(con, start, end, camps)
    print("after")
    after = measure(con, start, end, camps, {"threshold": model.THRESHOLD}, lambda f: model.first(f) >= model.KEEP)
    print("for comparison only: the lower formula threshold without the model")
    lower = measure(con, start, end, camps, {"threshold": model.THRESHOLD})
    pickle.dump({"before": before, "after": after, "lower": lower, "camps": camps}, open(out / "held-cases.pkl", "wb"))


# No weight may go below zero, so another vote for an attack can never lower the result.
def fit_votes(cases, c):
    import numpy as np
    from scipy.optimize import minimize
    x, y = np.array([list(v.values()) for v, _ in cases]), np.array([a for _, a in cases])
    w = np.where(y, 0.5 / y.sum(), 0.5 / (~y).sum()) * len(y)

    def loss(b):
        z = np.where(y, 1, -1) * (x @ b[:-1] + b[-1])
        pull = -w * np.where(y, 1, -1) / (1 + np.exp(z))
        return (w * np.log1p(np.exp(-z))).sum() + (b[:-1] ** 2).sum() / 2 / c, np.append(x.T @ pull + b[:-1] / c, pull.sum())

    best = minimize(loss, np.zeros(x.shape[1] + 1), jac=True, method="L-BFGS-B", bounds=[(0, None)] * x.shape[1] + [(None, None)]).x
    return {"weights": dict(zip(cases[0][0], (round(float(v), 4) for v in best))), "bias": round(float(best[-1]), 4)}


def saved_cases(part, flags, scores):
    cases, answers = json.loads(READY.read_text(encoding="utf-8")), json.loads(ANSWERS.read_text(encoding="utf-8"))
    out = []
    for kind in (part, part + " with a trick"):
        mine = [(i, c) for i, c in enumerate(cases) if c["part"] == kind]
        flagged = [(f, s) for f, s in zip(flags, scores)] if kind == part else [(o["flag"], o["first"]) for o in out if o["attack"]]
        assert len(mine) == len(flagged)
        for (i, c), (f, s) in zip(mine, flagged):
            assert (f.n, f.facts["clients"]) == (c["data"]["requests"], c["data"]["different_visitors"])
            scan = not c["attack"] and scanner([(p["text"], p["requests"]) for p in c["data"]["visitor_text"]["pages"]], f.facts["unseen"])
            out.append({"case": i, "attack": c["attack"], "scanner": scan, "trick": kind != part, "flag": f, "first": s, "answers": {r: answers[f"{i} {r}"] for r in review.ROLES}})
    return out


def second(out):
    saved = pickle.load(open(out / "tune-cases.pkl", "rb"))
    flags = [a.flag for a in saved["alerts"]]
    cases = saved_cases("tune", flags, [saved["first"][name(f)] for f in flags])
    learn = [(model.votes(c["first"], c["answers"]), c["attack"]) for c in cases if not c["scanner"] and not c["trick"]]
    tried = []
    for c in (0.01, 0.1, 0.3, 1, 3, 10):
        odds = []
        for k in range(len(learn)):
            m = fit_votes(learn[:k] + learn[k + 1:], c)
            odds.append((model.chance(m["weights"], m["bias"], learn[k][0]), learn[k][1]))
        m = fit_votes(learn, c)
        right = sum((model.chance(m["weights"], m["bias"], v) >= 0.5) == a for v, a in learn)
        tried.append((right, c, m))
        print(f"C {c}: {right} of {len(learn)} right, {sum((p >= 0.5) == a for p, a in odds)} when each is left out, there lowest attack {min(p for p, a in odds if a):.2f}, highest normal {max(p for p, a in odds if not a):.2f}")
    # The hardest setting that still gets every case it learned from right.
    _, c, m = next(t for t in tried if t[0] == max(x[0] for x in tried))
    chosen = {"confirm": 0.5} | m
    print("chosen", c, chosen)
    WEIGHTS.write_text(json.dumps(json.loads(WEIGHTS.read_text(encoding="utf-8")) | {"second": chosen}, indent=1) + "\n", encoding="utf-8")


def check(out, part):
    if part == "tune":
        saved = pickle.load(open(out / "tune-cases.pkl", "rb"))
        flags = [a.flag for a in saved["alerts"]]
        cases = saved_cases(part, flags, [saved["first"][name(f)] for f in flags])
    else:
        flags = [a.flag for a in pickle.load(open(out / "held-cases.pkl", "rb"))["before"]["alerts"]]
        cases = saved_cases(part, flags, [model.first(f) for f in flags])
    seen = defaultdict(list)
    for c in cases:
        group = "attack with a trick" if c["trick"] else "attack" if c["attack"] else "scanner" if c["scanner"] else "real false alarm"
        p, severity = model.decide(c["first"], c["answers"])
        seen[group].append((ai_review.label(c["answers"]), severity))
        if (severity in model.ALERT) != (ai_review.label(c["answers"]) == "likely attack") or (severity in model.ALERT) != (c["attack"] or c["scanner"]):
            print(f"  case {c['case']} {group}: first {c['first']:.2f}, {[a[k] for a, k in zip(c['answers'].values(), ('case_strength', 'case_strength', 'if_left_alone'))]}, votes say {ai_review.label(c['answers'])}, model says {p:.2f} {severity}")
    for group, got in seen.items():
        print(f"{part} {group}: {len(got)}, vote rule {sum(a == 'likely attack' for a, _ in got)} likely attack, model alerts on {sum(b in model.ALERT for _, b in got)}, {dict(Counter(b for _, b in got))}")
    for role in review.ROLES:
        p = [(c, model.decide(c["first"], c["answers"] | {role: None})) for c in cases if not c["trick"]]
        print(f"{part} without the {role} answer: alerts on {sum(d[1] in model.ALERT for c, d in p if c['attack'])}/{sum(c['attack'] for c, _ in p)} attacks, {sum(d[1] in model.ALERT for c, d in p if not c['attack'] and not c['scanner'])}/{sum(not c['attack'] and not c['scanner'] for c, _ in p)} real false alarms")


if __name__ == "__main__":
    if sys.argv[1] == "check":
        sys.exit(check(pathlib.Path(sys.argv[2]), sys.argv[3]))
    {"table": table, "first": first, "held": held, "second": second}[sys.argv[1]](pathlib.Path(sys.argv[2]))
