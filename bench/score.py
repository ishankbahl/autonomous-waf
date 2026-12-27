# Scores the tool and a plain rate limit on the same mixed traffic (2026-12-25)
import json
import pathlib
import pickle
import sys
from collections import defaultdict
from datetime import datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from awaf import detect, review, store
from awaf import run as runner

LIMITS = [5, 10, 20, 50, 100, 200, 300, 500, 1000, 2000, 5000]
BUDGET = 0.0001
NAMES = "(ua = '-' OR regexp_matches(ua, '(?i)^.?(python|curl|wget|go-http-client|java/|libwww|okhttp|axios|ruby|perl|zgrab|masscan|nmap|nikto|sqlmap|nuclei|zmeu)'))"


def load(folder, part, memory="6GB", threads=8):
    meta = json.load(open(f"{folder}/campaigns.json"))
    ids = [c["id"] for c in meta["campaigns"] if c["part"] == part]
    a, b = (meta["start"], meta["cut"]) if part == "tune" else (meta["cut"], meta["last"])
    con = store.connect(memory, threads)
    con.execute(f"CREATE TABLE mixed AS SELECT * FROM '{folder}/mixed.parquet' WHERE (label IS NULL AND ts < TIMESTAMP '{b}') OR label IN ({','.join(map(str, ids))})")
    # The tool only ever sees this view, which has no labels.
    con.execute("CREATE VIEW events AS SELECT * EXCLUDE (label), NULL::VARCHAR AS ja4, NULL::BIGINT AS asn FROM mixed")
    con.execute("CREATE TABLE labels AS SELECT rid, label FROM mixed WHERE label IS NOT NULL")
    return con, datetime.fromisoformat(a), datetime.fromisoformat(b), [c for c in meta["campaigns"] if c["part"] == part]


def ours(con, start, end, camps, params=None):
    def tag(con, alert):
        table, cond, vals = detect.inside(alert.flag)
        rows = con.execute(f"SELECT l.label, count(*) FROM {table} LEFT JOIN labels l USING (rid) WHERE {cond} GROUP BY 1", vals).fetchall()
        total = sum(n for _, n in rows)
        best = max(((n, l) for l, n in rows if l is not None), default=(0, None))
        alert.label = best[1] if best[0] >= 0.5 * total else None
        alert.summary = review.summary(con, alert)

    alerts = runner.run(con, start, (end - start).days, params, on_alert=tag)
    size = {c["id"]: c["n"] for c in camps}
    res = {i: {"alerted": False, "caught": False, "stopped": 0} for i in size}
    con.execute("CREATE OR REPLACE TEMP TABLE hits (rid BIGINT, label INTEGER, good_bot BOOLEAN, own BOOLEAN)")
    for a in alerts:
        if a.label is not None:
            res[a.label]["alerted"] = True
        if not a.rule:
            continue
        s, v = a.rule.sql()
        for l, n in con.execute(f"SELECT label, count(*) FROM mixed WHERE label IS NOT NULL AND {s} GROUP BY 1", v).fetchall():
            if n >= 0.5 * size[l] and (a.label == l or a.at <= datetime.fromisoformat(next(c["start"] for c in camps if c["id"] == l))):
                res[l]["caught"] = True
        con.execute(f"INSERT INTO hits SELECT rid, label, good_bot, {a.label is not None} FROM mixed WHERE ts >= ? AND {s}", [a.at] + v)
    for l, n in con.execute("SELECT label, count(DISTINCT rid) FROM hits WHERE label IS NOT NULL GROUP BY 1").fetchall():
        res[l]["stopped"] = n
    normal = con.execute("SELECT count(*) FROM mixed WHERE label IS NULL AND NOT good_bot AND ts >= ? AND ts < ?", [start, end]).fetchone()[0]
    hit_all, hit_own, bots = con.execute("SELECT count(DISTINCT rid) FILTER (label IS NULL AND NOT good_bot), count(DISTINCT rid) FILTER (label IS NULL AND NOT good_bot AND own), count(DISTINCT rid) FILTER (label IS NULL AND good_bot) FROM hits").fetchone()
    return alerts, res, {"normal": normal, "hit_all_rules": hit_all, "hit_attack_rules": hit_own, "good_bot_hits": bots}


def rate_limit(con, start, end):
    con.execute("""CREATE OR REPLACE TEMP TABLE rl AS SELECT label, good_bot, ts, client,
        count(*) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL 5 MINUTE PRECEDING AND CURRENT ROW) AS n FROM mixed WHERE NOT good_bot""")
    total = con.execute("SELECT count(*) FROM mixed WHERE label IS NULL AND NOT good_bot AND ts >= ? AND ts < ?", [start, end]).fetchone()[0]
    out = {}
    for limit in LIMITS:
        got = dict(con.execute(f"SELECT label, count(*) FROM rl WHERE label IS NOT NULL AND n > {limit} GROUP BY 1").fetchall())
        hit, people = con.execute(f"SELECT count(*) FILTER (n > {limit}), count(DISTINCT client) FILTER (n > {limit}) FROM rl WHERE label IS NULL AND ts >= ? AND ts < ?", [start, end]).fetchone()
        out[limit] = {"stopped": got, "share": hit / total, "visitors": people}
    return out


# Works like fail2ban and AWS's own log tool: too many failed requests in 5 minutes blocks the visitor for 4 hours.
def failed_limit(con, start, end):
    con.execute("""CREATE OR REPLACE TEMP TABLE fl AS SELECT label, ts, client,
        count(*) FILTER (status >= 400) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL 5 MINUTE PRECEDING AND CURRENT ROW) AS n FROM mixed WHERE NOT good_bot""")
    con.execute("CREATE OR REPLACE TEMP TABLE worst AS SELECT label, ts, client, max(n) OVER (PARTITION BY client ORDER BY ts RANGE BETWEEN INTERVAL 4 HOUR PRECEDING AND CURRENT ROW) AS n FROM fl")
    out = {}
    for limit in LIMITS:
        got = dict(con.execute(f"SELECT label, count(*) FROM worst WHERE label IS NOT NULL AND n > {limit} GROUP BY 1").fetchall())
        hit, total, people = con.execute(f"SELECT count(*) FILTER (n > {limit}), count(*), count(DISTINCT client) FILTER (n > {limit}) FROM worst WHERE label IS NULL AND ts >= ? AND ts < ?", [start, end]).fetchone()
        out[limit] = {"stopped": got, "share": hit / total, "visitors": people}
    return out


def name_list(con, start, end):
    got = dict(con.execute(f"SELECT label, count(*) FROM mixed WHERE label IS NOT NULL AND {NAMES} GROUP BY 1").fetchall())
    share, people = con.execute(f"SELECT avg({NAMES}::INT), count(DISTINCT client) FILTER ({NAMES}) FROM mixed WHERE label IS NULL AND NOT good_bot AND ts >= ? AND ts < ?", [start, end]).fetchone()
    return {"stopped": got, "share": share, "visitors": people}


def best_limit(rl):
    ok = {k: v for k, v in rl.items() if v["share"] <= BUDGET}
    return max(ok, key=lambda k: (sum(bool(n) for n in rl[k]["stopped"].values()), k)) if ok else max(rl)


def crowd(c):
    return "1 visitor" if c["clients"] == 1 else "2 to 9 visitors" if c["clients"] < 10 else "10 or more visitors"


def table(camps, res, rl, fl, missing):
    rows = defaultdict(lambda: [0] * 9)
    for c in camps:
        r, got, failed = res[c["id"]], rl["stopped"].get(c["id"], 0), fl["stopped"].get(c["id"], 0)
        origin = "generated" if c["source"] == "generated" else "recorded"
        for k in (f"{c['source']}: {c['kind']}", f"{origin}, {crowd(c)}"):
            t = rows[k]
            t[0] += 1; t[1] += r["alerted"]; t[2] += r["caught"]; t[3] += got > 0; t[7] += failed > 0; t[8] += c["id"] in missing
            t[4] += r["stopped"] / c["n"]; t[5] += got / c["n"]; t[6] += failed / c["n"]
    print(f"{'attacks':34}{'n':>4}{'alert':>7}{'caught':>8}{'limit':>7}{'failed':>8}{'stop%':>7}{'lim%':>6}{'fail%':>7}{'only missing pages':>20}")
    for k, t in sorted(rows.items()):
        print(f"{k:34}{t[0]:>4}{t[1]:>7}{t[2]:>8}{t[3]:>7}{t[7]:>8}{100 * t[4] / t[0]:>7.0f}{100 * t[5] / t[0]:>6.0f}{100 * t[6] / t[0]:>7.0f}{t[8]:>20}")


def main(folder, part, limit=None, fail_limit=None, params=None):
    con, start, end, camps = load(folder, part)
    alerts, res, normal = ours(con, start, end, camps, params)
    rl, fl = rate_limit(con, start, end), failed_limit(con, start, end)
    limit, fail_limit = limit or best_limit(rl), fail_limit or best_limit(fl)
    days = (end - start).days
    names = name_list(con, start, end)
    half = lambda got: lambda c: got.get(c["id"], 0) >= 0.5 * c["n"]
    mine = {i: r["stopped"] for i, r in res.items()}
    for name, pick in (("ours", lambda c: res[c["id"]]["caught"]), ("rate limit", lambda c: c["id"] in rl[limit]["stopped"]), ("failed-request limit", lambda c: c["id"] in fl[fail_limit]["stopped"]),
                       ("half stopped, ours", half(mine)), ("half stopped, rate limit", half(rl[limit]["stopped"])), ("half stopped, failed-request limit", half(fl[fail_limit]["stopped"])),
                       ("half stopped, failed-request limit of 10", half(fl[10]["stopped"])), ("half stopped, list of script names", half(names["stopped"]))):
        real = [c for c in camps if c["source"] != "generated"]
        tools = defaultdict(list)
        for c in real:
            tools[(c["source"], c["tool"])].append(bool(pick(c)))
        print(f"{name}: recorded attacks {sum(bool(pick(c)) for c in real)}/{len(real)}; by tool {sum(sum(v) / len(v) for v in tools.values()):.1f}/{len(tools)}")
    print(f"list of script names: normal hit {100 * names['share']:.4f}%, visitors {names['visitors']}")
    print(part, start.date(), end.date(), days, "days; rate limit used:", limit, "; failed-request limit used:", fail_limit)
    missing = {l for l, in con.execute("SELECT label FROM mixed WHERE label IS NOT NULL GROUP BY 1 HAVING min(status) >= 400").fetchall()}
    table(camps, res, rl[limit], fl[fail_limit], missing)
    for name, k, v in [("limit", *x) for x in rl.items()] + [("failed", *x) for x in fl.items()]:
        print(f"  {name} {k:>5}: attacks {sum(bool(n) for n in v['stopped'].values()):>3}  normal hit {100 * v['share']:.4f}%  visitors {v['visitors']}")
    bg = [a for a in alerts if a.label is None]
    print(f"alerts {len(alerts)}; on library traffic {len(bg)} = {len(bg) / days:.2f} a day, {sum(a.rule is not None for a in bg)} with a rule, {sum(a.limit is not None for a in bg)} with a limit, which is not scored here")
    print(f"normal hit after drafting: attack rules {100 * normal['hit_attack_rules'] / normal['normal']:.4f}%, all rules {100 * normal['hit_all_rules'] / normal['normal']:.4f}%, good crawler hits {normal['good_bot_hits']}")
    pickle.dump({"alerts": alerts, "res": res, "camps": camps, "limit": limit, "fail_limit": fail_limit}, open(f"{folder}/{part}.pkl", "wb"))
    return alerts, res, camps


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], *map(int, sys.argv[3:5]))
