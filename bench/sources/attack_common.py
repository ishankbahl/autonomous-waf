# Shared helpers for the attack recording loaders (2026-12-27)
import csv
import pathlib
import re
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
from awaf import store

COLS = ["source", "campaign", "tool", "kind", "ts", "client", "ua", "method", "path", "status", "ja4", "label_from", "stage"]
GAP = timedelta(hours=1)
SMALLEST = 20
COMBINED = re.compile(r'^"?(?P<client>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>.*?)" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>.*?)"(?: (?P<sid>[a-z0-9]{20,}|-))? "(?P<ua>.*?)")?"?\s*$')
METHOD = re.compile(r"^[A-Z][A-Z_-]{1,19}$")
LOGIN = re.compile(r"wp-login|xmlrpc|/login|signin|/auth|/session|administrator/index|j_security_check|/token$", re.I)
CRAWLER = re.compile(r"bot\b|crawler|spider|slurp|facebookexternalhit", re.I)
BROWSER = [(r"Edg(e|A|iOS)?/", "Edge"), (r"OPR/|Opera|Presto", "Opera"), (r"SamsungBrowser", "Samsung Internet"), (r"YaBrowser", "Yandex Browser"),
           (r"UCBrowser", "UC Browser"), (r"Firefox/|FxiOS|Minefield", "Firefox"), (r"HeadlessChrome", "Chrome (headless)"), (r"Chrome/|Chromium|CriOS", "Chrome"),
           (r"MSIE |Trident/", "Internet Explorer"), (r"Safari/|iPhone|iPad", "Safari")]


def tool(ua):
    # "<email>" is a dataset owner's mask, not attack text.
    ua = (ua or "").replace("<email>", "").strip().strip("'\"")
    if ua in ("", "-"):
        return "no User-Agent"
    if re.match(r"^https?://", ua):
        return "web address as User-Agent"
    # Attack text sent in place of a name says nothing about the tool.
    if re.search(r"\$\{|\(\)\s*\{|<[a-z/!?]|%[0-9a-fA-F]{2}|\.\./|;\s*(wget|curl|echo)|\bselect\b|\bunion\b|\bsleep\b", ua, re.I):
        return "attack text as User-Agent"
    name = None
    if re.match(r"^(Mozilla|Opera)/", ua):
        own = re.search(r"compatible;\s*([A-Za-z][\w .:-]{1,40}?)\s*[/;)]", ua)
        if own and not re.match(r"MSIE|Konqueror|Windows", own.group(1)):
            name = own.group(1)
        inside = re.search(r"^Mozilla/\d\.\d+ \(([A-Za-z][\w-]{2,30})/\d", ua)
        if not name and inside:
            name = inside.group(1)
        if not name:
            for p, b in BROWSER:
                if re.search(p, ua):
                    return f"browser name: {b}"
            rest = re.sub(r"^Mozilla/\d\.\d+\s*|\([^)]*\)|(AppleWebKit|Gecko|Version|Mobile|KHTML)/?\S*", " ", ua)
            other = re.search(r"([A-Za-z][\w.-]*)/\S*\d", rest)
            if not other:
                return "Mozilla only, no browser name"
            name = other.group(1)
    else:
        name = re.split(r"/|\s\(|\s+v?\d|-\d|\s\+", ua)[0]
    name = name.strip(" -.;:")[:40]
    if re.search(r"[(){}$&|'\"=@]", name):
        return "attack text as User-Agent"
    if name == "Python" and (lib := re.search(r"\s([a-z]+)/\d", ua)):
        name = lib.group(1)
    if not re.search(r"[A-Za-z]{2}", name):
        return "odd User-Agent"
    return f"crawler name: {name}" if CRAWLER.search(name) else name


def steady(ua):
    # Some scanners write a test number into every User-Agent, which would split one scan into thousands.
    return re.sub(r"\((Test|Evasions):[^)]*\)", "", ua or "-").strip()


def when(text):
    return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC).replace(tzinfo=None)


def clean(uri):
    return re.split(r"[?#]", uri or "", maxsplit=1)[0][:2000] or "/"


def split_request(req):
    parts = req.split(" ")
    if len(parts) >= 2 and METHOD.match(parts[0]):
        return parts[0], clean(parts[1])
    return None, None


def combined(lines):
    for n, line in enumerate(lines, 1):
        m = COMBINED.match(line.rstrip("\r\n"))
        method, path = split_request(m["req"]) if m else (None, None)
        if method:
            yield n, {"ts": when(m["ts"]), "client": m["client"], "sid": m["sid"], "ua": m["ua"] or "-", "method": method, "path": path, "status": int(m["status"])}


def runs(rows, key=None):
    # Same rule as bench/attacks.py: one User-Agent and ja4, no gap over an hour, 20 requests or more.
    groups = defaultdict(list)
    for r in rows:
        r.setdefault("tool", tool(r["ua"]))
        groups[key(r) if key else (steady(r["ua"]), r.get("ja4") or "")].append(r)
    for g in groups.values():
        g.sort(key=lambda r: r["ts"])
        run = []
        for r in g + [None]:
            if run and (r is None or r["ts"] - run[-1]["ts"] > GAP):
                if len(run) >= SMALLEST:
                    yield run
                run = []
            if r is not None:
                run.append(r)


def staged(rows):
    # The number is the order in which each step was first seen in its campaign.
    rows = sorted(rows, key=lambda r: r["ts"])
    order = {}
    for r in rows:
        r["stage"] = f"{order.setdefault(r['step'], len(order) + 1):02d} {r['step']}"
    return rows


def mostly_login(run):
    return sum(bool(r.get("login")) or (r["method"] == "POST" and bool(LOGIN.search(r["path"]))) for r in run) * 2 > len(run)


def honeypot(rows, why):
    # Nobody labelled these, so the kind is our own rule.
    for run in runs(rows):
        kind = "password guessing" if mostly_login(run) else "scan"
        for r in run:
            r["kind"], r["label_from"] = kind, why
        yield run


def raw():
    """The folder with the downloaded files, which is the first word of every loader's command."""
    folder = pathlib.Path(sys.argv[1])
    if not folder.is_dir() or not any(folder.iterdir()):
        raise SystemExit(f"There are no files in {folder}. bench/DATA.md says what to download, and from where.")
    return folder


def write(name, found, out):
    found = list(found)
    if not found:
        raise SystemExit(f"{name}: found no attacks, so nothing was written. bench/DATA.md says which files it reads.")
    found = sorted(found, key=lambda run: (run[0]["ts"], run[0]["tool"]))
    out = pathlib.Path(out); out.mkdir(parents=True, exist_ok=True)
    con = store.connect()
    with tempfile.TemporaryDirectory() as tmp:
        f = pathlib.Path(tmp) / "rows.csv"
        with open(f, "w", newline="", encoding="utf8", errors="replace") as h:
            w = csv.writer(h, quoting=csv.QUOTE_ALL)
            for i, run in enumerate(found):
                for r in run:
                    row = [name, f"{name}-{i:04d}", r["tool"], r["kind"], r["ts"].isoformat(sep=" "), r["client"], r["ua"], r["method"], r["path"], r.get("status"), r.get("ja4"), r["label_from"], r.get("stage")]
                    w.writerow(["\\N" if v is None else re.sub(r"[\x00-\x1f]", " ", str(v)) for v in row])
        types = ", ".join(f"'{c}': 'VARCHAR'" for c in COLS)
        target = (out / "campaigns.parquet").as_posix()
        con.execute(f"""COPY (SELECT * REPLACE (CAST(ts AS TIMESTAMP) AS ts, CAST(status AS INTEGER) AS status)
            FROM read_csv('{f.as_posix()}', header=false, auto_detect=false, delim=',', quote='"', escape='"', nullstr='\\N', allow_quoted_nulls=true, max_line_size=10000000, columns={{{types}}})
            ORDER BY campaign, ts) TO '{target}' (FORMAT parquet, COMPRESSION zstd)""")
        n = con.execute(f"SELECT count(*) FROM '{target}'").fetchone()[0]
    wrote = sum(map(len, found))
    if n != wrote:
        raise SystemExit(f"{name}: wrote {wrote} rows but the file has {n}")
    names = Counter(t for run in found for t in {r["tool"] for r in run})
    print(f"{name}: {len(found)} campaigns, {len(names)} tools, {n} requests, {dict(Counter(k for run in found for k in {r['kind'] for r in run}))}")
    print("  " + "; ".join(f"{t} {k}" for t, k in names.most_common(70)))
