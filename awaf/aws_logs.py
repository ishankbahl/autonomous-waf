# Reads AWS firewall and access logs from a folder into one events table (2026-12-25)
import gzip
import os
import pathlib
import re
import zlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import duckdb

from awaf import aws_rules, good_bots, proxies, store
from awaf.messages import Stop, note

MIN_HISTORY = 3
APART = timedelta(days=30)
HEADER = "STRUCT(name VARCHAR, value VARCHAR)[]"
# Query text and cookies are never named here, so they are never read into the table.
WAF_COLUMNS = {"timestamp": "BIGINT", "action": "VARCHAR", "httpSourceName": "VARCHAR", "httpSourceId": "VARCHAR", "ja4Fingerprint": "VARCHAR", "clientAsn": "VARCHAR", "labels": "STRUCT(name VARCHAR)[]",
               "httpRequest": f"STRUCT(clientIp VARCHAR, headers {HEADER}, uri VARCHAR, httpMethod VARCHAR, requestId VARCHAR, clientAsn VARCHAR)"}
# What the rules did with each request. Only `awaf rules` reads these. The limits hold visitor addresses too, which are never kept.
RULE_COLUMNS = dict.fromkeys(("terminatingRuleId", "terminatingRuleType", "nonTerminatingMatchingRules", "ruleGroupList", "rateBasedRuleList"), "JSON")
DID = "STRUCT(rule VARCHAR, how VARCHAR, ended BOOLEAN)[]"
CLOUDFRONT = ["date", "time", "c-ip", "cs-method", "cs-uri-stem", "sc-status", "cs(User-Agent)", "x-edge-request-id"]
ALB = r'^(\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) "([^"]*)" "([^"]*)" (\S+) (\S+) (\S+) "([^"]*)"'
ALB_FIELDS = ["type", "time", "elb", "client", "target", "t1", "t2", "t3", "status", "target_status", "got", "sent", "request", "ua", "cipher", "tls", "group", "trace"]
PLAIN_TEXT = "header=false, quote='', escape='', auto_detect=false, strict_mode=false"
ACCESS = "ts TIMESTAMP, site VARCHAR, ip VARCHAR, id VARCHAR, status INTEGER, ua VARCHAR, method VARCHAR, path VARCHAR"


@dataclass
class Logs:
    con: object
    site: str
    first_day: datetime
    days: int
    notes: list = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    access_by_site: bool = False


def zipped(path):
    with open(path, "rb") as raw:
        return raw.read(2) == b"\x1f\x8b"


# DuckDB takes *, ? and [ in a name as a search, and would then read other files.
def exact(path):
    return re.sub(r"([*?[])", r"[\1]", path)


# The database may read this one folder only. DuckDB checks the name it is given and the file it finds, so both spellings are allowed.
def held_to(folder, con):
    allowed = ", ".join("'" + name.replace("'", "''") + "'" for name in (str(folder), exact(str(folder))))
    con.execute(f"SET allowed_directories=[{allowed}]; SET enable_external_access=false; SET lock_configuration=true")
    return con


# DuckDB goes by the file name, but a saved log can have any name.
def packs(files):
    if len(files) < 100:
        marks = [zipped(p) for p in files]
    else:
        with ThreadPoolExecutor(16) as pool:
            marks = list(pool.map(zipped, files))
    return [(paths, pack) for pack, mark in (("gzip", True), ("none", False)) if (paths := [exact(p) for p, m in zip(files, marks) if m == mark])]


def first_line(path):
    try:
        with (gzip.open(path, "rb") if zipped(path) else open(path, "rb")) as f:
            line, fields = f.readline(200_000), b""
            if line.startswith(b"#Version"):
                fields = f.readline(20_000)
        return line.decode("utf-8", "replace"), fields.decode("utf-8", "replace").strip()
    except (OSError, EOFError, zlib.error):
        return "", ""


def kind(path):
    line, fields = first_line(path)
    if line.startswith("PAR1"):
        return "parquet"
    if line.startswith("{"):
        if '"httpRequest"' in line and '"webaclId"' in line:
            return "waf" if line.count('"webaclId"') == 1 else "waf_joined"
        return "cloudfront_json" if '"cs-uri-stem"' in line or '"x-edge-request-id"' in line else None
    if line.startswith("#Version") and fields.startswith("#Fields:") and "cs-uri-stem" in fields:
        return fields
    return "alb" if re.match(ALB, line) else None


# Windows opens "a.log" when asked for "a.log.", so a file with such a name would count another one twice.
def out_of_reach(path):
    return os.name == "nt" and (path.name.endswith((".", " ")) or not path.is_file() and not path.is_dir())


def log_files(folder, reachable=True):
    named = [p for p in pathlib.Path(folder).rglob("*") if not p.name.startswith(".") and not p.name.endswith(".part")]
    return [p for p in named if (p.is_file() and not out_of_reach(p) if reachable else out_of_reach(p))]


def sort_files(folder):
    paths = log_files(folder)
    found: dict[str, list[str]] = {}
    with ThreadPoolExecutor(16) as pool:
        for path, name in zip(paths, pool.map(kind, paths)):
            if name:
                found.setdefault(name, []).append(str(path))
    return found


def damaged(path):
    try:
        if not zipped(path):
            return False
        with gzip.open(path, "rb") as f:
            while f.read(1 << 20):
                pass
        return False
    except (OSError, EOFError, zlib.error):
        return True


# DuckDB does not check the checksum, and then fills a damaged part with whatever is in memory.
def all_damaged(files):
    with ThreadPoolExecutor(16) as pool:
        return [str(path) for path, bad in zip(files, pool.map(damaged, files)) if bad]


# DuckDB's message quotes the damaged part, and Python cannot always read that as text.
UNREADABLE = (duckdb.IOException, duckdb.InvalidInputException, UnicodeDecodeError)


def readable(con, kind, paths):
    try:
        if kind in ("waf", "waf_joined"):
            read_waf(con, *((paths, []) if kind == "waf" else ([], paths)), "alone", "TEMP TABLE")
        else:
            read_access(con, {kind: paths}, "alone", "TEMP TABLE")
        return True
    except UNREADABLE:
        return False


# DuckDB's own message does not always name the file, so the files are read again in halves until each bad one is alone.
def broken(con, found):
    bad: list = []
    groups = list(found.items())
    while groups:
        kind, paths = groups.pop()
        if not readable(con, kind, paths):
            half = len(paths) // 2
            groups += [(kind, paths[half:]), (kind, paths[:half])] if half else []
            bad += [] if half else paths
    con.execute("DROP TABLE IF EXISTS alone; DROP TABLE IF EXISTS reject_errors; DROP TABLE IF EXISTS reject_scans")
    return bad


def drop_unread(con, table):
    latest = datetime.now(UTC).replace(tzinfo=None) + timedelta(days=2)
    return con.execute(f"DELETE FROM {table} WHERE ts IS NULL OR ip IS NULL OR ts NOT BETWEEN TIMESTAMP '2006-01-01' AND ?", [latest]).fetchone()[0]


# A load balancer writes its trace id with more around it than the firewall does.
def key(field):
    return f"coalesce(nullif(regexp_extract({field}, 'Root=([^;]+)', 1), ''), {field})"


def header(name, which=1):
    return f"list_filter(httpRequest.headers, lambda h: lower(h.name) = '{name}')[{which}].value"


def did(source, how, ended="FALSE"):
    return f"list_transform(coalesce({source}, []), lambda r: {{'rule': json_extract_string(r, '$.ruleId'), 'how': {how}, 'ended': {ended}}})"


# Which of our rules matched, and what each one did. A rule that stops requests, in a rule group that only counts, stops nothing.
def rules_sql():
    how = "coalesce(json_extract_string(r, '$.action'), 'COUNT')"
    ended = f"({how} = \"action\" AND contains(terminatingRuleType::VARCHAR, 'GROUP'))"
    every = [did("json_extract(nonTerminatingMatchingRules, '$[*]')", how), did("json_extract(ruleGroupList, '$[*].nonTerminatingMatchingRules[*]')", how), did("json_extract(ruleGroupList, '$[*].excludedRules[*]')", "'COUNT'"),
             did("json_extract(ruleGroupList, '$[*].terminatingRule')", f"CASE WHEN {ended} THEN {how} ELSE 'COUNT' END", ended), "[{'rule': json_extract_string(terminatingRuleId, '$'), 'how': \"action\", 'ended': TRUE}]"]
    ours, limits = f"'{aws_rules.OURS.pattern}'", "coalesce(json_extract_string(rateBasedRuleList, '$[*].rateBasedRuleName'), [])"
    return f"list_distinct(list_filter(flatten([{', '.join(every)}]), lambda d: regexp_full_match(d.rule, {ours}))), list_filter({limits}, lambda n: regexp_full_match(n, {ours}))"


# With `rules`, the table also says which of our rules matched each request.
def read_waf(con, files, joined=(), table="waf", kind="TABLE", rules=False):
    more, also = (f", did {DID}, limits VARCHAR[]", f", {rules_sql()}") if rules else ("", "")
    con.execute(f"CREATE OR REPLACE {kind} {table} (ts TIMESTAMP, action VARCHAR, source VARCHAR, site VARCHAR, ip VARCHAR, id VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, ja4 VARCHAR, via STRUCT(name VARCHAR, visitor VARCHAR), verified BOOLEAN, asn BIGINT{more})")
    for group, shape in ((files, "newline_delimited"), (joined, "unstructured")):
        for paths, pack in packs(group):
            con.execute(f"""INSERT INTO {table} SELECT try(epoch_ms("timestamp")), action, httpSourceName, coalesce(httpSourceId, '-'), httpRequest.clientIp, httpRequest.requestId, {header('user-agent')},
                httpRequest.httpMethod, split_part(httpRequest.uri, '?', 1), nullif(nullif(ja4Fingerprint, ''), '-'),
                {proxies.via('httpRequest.clientIp', header('cf-connecting-ip'), header('x-forwarded-for', -1))},
                coalesce(list_has_any(list_transform(labels, lambda l: l.name), ['awswaf:managed:aws:bot-control:bot:verified', 'awswaf:managed:aws:bot-control:bot:web_bot_auth:verified']), FALSE),
                nullif(try_cast(coalesce(clientAsn, httpRequest.clientAsn) AS BIGINT), 0){also}
                FROM read_json(?, format='{shape}', compression='{pack}', columns={WAF_COLUMNS | RULE_COLUMNS if rules else WAF_COLUMNS}, ignore_errors={'true' if shape == 'newline_delimited' else 'false'})""", [paths])
    return drop_unread(con, table)


# A visitor can send bytes that are not valid text. They stay as they are in the log.
def decoded(field):
    return f"coalesce(try(url_decode({field})), {field})"


# CloudFront writes a space in a browser name as %20, and some older files do it twice.
def cloudfront_select(source, whole="TRUE"):
    ua = decoded('"cs(User-Agent)"')
    return f"""SELECT CASE WHEN {whole} THEN try_cast("date" || ' ' || "time" AS TIMESTAMP) END, coalesce(nullif(regexp_extract(filename, '([A-Z0-9]{{8,}})[./]\\d{{4}}[-/]\\d\\d[-/]\\d\\d', 1), ''), '-'), "c-ip", "x-edge-request-id", coalesce(try_cast("sc-status" AS INTEGER), 0),
        nullif(CASE WHEN contains({ua}, '%20') THEN {decoded(ua)} ELSE {ua} END, '-'), "cs-method", split_part("cs-uri-stem", '?', 1) FROM {source}"""


# Load balancers write a quote mark as \x22 and a backslash as \x5C.
def plain(field):
    return f"""replace(replace({field}, '\\x22', '"'), '\\x5C', '\\')"""


def rejected(con):
    lines = con.execute("SELECT count(DISTINCT (scan_id, file_id, line)) FROM reject_errors").fetchone()[0]
    con.execute("DROP TABLE reject_errors; DROP TABLE reject_scans")
    return lines


def read_access(con, found, table="access", kind="TABLE"):
    lost = 0
    con.execute(f"CREATE OR REPLACE {kind} {table} ({ACCESS})")
    for files, pack in packs(found.get("cloudfront_json", [])):
        cols = dict.fromkeys(CLOUDFRONT, "VARCHAR")
        con.execute(f"INSERT INTO {table} {cloudfront_select(f'read_json(?, format=$$newline_delimited$$, compression=$${pack}$$, columns={cols}, ignore_errors=true, filename=true)')}", [files])
    for fields, group in found.items():
        if fields.startswith("#Fields:"):
            # This line comes from the log file, so only names we know may go into the query.
            raw = fields.removeprefix("#Fields:").split()
            names = [n if n in CLOUDFRONT and raw.index(n) == i else f"unused_{i}" for i, n in enumerate(raw)]
            missing = [c for c in CLOUDFRONT if c not in names]
            absent = "".join(f", NULL::VARCHAR AS \"{c}\"" for c in missing)
            types = dict.fromkeys([*names, "too_many"], "VARCHAR")
            for files, pack in packs(group):
                source = f"read_csv(?, delim='\t', {PLAIN_TEXT}, skip=2, compression='{pack}', columns={types}, null_padding=true, store_rejects=true, filename=true)"
                con.execute(f"""INSERT INTO {table} {cloudfront_select(f'(SELECT *{absent} FROM {source})', 'too_many IS NULL')} WHERE NOT regexp_matches(coalesce("{names[0]}", ''), '^#(Version|Fields):')""", [files])
                lost += rejected(con)
    for files, pack in packs(found.get("alb", [])):
        con.execute(f"""INSERT INTO {table} SELECT try_cast(replace(f."time", 'Z', '') AS TIMESTAMP), f.elb, regexp_extract(f.client, '^\\[?(.*?)\\]?:\\d+$', 1), {key('f.trace')}, coalesce(try_cast(f.status AS INTEGER), 0),
            nullif({plain('f.ua')}, '-'), split_part(f.request, ' ', 1), regexp_extract({plain('f.request')}, '^\\S+ [a-zA-Z]+://[^/]*(/[^?]*?)(?:\\?.*)?(?: HTTP/[0-9.]+)?$', 1)
            FROM (SELECT regexp_extract(CASE WHEN more IS NULL THEN line END, ?, {ALB_FIELDS}) AS f
                FROM read_csv(?, delim='\x01', nullstr='\x02\x02', {PLAIN_TEXT}, compression='{pack}', columns={{'line': 'VARCHAR', 'more': 'VARCHAR'}}, null_padding=true, store_rejects=true))""", [ALB, files])
        lost += rejected(con)
    return lost + drop_unread(con, table)


def pick_site(con, table, wanted):
    sites = con.execute(f"SELECT site, count(*) FROM {table} GROUP BY 1 ORDER BY 2 DESC, 1").fetchall()
    names = [s for s, _ in sites]
    if wanted and wanted not in names:
        raise Stop("no_such_site", site=wanted, names=", ".join(names[:10]))
    return wanted or names[0], names


# A load balancer keeps one trace id for several requests when the visitor sends its own, so repeats are paired up in time order.
def add_status(con, visits="visits", access="access", by_id=None):
    con.execute(f"CREATE OR REPLACE TABLE a AS SELECT *, row_number() OVER (PARTITION BY id ORDER BY ts) AS rn FROM {access}")
    con.execute(f"CREATE OR REPLACE TABLE w AS SELECT *, row_number() OVER (PARTITION BY id ORDER BY ts) AS rn FROM {visits}")
    if by_id is None:
        span = con.execute("SELECT min(ts), max(ts) FROM a").fetchone()
        both, same = con.execute("SELECT count(*), count(*) FILTER (id IN (SELECT id FROM a)) FROM w WHERE ts BETWEEN ? AND ?", span).fetchone()
        by_id = both == 0 or same >= 0.5 * both
    # Access logs are stamped when the answer went out and only to the second, so the match may be slightly later than the request.
    by_time = """SELECT w.* EXCLUDE (rn), CASE WHEN a.ts <= w.ts + INTERVAL 60 SECOND THEN a.status END AS status
        FROM {} w ASOF LEFT JOIN (SELECT ts + INTERVAL 1 SECOND AS late, * FROM {}) a ON w.ip = a.ip AND w.path = a.path AND a.late >= w.ts"""
    if by_id:
        # A visitor may be able to choose this number, so one that is in a single log must not hide how the request ended.
        same = "w.id = a.id AND w.rn = a.rn"
        rest = by_time.format(f"(SELECT * FROM w ANTI JOIN a ON {same})", f"(SELECT * FROM a ANTI JOIN w ON {same})")
        con.execute(f"CREATE OR REPLACE TABLE joined AS SELECT w.* EXCLUDE (rn), a.status FROM w JOIN a ON {same} UNION ALL {rest}")
    else:
        con.execute("CREATE OR REPLACE TABLE joined AS " + by_time.format("w", "a"))
    con.execute("DROP TABLE a; DROP TABLE w")
    return by_id


def full_days(con, table):
    days = con.execute(f"SELECT min(ts), max(ts), count(*) FROM {table} GROUP BY ts::DATE ORDER BY 1").fetchall()
    low = high = max(range(len(days)), key=lambda i: days[i][2])
    while low and days[low][0] - days[low - 1][1] <= APART:
        low -= 1
    while high + 1 < len(days) and days[high + 1][0] - days[high][1] <= APART:
        high += 1
    first, last, far = days[low][0], days[high][1], sum(n for _, _, n in days[:low] + days[high + 1:])

    def midnight(t):
        return t.replace(hour=0, minute=0, second=0, microsecond=0)

    start = midnight(first) if first - midnight(first) < timedelta(hours=1) else midnight(first) + timedelta(days=1)
    end = midnight(last) + timedelta(days=1) if midnight(last) + timedelta(days=1) - last < timedelta(hours=1) else midnight(last)
    return start, end, far


def visits_sql(table, front, more="", which="action = 'ALLOW'"):
    client = proxies.client(front)
    own = "ja4, verified, asn" if client == "ip" else "NULL::VARCHAR AS ja4, verified, NULL::BIGINT AS asn"
    return f"SELECT ts, ip, {key('id')} AS id, {client} AS client, ua, method, path, {own}{more} FROM {table} WHERE site = ? AND {which} AND ip IS NOT NULL"


# Keeps the requests that our rules matched, and the days on which our limits were in place. A request that a later call brings again is kept once.
def keep_matched(con, table, site, front):
    con.execute("CREATE TABLE IF NOT EXISTS limits_seen (rule VARCHAR, day DATE, PRIMARY KEY (rule, day))")
    con.execute(f"INSERT OR IGNORE INTO limits_seen SELECT DISTINCT unnest(limits), ts::DATE FROM {table} WHERE site = ?", [site])
    select = visits_sql(table, front, ", 0 AS status, \"action\" = 'ALLOW' AS through, unnest(did) AS d", "len(did) > 0")
    con.execute("CREATE TABLE IF NOT EXISTS matched (rule VARCHAR, how VARCHAR, ended BOOLEAN, through BOOLEAN, ts TIMESTAMP, id VARCHAR, client VARCHAR, ua VARCHAR, tmpl VARCHAR, good_bot BOOLEAN)")
    con.execute(f"""INSERT INTO matched SELECT d.rule, d.how, d.ended, through, ts, id, client, ua, tmpl, good_bot FROM ({store.finish(select, ", id, d, through", good_bot=f"(verified OR {good_bots.sql()})")}) n
        WHERE NOT EXISTS (FROM matched m WHERE m.ts = n.ts AND m.id IS NOT DISTINCT FROM n.id AND m.client = n.client AND m.rule = n.d.rule)""", [site])


def events_sql(where):
    select = f"SELECT ts, client, ua, method, path, coalesce(status, 0) AS status, ja4, verified, asn FROM joined WHERE {where}"
    return store.finish(select, ja4="ja4", good_bot=f"(verified OR {good_bots.sql()})", asn="asn")


# The account number in front of a site's name is not part of its log file names.
def short_site(site):
    return re.sub(r"^\d{12}[:-]", "", site)


def amount(n, thing):
    return f"{n:,} {thing}{'s' if n != 1 else ''}"


def some(names):
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


# With `until`, the requests of the last two days stay in the database, so that logs that arrive later can still be joined to them.
def load(folder, db=":memory:", site=None, memory="4GB", threads=4, notes=(), until=None, rules=False):
    folder = pathlib.Path(folder)
    if not folder.is_dir():
        raise Stop("no_folder", folder=folder)
    if bad := all_damaged(log_files(folder)):
        raise Stop("damaged_files", files=some(bad))
    found = sort_files(folder)
    parquet = found.pop("parquet", None)
    if not found:
        raise Stop("only_parquet" if parquet else "no_files", folder=folder)
    try:
        con = held_to(folder, store.connect(memory, threads, db))
    except duckdb.IOException:
        raise Stop("file_in_use", folder=pathlib.Path(db).parent) from None
    try:
        return prepare(con, folder, found, site, list(notes), until, rules)
    except BaseException as error:
        bad = broken(con, found) if isinstance(error, UNREADABLE) else []
        con.close()
        if bad:
            raise Stop("damaged_files", files=some(bad)) from None
        raise


def prepare(con, folder, found, site, notes, until=None, rules=False):
    known = {p for files in found.values() for p in files}
    if others := [p.name for p in log_files(folder) + log_files(folder, reachable=False) if str(p) not in known]:
        notes.append(note("unread_files", n=amount(len(others), "file"), names=some(others)))
    firewall = "waf" in found or "waf_joined" in found
    lost = read_access(con, found)
    by_site = False
    has_access = con.execute("SELECT count(*) > 0 FROM access").fetchone()[0]
    if firewall:
        lost += read_waf(con, found.get("waf", []), found.get("waf_joined", []), rules=rules)
        if not con.execute("SELECT count(*) FROM waf").fetchone()[0]:
            raise Stop("wrong_shape", place=folder)
        chosen, names = pick_site(con, "waf", site)
        stopped = con.execute("SELECT count(*) FROM waf WHERE site = ? AND action <> 'ALLOW'", [chosen]).fetchone()[0]
        front = proxies.in_front(con, "waf", chosen)
        proxy = front in proxies.RANGES
        con.execute(f"CREATE OR REPLACE TABLE visits AS {visits_sql('waf', front)}", [chosen])
        if rules:
            keep_matched(con, "waf", chosen, front)
        con.execute("DROP TABLE waf")
        direct = con.execute("SELECT count(*) FROM visits WHERE client = ip").fetchone()[0] if proxy else 0
        if not con.execute("SELECT count(*) FROM visits").fetchone()[0]:
            raise Stop("no_visitor_requests")
        if has_access:
            con.execute("CREATE OR REPLACE TABLE here AS SELECT * FROM access WHERE ends_with(?, site)", [chosen])
            if con.execute("SELECT count(*) FROM here").fetchone()[0]:
                con.execute("DROP TABLE access; ALTER TABLE here RENAME TO access")
                by_site = True
            by_id = add_status(con)
            share = con.execute("SELECT avg((status IS NOT NULL)::INT) FROM joined").fetchone()[0]
            if not by_id:
                notes.append(note("ids_differ"))
            if share < 0.9:
                notes.append(note("some_status", share=f"{share:.0%}"))
        else:
            con.execute("CREATE OR REPLACE TABLE joined AS SELECT *, NULL::INTEGER AS status FROM visits")
            share, by_id = 0, None
            notes.append(note("no_access_logs"))
        if front:
            notes.append(note({"other": "proxy_unknown", "CloudFront": "proxy_cloudfront"}.get(front, "proxy_open" if direct else "proxy"), n=amount(direct, "request")))
        if stopped:
            notes.append(note("blocked_already", n=f"{stopped:,}"))
    else:
        if not has_access:
            raise Stop("wrong_shape", place=folder)
        chosen, names = pick_site(con, "access", site)
        con.execute("CREATE OR REPLACE TABLE joined AS SELECT ts, ip AS client, ua, method, path, NULL::VARCHAR AS ja4, FALSE AS verified, NULL::BIGINT AS asn, status FROM access WHERE site = ?", [chosen])
        stopped, front, proxy, direct, share, by_id = 0, "", False, 0, 1, None
        notes.append(note("only_access_logs"))
        if "alb" in found:
            notes.append(note("alb_only"))
    if len(names) > 1:
        notes.append(note("other_sites", n=len(names), site=chosen, names=", ".join(n for n in names if n != chosen)[:300]))
    if lost:
        notes.append(note("unread_lines", n=amount(lost, "line")))
    start, end, far = full_days(con, "joined")
    if far:
        notes.append(note("far_away", n=amount(far, "request"), days=APART.days))
    end = until or end
    have = max((end - start).days, 0)
    if have < MIN_HISTORY + 1:
        raise Stop("too_few_days", have=have, need=MIN_HISTORY + 1, history=MIN_HISTORY)
    con.execute(f"""CREATE OR REPLACE TABLE events AS {events_sql(f"ts >= TIMESTAMP '{start}' AND ts < TIMESTAMP '{end}'")} ORDER BY ts""")
    con.execute("DROP TABLE joined")
    if until:
        con.execute("DELETE FROM visits WHERE ts < ?", [until - timedelta(days=2)])
        con.execute("DELETE FROM access WHERE ts < ?", [until - timedelta(days=2, minutes=1)])
    else:
        con.execute("DROP TABLE IF EXISTS access; DROP TABLE IF EXISTS visits")
    con.execute("CHECKPOINT")
    total, ja4, asn, hours = con.execute("SELECT count(*), avg((ja4 IS NOT NULL)::INT), count(asn), count(DISTINCT time_bucket(INTERVAL 1 HOUR, ts)) FROM events").fetchone()
    if firewall and not proxy and ja4 < 0.5:
        notes.append(note("no_ja4"))
    if firewall and not proxy and not asn:
        notes.append(note("no_networks"))
    if 0 < have * 24 - hours <= have * 12:
        notes.append(note("gaps", hours=have * 24 - hours))
    history = min(7, have - 1)
    if history < 7:
        notes.append(note("short_history", days=history))
    first_day = start + timedelta(days=history)
    return Logs(con, chosen, first_day, (end - first_day).days, notes, {
        "requests": total, "days_of_logs": have, "firewall_logs": firewall, "status_share": round(share, 3), "fingerprint_share": round(ja4, 3), "stopped_already": stopped, "behind_proxy": proxy, "proxy": front, "limit_by": proxies.limit_by(front, direct), "joined_by_id": by_id}, by_site)
