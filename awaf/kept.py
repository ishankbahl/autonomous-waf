"""The week of visits `awaf watch` keeps on disk, and how new log files are added to it (2026-12-26)."""
import json
import pathlib
import re
from datetime import datetime, timedelta

import duckdb

from . import aws_logs, detect, proxies, store
from .messages import Stop

TEN = timedelta(minutes=10)
RAW_DAYS, EVENT_DAYS, ITEM_DAYS = 2, 9, 8
BLOCK = "time_bucket(INTERVAL 10 MINUTE, ts)"
TABLES = """
CREATE TABLE settings (key VARCHAR PRIMARY KEY, value VARCHAR);
CREATE TABLE loaded (name VARCHAR PRIMARY KEY, day DATE);
CREATE TABLE dirty (w TIMESTAMP PRIMARY KEY);
CREATE TABLE alerts (n INTEGER PRIMARY KEY, w TIMESTAMP, value VARCHAR);
CREATE TABLE outbox (id INTEGER PRIMARY KEY, place VARCHAR, kind VARCHAR, body VARCHAR, tries INTEGER, not_before TIMESTAMP, added TIMESTAMP);
"""


def midnight(t):
    return t.replace(hour=0, minute=0, second=0, microsecond=0)


class Kept:
    def __init__(self, con):
        self.con, self.unread = con, 0

    def get(self, name, default=None):
        row = self.con.execute("SELECT value FROM settings WHERE key = ?", [name]).fetchone()
        return json.loads(row[0]) if row else default

    def time(self, name):
        value = self.get(name)
        return datetime.fromisoformat(value) if value else None

    def set(self, **values):
        for name, value in values.items():
            text = json.dumps(value.isoformat() if isinstance(value, datetime) else value)
            self.con.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", [name, text])

    def later(self, name, table):
        newest, old = self.con.execute(f"SELECT max(ts) FROM {table}").fetchone()[0], self.time(name)
        if newest and (not old or newest > old):
            self.set(**{name: newest})

    def together(self, work, *args):
        self.con.execute("BEGIN")
        try:
            result = work(*args)
            self.con.execute("COMMIT")
            return result
        except BaseException:
            self.con.execute("ROLLBACK")
            raise

    def loaded(self):
        return {name for name, in self.con.execute("SELECT name FROM loaded").fetchall()}

    def dirty(self, until):
        return [w for w, in self.con.execute("SELECT w FROM dirty WHERE w <= ? ORDER BY w", [until - TEN]).fetchall()]

    def add(self, folder, day):
        folder = pathlib.Path(folder)
        names = [p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file() and not p.name.endswith(".part")]
        bad = aws_logs.all_damaged(aws_logs.log_files(folder))
        found = {k: good for k, paths in aws_logs.sort_files(folder).items() if (good := [p for p in paths if p not in bad])}
        try:
            self.read(found)
        except aws_logs.UNREADABLE:
            refused = aws_logs.broken(self.con, found)
            if not refused:
                raise
            bad += refused
            self.read({k: good for k, paths in found.items() if (good := [p for p in paths if p not in refused])})
        self.together(self.put, names, day)
        self.con.execute("DROP TABLE new_waf; DROP TABLE new_access; DROP TABLE new_visits")
        return bad

    def read(self, found):
        self.unread = aws_logs.read_waf(self.con, found.get("waf", []), found.get("waf_joined", []), "new_waf", "TEMP TABLE")
        self.unread += aws_logs.read_access(self.con, {k: v for k, v in found.items() if not k.startswith("waf")}, "new_access", "TEMP TABLE")

    def put(self, names, day):
        con, site, raw_from = self.con, self.get("site"), self.time("raw_from")
        self.later("newest_firewall", "new_waf")
        con.execute(f"CREATE OR REPLACE TEMP TABLE new_visits AS SELECT * FROM ({aws_logs.visits_sql('new_waf', self.get('proxy'))}) WHERE ts >= ?", [site, raw_from])
        if self.get("repeats"):
            # CloudWatch periods are read twice, the second time for lines that came late.
            con.execute("""CREATE OR REPLACE TEMP TABLE new_visits AS SELECT * FROM new_visits EXCEPT ALL
                SELECT * FROM visits WHERE ts BETWEEN (SELECT min(ts) FROM new_visits) AND (SELECT max(ts) FROM new_visits)""")
        # Somebody got around Cloudflare, so the header that AWS would count by can be made up from now on.
        if proxies.key(self.get("facts")) == proxies.HEADER and con.execute("SELECT count(*) FROM new_visits WHERE client = ip").fetchone()[0]:
            self.set(facts=self.get("facts") | {"limit_by": None})
        con.execute("INSERT INTO visits SELECT * FROM new_visits")
        since = self.time("check_from") or raw_from
        self.set(read=self.get("read", 0) + con.execute("SELECT count(*) FROM new_visits WHERE ts >= ?", [since]).fetchone()[0])
        by_id, at = self.get("by_id"), "SELECT ts FROM new_visits"
        if self.get("has_access"):
            con.execute("DELETE FROM new_access WHERE ts < ? OR (? AND NOT ends_with(?, site))", [raw_from - timedelta(minutes=1), self.get("access_by_site"), site])
            self.later("newest_access", "new_access")
            con.execute("INSERT INTO access SELECT * FROM new_access")
            if by_id:
                at += " UNION ALL SELECT ts FROM visits WHERE id IN (SELECT id FROM new_access UNION ALL SELECT id FROM new_visits)"
            else:
                at += " UNION ALL SELECT ts + INTERVAL 1 SECOND FROM new_access UNION ALL SELECT ts - INTERVAL 60 SECOND FROM new_access"
        self.rebuild(f"SELECT DISTINCT {BLOCK} AS w FROM ({at}) WHERE ts >= TIMESTAMP '{raw_from}'")
        self.set(check_from=None)
        con.executemany("INSERT OR IGNORE INTO loaded VALUES (?, ?)", [(n, day) for n in names]) if names else None

    def rebuild(self, blocks):
        con, by_id = self.con, self.get("by_id")
        con.execute(f"CREATE OR REPLACE TEMP TABLE changed AS {blocks}")
        first, last = con.execute("SELECT min(w), max(w) FROM changed").fetchone()
        if first is None:
            con.execute("DROP TABLE changed")
            return
        inside = f"ts >= TIMESTAMP '{first}' AND ts < TIMESTAMP '{last + TEN}' AND {BLOCK} IN (SELECT w FROM changed)"
        con.execute(f"CREATE OR REPLACE TEMP TABLE some_visits AS SELECT * FROM visits WHERE {inside}")
        if not self.get("has_access"):
            con.execute("CREATE OR REPLACE TEMP TABLE joined AS SELECT *, NULL::INTEGER AS status FROM some_visits")
        else:
            if by_id:
                con.execute(f"INSERT INTO some_visits SELECT * FROM visits WHERE id IN (SELECT id FROM some_visits) AND NOT ({inside})")
                near, args = "id IN (SELECT id FROM some_visits)", []
            else:
                near, args = "ts BETWEEN ? AND ?", [first - timedelta(seconds=1), last + TEN + timedelta(seconds=60)]
            con.execute(f"CREATE OR REPLACE TEMP TABLE some_access AS SELECT * FROM access WHERE {near}", args)
            aws_logs.add_status(con, "some_visits", "some_access", by_id)
        con.execute(f"DELETE FROM events WHERE {inside}")
        con.execute(f"INSERT INTO events {aws_logs.events_sql(inside)} ORDER BY ts")
        con.execute("INSERT OR IGNORE INTO dirty SELECT w FROM changed WHERE w >= ?", [self.time("check_from") or self.time("start")])
        self.set(changed_since=min(first, self.time("changed_since") or first))
        con.execute("DROP TABLE joined; DROP TABLE changed; DROP TABLE some_visits; DROP TABLE IF EXISTS some_access")

    def post(self, place, m, now):
        """Queue one message for one place. It stays queued until it was sent."""
        self.con.execute("INSERT INTO outbox SELECT coalesce(max(id), 0) + 1, ?, ?, ?, 0, ?, ? FROM outbox", [place, m["kind"], json.dumps(m), now, now])

    def due(self, now):
        rows = self.con.execute("SELECT id, place, body, tries, added FROM outbox WHERE not_before <= ? ORDER BY id", [now]).fetchall()
        return [(n, place, json.loads(body), tries, added) for n, place, body, tries, added in rows]

    def sent(self, n):
        self.con.execute("DELETE FROM outbox WHERE id = ?", [n])

    def again(self, n, when):
        self.con.execute("UPDATE outbox SET tries = tries + 1, not_before = ? WHERE id = ?", [when, n])

    def tables(self, where):
        return [name for name, in self.con.execute(f"SELECT table_name FROM duckdb_tables() WHERE {where} AND regexp_full_match(table_name, 'names|[bd]_[a-z0-9_]+')").fetchall()]

    # What detect.build_baseline works out is in temporary tables, and those are gone when the database is closed.
    def put_by(self, day, made):
        def work():
            self.con.execute("DROP SCHEMA IF EXISTS normal CASCADE")
            self.con.execute("CREATE SCHEMA normal")
            for name in self.tables("temporary"):
                self.con.execute(f"CREATE TABLE normal.{name} AS SELECT * FROM temp.{name}")
            self.set(normal=day, normal_made=made)
        self.together(work)

    def put_back(self, day, made):
        if (self.time("normal"), self.time("normal_made")) != (day, made):
            return False
        for name in self.tables("schema_name = 'normal'"):
            self.con.execute(f"CREATE OR REPLACE TEMP TABLE {name} AS SELECT * FROM normal.{name}")
        self.con.execute("CREATE OR REPLACE TEMP VIEW hist AS SELECT * FROM d_hist")
        return True

    def forget_old(self, now):
        def work():
            raw_from = max(midnight(now) - timedelta(days=RAW_DAYS), self.time("raw_from"))
            self.con.execute("DELETE FROM visits WHERE ts < ?", [raw_from])
            self.con.execute("DELETE FROM access WHERE ts < ?", [raw_from - timedelta(minutes=1)])
            self.con.execute("DELETE FROM events WHERE ts < ?", [midnight(now) - timedelta(days=EVENT_DAYS)])
            self.con.execute("DELETE FROM loaded WHERE day < ?", [(now - timedelta(days=EVENT_DAYS)).date()])
            self.con.execute("DELETE FROM alerts WHERE w < ?", [now - timedelta(days=ITEM_DAYS)])
            if (day := self.time("normal")) and day < midnight(now) - timedelta(days=EVENT_DAYS - detect.BASE_DAYS):
                self.con.execute("DROP SCHEMA IF EXISTS normal CASCADE")
                self.set(normal=None)
            self.set(raw_from=raw_from)
        self.together(work)
        self.con.execute("CHECKPOINT")


def begin(logs, until, start, names, repeats=False, **settings):
    kept = Kept(logs.con)
    kept.con.execute(TABLES)

    def work():
        facts = logs.facts
        has_access = kept.con.execute("SELECT count(*) > 0 FROM access").fetchone()[0]
        kept.set(site=logs.site, proxy=facts["proxy"], by_id=facts["joined_by_id"], has_access=has_access, access_by_site=logs.access_by_site,
                 repeats=repeats, facts=facts, notes=logs.notes, start=start, raw_from=until - timedelta(days=RAW_DAYS), **settings)
        kept.later("newest_firewall", "visits")
        kept.later("newest_access", "access")
        if names:
            kept.con.executemany("INSERT OR IGNORE INTO loaded VALUES (?, ?)", [(n, until.date()) for n in names])
        kept.rebuild(f"SELECT DISTINCT {BLOCK} AS w FROM visits WHERE ts >= TIMESTAMP '{until}'")
        kept.set(ready=True, layout=LAYOUT)
    kept.together(work)
    return kept


# DuckDB uses the same kind of error for a file that is in use and for a damaged one. Only the words differ.
IN_USE = ("used by another process", "could not set lock", "conflicting lock")
NO_SPACE = ("space left", "enough space")
CLOSED = ("permission denied", "access is denied", "read-only file system")
NEWER = ("storage version number",)
BROKEN = ("corrupt", "not a valid duckdb database file", "failed to deserialize")
SHORT = ("could not read all bytes", "could not read enough bytes", "reached the end of the file")
OURS = re.compile(r"\.duckdb(\.wal)?[\"']")
# These quote the logs, so a visitor could write such words into them.
OF_THE_DATA = (duckdb.DataError, duckdb.ProgrammingError, duckdb.IntegrityError)
LAYOUT = 1


def said(error):
    """The words of DuckDB itself, without the names of files."""
    return re.sub(r"\"[^\"]*\"|'[^']*'", "", str(error)).lower()


def damaged(error):
    """True only for words that DuckDB is known to use for a broken file. Anything else may pass, so the file is kept."""
    if isinstance(error, Stop):
        return error.name == "kept_damaged"
    if not isinstance(error, duckdb.Error) or isinstance(error, OF_THE_DATA):
        return False
    words = said(error)
    return any(w in words for w in BROKEN) and "temporary file" not in words or any(w in words for w in SHORT) and bool(OURS.search(str(error)))


def refusal(error, folder):
    words = said(error)
    for name, known in (("file_in_use", IN_USE), ("kept_no_space", NO_SPACE), ("kept_closed", CLOSED), ("kept_newer", NEWER)):
        if any(w in words for w in known):
            return Stop(name, folder=folder)
    if damaged(error):
        return Stop("kept_damaged", folder=folder)
    why = str(error).strip().split("\n")[0].split('": ')[-1].strip(" .\r") if isinstance(error, duckdb.IOException) else type(error).__name__
    return Stop("kept_not_opened", folder=folder, why=why)


def reopen(path, folder, memory="4GB", threads=4):
    con, where = None, pathlib.Path(path).parent
    try:
        con = aws_logs.held_to(folder, store.connect(memory, threads, path))
        kept = Kept(con)
        if kept.get("ready"):
            if kept.get("layout", LAYOUT) > LAYOUT:
                con.close()
                raise Stop("kept_newer", folder=where)
            facts = kept.get("facts")
            if "limit_by" not in facts:
                kept.set(facts=facts | {"limit_by": proxies.key_before(con, facts)})
            return kept
    except duckdb.CatalogException:
        pass
    except duckdb.Error as e:
        if con:
            con.close()
        if isinstance(e, duckdb.OutOfMemoryException):
            raise
        raise refusal(e, where) from None
    if con:
        con.close()
    return None
