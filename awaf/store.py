# Turns raw request logs into one events table (2026-12-25)
import duckdb

COLUMNS = "ts TIMESTAMP, client VARCHAR, net VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, tmpl VARCHAR, status INTEGER, good_bot BOOLEAN, ja4 VARCHAR, asn BIGINT"

# A crawler name alone is easy to fake, so each name must also come from its owner's network.
GOOD_BOTS = [
    ("Googlebot", ["66.249"]),
    ("Google", ["66.249", "66.102", "64.233", "72.14", "74.125"]),
    ("bingbot", ["40.77", "157.55", "157.56", "207.46", "65.55", "13.66", "13.67", "199.30", "131.253", "52.162"]),
    ("BingPreview", ["40.77", "157.55", "207.46", "65.55", "199.30", "131.253"]),
    ("msnbot", ["40.77", "157.55", "207.46", "65.55", "199.30", "131.253"]),
    ("YandexBot", ["5.255", "77.88", "87.250", "95.108", "141.8", "178.154", "213.180", "37.9", "100.43", "93.158", "199.21", "5.45", "37.140", "130.193"]),
    ("Baiduspider", ["180.76", "220.181", "123.125", "111.206", "116.179"]),
    ("SeznamBot", ["77.75"]),
    ("TurnitinBot", ["199.47", "38.111"]),
    ("DotBot", ["216.244"]),
    ("Applebot", ["17."]),
    ("DuckDuck", ["72.94", "107.21", "54.208", "50.16", "23.21"]),
    ("facebookexternalhit", ["31.13", "66.220", "69.63", "69.171", "173.252"]),
]


def good_bot_sql():
    parts = []
    for name, nets in GOOD_BOTS:
        by_net = " OR ".join(f"(net || '.') LIKE '{n.rstrip('.')}.%'" for n in nets)
        parts.append(f"(contains(ua, '{name}') AND ({by_net}))")
    return "(" + " OR ".join(parts) + ")"


# Numbers and hashes become * so that /Record/1 and /Record/2, or photo-1.jpg and photo-2.jpg, count as one page.
def template_sql(path):
    return f"""array_to_string(list_transform(string_split({path}, '/'), lambda s: CASE
        WHEN regexp_full_match(s, '[0-9]+|[0-9a-fA-F]{{16,}}') THEN '*'
        WHEN NOT contains(s, '.') AND length(regexp_replace(s, '[^0-9]', '', 'g')) >= 4 THEN '*'
        ELSE regexp_replace(regexp_replace(s, '[0-9a-fA-F]{{16,}}', '*', 'g'), '[0-9]+', '*', 'g') END), '/')"""


# Browsers update themselves and phones differ by model, so "Chrome 65 on this phone" counts as the same browser as "Chrome 64 on that one".
def browser_sql(ua):
    return f"regexp_matches({ua}, '^Mozilla/[0-9.]+ \\([^)]*\\).*(Chrome|Firefox|Safari|Trident|Edge)/')"


def family_sql(ua):
    return f"regexp_replace(CASE WHEN {browser_sql(ua)} THEN regexp_replace({ua}, '\\([^)]*\\)', '') ELSE {ua} END, '[0-9][0-9._]*', '#', 'g')"


def major_sql(ua):
    return f"try_cast(regexp_extract({ua}, '(Firefox|Edg|OPR|Version|Chrome)/([0-9]+)', 2) AS INTEGER)"


# The first two groups of an address stand for its network.
def net_sql(client):
    return " || ".join([f"split_part({client}, CASE WHEN contains({client}, ':') THEN ':' ELSE '.' END, 1)", f"CASE WHEN contains({client}, ':') THEN ':' ELSE '.' END", f"split_part({client}, CASE WHEN contains({client}, ':') THEN ':' ELSE '.' END, 2)"])


# Log files are untrusted, so the database may not download add-ons and can be held to one folder.
def connect(memory="6GB", threads=8, path=":memory:", only=None):
    off: dict = dict.fromkeys(["autoinstall_known_extensions", "autoload_known_extensions", "allow_community_extensions"], "false")
    con = duckdb.connect(str(path), config=off)
    con.execute(f"SET memory_limit='{memory}'; SET threads={threads}; SET TimeZone='UTC'; SET enable_progress_bar=false")
    if only:
        folder = str(only).replace("'", "''")
        con.execute(f"SET allowed_directories=['{folder}']; SET enable_external_access=false; SET lock_configuration=true")
    return con


def create_events(con, name="events"):
    con.execute(f"CREATE TABLE {name} ({COLUMNS})")


def finish(select_sql, extra="", ja4="NULL::VARCHAR", good_bot=None, asn="NULL::BIGINT"):
    return f"""
        SELECT ts, client, net, ua, method, path, {template_sql('path')} AS tmpl, status, {good_bot or good_bot_sql()} AS good_bot, {ja4} AS ja4, {asn} AS asn{extra}
        FROM (SELECT * REPLACE (coalesce(nullif(ua, ''), '-') AS ua, coalesce(nullif(method, ''), '-') AS method, coalesce(nullif(path, ''), '-') AS path), {net_sql('client')} AS net FROM ({select_sql}))
    """
