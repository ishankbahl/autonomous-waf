# Shared made-up site for the tests (2026-12-25)
import os
import pathlib
import pickle
import sys
import time
import zlib
from datetime import datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3]))
import pytest

from awaf import store

DAY = datetime(2026, 1, 8)
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{} Safari/537.36"
BROWSER_TLS = "t13d1516h2_8daaf6152771_02713d6af862"
TOOL_TLS = "t13d190900_9dc949149365_97f8aa674fc9"


def once_for_all_workers(base, name, make):
    """The first test process makes it. The others wait and read what it made."""
    folder, answer = base / name, base / f"{name}.pickle"
    try:
        folder.mkdir()
    except FileExistsError:
        end = time.monotonic() + 300
        while not answer.exists():
            assert time.monotonic() < end, f"{name} was never finished by the other test process"
            time.sleep(0.1)
        return pickle.loads(answer.read_bytes())
    half = answer.with_suffix(".half")
    half.write_bytes(pickle.dumps(make(folder)))
    half.replace(answer)
    return pickle.loads(answer.read_bytes())


def tls_site(extra, history_days=7, tls=f"'{BROWSER_TLS}'"):
    con = store.connect("1GB", 2)
    con.execute("CREATE TABLE raw (ts TIMESTAMP, client VARCHAR, ua VARCHAR, method VARCHAR, path VARCHAR, status INTEGER, ja4 VARCHAR)")
    con.execute(f"""INSERT INTO raw SELECT TIMESTAMP '{DAY}' - INTERVAL {history_days} DAY + INTERVAL (i * 20) SECOND, '10.1.0.' || (i % 250),
        '{CHROME.format(140)}', 'GET', CASE i % 3 WHEN 0 THEN '/' WHEN 1 THEN '/search' ELSE '/item/' || i END, 200, {tls} FROM range({(history_days + 1) * 4320}) t(i)""")
    if extra:
        con.executemany("INSERT INTO raw VALUES (?, ?, ?, ?, ?, ?, ?)", extra)
    con.execute(f"CREATE TABLE events AS {store.finish('SELECT * FROM raw', ja4='ja4')}")
    return con


def tls_scan(ua, tls, n=120, clients=60, path=lambda i: f"/old{chr(97 + i % 26)}{chr(97 + i // 26)}.php", at=DAY + timedelta(hours=5), status=404):
    return [(at + timedelta(seconds=i), f"99.9.0.{i % clients}", ua, "GET", path(i), status, tls) for i in range(n)]


# Looks like normal visitors in every way but its speed, so only a limit can be safe.
def fast_visitors(n=590, clients=3):
    return tls_scan(CHROME.format(140), BROWSER_TLS, n=n, clients=clients, path=lambda i: "/search", status=200)


WORDS = "amber birch cedar dune ember fern grove heath iris jade kelp larch maple nettle oak pine quartz reed sage thyme".split()


# One visitor on pages that share their beginning with the busiest pages of the site: too few to matter, and nothing is safe.
def small_visitor(at=DAY + timedelta(hours=9), n=40):
    return [(at + timedelta(seconds=12 * i), "99.9.1.7", CHROME.format(140), "GET", f"/item/{i}/{WORDS[i % 20]}", 404, BROWSER_TLS) for i in range(n)]


# With AWAF_SHARD=2/4 only the second quarter of the tests runs, so four machines can share the work.
def pytest_collection_modifyitems(config, items):
    this, _, of = os.environ.get("AWAF_SHARD", "1/1").partition("/")
    mine = [i for i in items if zlib.crc32(i.nodeid.encode()) % int(of) == int(this) - 1]
    config.hook.pytest_deselected(items=[i for i in items if i not in mine])
    items[:] = mine


# Many tests run at once, and a database that takes 4 cores for each of them makes all of them slow.
@pytest.fixture(scope="session", autouse=True)
def one_core_each():
    real = store.connect
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(store, "connect", lambda memory="1GB", threads=1, path=":memory:", only=None: real(memory, 1, path, only))
        yield real


@pytest.fixture
def cores_as_shipped(one_core_each, monkeypatch):
    monkeypatch.setattr(store, "connect", one_core_each)
