# Traces: AWAF-WATCH, AWAF-LATE-LOGS, AWAF-RESTART, AWAF-SILENCE
import gzip
import random
import shutil
from datetime import timedelta

import duckdb
import pytest
from bench import aws_files as aws
from test_aws_logs import START, utc, visits

from awaf import aws_logs, kept
from awaf.messages import Stop

TODAY = START + timedelta(days=7)
BALANCER = {"source": "ALB", "site": "123456789012-app/shop/50dc6c495c0c9188"}


def busy(days=8.5):
    rows = visits(days=int(days) + 1, step=120)
    return [r | {"ip": f"10.1.0.{random.Random(i).randrange(40)}"} for i, r in enumerate(rows) if r["ts"] < START + timedelta(days=days) and (r["ts"] >= TODAY - timedelta(hours=1) or i % 10 == 0)]


def firewall(folder, rows, shape, minutes):
    aws.write_waf(folder, [r | {"ts": utc(r["ts"])} for r in rows], minutes=minutes, **(BALANCER if shape == "alb" else {}))


def begin(tmp_path, rows, shape="tsv", access=None, repeats=False):
    logs = tmp_path / "logs"
    old = [r for r in rows if r["ts"] < TODAY]
    firewall(logs, old, shape, 1440)
    if shape:
        aws.write_access(logs, [r for r in access or rows if r["ts"] < TODAY], shape)
    loaded = aws_logs.load(logs, db=tmp_path / "watch.duckdb", until=TODAY)
    k = kept.begin(loaded, TODAY, TODAY, ["waf/old"], repeats=repeats)
    shutil.rmtree(logs)
    return k


def feed(k, tmp_path, visited=(), access=(), shape="tsv"):
    logs = tmp_path / "logs"
    logs.mkdir(exist_ok=True)
    if visited:
        firewall(logs, visited, shape, 5)
    if access:
        aws.write_access(logs, access, shape)
    bad = k.add(logs, TODAY.date())
    shutil.rmtree(logs)
    return bad


def pieces(rows, hours=3):
    out = {}
    for r in rows:
        if r["ts"] >= TODAY:
            out.setdefault((r["ts"] - TODAY) // timedelta(hours=hours), []).append(r)
    return [out[n] for n in sorted(out)]


def events(con, since=TODAY):
    return sorted(con.execute("SELECT * EXCLUDE (net) FROM events WHERE ts >= ?", [since]).fetchall(), key=str)


def at_once(tmp_path, rows, shape="tsv", access=None):
    folder = tmp_path / "whole"
    firewall(folder, rows, shape, 1440)
    if shape:
        aws.write_access(folder, access or rows, shape)
    return aws_logs.load(folder, until=TODAY + timedelta(days=5)).con


@pytest.mark.parametrize("case", ["tsv", "alb", "time", "none"])
def test_logs_that_arrive_in_pieces_and_late_give_the_same_visits_as_one_run(tmp_path, case):
    rows, shape = busy(), {"time": "tsv", "none": None}.get(case, case)
    access = [r | {"i": -r["i"] - 1, "ts": r["ts"] + timedelta(seconds=2)} for r in rows] if case == "time" else rows
    k = begin(tmp_path, rows, shape, access)
    late = pieces(access) if shape else []
    for n, now in enumerate(pieces(rows)):
        feed(k, tmp_path, now, late[n - 2] if shape and n >= 2 else (), shape)
    before = [r[6] for r in events(k.con)]
    for rest in late[-2:]:
        feed(k, tmp_path, (), rest, shape)
    assert events(k.con) == events(at_once(tmp_path, rows, shape, access))
    assert shape is None or before != [r[6] for r in events(k.con)]
    assert k.get("by_id") == {"time": False, "none": None}.get(case, True)


def test_only_blocks_that_changed_are_scored_again(tmp_path):
    rows = busy()
    k = begin(tmp_path, rows)
    first, second = pieces(rows, 1.5)[:2]
    feed(k, tmp_path, first)
    assert k.dirty(TODAY + timedelta(hours=1)) == [TODAY + n * kept.TEN for n in range(6)]
    k.con.execute("DELETE FROM dirty")
    feed(k, tmp_path, second, [r for r in first if r["ts"] < TODAY + timedelta(minutes=20)])
    assert k.dirty(TODAY + timedelta(days=1)) == [TODAY + n * kept.TEN for n in [0, 1, *range(9, 18)]]


def test_lines_read_twice_from_cloudwatch_count_once(tmp_path):
    rows = busy()
    k = begin(tmp_path, rows, repeats=True)
    first = pieces(rows)[0]
    feed(k, tmp_path, first[:-3])
    feed(k, tmp_path, first)
    assert k.con.execute("SELECT count(*) FROM events WHERE ts >= ?", [TODAY]).fetchone()[0] == len(first)


def test_a_damaged_file_is_named_and_the_rest_is_read(tmp_path):
    rows = busy()
    k = begin(tmp_path, rows)
    first = pieces(rows)[0]
    logs = tmp_path / "logs"
    aws.write_waf(logs, [r | {"ts": utc(r["ts"])} for r in first], minutes=30)
    half, *_ = sorted(logs.rglob("*.gz"))
    half.write_bytes(half.read_bytes()[:-40])
    (logs / "broken.gz").write_bytes(gzip.compress(b"x" * 100)[:12])
    bad = k.add(logs, TODAY.date())
    assert sorted(bad) == sorted([str(half), str(logs / "broken.gz")])
    assert 0 < k.con.execute("SELECT count(*) FROM events WHERE ts >= ?", [TODAY]).fetchone()[0] < len(first)
    assert half.relative_to(logs).as_posix() in k.loaded()


def test_a_stop_half_way_changes_nothing_and_the_files_can_be_read_again(tmp_path, monkeypatch):
    rows = busy()
    k = begin(tmp_path, rows)
    first = pieces(rows)[0]
    with monkeypatch.context() as m:
        m.setattr(aws_logs, "events_sql", lambda where: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            feed(k, tmp_path, first)
    k.con.close()
    shutil.rmtree(tmp_path / "logs")
    (tmp_path / "logs").mkdir()
    k = kept.reopen(tmp_path / "watch.duckdb", tmp_path / "logs")
    assert (events(k.con), k.loaded()) == ([], {"waf/old"})
    feed(k, tmp_path, first)
    assert len(events(k.con)) == len(first)


def test_an_unfinished_setup_is_not_reused_and_an_open_file_is_named(tmp_path):
    (tmp_path / "logs").mkdir()
    con = kept.store.connect(path=tmp_path / "watch.duckdb")
    con.execute("CREATE TABLE visits (ts TIMESTAMP)")
    con.close()
    assert kept.reopen(tmp_path / "watch.duckdb", tmp_path / "logs") is None


# Traces: AWAF-MESSAGES
@pytest.mark.parametrize("harm", [lambda x: b"", lambda x: b"not a database" * 999, lambda x: x[:len(x) // 2], lambda x: x[:4096] + b"\0" * (len(x) - 4096)], ids=["empty", "text", "cut", "zeros"])
def test_a_damaged_file_is_not_taken_for_one_in_use(tmp_path, harm):
    begin(tmp_path, busy()).con.close()
    path = tmp_path / "watch.duckdb"
    path.write_bytes(harm(path.read_bytes()))
    with pytest.raises(kept.Stop) as e:
        kept.reopen(path, tmp_path / "logs")
    assert e.value.name == "kept_damaged" and "awaf watch --forget" in str(e.value)
    path.unlink()


# Traces: AWAF-MESSAGES
@pytest.mark.parametrize("said", ["No space left on device", "There is not enough space on the disk."])
def test_a_full_disk_is_not_taken_for_a_damaged_file(tmp_path, monkeypatch, said):
    def full(*args, **kw):
        raise duckdb.IOException(f'IO Error: Could not write file "watch.duckdb": {said}')
    monkeypatch.setattr(kept.store, "connect", full)
    with pytest.raises(kept.Stop) as e:
        kept.reopen(tmp_path / "watch.duckdb", tmp_path / "logs")
    assert e.value.name == "kept_no_space" and "--forget" not in str(e.value)


def test_old_visits_are_dropped(tmp_path):
    rows = busy()
    k = begin(tmp_path, rows)
    for part in pieces(rows, 12):
        feed(k, tmp_path, part, part)
    now = TODAY + timedelta(days=4, hours=1)
    k.forget_old(now)
    oldest = lambda table: k.con.execute(f"SELECT min(ts) FROM {table}").fetchone()[0]
    assert oldest("events") == TODAY - timedelta(days=5)
    assert oldest("visits") is None and k.time("raw_from") == TODAY + timedelta(days=2)
    k.forget_old(TODAY)
    assert k.time("raw_from") == TODAY + timedelta(days=2)
