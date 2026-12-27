# Damaged log files are read or refused by name, never a crash (2026-12-27)
import gzip
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timedelta

import duckdb
import pytest
from test_aws_logs import START, utc, visits, write

from awaf import aws_logs, kept, report
from awaf.messages import Stop
from bench import aws_files as aws

ROW = visits(days=1)[0]
LINE = aws.waf(ROW | {"ts": utc(START)}).encode()
HEAD = f"#Version: 1.0\n#Fields: {' '.join(aws.FIELDS)}\n"
SITE = "EDFDVBD6EXAMPLE.2026-01-01-00."


def notes(logs):
    return {n["name"]: n["what"] for n in logs.notes}


# Traces: AWAF-BROKEN-FILES
def test_a_browser_name_that_is_not_valid_text_does_not_stop_the_reading(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, firewall=False)
    odd = aws.cloudfront(rows[3])
    lines = ["\t".join((odd | {"cs(User-Agent)": ua, "c-ip": f"10.9.9.{i}"}).values()) for i, ua in enumerate(["%ff%fe", "a%20%ff", "a%2520%ff", "%zz%", "%25ff%20"])]
    (tmp_path / f"{SITE}odd").write_text(HEAD + "\n".join(lines) + "\n", encoding="utf-8")
    got = aws_logs.load(tmp_path).con.execute("SELECT ua FROM events WHERE client LIKE '10.9.9.%' ORDER BY client").fetchall()
    assert got == [("%ff%fe",), ("a%20%ff",), ("a%2520%ff",), ("%zz%",), ("%ff ",)]


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("clock", [10**18, -10**18, 2**63 - 1, 2**63, 253402300800000, -62135596800001, 1, "soon", None, [], 1.5e300])
def test_one_line_with_a_wrong_clock_is_left_out_and_counted(tmp_path, clock):
    write(tmp_path, visits(days=5), shape=None)
    (tmp_path / "odd.log").write_text(json.dumps(json.loads(LINE) | {"timestamp": clock}) + "\n", encoding="utf-8")
    logs = aws_logs.load(tmp_path)
    assert logs.facts["requests"] == 5 * 288 and logs.facts["days_of_logs"] == 5
    assert notes(logs)["unread_lines"].startswith("1 line")


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("date", ["290000-12-31", "9999-12-31", "0044-03-15 (BC)", "infinity", "", "1999-01-01"])
def test_an_access_log_line_with_a_wrong_clock_is_left_out_and_counted(tmp_path, date):
    write(tmp_path, visits(days=5), firewall=False)
    line = "\t".join((aws.cloudfront(ROW) | {"date": date}).values())
    (tmp_path / f"{SITE}odd").write_text(f"{HEAD}{line}\n", encoding="utf-8")
    logs = aws_logs.load(tmp_path)
    assert (logs.facts["requests"], logs.facts["days_of_logs"]) == (5 * 288, 5)
    assert notes(logs)["unread_lines"].startswith("1 line")


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("year", [2008, 2025])
def test_a_lone_day_far_from_the_rest_does_not_stretch_the_period(tmp_path, year):
    rows = visits(days=5)
    write(tmp_path, [*rows, ROW | {"i": 10**6, "ts": datetime(year, 11, 1, 5)}])
    logs = aws_logs.load(tmp_path)
    assert (logs.facts["requests"], logs.facts["days_of_logs"]) == (len(rows), 5)
    assert notes(logs)["far_away"].startswith("1 request")


# Traces: AWAF-BROKEN-FILES
def test_lines_that_cannot_be_read_are_counted_for_every_kind_of_log(tmp_path):
    rows = visits(days=5)
    write(tmp_path / "logs", rows)
    good = {"waf.log": LINE.decode(), "E.x": HEAD + aws.cloudfront_tsv(ROW), "j.log": aws.cloudfront_json(ROW), "a.log": aws.alb(ROW)}
    for name, first in good.items():
        extra = {"waf.log": '{"timestamp": oops', "E.x": "2026-01-01\t" * 60, "j.log": '{"date": 5', "a.log": "https and then nothing"}[name]
        (tmp_path / "logs" / name).write_text(f"{first}\n{extra}\n", encoding="utf-8")
    assert notes(aws_logs.load(tmp_path / "logs"))["unread_lines"].startswith("4 line")


# Traces: AWAF-BROKEN-FILES
def test_repeated_header_lines_and_blank_lines_are_not_called_unreadable(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, firewall=False)
    (tmp_path / f"{SITE}odd").write_text(f"{HEAD}{aws.cloudfront_tsv(ROW)}\n\n{HEAD}{aws.cloudfront_tsv(ROW)}\n", encoding="utf-8")
    (tmp_path / "alb.log").write_text(f"{aws.alb(ROW)}\n\n{aws.alb(ROW)}\n", encoding="utf-8")
    assert "unread_lines" not in notes(aws_logs.load(tmp_path, site="EDFDVBD6EXAMPLE"))


# Traces: AWAF-BROKEN-FILES
def test_files_that_are_not_logs_are_named(tmp_path):
    write(tmp_path, visits(days=5), firewall=False)
    for name, data in {"notes.txt": b"hello", "photo.gz": gzip.compress(b"hello"), "empty.log": b""}.items():
        (tmp_path / name).write_bytes(data)
    said = notes(aws_logs.load(tmp_path))["unread_files"]
    assert said.startswith("3 files") and all(n in said for n in ("notes.txt", "photo.gz", "empty.log"))


# Traces: AWAF-BROKEN-FILES
@pytest.mark.skipif(sys.platform != "win32", reason="only Windows reads these names as another file")
def test_a_name_windows_reads_as_another_file_is_named_and_not_counted_twice(tmp_path):
    write(tmp_path, visits(days=5), firewall=False)
    before = aws_logs.load(tmp_path).facts["requests"]
    (tmp_path / "copy.log").write_bytes(b"hello")
    real = next(p for p in tmp_path.rglob("*") if p.is_file() and p.name != "copy.log")
    odd = [f"{real}.", f"{real} "]
    for path in odd:
        pathlib.Path(rf"\\?\{path}").write_bytes(real.read_bytes())
    try:
        logs = aws_logs.load(tmp_path)
        assert logs.facts["requests"] == before and notes(logs)["unread_files"].startswith("3 files")
    finally:
        for path in odd:
            pathlib.Path(rf"\\?\{path}").unlink()


# Traces: AWAF-BROKEN-FILES
def test_damaged_gzip_files_with_no_readable_start_are_refused_by_name(tmp_path):
    whole = gzip.compress(LINE)
    (tmp_path / "cut.gz").write_bytes(b"\x1f\x8b")
    (tmp_path / "torn.gz").write_bytes(whole[:10] + b"\xff\xff\xff" + whole[13:])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "cut.gz" in str(stop.value) and "torn.gz" in str(stop.value)


# Traces: AWAF-BROKEN-FILES
def test_logs_without_one_readable_line_are_refused(tmp_path):
    (tmp_path / "waf.log").write_bytes(LINE[:-60])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "wrong_shape"


JOINED = {"cut": (LINE + LINE)[:-40], "text": LINE + LINE + b"oops", "zeros": LINE + LINE + b"\0\0", "bytes": LINE + LINE.replace(b"shop", b"\xff\xfe"), "gzip": gzip.compress(LINE * 800)[:-100]}
# DuckDB quotes the start of such a value in its error, and may cut it inside a character.
JOINED |= {f"cut character {n}": LINE + json.dumps(json.loads(LINE) | {"httpRequest": "x" * n + "\U0001f600" * 200}, ensure_ascii=False).encode() for n in range(4)}


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("name", JOINED)
def test_a_broken_file_of_joined_records_is_named(tmp_path, name):
    write(tmp_path, visits(days=5), shape=None)
    (tmp_path / "joined.log").write_bytes(JOINED[name])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "joined.log" in stop.value.what and "waflogs" not in stop.value.what


# Traces: AWAF-BROKEN-FILES, AWAF-WATCH
@pytest.mark.parametrize("name", ["cut", "cut character 0", "cut character 1"])
def test_the_watcher_leaves_out_a_broken_file_and_keeps_the_others(tmp_path, name):
    rows = visits(days=5)
    write(tmp_path / "old", rows, shape=None)
    until = START + timedelta(days=5)
    logs = aws_logs.load(tmp_path / "old", str(tmp_path / "kept.duckdb"), until=until)
    logs.con.close()
    con = kept.store.connect("1GB", 1, str(tmp_path / "kept.duckdb"), only=tmp_path)
    logs.con = con
    held = kept.begin(logs, until, until, [])
    new = tmp_path / "new"
    write(new, [ROW | {"i": 10**6, "ts": until + timedelta(minutes=1)}], shape=None)
    (new / "joined.log").write_bytes(JOINED[name])
    (new / "clock.log").write_text(json.dumps(json.loads(LINE) | {"timestamp": 10**18}) + "\n", encoding="utf-8")
    assert held.add(new, until.date()) == [str(new / "joined.log")]
    assert held.get("read") == 1 and held.time("newest_firewall") == until + timedelta(minutes=1)
    con.close()


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("shape", [None, "json", "tsv", "alb"])
@pytest.mark.parametrize("name", ["zipped.log", "zipped", "plain.gz", "plain.log.GZ"])
def test_a_file_is_unpacked_by_its_content_not_its_name(tmp_path, name, shape):
    rows, line = visits(days=5), {None: LINE.decode(), "json": aws.cloudfront_json(ROW), "tsv": HEAD + aws.cloudfront_tsv(ROW), "alb": aws.alb(ROW)}[shape]
    write(tmp_path, rows, firewall=shape is None, shape=shape)
    data = f"{line}\n".encode()
    (tmp_path / f"{SITE}{name}").write_bytes(gzip.compress(data) if name.startswith("zipped") else data)
    logs = aws_logs.load(tmp_path)
    assert logs.facts["requests"] == len(rows) + 1 and "unread_lines" not in notes(logs)


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("shape", ["tsv", "alb"])
@pytest.mark.parametrize("ends", ["\r\n{0}\n{0}\n", "\n\r{0}\n", "\n{0}\r\r\n{0}\n", "\nx\ry\n{0}\n"])
def test_mixed_line_endings_do_not_stop_the_reading(tmp_path, shape, ends):
    rows, line = visits(days=5), {"tsv": aws.cloudfront_tsv(ROW), "alb": aws.alb(ROW)}[shape]
    write(tmp_path, rows, firewall=False, shape=shape)
    (tmp_path / f"{SITE}odd").write_bytes((("" if shape == "alb" else HEAD) + line + ends.format(line)).encode())
    logs = aws_logs.load(tmp_path)
    assert logs.facts["requests"] == len(rows) + 1 + ends.count("{0}")


# Traces: AWAF-BROKEN-FILES
def test_two_lines_that_ran_together_are_counted_not_guessed(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, firewall=False)
    line = aws.cloudfront_tsv(ROW)
    (tmp_path / f"{SITE}odd").write_text(f"{HEAD}{line}\n{line}\t{line}\n", encoding="utf-8")
    logs = aws_logs.load(tmp_path)
    assert logs.facts["requests"] == len(rows) + 1 and notes(logs)["unread_lines"].startswith("1 line")


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("flags, extra", [(1, b""), (2, b"xx"), (16, b"a comment\0"), (32, b"")])
def test_a_gzip_header_the_reader_does_not_know_is_refused_by_name(tmp_path, flags, extra):
    write(tmp_path, visits(days=5), shape=None)
    data = gzip.compress(LINE)
    (tmp_path / "odd.log.gz").write_bytes(data[:3] + bytes([flags]) + data[4:10] + extra + data[10:])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "odd.log.gz" in str(stop.value)


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("shape", [None, "json", "tsv", "alb", "joined"])
def test_a_gzip_file_with_zeros_after_its_end_is_refused_by_name(tmp_path, shape):
    write(tmp_path, visits(days=5), firewall=shape in (None, "joined"), shape=None if shape == "joined" else shape)
    text = {None: LINE, "joined": LINE + LINE, "json": aws.cloudfront_json(ROW).encode(), "tsv": (HEAD + aws.cloudfront_tsv(ROW)).encode(), "alb": aws.alb(ROW).encode()}[shape]
    (tmp_path / "odd.log.gz").write_bytes(gzip.compress(text) + b"\0" * 512)
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "odd.log.gz" in str(stop.value)


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("at", [-8, -4, 30])
def test_a_gzip_file_that_does_not_match_its_checksum_is_refused_by_name(tmp_path, at):
    write(tmp_path, visits(days=5), shape=None)
    packed = bytearray(gzip.compress(b"".join(LINE.replace(b"scanner", b"scan%d" % n) + b"\n" for n in range(30))))
    packed[at] ^= 0x40
    (tmp_path / "odd.log.gz").write_bytes(packed)
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "odd.log.gz" in str(stop.value)


# Traces: AWAF-BROKEN-FILES
def test_a_json_record_whose_date_starts_with_a_hash_is_counted_as_unread(tmp_path):
    (tmp_path / "odd.log").write_text(aws.cloudfront_json(ROW) + "\n" + aws.cloudfront_json(ROW).replace('"date": "', '"date": "#', 1), encoding="utf-8")
    con = duckdb.connect()
    assert aws_logs.read_access(con, {"cloudfront_json": [str(tmp_path / "odd.log")]}) == 1
    assert con.execute("SELECT count(*) FROM access").fetchone()[0] == 1


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("shape", [None, "joined"])
def test_a_record_larger_than_the_reader_takes_is_refused_by_name(tmp_path, shape):
    write(tmp_path, visits(days=5), shape=None)
    row = json.loads(LINE)
    row["httpRequest"]["uri"] = "/" + "a" * 17_000_000
    (tmp_path / "huge.log").write_text(LINE.decode() + (LINE.decode() if shape else "\n") + json.dumps(row), encoding="utf-8")
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "huge.log" in str(stop.value) and "waflogs" not in str(stop.value)


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("word", ["#fields:", "#Field::", "#Fields", "Fields:"])
def test_a_cloudfront_file_with_a_damaged_header_is_named_not_skipped(tmp_path, word):
    write(tmp_path, visits(days=5), firewall=False)
    line = "\t".join(aws.cloudfront(ROW).values())
    (tmp_path / f"{SITE}odd").write_text(f"{HEAD.replace('#Fields:', word)}{line}\n", encoding="utf-8")
    logs = aws_logs.load(tmp_path)
    assert f"{SITE}odd" in notes(logs)["unread_files"] and logs.facts["requests"] == 5 * 288


# Traces: AWAF-HOSTILE-FILES
def test_control_characters_in_a_site_name_do_not_reach_the_page(tmp_path):
    write(tmp_path / "logs", visits(days=5), shape=None)
    odd = json.loads(LINE) | {"httpSourceId": "a\0b\x1b[31m\u202egnp"}
    (tmp_path / "logs" / "odd.log").write_text(json.dumps(odd) + "\n", encoding="utf-8")
    report.Report(aws_logs.load(tmp_path / "logs"), tmp_path / "out").write()
    page = (tmp_path / "out" / "report.html").read_text(encoding="utf-8")
    assert "a?b?[31m?gnp" in page and not {c for c in page if not c.isprintable()} - {"\n"}


ROOT = pathlib.Path(__file__).parents[3]


# Traces: AWAF-BROKEN-FILES
def test_a_short_run_of_random_broken_files_finds_nothing_wrong(tmp_path):
    done = subprocess.run([sys.executable, ROOT / "tools/broken_files.py", "--files", "150", "--jobs", "1", "--seed", "20261227", "--no-save"], cwd=tmp_path, capture_output=True, text=True, timeout=300)
    assert done.returncode == 0 and "150 files:" in done.stdout and " 0 bad" in done.stdout, done.stdout[-2000:] + done.stderr[-2000:]
    assert not list(tmp_path.iterdir())


# Traces: AWAF-BROKEN-FILES, AWAF-WATCH
def test_watch_leaves_nothing_behind_when_every_new_file_is_damaged(tmp_path):
    write(tmp_path / "logs", visits(days=5))
    until = START + timedelta(days=5)
    kept.begin(aws_logs.load(tmp_path / "logs", str(tmp_path / "kept.duckdb"), until=until), until, until, []).con.close()
    held = kept.reopen(tmp_path / "kept.duckdb", tmp_path)
    tables = "SELECT table_name FROM duckdb_tables() ORDER BY 1"
    before = held.con.execute(tables).fetchall()
    (tmp_path / "new").mkdir()
    (tmp_path / "new/torn.gz").write_bytes(gzip.compress(LINE)[:-9])
    assert held.add(tmp_path / "new", until.date()) == [str(tmp_path / "new/torn.gz")]
    assert held.con.execute(tables).fetchall() == before


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("line", [aws.waf, lambda row: HEAD + aws.cloudfront_tsv(row), aws.cloudfront_json, aws.alb], ids=["waf", "cloudfront", "cloudfront_json", "alb"])
def test_brackets_and_stars_in_a_name_never_make_the_tool_read_another_file(tmp_path, line):
    names = ["log[1-9]", "log5", "[!x]og5", "in [ab]/log5", "in a/log5", "in [ab]/log[1-9]", *(["log*", "log?", "in */log5", "**"] if sys.platform != "win32" else [])]
    wanted = {}
    for i, name in enumerate(names):
        file = tmp_path / name
        file.parent.mkdir(exist_ok=True)
        file.write_text(line(ROW | {"ip": f"10.9.9.{i}"}) + "\n", encoding="utf-8")
        wanted[f"10.9.9.{i}"] = 1
    con, found = duckdb.connect(), aws_logs.sort_files(tmp_path)
    if "waf" in found:
        aws_logs.read_waf(con, found["waf"], table="got")
    else:
        aws_logs.read_access(con, found, "got")
    assert dict(con.execute("SELECT ip, count(*) FROM got GROUP BY 1").fetchall()) == wanted


not_on_windows = pytest.mark.skipif(sys.platform == "win32", reason="Windows does not allow a star or a question mark in a folder name")


# Traces: AWAF-BROKEN-FILES, AWAF-WATCH
@pytest.mark.parametrize("relative", [True, False])
@pytest.mark.parametrize("name", ["logs [prod]", "same [xy]", "it's [a]", pytest.param("w*", marks=not_on_windows), pytest.param("w?", marks=not_on_windows)])
def test_a_folder_with_brackets_in_its_own_name_is_read_and_no_folder_beside_it(tmp_path, monkeypatch, name, relative):
    rows, until = visits(days=5), START + timedelta(days=5)
    for beside in ("same x", "it's a", "ww"):
        write(tmp_path / beside, rows[:50])
    monkeypatch.chdir(tmp_path)
    top = pathlib.Path(name) if relative else tmp_path / name
    write(top / "logs", rows)
    # DuckDB itself cannot keep a database in a folder with a question mark in its name.
    data = (tmp_path if "?" in name else top) / "kept.duckdb"
    kept.begin(aws_logs.load(top / "logs", str(data), until=until), until, until, []).con.close()
    held = kept.reopen(data, top)
    write(top / "new", [ROW | {"i": 10**6, "ts": until + timedelta(minutes=1)}], shape=None)
    assert held.add(top / "new", until.date()) == [] and held.get("read") == 1
    for other in ("same x", "it's a", "ww"):
        file = next(p for p in (tmp_path / other).rglob("*") if p.is_file())
        with pytest.raises(duckdb.PermissionException):
            held.con.execute("SELECT * FROM read_text(?)", [str(file)])
    held.con.close()
    assert aws_logs.load(top / "logs").facts["requests"] == len(rows)


# Traces: AWAF-BROKEN-FILES
def test_a_damaged_file_with_brackets_in_its_name_is_the_one_that_is_named(tmp_path):
    good, bad = tmp_path / "log5", tmp_path / "log[1-9]"
    good.write_bytes(LINE + b"\n")
    row = json.loads(LINE)
    row["httpRequest"]["uri"] = "/" + "a" * 17_000_000
    bad.write_text(json.dumps(row), encoding="utf-8")
    assert aws_logs.broken(duckdb.connect(), {"waf": [str(good), str(bad)]}) == [str(bad)]


# Traces: AWAF-BROKEN-FILES
@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not allow a backslash in a file name")
def test_a_name_that_cannot_be_opened_exactly_is_refused_and_no_other_file_is_read(tmp_path):
    for name in ("\\x", "log5", "log[1-9]"):
        (tmp_path / name).write_bytes(LINE + b"\n")
    assert aws_logs.broken(duckdb.connect(), aws_logs.sort_files(tmp_path)) == [str(tmp_path / "log[1-9]")]


# Traces: AWAF-BROKEN-FILES
@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not allow a backslash in a file name")
def test_the_random_run_looks_again_at_a_file_once_the_file_that_blocked_it_is_gone(tmp_path):
    code = f"""import sys; sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'tools')!r}]
import broken_files, gzip
broken_files.first_time()
files = [("waf", [], chr(92) + "x", gzip.compress({LINE!r})[:-9]), ("waf", [], "log[1-9]", {LINE!r})]
broken_files.broken_file = lambda rng, i: files[i]
print(broken_files.batch((1, 0, 2, False))[1])"""
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=300)
    assert done.stdout == "[]\n", done.stdout[-2000:] + done.stderr[-2000:]


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("deep", [1500, 3000, 9000, 200_000])
def test_the_random_run_leaves_a_very_deep_line_as_it_is_on_every_system(tmp_path, deep):
    code = f"import sys, random; sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'tools')!r}]\nimport broken_files\nline = '{{\"a\":' + '[' * {deep} + ']' * {deep} + '}}'\nprint(all(broken_files.damage_json(random.Random(n), line) == line for n in range(30)))"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=300)
    assert done.stdout == "True\n", done.stdout[-2000:] + done.stderr[-2000:]


FAULTS = {
    "text that is not escaped in the report": ("report.escape = str", "report: "),
    "a damaged file that is not named": ("aws_logs.broken = lambda con, found: []", "InvalidInputException"),
    "lines dropped without a word": ("drop = aws_logs.drop_unread; aws_logs.drop_unread = lambda *a: 0 * drop(*a)", "counted as left out"),
    "a file written somewhere else": ("say = cli.say; cli.say = lambda *a, **k: (open('left.txt', 'w').close(), say(*a, **k))", "left.txt"),
    "a network call": ("import socket; say = cli.say; cli.say = lambda *a, **k: (socket.socket().connect_ex(('127.0.0.1', 9)), say(*a, **k))", "socket.connect"),
    "control characters on the screen": ("say = print; cli.say = lambda *a, **k: print('\x1b[31m', *a)", "control characters on the screen"),
}


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("fault", FAULTS)
def test_the_random_run_finds_a_fault_that_was_put_in_on_purpose(tmp_path, fault):
    change, words = FAULTS[fault]
    code = f"import sys; sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'tools')!r}]\nimport broken_files\nfrom awaf import aws_logs, cli, report\nbroken_files.first_time()\n{change}\nprint(broken_files.batch((1, 0, 60, False))[1])"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, timeout=300)
    assert words in done.stdout, done.stdout[-2000:] + done.stderr[-2000:]


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("odd", ["\x01", "\x01{}", "{}\x01more", "\x02\x02"])
def test_a_load_balancer_line_with_a_control_character_is_counted_as_unread(tmp_path, odd):
    line = aws.alb(ROW).strip()
    (tmp_path / "odd.log").write_text(f"{line}\n{odd.format(line)}\n\n{line}", encoding="utf-8")
    con = duckdb.connect()
    assert aws_logs.read_access(con, {"alb": [str(tmp_path / "odd.log")]}) == 1
    assert con.execute("SELECT count(*) FROM access").fetchone()[0] == 2


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("fields", [aws.FIELDS, aws.FIELDS[2:] + aws.FIELDS[:2]])
def test_only_header_lines_are_left_out_of_a_cloudfront_file_without_a_word(tmp_path, fields):
    head = f"#Version: 1.0\n#Fields: {' '.join(fields)}\n"
    good, odd = ("\t".join((aws.cloudfront(ROW) | change)[name] for name in fields) + "\n" for change in ({}, {"date": "#"}))
    (tmp_path / "two.log").write_text(head + good + odd + head + good, encoding="utf-8")
    con = duckdb.connect()
    found = aws_logs.sort_files(tmp_path)
    assert aws_logs.read_access(con, found) == 1
    assert con.execute("SELECT count(*) FROM access").fetchone()[0] == 2
