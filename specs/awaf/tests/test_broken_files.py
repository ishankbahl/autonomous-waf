# Damaged log files are read or refused by name, never a crash (2026-12-27)
import gzip
import json
from datetime import datetime, timedelta

import pytest
from test_aws_logs import START, utc, visits, write

from awaf import aws_logs, kept
from awaf.messages import Stop
from bench import aws_files as aws

ROW = visits(days=1)[0]
LINE = aws.waf(ROW | {"ts": utc(START)}).encode()
HEAD = f"#Version: 1.0\n#Fields: {' '.join(aws.FIELDS)}\n"


def notes(logs):
    return {n["name"]: n["what"] for n in logs.notes}


# Traces: AWAF-BROKEN-FILES
def test_a_browser_name_that_is_not_valid_text_does_not_stop_the_reading(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, firewall=False)
    odd = aws.cloudfront(rows[3])
    lines = ["\t".join((odd | {"cs(User-Agent)": ua, "c-ip": f"10.9.9.{i}"}).values()) for i, ua in enumerate(["%ff%fe", "a%20%ff", "a%2520%ff", "%zz%", "%25ff%20"])]
    (tmp_path / "EDFDVBD6EXAMPLE.2026-01-01-00.zzzz").write_text(HEAD + "\n".join(lines) + "\n", encoding="utf-8")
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
    (tmp_path / "EDFDVBD6EXAMPLE.2026-01-01-00.zzzz").write_text(f"{HEAD}{line}\n", encoding="utf-8")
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
    (tmp_path / "EDFDVBD6EXAMPLE.2026-01-01-00.zzzz").write_text(f"{HEAD}{aws.cloudfront_tsv(ROW)}\n\n{HEAD}{aws.cloudfront_tsv(ROW)}\n", encoding="utf-8")
    (tmp_path / "alb.log").write_text(f"{aws.alb(ROW)}\n\n{aws.alb(ROW)}\n", encoding="utf-8")
    assert "unread_lines" not in notes(aws_logs.load(tmp_path, site="EDFDVBD6EXAMPLE"))


# Traces: AWAF-BROKEN-FILES
def test_files_that_are_not_logs_are_named(tmp_path):
    write(tmp_path, visits(days=5), firewall=False)
    whole = gzip.compress(LINE)
    for name, data in {"notes.txt": b"hello", "cut.gz": b"\x1f\x8b", "torn.gz": whole[:10] + b"\xff\xff\xff" + whole[13:], "empty.log": b""}.items():
        (tmp_path / name).write_bytes(data)
    said = notes(aws_logs.load(tmp_path))["unread_files"]
    assert said.startswith("4 files") and all(n in said for n in ("notes.txt", "cut.gz", "torn.gz", "empty.log"))


# Traces: AWAF-BROKEN-FILES
def test_logs_without_one_readable_line_are_refused(tmp_path):
    (tmp_path / "waf.log").write_bytes(LINE[:-60])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "wrong_shape"


JOINED = {"cut": (LINE + LINE)[:-40], "text": LINE + LINE + b"oops", "zeros": LINE + LINE + b"\0\0", "bytes": LINE + LINE.replace(b"shop", b"\xff\xfe"), "gzip": gzip.compress(LINE * 800)[:-100]}


# Traces: AWAF-BROKEN-FILES
@pytest.mark.parametrize("name", JOINED)
def test_a_broken_file_of_joined_records_is_named(tmp_path, name):
    write(tmp_path, visits(days=5), shape=None)
    (tmp_path / "joined.log").write_bytes(JOINED[name])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert stop.value.name == "damaged_files" and "joined.log" in stop.value.what and "waflogs" not in stop.value.what


# Traces: AWAF-BROKEN-FILES, AWAF-WATCH
def test_the_watcher_leaves_out_a_broken_file_and_keeps_the_others(tmp_path):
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
    (new / "joined.log").write_bytes(JOINED["cut"])
    (new / "clock.log").write_text(json.dumps(json.loads(LINE) | {"timestamp": 10**18}) + "\n", encoding="utf-8")
    assert held.add(new, until.date()) == [str(new / "joined.log")]
    assert held.get("read") == 1 and held.time("newest_firewall") == until + timedelta(minutes=1)
    con.close()
