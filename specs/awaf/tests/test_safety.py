# Feeds the tool hostile files and cuts its network (2026-12-25)
import gzip
import json
import random
import socket

import duckdb
import pytest
from test_aws_logs import visits, write

from awaf import aws_logs, cli, demo, review
from awaf.messages import Stop
from bench import aws_files

HEADER = "#Version: 1.0\n#Fields: date time c-ip cs-method cs-uri-stem sc-status x-edge-request-id cs(User-Agent) "
NASTY = ["'; DROP TABLE events; --", "{{7*7}}${7*7}$(calc)", "=cmd|' /C calc'!A0", "\x1b[2J\x1b]0;owned\x07", "</script><script>alert(1)</script>", "../../../../etc/passwd", "\u202egnp.exe", "%00%0a%0d", "A" * 9000]


def report_on(folder, where):
    return cli.main(["start", str(folder), "--no-open", "--data", str(where / "data"), "--out", str(where / "report")])


# Traces: AWAF-HOSTILE-FILES
def test_a_crafted_header_line_cannot_reach_another_file(tmp_path):
    secret, logs = tmp_path / "secret.txt", tmp_path / "logs"
    secret.write_text("TOPSECRET", encoding="utf-8")
    write(logs, visits(), firewall=False)
    steal = f"(SELECT/**/content/**/FROM/**/read_text($${secret.as_posix()}$$))"
    for i, name in enumerate([f"a':$$VARCHAR$$}}),{steal}--\"", f"x\"'||{steal}||'", "'", '"', "filename", "date", "cs(User-Agent)", "\x00", "}"]):
        (logs / f"E123ABC456.2026-01-02-0{i}.abcdef{i}").write_text(HEADER + name + "\n2026-01-02\t00:00:00\t10.1.0.1\tGET\t/\t200\tid\tx\ty\n", encoding="utf-8")
    con = aws_logs.load(logs).con
    for (table,) in con.execute("SELECT table_name FROM duckdb_tables()").fetchall():
        assert "TOPSECRET" not in str(con.execute(f"SELECT * FROM {table}").fetchall())


# Traces: AWAF-HOSTILE-FILES
@pytest.mark.parametrize("where", [":memory:", "work.duckdb"])
def test_the_database_is_held_to_the_log_folder(tmp_path, where):
    other, logs = tmp_path / "other.txt", tmp_path / "it's logs"
    other.write_text("TOPSECRET", encoding="utf-8")
    write(logs, visits(), firewall=False)
    con = aws_logs.load(logs, where if where == ":memory:" else str(tmp_path / where)).con
    for sql in [f"SELECT * FROM read_text('{other.as_posix()}')", f"COPY (SELECT 1) TO '{(tmp_path / 'new.txt').as_posix()}'", "SELECT * FROM read_text('https://example.com/')", "INSTALL httpfs"]:
        with pytest.raises(duckdb.PermissionException):
            con.execute(sql)
    with pytest.raises(duckdb.InvalidInputException):
        con.execute("SET enable_external_access=true")
    assert not (tmp_path / "new.txt").exists()


# Traces: AWAF-HOSTILE-FILES
def test_hostile_visitor_text_and_broken_files_still_give_a_report(tmp_path, capsys):
    logs, rnd = tmp_path / "logs", random.Random(1)
    rows = visits()
    last = rows[-1]["ts"].replace(hour=5, minute=0, second=0)
    for n, text in enumerate(NASTY):
        for i in range(120):
            rows.append(rows[0] | {"i": 10**6 + n * 1000 + i, "ts": last.replace(hour=5 + n), "ip": f"172.16.{n}.{i % 60}", "ua": text, "path": f"/{text}/{i}", "status": 404})
    write(logs, rows)
    (logs / "noise.gz").write_bytes(rnd.randbytes(5000))
    (logs / "noise.log").write_bytes(rnd.randbytes(5000))
    (logs / "zeros.gz").write_bytes(gzip.compress(b"\x00" * 5_000_000))
    (logs / "empty.gz").write_bytes(b"")
    (logs / "deep.json").write_text("[" * 50_000, encoding="utf-8")
    assert report_on(logs, tmp_path) == 0
    page = (tmp_path / "report/report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)" not in page and "\x1b" not in page
    assert "\x1b" not in capsys.readouterr().out
    rules = [json.loads(p.read_text(encoding="utf-8")) for p in (tmp_path / "report/rules").glob("awaf-*.json")]
    assert rules and all('"Count"' in json.dumps(r) and '"Block"' not in json.dumps(r) for r in rules)
    assert {p.name for p in tmp_path.iterdir()} == {"logs", "data", "report"}


# Traces: AWAF-HOSTILE-FILES, AWAF-MESSAGES
def test_a_half_copied_file_is_named(tmp_path):
    write(tmp_path, visits(), firewall=False)
    whole = next(tmp_path.rglob("*.gz"))
    (tmp_path / "half.gz").write_bytes(whole.read_bytes()[: whole.stat().st_size // 2])
    with pytest.raises(Stop) as stop:
        aws_logs.load(tmp_path)
    assert "half.gz" in str(stop.value) and whole.name not in str(stop.value)


# Traces: AWAF-HOSTILE-FILES
def test_printed_text_cannot_control_the_terminal(capsys):
    cli.say("web ACL \x1b[2J\x1b]0;owned\x07\nnext\rline")
    assert capsys.readouterr().out == "web ACL ?[2J?]0;owned?\nnext?line\n"


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kw):
        raise AssertionError("tried to use the network")
    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, refuse)
    for name in ("getaddrinfo", "create_connection", "gethostbyname"):
        monkeypatch.setattr(socket, name, refuse)


# Traces: AWAF-OFFLINE
def test_a_folder_report_works_with_no_network(tmp_path, no_network):
    write(tmp_path / "logs", visits())
    assert report_on(tmp_path / "logs", tmp_path) == 0


# Traces: AWAF-OFFLINE
def test_the_demo_works_with_no_network(tmp_path, no_network):
    con = demo.load().con
    with pytest.raises(duckdb.PermissionException):
        con.execute("SELECT * FROM read_text('https://example.com/')")


# Traces: AWAF-HOSTILE-TEXT
def test_emails_and_long_codes_do_not_go_to_the_reviewers():
    blank = lambda text: review.clean(review.private(text))
    assert blank("/reset/jo.smith%40corp.com") == "/reset/[email]"
    assert blank("/u/jo@corp.com/x") == "/u/[email]/x"
    assert blank("/reset/a8F3kd92Lsk20dkeLs93kdM2") == "/reset/[code]"
    assert blank("/Record/123456/readme-for-everyone-who-visits.txt") == "/Record/123456/readme-for-everyone-who-visits.txt"
