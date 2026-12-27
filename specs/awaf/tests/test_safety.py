# Feeds the tool hostile files and cuts its network (2026-12-25)
import gzip
import json
import random
import socket

import duckdb
import pytest
from test_aws_logs import visits, write

from awaf import alerts, aws_logs, cli, demo, review
from awaf.messages import Stop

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


# Traces: AWAF-CONFIRM
@pytest.mark.parametrize("error", [EOFError, OSError, RuntimeError])
def test_no_way_to_answer_means_no_ai(tmp_path, monkeypatch, capsys, error):
    def read(question):
        raise error
    monkeypatch.setattr("builtins.input", read)
    write(tmp_path / "logs", visits())
    assert report_on(tmp_path / "logs", tmp_path) == 0
    assert cli.AI_OFF in capsys.readouterr().out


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
@pytest.mark.parametrize("path,sent", [
    ("/reset/jo.smith%40corp.com", "/reset/[email]"),
    ("/reset/jo.smith%2540corp.com", "/reset/[email]"),
    ("/u/jo@corp.com/x", "/u/[email]/x"),
    ("/reset/a8F3kd92Lsk20dkeLs93kdM2", "/reset/[code]"),
    ("/reset/a8Kd92LmQx71ZpT04bVc", "/reset/[code]"),
    ("/reset/a8Kd92LmQx71", "/reset/[code]"),
    ("/reset/QwErTyUiOpAsDfGhJkLzXcVbNmQwEr", "/reset/[code]"),
    ("/reset/thisresetcodeisonlylowercaseletters", "/reset/[code]"),
    ("/o/550e8400-e29b-41d4-a716-446655440000", "/o/[code]"),
    ("/reset/PDBRZSCSAHT5WK3M", "/reset/[code]"),
    ("/reset/6WFEDBYZMKD3SOBHWQEMHF6XWSTUUSKR", "/reset/[code]"),
    ("/reset/bhsjkfshkz5ihpjrrkbm", "/reset/[code]"),
    ("/reset/vvy-FvvOoufs_i0T", "/reset/[code]"),
    ("/js/main.8a7b3c2d1e4f5a6b.js", "/js/main.[code].js"),
    ("/p/+15551234567", "/p/[number]"),
    ("/p/555-123-4567", "/p/[number]"),
    ("/p/%2B1%20555%20123%204567", "/p/[number]"),
    ("/u/2001:db8::1", "/u/[address]"),
    ("/u/2001%3Adb8%3A%3A1", "/u/[address]"),
    ("/u/fe80::1ff:fe23:4567:890a", "/u/[address]"),
    ("/h/ip-203-0-113-7.example", "/h/ip-[address].example"),
    ("/h/203%2E0%2E113%2E7", "/h/[address]"),
])
def test_private_looking_text_does_not_go_to_the_reviewers(path, sent):
    assert review.safe(path) == sent


# Traces: AWAF-HOSTILE-TEXT
@pytest.mark.parametrize("path,sent", [
    ("/accounts/55779900/statements", "/accounts/[number]/statements"),
    ("/statements/55779900.pdf", "/statements/[number].pdf"),
    ("/statements/5577-9900", "/statements/[number]"),
    ("/statements/5577%209900", "/statements/[number]"),
    ("/sort/20-00-00", "/sort/[number]"),
    ("/sort/20%2D00%2D00/55779900", "/sort/[number]/[number]"),
    ("/pay/20-00-00", "/pay/[number]"),
    ("/pay/sortcode-200000", "/pay/sortcode-[number]"),
    ("/customer/C1234567", "/customer/[number]"),
    ("/find/C1234567", "/find/C[number]"),
    ("/customer/4821", "/customer/[number]"),
    ("/api/users/1048/cards", "/api/users/[number]/cards"),
    ("/myAccount/id=48213", "/myAccount/id=[number]"),
    ("/order-73155/track", "/order-[number]/track"),
    ("/account-5577-9900", "/account-[number]"),
    ("/reset/ab12cd34ef5", "/reset/[code]"),
    ("/reset/a8Kd92Lm", "/reset/[code]"),
])
def test_account_numbers_and_short_codes_do_not_go_to_the_reviewers(path, sent):
    assert review.safe(path) == sent


# Traces: AWAF-HOSTILE-TEXT, AWAF-ALERT
def test_account_numbers_are_not_in_an_alert():
    assert alerts.seen("/customer/C1234567/accounts/55779900/statements") == "/customer/[number]/accounts/[number]/statements"


# Traces: AWAF-HOSTILE-TEXT
@pytest.mark.parametrize("text", [
    "/news/20240115/opening-hours",
    "/news/15-01-2024",
    "/report/2019-2020",
    "/blog/page/112",
    "/errors/404",
    "/orders/2024/01",
    "/users/2/profile",
    "/user/login",
    "/accounts/login.aspx",
    "/Record/123456",
    "/jquery-3.7.1.min.js",
    "/bootstrap/5.3.2/html5shiv",
    "/img/banner-1920x1080.png",
    "/phpMyAdmin-5.2.1/index.php",
    "/0byt3m1n1.php",
    "/api/v2/oauth2token",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/64.0.3282.140 Safari/537.36 Edge/18.17763",
    "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0; .NET CLR 2.0.50727; .NET CLR 3.5.30729)",
    "Mozilla/5.0 (Linux; Android 8.0.0; SM-G930F Build/R16NW) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 6.0.1; SAMSUNG SM-G925F/XXS5DQA2 Build/MMB29K) AppleWebKit/537.36 (KHTML, like Gecko)",
    "Mozilla/5.0 (Linux; Android 7.1.1; Moto Z2 Play Build/NPSS26.118-19-18) AppleWebKit/537.36 (KHTML, like Gecko)",
])
def test_years_versions_and_page_numbers_reach_the_reviewers_unchanged(text):
    assert review.safe(text) == text


# Traces: AWAF-HOSTILE-TEXT
@pytest.mark.parametrize("text", [
    "/Record/123456/readme-for-everyone-who-visits.txt",
    "/blog/how-to-choose-the-best-running-shoes-for-2024-marathon",
    "/product-reviews-2024-01-15",
    "/archive/2018-08-23-10",
    "/wp-content/plugins/contact-form-7/includes/js/index.js",
    "/wls-wsat/AsyncResponseServiceHttps",
    "/_async/AsyncResponseServiceSoap12",
    "/archive/2024-01-15-10-30",
    "/cgi-bin/.%2e/.%2e/bin/sh",
    "/api/v1/users::export",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
])
def test_ordinary_text_reaches_the_reviewers_unchanged(text):
    assert review.safe(text) == text
