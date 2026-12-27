# Traces: AWAF-LOGS, AWAF-MESSAGES
from datetime import datetime, timedelta

import pytest
from conftest import BROWSER_TLS, CHROME, TOOL_TLS

from awaf import aws_logs
from awaf.messages import Stop
from bench import aws_files as aws

START = datetime(2026, 1, 1)
utc = lambda t: datetime.fromisoformat(t.isoformat() + "+00:00")


def visits(days=9, step=300, **kw):
    rows = []
    for i in range(days * 86400 // step):
        t = START + timedelta(seconds=i * step)
        rows.append({"i": i, "ts": t, "ip": f"10.1.0.{i % 250}", "ua": CHROME.format(140), "method": "GET", "path": ("/", "/search", f"/item/{i}")[i % 3], "status": 200 if i % 10 else 404, "ja4": BROWSER_TLS} | kw)
    return rows


def write(folder, rows, firewall=True, shape="tsv", **kw):
    if firewall:
        aws.write_waf(folder, [r | {"ts": utc(r["ts"])} for r in rows], minutes=60, **kw)
    if shape:
        aws.write_access(folder, rows, shape)


def names(logs):
    return {n["name"] for n in logs.notes} - {"no_networks"}


def test_a_note_says_how_to_make_aws_log_the_networks(tmp_path):
    # Traces: AWAF-NETWORK
    write(tmp_path, visits(), shape="tsv")
    assert "no_networks" in {n["name"] for n in aws_logs.load(tmp_path).notes}


@pytest.mark.parametrize("shape,source,site", [("tsv", "CF", "123456789012:EDFDVBD6EXAMPLE"), ("json", "CF", "123456789012:EDFDVBD6EXAMPLE"), ("alb", "ALB", "123456789012-app/shop/50dc6c495c0c9188")])
def test_firewall_and_access_logs_become_one_table(tmp_path, shape, source, site):
    rows = visits()
    write(tmp_path, rows, shape=shape, source=source, site=site)
    logs = aws_logs.load(tmp_path)
    got = logs.con.execute("SELECT ts, client, ua, method, path, status, ja4 FROM events ORDER BY ts").fetchall()
    assert got == [(r["ts"], r["ip"], r["ua"], r["method"], r["path"], r["status"], r["ja4"]) for r in rows]
    assert (logs.first_day, logs.days) == (START + timedelta(days=7), 2)
    assert names(logs) == set()


def test_query_text_and_cookies_are_never_stored(tmp_path):
    write(tmp_path / "logs", visits(days=5))
    db = tmp_path / "work.duckdb"
    logs = aws_logs.load(tmp_path / "logs", db=db)
    everything = logs.con.execute("SELECT string_agg(e::VARCHAR, '') FROM events e").fetchone()[0]
    logs.con.close()
    assert aws.SECRET not in everything
    assert aws.SECRET.encode() not in db.read_bytes()


def test_access_logs_alone_are_enough(tmp_path):
    write(tmp_path, visits(), firewall=False)
    logs = aws_logs.load(tmp_path)
    assert logs.con.execute("SELECT count(*), count(*) FILTER (status = 404), count(ja4) FROM events").fetchone() == (2592, 260, 0)
    assert "only_access_logs" in names(logs)


@pytest.mark.parametrize("shape", ["tsv", "json", "alb"])
def test_odd_characters_come_back_as_they_were_sent(tmp_path, shape):
    agents = ['tool "x"', "back\\slash\\", "100% sure", "a;b,c"]
    paths = ['/a"b', "/c\\d", "/e%20f", "/g;h=1", "/"]
    rows = [r | {"ua": agents[i % 4], "path": paths[i % 5]} for i, r in enumerate(visits(days=5))]
    write(tmp_path, rows, firewall=False, shape=shape)
    assert aws_logs.load(tmp_path).con.execute("SELECT ua, path FROM events ORDER BY ts").fetchall() == [(r["ua"], r["path"]) for r in rows]


def test_firewall_logs_alone_say_failures_are_unknown(tmp_path):
    write(tmp_path, visits(), shape=None)
    logs = aws_logs.load(tmp_path)
    assert logs.con.execute("SELECT max(status) FROM events").fetchone()[0] == 0
    assert names(logs) == {"no_access_logs"}


def test_one_trace_id_used_for_many_requests_does_not_multiply_them(tmp_path):
    rows = visits(days=5)
    for r in rows[300:320]:
        r["i"] = 300
    write(tmp_path, rows, shape="alb", source="ALB", site="123456789012-app/shop/50dc6c495c0c9188")
    logs = aws_logs.load(tmp_path)
    assert [s for s, in logs.con.execute("SELECT status FROM events ORDER BY ts").fetchall()] == [r["status"] for r in rows]


def test_ids_that_differ_fall_back_to_time_visitor_and_page(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, shape=None)
    aws.write_access(tmp_path, [r | {"i": -r["i"] - 1, "ts": r["ts"] + timedelta(seconds=2)} for r in rows], "tsv")
    logs = aws_logs.load(tmp_path)
    assert "ids_differ" in names(logs)
    assert [s for s, in logs.con.execute("SELECT status FROM events ORDER BY ts").fetchall()] == [r["status"] for r in rows]


def test_a_request_number_found_in_one_log_only_does_not_hide_the_answer(tmp_path):
    rows = visits(days=5)
    aws.write_waf(tmp_path, [r | {"ts": utc(r["ts"])} for r in rows], minutes=60)
    aws.write_access(tmp_path, [r | {"i": -r["i"] - 1 if 300 <= n < 400 else r["i"]} for n, r in enumerate(rows)], "tsv")
    logs = aws_logs.load(tmp_path)
    assert "ids_differ" not in names(logs)
    assert [s for s, in logs.con.execute("SELECT status FROM events ORDER BY ts").fetchall()] == [r["status"] for r in rows]


def test_visitor_address_comes_from_the_proxy_header(tmp_path):
    rows = [r | {"ip": "172.70.1.1", "ja4": TOOL_TLS} for r in visits(days=5)]
    aws.write_waf(tmp_path, [r | {"ts": utc(r["ts"])} for r in rows], minutes=60, source="ALB", site="123456789012-app/shop/50dc6c495c0c9188", headers=[("cf-connecting-ip", "203.0.113.9"), ("X-Forwarded-For", "6.6.6.6, 203.0.113.9")])
    logs = aws_logs.load(tmp_path)
    assert logs.con.execute("SELECT DISTINCT client, ja4 FROM events").fetchall() == [("203.0.113.9", None)]
    assert "proxy" in names(logs)


# A visitor can write anything into X-Forwarded-For, so on its own it must not change who they are.
def test_a_made_up_forwarded_header_is_ignored(tmp_path):
    write(tmp_path, visits(days=5), shape=None, headers=[("X-Forwarded-For", "6.6.6.6")])
    logs = aws_logs.load(tmp_path)
    assert logs.con.execute("SELECT count(*) FROM events WHERE client = '6.6.6.6'").fetchone()[0] == 0


@pytest.mark.parametrize("agent", ["User-Agent", "user-agent", "USER-AGENT"])
def test_browser_name_is_found_in_any_letter_case(tmp_path, agent):
    write(tmp_path, visits(days=5), shape=None, agent=agent)
    assert aws_logs.load(tmp_path).con.execute("SELECT DISTINCT ua FROM events").fetchall() == [(CHROME.format(140),)]


def test_missing_browser_name_is_kept_as_missing(tmp_path):
    rows = visits(days=5, ua="-")
    write(tmp_path, rows)
    assert aws_logs.load(tmp_path).con.execute("SELECT DISTINCT ua FROM events").fetchall() == [("-",)]


def test_firehose_files_with_no_line_breaks_are_read(tmp_path):
    lines = [aws.waf(r | {"ts": utc(r["ts"])}) for r in visits(days=5)]
    (tmp_path / "stream").write_text("".join(lines), encoding="utf-8")
    assert aws_logs.load(tmp_path).con.execute("SELECT count(*) FROM events").fetchone()[0] == len(lines)


def test_requests_the_firewall_stopped_are_left_out(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, shape=None)
    aws.write_waf(tmp_path, [r | {"ts": utc(r["ts"])} for r in rows[:50]], minutes=60, name="other", action="BLOCK")
    logs = aws_logs.load(tmp_path)
    assert logs.facts["stopped_already"] == 50 and "blocked_already" in names(logs)
    assert logs.con.execute("SELECT count(*) FROM events").fetchone()[0] == len(rows)


def test_a_crawler_aws_verified_counts_as_good(tmp_path):
    write(tmp_path, visits(days=5), shape=None, labels=["awswaf:managed:aws:bot-control:bot:verified"])
    assert aws_logs.load(tmp_path).con.execute("SELECT bool_and(good_bot) FROM events").fetchone()[0]


def test_only_whole_days_are_used(tmp_path):
    rows = visits(days=7)
    write(tmp_path, rows[100:-100], shape=None)
    logs = aws_logs.load(tmp_path)
    assert logs.con.execute("SELECT min(ts)::DATE::VARCHAR, max(ts)::DATE::VARCHAR FROM events").fetchone() == ("2026-01-02", "2026-01-06")
    assert (logs.first_day, logs.days) == (datetime(2026, 1, 6), 1) and "short_history" in names(logs)


def test_the_busiest_site_is_picked_and_others_are_named(tmp_path):
    rows = visits(days=5)
    write(tmp_path, rows, shape=None)
    aws.write_waf(tmp_path, [r | {"ts": utc(r["ts"])} for r in rows[::2]], minutes=60, name="other", site="123456789012:EOTHER")
    assert aws_logs.load(tmp_path).site == "123456789012:EDFDVBD6EXAMPLE"
    assert aws_logs.load(tmp_path, site="123456789012:EOTHER").con.execute("SELECT count(*) FROM events").fetchone()[0] == len(rows[::2])


@pytest.mark.parametrize("name,setup", [
    ("no_folder", lambda f: None),
    ("no_files", lambda f: (f.mkdir(), (f / "notes.txt").write_text("hello"))),
    ("only_parquet", lambda f: (f.mkdir(), (f / "a.parquet").write_bytes(b"PAR1\nxx"))),
    ("too_few_days", lambda f: write(f, visits(days=2), shape=None)),
    ("no_visitor_requests", lambda f: write(f, visits(days=5), shape=None, action="BLOCK")),
])
def test_what_is_missing_is_said_with_a_next_step(tmp_path, name, setup):
    setup(tmp_path / "logs")
    with pytest.raises(Stop) as e:
        aws_logs.load(tmp_path / "logs")
    assert e.value.name == name and "{" not in str(e.value)


def test_a_wrong_site_name_lists_the_right_ones(tmp_path):
    write(tmp_path, visits(days=5), shape=None)
    with pytest.raises(Stop) as e:
        aws_logs.load(tmp_path, site="nope")
    assert e.value.name == "no_such_site" and "`--site` and one of these: 123456789012:EDFDVBD6EXAMPLE." in e.value.next
