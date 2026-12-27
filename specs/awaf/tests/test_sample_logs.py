# The made-up logs that `awaf sample-logs` writes, and the report awaf makes from them (2026-12-27). Traces: AWAF-SAMPLE-LOGS
import gzip
import hashlib
import ipaddress
import json
import pathlib
import re
import shlex
from datetime import UTC, datetime

import pytest
from test_ai_off import check_folder, cut_off, text_of  # noqa: F401 - fixture

from awaf import cli

FOLDER = "awaf-sample-logs"
DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
PLANTED = "sample-scanner/1.0"
README = pathlib.Path(__file__).parents[3] / "README.md"


@pytest.fixture
def written(cut_off, capsys):  # noqa: F811
    assert cli.main(["sample-logs"]) == 0
    return cut_off / FOLDER, capsys.readouterr().out


def files(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


def lines(folder):
    return [line for file in files(folder).values() for line in gzip.decompress(file).decode().splitlines()]


def test_the_files_look_like_the_ones_aws_writes(written):
    folder, _ = written
    found = files(folder)
    for name in found:
        assert re.fullmatch(r"AWSLogs/(\d{12})/WAFLogs/cloudfront/sample-acl/2026/12/\d\d/\d\d/00/\1_waflogs_cloudfront_sample-acl_202612\d\dT\d\d00Z_\w+\.log\.gz", name)
    assert len(found) == 9 * 24 and sum(map(len, found.values())) < 1_000_000


def test_the_visitors_are_made_up_and_the_days_are_whole(written):
    rows = [json.loads(line) for line in lines(written[0])]
    assert all(any(ipaddress.ip_address(r["httpRequest"]["clientIp"]) in n for n in DOCUMENTATION) for r in rows)
    assert {h["value"] for r in rows for h in r["httpRequest"]["headers"] if h["name"] == "Host"} == {"shop.example.com"}
    times = [datetime.fromtimestamp(r["timestamp"] / 1000, UTC) for r in rows]
    assert times == sorted(times) and len({t.date() for t in times}) == 9 and times[0].hour == 0 and times[-1].hour == 23
    burst = [r["httpRequest"] for r in rows if any(h["value"] == PLANTED for h in r["httpRequest"]["headers"])]
    normal = {r["httpRequest"]["uri"] for r in rows} - {b["uri"] for b in burst}
    assert len(burst) == 300 and len({b["clientIp"] for b in burst}) == 60 and all(b["uri"].startswith("/old/") for b in burst)
    assert not any(page.startswith("/old/") for page in normal)


def test_the_logs_are_the_same_every_time(written):
    folder, _ = written
    before = files(folder)
    assert cli.main(["sample-logs"]) == 0 and files(folder) == before
    assert hashlib.sha256("\n".join(lines(folder)).encode()).hexdigest() == "cd1dfcd0e57fb328785f733866b377650fdad68c1787337f1be50aad8e03b527"


def test_awaf_finds_the_planted_burst_and_nothing_else(written, cut_off, capsys):  # noqa: F811
    _, said = written
    assert PLANTED in said and "awaf start awaf-sample-logs --no-ai" in said
    assert cli.main(["start", FOLDER, "--no-ai", "--no-open"]) == 0
    printed = capsys.readouterr().out
    made = check_folder(cut_off / "awaf-report", 1, printed)
    page = text_of((cut_off / "awaf-report" / "report.html").read_text("utf-8"))
    assert "300 requests from 60 visitors in 10 minutes" in page and PLANTED in page and re.search(r"/old/\d{3}\.php", page)
    assert re.search(r"hit 0 of [\d,]+ normal requests \(0%\), and 100% of this burst", page)
    [rule] = [json.loads(text) for name, text in made.items() if re.fullmatch(r"rules/awaf-\d+-1\.json", name)]
    # Sixty visitors can be the site's own app with a broken page, so the name alone is never the rule.
    name, pages = rule["Statement"]["AndStatement"]["Statements"]
    assert name["ByteMatchStatement"]["SearchString"] == PLANTED and name["ByteMatchStatement"]["PositionalConstraint"] == "EXACTLY"
    assert re.search(pages["RegexMatchStatement"]["RegexString"], "/old/123.php") and not re.search(pages["RegexMatchStatement"]["RegexString"], "/old/")


def test_the_readme_has_the_commands_and_what_they_print(written, capsys):
    page = README.read_text(encoding="utf-8")
    [block] = [b for b in re.findall(r"```\n(.*?)```", page, re.S) if "awaf sample-logs" in b]
    commands = [shlex.split(line) for line in block.splitlines()]
    assert commands == [["awaf", "sample-logs"], ["awaf", "start", FOLDER, "--no-ai"]]
    assert cli.main([*commands[1][1:], "--no-open"]) == 0
    printed = capsys.readouterr().out
    [shown] = re.findall(r"`(Done\. [^`]+)`", page)
    assert shown in printed


# Traces: AWAF-MESSAGES
def test_a_file_in_the_way_is_named_and_kept(cut_off, capsys):  # noqa: F811
    (cut_off / FOLDER).write_text("mine", encoding="utf-8")
    assert cli.main(["sample-logs"]) == 1
    said = capsys.readouterr().out
    assert f"There is a file called {FOLDER} here, and the made-up logs need a folder with that name.\nNext: Rename that file or move it, then run `awaf sample-logs` again." in said
    assert "Writing" not in said and [p.name for p in cut_off.iterdir()] == [FOLDER] and (cut_off / FOLDER).read_text("utf-8") == "mine"
