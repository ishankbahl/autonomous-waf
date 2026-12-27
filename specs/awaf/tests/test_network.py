# Traces: AWAF-CONNECTIONS, AWAF-OFFLINE
import pathlib
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import duckdb
import pytest

from awaf import aws_logs, store

sys.path.insert(1, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import network_calls


def test_every_connection_is_on_the_page_and_every_place_on_the_page_was_tried():
    found = network_calls.look()
    undocumented, seen = network_calls.compare(found)
    assert undocumented == []
    assert seen == network_calls.listed("Where it connects")
    assert not any(found[command][kind] for command in ("demo", "saved_files") for kind in ("hosts", "local"))


def test_a_connection_that_is_not_on_the_page_is_found():
    undocumented, _ = network_calls.compare(network_calls.look(["planted"]))
    assert undocumented == ["a connection made by awscrt (planted)", "not-on-the-page.example.net (planted)", "the program not-on-the-page (planted)"]


def test_the_page_names_every_file_that_can_connect():
    assert {row[0][0]: sorted(row[1]) for row in network_calls.section("Files that can connect")} == network_calls.files_that_can_connect()


@pytest.fixture
def website():
    class Page(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.asked.append(self.path)
            self.send_error(404)

        do_HEAD = do_GET

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    server.asked = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("held", ["sample", "logs", ""])
def test_the_database_fetches_nothing_from_the_internet(tmp_path, website, held):
    con = store.connect("1GB", 1, only=tmp_path if held == "sample" else None)
    if held == "logs":
        con = aws_logs.held_to(tmp_path, con)
    site = f"http://127.0.0.1:{website.server_port}"
    asks = [f"INSTALL httpfs FROM '{site}'", "INSTALL httpfs", "LOAD httpfs"] if held else []
    for query in (f"SELECT * FROM read_csv('{site}/a.csv')", f"SELECT * FROM read_text('{site}/a.txt')", f"ATTACH '{site}/a.db'", "SELECT * FROM read_text('s3://a-bucket/a.txt')", *asks):
        with pytest.raises(duckdb.Error):
            con.execute(query).fetchall()
    names = ("autoinstall_known_extensions", "autoload_known_extensions", "allow_community_extensions", *(["enable_external_access"] if held else []))
    assert [con.execute(f"SELECT current_setting('{name}')").fetchone()[0] for name in names] == [False] * len(names)
    assert website.asked == []
    for name in names if held else ():
        with pytest.raises(duckdb.Error):
            con.execute(f"SET {name}=true")
