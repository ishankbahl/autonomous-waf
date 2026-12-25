# Loads the built-in sample so anyone can see a report without AWS (2026-12-25)
from datetime import datetime
from importlib import resources

from . import store
from .aws_logs import Logs

FIRST, DAYS, HISTORY = datetime(2018, 3, 12), 2, 7


def load():
    with resources.as_file(resources.files(__package__) / "sample" / "sample.parquet") as path:
        con = store.connect("2GB", 4, only=path.parent)
        con.execute(f"CREATE TABLE events AS {store.finish(f'SELECT * FROM read_parquet(?)', ja4='ja4', good_bot='good_bot')} ORDER BY ts", [str(path)])
    total = con.execute("SELECT count(*) FROM events").fetchone()[0]
    return Logs(con, "demo", FIRST, DAYS, [], {"requests": total, "days_of_logs": HISTORY + DAYS, "firewall_logs": True, "status_share": 1.0, "fingerprint_share": 1.0, "stopped_already": 0, "behind_proxy": False, "joined_by_id": None})
