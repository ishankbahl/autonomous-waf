# Shows how well an attacker can hide by getting the site used to the attack first, on made-up traffic (2026-12-27)
import pathlib
import sys
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "specs" / "awaf" / "tests")]
from conftest import BROWSER_TLS, CHROME, TOOL_TLS, tls_site  # noqa: E402

from awaf import run  # noqa: E402

DAY = datetime(2026, 1, 8)
KINDS = {
    "sign-in page, answered with 200": (200, lambda i: "/login"),
    "sign-in page, refused with 401": (401, lambda i: "/login"),
    "scan of old pages": (404, lambda i: f"/old{chr(97 + i % 26)}{chr(97 + i // 26 % 26)}.php"),
}


# Sizes are requests in ten minutes, one burst a day. The last one is on the last day.
def tried(kind, sizes, browser=False, forms=False):
    status, path = KINDS[kind]
    name, tls = (CHROME.format(140), BROWSER_TLS) if browser else ("tool/1", TOOL_TLS)
    rows = [(DAY - timedelta(days=d, hours=h, minutes=k), f"10.1.0.{k}", CHROME.format(140), "GET", "/login", 200, BROWSER_TLS) for d in range(1, 15) for h in range(24) for k in (1, 2)]
    for back, size in enumerate(reversed(sizes)):
        at = DAY - timedelta(days=back) + timedelta(hours=5)
        rows += [(at + timedelta(seconds=i * 590 / size), f"99.9.0.{i % 60}", name, "POST" if forms else "GET", path(i), status, tls) for i in range(size)]
    alerts = run.run(tls_site(rows, history_days=14), DAY - timedelta(days=7), 8)
    days = {a.flag.window.date(): " FLAGGED" for a in alerts} | {f.window.date(): " SEEN AGAIN" for a in alerts for f in a.again}
    first = DAY - timedelta(days=len(sizes) - 1)
    return ", ".join(f"{size}{days.get((first + timedelta(days=i)).date(), '')}" for i, size in enumerate(sizes))


def main(browser=False, forms=False):
    for kind in KINDS:
        for name, sizes in {
            "no training": [1152],
            "the same burst three days earlier": [1152, 1, 1, 1152],
            "ten times bigger each day": [1, 11, 115, 1152],
            "four times bigger each day": [1, 4, 18, 72, 288, 1152],
            "twice as big each day": [9, 18, 36, 72, 144, 288, 576, 1152],
        }.items():
            print(f"{kind}, {name}: {tried(kind, sizes, browser, forms)}", flush=True)


if __name__ == "__main__":
    # --browser: the attacker looks like the visitors' own browser. --forms: it sends forms, as password guessing does.
    main("--browser" in sys.argv, "--forms" in sys.argv)
