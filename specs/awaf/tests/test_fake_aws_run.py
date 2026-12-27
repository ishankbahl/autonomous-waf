# Checks the check: what tools/fake_aws_run.py accepts as a right message about its burst (2026-12-27)
import pathlib
import sys
from datetime import UTC, datetime

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tools"))
import fake_aws_run

SITE, BURST = "WON687OAF16LZ", datetime(2026, 12, 27, 5, 20, tzinfo=UTC)


def message(shown, **changes):
    return {
        "type": "burst", "site": shown, "title": f"Unusual traffic on {shown}, not confirmed: 300 requests in 10 minutes",
        "text": "Sunday 27 December, 05:20 to 05:30 UTC, 60 visitors.\nBrowser name used most: scanner/1.0 (300)\nNothing was blocked.",
        "confirmed": False, "finding": {"site": f"123456789012:{SITE}"}} | changes


# Traces: AWAF-CONTAINER, AWAF-SETTINGS
@pytest.mark.parametrize("name", [None, "Shop in Production"])
def test_the_message_names_the_site_or_the_name_from_the_settings_file(name):
    assert fake_aws_run.wrong_with(message(name or SITE), SITE, BURST, name) == []


# Traces: AWAF-CONTAINER, AWAF-SETTINGS
@pytest.mark.parametrize(("shown", "name", "changes", "part"), [
    ("Another shop", None, {}, "does not say 'WON687OAF16LZ'"),
    (SITE, "Shop in Production", {}, "does not say 'Shop in Production'"),
    ("Shop in Production", None, {}, "does not say 'WON687OAF16LZ'"),
    ("Shop in Production", "Shop in Production", {"finding": {"site": "E2OTHER"}}, "about the site 'E2OTHER'"),
    (SITE, None, {"finding": {"site": "E2OTHER"}}, "about the site 'E2OTHER'"),
    (SITE, None, {"finding": {"site": SITE}}, "about the site 'WON687OAF16LZ', not '123456789012:WON687OAF16LZ'"),
    (SITE, None, {"finding": {}}, "about the site None"),
    (SITE, None, {"confirmed": True}, "confirmed although nobody reviewed it"),
    (SITE, None, {"title": f"Unusual traffic on {SITE}, not confirmed: 200 requests in 10 minutes"}, "does not give the 300 requests"),
    (SITE, None, {"text": "token=hunter2-do-not-keep"}, "a cookie or a query value"),
])
def test_a_wrong_message_about_the_burst_is_refused(shown, name, changes, part):
    assert part in "; ".join(fake_aws_run.wrong_with(message(shown, **changes), SITE, BURST, name))
