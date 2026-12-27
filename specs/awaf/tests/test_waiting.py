"""A burst that only seems to read pages waits for its answer codes before the AI is asked (2026-12-27)."""
import shutil
from datetime import UTC, timedelta

import pytest
from conftest import TOOL_TLS
from fake_aws import ACCESS_BUCKET
from test_watch import SURE, THIRD, TODAY, few, files, live, made, more_files, tool  # noqa: F401 - live and made are fixtures

from awaf import detect, places, review, told, watch
from awaf.review import Verdict

UNCLEAR = Verdict("unclear", "medium", 0.6)
READER = "99.9.1.7"
AT = THIRD + timedelta(minutes=31)
FOUND = AT + timedelta(minutes=25)
# The made-up account delivers the access logs of an hour 20 minutes after it ends.
CODES = TODAY + timedelta(hours=7, minutes=20)
HOURS = timedelta(hours=1)


def reader(at=AT, n=300, **other):
    rows = tool(at, "copier/1.0", TOOL_TLS[:-4] + "cafe", n=n)
    return [r | {"ip": READER, "status": 200, "path": f"/book/{i}"} | other for i, r in enumerate(rows)]


class Asked:
    """An AI that calls everything an attack until it can see that the pages worked."""

    def __init__(self, live):  # noqa: F811
        self.live, self.all, self.said = live, [], []
        live.close()
        self.open()

    def __call__(self, con, alert):
        data = review.summary(con, alert)
        self.all.append((self.live.now, alert.flag, data["share_with_a_known_status"]))
        return UNCLEAR if review.model.only_reads(data) else SURE

    def open(self):
        return self.live.open(self, say=lambda text, *a, **k: self.said.append(text))

    @property
    def reader(self):
        return [(when, known) for when, flag, known in self.all if flag.facts["clients"] == 1]


@pytest.fixture
def ai(live):  # noqa: F811
    return Asked(live)


def messages(live, name="copier/1.0"):  # noqa: F811
    return [(t, places.text(m)) for t, _, m in live.sent if m["kind"] == "burst" and name in places.text(m)]


# Traces: AWAF-WAIT-FOR-CODES
def test_a_page_reader_is_judged_once_when_its_answer_codes_are_in(live, ai, tmp_path):  # noqa: F811
    more_files(live, tmp_path, reader())
    live.to(CODES - timedelta(minutes=5))
    assert ai.reader == [] and len(live.w.page.items) == 2
    assert [line for line in ai.said if "answer codes" in line] == [
        "10 Jan 06:47 UTC: a burst of 300 requests from 1 visitor looks like somebody who only reads pages. awaf waits for the answer codes from your access logs, 60 minutes at most, before it asks the AI."]
    live.to(CODES + 3 * HOURS)
    assert ai.reader == [(CODES + timedelta(minutes=2), 1)]
    [item] = [i for i in live.w.page.items if i["alert"].flag.window == THIRD + timedelta(minutes=30)]
    assert item["review"]["label"] == "unclear" and messages(live) == [] and len(live.told("burst")) == 2
    assert "did not come in time" not in (live.out / "report.html").read_text("utf-8")


# Traces: AWAF-WAIT-FOR-CODES
def test_after_an_hour_without_answer_codes_it_is_judged_and_the_message_says_so(live, ai, tmp_path):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 3 * HOURS
    more_files(live, tmp_path, reader())
    live.to(CODES + 5 * HOURS)
    [(when, known)] = ai.reader
    assert known == 0 and AT + timedelta(minutes=70) <= when <= FOUND + timedelta(minutes=65)
    [(sent, text)] = messages(live)
    words = "awaf waited for the answer codes (such as 200 or 404) from your access logs, but they did not come in time for the AI check. So it was not known how many of these requests worked."
    assert sent == when and words in text and words in (live.out / "report.html").read_text("utf-8")
    assert all("did not come in time" not in t for name in ("scanner/1.0", "probe/2.0") for _, t in messages(live, name))


# Traces: AWAF-WAIT-FOR-CODES
def test_a_part_of_the_answer_codes_is_said_as_a_part(live, ai, tmp_path):  # noqa: F811
    rows = reader()
    more_files(live, tmp_path, rows)
    for (bucket, key), (when, data) in files(tmp_path / "part", rows[:120]).items():
        if bucket == ACCESS_BUCKET:
            whole = next(k for b, k in live.cloud.stored if b == bucket and "d4c3b2a1" in k and k.split(".")[1] == key.split(".")[1])
            live.cloud.stored[bucket, whole] = (when, data)
    live.to(CODES + HOURS)
    assert ai.reader == [(ai.reader[0][0], 0.4)] and ai.reader[0][0] > CODES + timedelta(minutes=5)
    assert "but only 40% of them came in time for the AI check. So" in messages(live)[0][1]


# Traces: AWAF-WAIT-FOR-CODES, AWAF-WATCH
@pytest.mark.parametrize("why", ["it posts", "many visitors", "one page", "codes are in", "closed", "silent", "no access logs", "no AI"])
def test_nothing_else_waits(live, ai, tmp_path, why):  # noqa: F811
    rows = reader(at=THIRD + timedelta(minutes=1) if why == "codes are in" else AT)
    if why == "it posts":
        rows = [r | {"method": "POST"} for r in rows]
    elif why == "many visitors":
        rows = [r | {"ip": f"99.9.1.{i % 60}"} for i, r in enumerate(rows)]
    elif why == "one page":
        rows = [r | {"path": "/book"} for r in rows]
    elif why == "codes are in":
        live.cloud.late[ACCESS_BUCKET] = -timedelta(minutes=70)
    elif why == "closed":
        live.cloud.fake.closed = {("GetObject", ACCESS_BUCKET)}
    elif why == "silent":
        live.cloud.late[ACCESS_BUCKET] = 48 * HOURS
        live.w.kept.set(newest_access=(TODAY - timedelta(days=1)).isoformat())
    elif why == "no access logs":
        live.w.kept.set(has_access=False)
    elif why == "no AI":
        live.close()
        live.open()
    more_files(live, tmp_path, rows)
    live.to(rows[0]["ts"].replace(tzinfo=None) + timedelta(minutes=30))
    [item] = [i for i in live.w.page.items if i["alert"].flag.window >= THIRD]
    assert "did not come in time" not in str(live.sent)
    assert len(ai.all) == (0 if why == "no AI" else 3) and (item["alert"].held if why == "codes are in" else len(live.told("burst")) == 3)


# Traces: AWAF-WAIT-FOR-CODES
def test_another_burst_in_the_same_minutes_is_sent_at_once(live, ai, tmp_path):  # noqa: F811
    more_files(live, tmp_path, reader() + tool(AT, "other/3.0", TOOL_TLS[:-4] + "feed", "new"))
    live.to(FOUND)
    assert len(messages(live, "other/3.0")) == 1 and ai.reader == []
    live.to(CODES + HOURS)
    assert len(ai.reader) == 1 and len(live.told("burst")) == 3


# Traces: AWAF-WAIT-FOR-CODES
def test_a_reader_that_goes_on_is_one_burst(live, ai, tmp_path):  # noqa: F811
    more_files(live, tmp_path, reader(THIRD + timedelta(minutes=21), 1700))
    live.to(CODES - timedelta(minutes=5))
    assert ai.reader == []
    live.to(CODES + 2 * HOURS)
    assert len(ai.reader) == 1 and len(live.w.page.items) == 3 and len(live.told("burst")) == 2


# Traces: AWAF-WAIT-FOR-CODES
def test_more_logs_during_the_wait_neither_start_it_again_nor_ask_twice(live, ai, tmp_path):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 5 * HOURS
    more_files(live, tmp_path, reader())
    for (bucket, key), (_, data) in files(tmp_path / "late", [r | {"path": f"/book/{300 + i}"} for i, r in enumerate(reader())]).items():
        if bucket != ACCESS_BUCKET:
            live.cloud.stored[bucket, key.replace("_ab12", "_ef56")] = (TODAY + timedelta(hours=7, minutes=20), data)
    live.to(TODAY + timedelta(hours=8, minutes=30))
    assert len([line for line in ai.said if "awaf waits for" in line]) == 1
    [(when, _)] = ai.reader
    assert FOUND + timedelta(minutes=50) <= when <= FOUND + timedelta(minutes=65)
    assert [i["alert"].flag.n for i in live.w.page.items if i["alert"].flag.facts["clients"] == 1] == [600]


# Traces: AWAF-WAIT-FOR-CODES, AWAF-SMALL
def test_a_small_burst_waits_only_once_it_has_grown(live, ai, tmp_path):  # noqa: F811
    more_files(live, tmp_path, few(40))
    late = [r | {"ts": (THIRD + timedelta(seconds=2 * i)).replace(tzinfo=UTC), "path": f"/item/{i}/late", "status": 200} for i, r in enumerate(few(260))]
    for (bucket, key), (_, data) in files(tmp_path / "late", late).items():
        when = TODAY + timedelta(hours=8, minutes=20) if bucket == ACCESS_BUCKET else TODAY + timedelta(hours=7, minutes=40)
        live.cloud.stored[bucket, key.replace("_ab12", "_ef56").replace("a1b2c3d4", "e5f6a7b8")] = (when, data)
    live.to(THIRD + timedelta(minutes=90))
    [small] = [i for i in live.w.page.items if i["alert"].small]
    live.to(TODAY + timedelta(hours=8, minutes=15))
    assert small in live.w.page.items and small["alert"].small and ai.reader == [] and len([t for t in ai.said if "answer codes" in t]) == 1
    live.to(TODAY + timedelta(hours=9))
    assert [known for _, known in ai.reader] == [1] and len(messages(live, "Chrome")) == 0
    [grown] = [i for i in live.w.page.items if i["n"] == small["n"]]
    assert grown["alert"].flag.n >= 260 and grown["alert"].held and grown["alert"].codes is None


# Traces: AWAF-WAIT-FOR-CODES, AWAF-RESTART
def test_the_wait_goes_on_after_restarts(live, ai, tmp_path):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 3 * HOURS
    more_files(live, tmp_path, reader())
    live.to(AT)
    while live.now < FOUND + timedelta(minutes=80):
        live.step()
        live.close()
        ai.open()
    [(when, _)] = ai.reader
    assert AT + timedelta(minutes=70) <= when <= FOUND + timedelta(minutes=65) and len(messages(live)) == 1


# Traces: AWAF-WAIT-FOR-CODES, AWAF-RESTART
@pytest.mark.parametrize("name", ["save", "announce"])
def test_a_waiting_burst_survives_being_killed_in_the_middle_of_a_check(live, ai, tmp_path, name):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 3 * HOURS
    more_files(live, tmp_path, reader())
    live.to(AT)
    stopped = []
    while live.now < FOUND + timedelta(minutes=90):
        real = getattr(live.w, name)

        def stop(w, new, *rest, real=real):
            real(w, new, *rest)
            if w == THIRD + timedelta(minutes=30) or name == "announce":
                stopped.append(live.now)
                raise KeyboardInterrupt
        if len(stopped) < 2 or live.now > FOUND + timedelta(minutes=50) and len(stopped) < 4:
            setattr(live.w, name, stop)
        try:
            live.step()
        except KeyboardInterrupt:
            pass
        live.close()
        ai.open()
    assert len(stopped) >= 2 and len(messages(live)) == 1 and live.errors == []
    assert all(AT + timedelta(minutes=70) <= when <= FOUND + timedelta(minutes=75) for when, _ in ai.reader)


# Traces: AWAF-WAIT-FOR-CODES, AWAF-RESTART
def test_a_waiting_burst_is_judged_after_a_stop_of_more_than_a_day(live, ai, tmp_path):  # noqa: F811
    more_files(live, tmp_path, reader())
    live.to(FOUND)
    assert ai.reader == []
    live.close()
    live.now += 30 * HOURS
    ai.open()
    live.step()
    live.step()
    assert [known for _, known in ai.reader] == [1] and live.errors == [] and len(live.w.page.items) == 3


# Traces: AWAF-WAIT-FOR-CODES, AWAF-MEND
def test_damaged_state_that_is_made_again_keeps_the_time_of_the_wait(live, ai, tmp_path, made):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 3 * HOURS
    more_files(live, tmp_path, reader())
    live.to(FOUND + timedelta(minutes=30))
    live.w.kept.set(ask_later=[99])
    told.Told(live.folder)(live.w.kept)
    live.close()
    shutil.copy(made.path, live.folder / "watch.duckdb")
    told.give_back(ai.open().kept, told.read(live.folder))
    live.close()
    assert ai.open().kept.get("ask_later") == [99]
    live.to(FOUND + timedelta(minutes=80))
    [(when, _)] = ai.reader
    assert AT + timedelta(minutes=70) <= when <= FOUND + timedelta(minutes=65) and len(messages(live)) == 1


# Traces: AWAF-WAIT-FOR-CODES
def test_a_waiting_burst_that_newer_logs_make_unremarkable_is_still_judged(live, ai, tmp_path, monkeypatch):  # noqa: F811
    more_files(live, tmp_path, reader())
    live.to(FOUND)
    real = detect.score_range
    monkeypatch.setattr(watch.detect, "score_range", lambda *a: [f for f in real(*a) if f.facts["clients"] > 1])
    live.to(CODES + HOURS)
    assert [known for _, known in ai.reader] == [1] and len(live.w.page.items) == 3


# Traces: AWAF-WAIT-FOR-CODES
def test_a_burst_that_had_its_hour_does_not_wait_again_when_it_grows(live, ai, tmp_path, monkeypatch):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 5 * HOURS
    monkeypatch.setattr(Asked, "__call__", lambda self, con, alert: self.all.append((self.live.now, alert.flag, 0)) or (UNCLEAR if alert.flag.facts["clients"] == 1 else SURE))
    more_files(live, tmp_path, reader())
    for (bucket, key), (_, data) in files(tmp_path / "late", [r | {"path": f"/book/{300 + i}"} for i, r in enumerate(reader())]).items():
        live.cloud.stored[bucket, key.replace("_ab12", "_ef56").replace("a1b2c3d4", "e5f6a7b8")] = (TODAY + timedelta(hours=8, minutes=10), data)
    live.to(TODAY + timedelta(hours=8, minutes=25))
    [(first, _), (second, _)] = ai.reader
    assert first <= FOUND + timedelta(minutes=65) and second <= TODAY + timedelta(hours=8, minutes=20)


# Traces: AWAF-WAIT-FOR-CODES
def test_a_wait_that_only_gives_errors_ends_when_its_logs_are_gone(live, monkeypatch):  # noqa: F811
    old = TODAY - timedelta(days=9)
    live.w.kept.set(tidied=None, waits={old.isoformat(): {"found": old.isoformat(), "flags": []}})
    live.w.reopen()
    real = live.w.block
    monkeypatch.setattr(watch.Watcher, "block", lambda self, w, now: 1 / 0 if w == old else real(w, now))
    live.step()
    live.step()
    assert live.w.kept.get("waits") == {}


# Traces: AWAF-CONFIRM
def test_a_burst_whose_codes_missed_the_daily_message_is_asked_about_in_the_next_one_once(live, ai, tmp_path, monkeypatch):  # noqa: F811
    live.cloud.late[ACCESS_BUCKET] = 3 * HOURS
    monkeypatch.setattr(Asked, "__call__", lambda self, con, alert: UNCLEAR if alert.flag.facts["clients"] == 1 else SURE)
    more_files(live, tmp_path, reader())
    for hour in (8, 9, 11, 12):
        live.w.kept.set(next_daily=(TODAY + hour * HOURS).isoformat())
        live.close()
        ai.open()
        live.to(TODAY + hour * HOURS + timedelta(minutes=10))
    asked = [[line for line in m["lines"] if line.startswith("Is this yours?")] for m in live.told("daily")]
    assert asked == [[], [], ["Is this yours? 1 IP address read 300 different pages in 10 minutes, starting at 10 Jan 06:30 UTC, and most of them worked (burst 3)."], []]
    assert ["not confirmed by the AI" in str(m) for m in live.told("daily")] == [True, False, False, False]
