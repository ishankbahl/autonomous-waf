"""The settings file, memory and threads, and the lock on a folder (2026-12-27)."""
import errno
import pathlib
import re
import subprocess
import sys
import time

import pytest

from awaf import aws_setup, cli, health, limits, lock, metrics, places, settings
from awaf.messages import Stop

REPO = pathlib.Path(__file__).parents[3]
SECRET = "https://hooks.slack.com/services/T000/B000/planted-secret"
GOOD = """
[watch]
data = "state"
out = "reports"
ai = "bedrock"
bedrock_region = "eu-west-1"
memory = "2GB"
threads = 2
log = "json"
copy_without_asking = true

[messages]
slack = "TEAM_SLACK"

[[firewall]]
name = "shop"
account_name = "Production"
web_acl = "shop-acl"
profile = "prod"
site = "www.shop.example"

[[firewall]]
name = "blog"
web_acl = "arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/blog-acl/6f1b2a3c"

[firewall.messages]
webhook = "BLOG_HOOK"
"""


@pytest.fixture
def file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def write(text):
        (tmp_path / "awaf.toml").write_text(text, "utf-8")
        return "awaf.toml"
    return write


def mistakes(path, env=None):
    with pytest.raises(Stop) as stop:
        settings.load(path, env)
    assert stop.value.name == "bad_settings"
    return [line.split(". ", 1)[1] for line in str(stop.value).splitlines() if re.match(r"  \d+\. ", line)]


def typed(*words):
    return cli.parser().parse_args(["watch", *words])


# Traces: AWAF-SETTINGS
def test_a_good_file_gives_each_firewall_its_own_folders_account_and_messages(file, monkeypatch):
    s = settings.load(file(GOOD), {"TEAM_SLACK": SECRET, "BLOG_HOOK": "https://alerts.example/hook"})
    shop, blog = settings.jobs(typed(), s)
    assert (shop.firewall, shop.profile, shop.site, shop.label, shop.account) == ("shop-acl", "prod", "www.shop.example", "shop in Production", None)
    assert (blog.label, blog.account, blog.profile, blog.bedrock, blog.no_ai, blog.yes) == ("blog", "111122223333", None, "eu-west-1", False, True)
    assert len({shop.state, shop.out, blog.state, blog.out}) == 4 and "state" in shop.state and "reports" in blog.out
    monkeypatch.setattr(places, "chosen", dict)
    env = {"TEAM_SLACK": SECRET, "BLOG_HOOK": "https://alerts.example/hook"}
    assert (list(settings.find_places(*shop.tables, env=env)), list(settings.find_places(*blog.tables, env=env))) == (["slack"], ["slack", "webhook"])


# Traces: AWAF-SETTINGS
def test_every_mistake_is_named_at_once_with_its_place(file):
    said = mistakes(file("""
threads = 2
[watch]
memry = "2GB"
memory = "lots"
threads = "many"
log = "xml"
copy_without_asking = "yes"
bedrock_region = "eu-west-1"
[messages]
slack = "TEAM_SLACK"
[[firewall]]
name = "shop"
web_acl = "shop-acl"
[[firewall]]
name = "Shop"
web_acl = "shop-acl"
account = 111122223333
[[firewall]]
site = "www.shop.example"
[firewall.messages]
email = "X"
"""), {})
    for place, fix in [("the file, threads", "below the line [watch]"), ("[watch], memry", "Did you mean memory?"), ("[watch], memory", '"2GB"'), ("[watch], threads", "from 1 to 64"),
                       ("[watch], log", '"text" or "json"'), ("[watch], copy_without_asking", "true or false"), ("[watch], bedrock_region", 'ai = "bedrock"'), ("[messages], slack", "TEAM_SLACK is not set"),
                       ("firewall 2 (Shop), account", "12 digits"), ("firewall 2 (Shop)", "same web ACL as firewall 1 (shop)"), ("firewall 2 (Shop)", "share the folder Shop with firewall 1 (shop)"),
                       ("firewall 3", "name is missing"), ("firewall 3", "web_acl is missing"), ("firewall 3, messages, email", "It knows slack, webhook, pagerduty")]:
        assert any(line.startswith(place) and fix in line for line in said), (place, fix, said)
    assert len(said) == 14


# Traces: AWAF-SETTINGS, AWAF-ALERT-SECRETS
@pytest.mark.parametrize("secret", [SECRET, "R0123456789ABCDEF0123456789ABCDE", "https://user:planted-secret@alerts.example"])
def test_a_secret_typed_into_the_file_is_refused_and_never_repeated(file, secret, capsys):
    path = file(GOOD.replace('"TEAM_SLACK"', f'"{secret}"').replace("BLOG_HOOK", "https://alerts.example/planted-secret"))
    assert cli.main(["settings", path]) == 1
    out = "".join(capsys.readouterr())
    assert out.count("write only the name of an environment variable") == 2 and "replace that secret" in out
    assert secret not in out and "planted-secret" not in out


# Traces: AWAF-SETTINGS, AWAF-ALERT-SECRETS
def test_a_variable_with_something_unusable_is_named_without_its_value(file):
    said = mistakes(file(GOOD), {"TEAM_SLACK": "http://hooks.slack.com/planted-secret", "BLOG_HOOK": " "})
    assert len(said) == 2 and "TEAM_SLACK cannot be used" in said[0] and "BLOG_HOOK is not set" in said[1] and "planted-secret" not in str(said)


ARN = "arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/{}/6f1b2a3c"


# Traces: AWAF-SETTINGS
@pytest.mark.parametrize("one, other, wrong", [
    ('web_acl = "a"', 'web_acl = "a"', True),
    ('web_acl = "a"\nprofile = "x"', 'web_acl = "a"\nprofile = "y"', False),
    ('web_acl = "a"\nsite = "www.a.example"', 'web_acl = "a"\nsite = "www.b.example"', False),
    ('web_acl = "a"\nsite = "www.a.example"', 'web_acl = "a"', True),
    (f'web_acl = "{ARN.format("a")}"\nprofile = "x"', f'web_acl = "{ARN.format("a")}"\nprofile = "y"', True),
    (f'web_acl = "{ARN.format("a")}"', 'web_acl = "a"', True),
    (f'web_acl = "{ARN.format("a")}"', 'web_acl = "a"\naccount = "444455556666"', False),
    (f'web_acl = "{ARN.format("a")}"', 'web_acl = "b"', False)])
def test_the_same_firewall_twice_is_noticed_and_different_ones_are_not(file, one, other, wrong):
    path = file(f'[[firewall]]\nname = "one"\n{one}\n[[firewall]]\nname = "two"\n{other}\n')
    if wrong:
        assert "same web ACL" in mistakes(path)[0]
    else:
        assert len(settings.load(path).firewalls) == 2


# Traces: AWAF-SETTINGS
@pytest.mark.parametrize("lines, says", [
    ('data = "x"\nout = "x"', "would go into the folder with the saved logs"),
    ('findings = "one.txt"\nmetrics = "./one.txt"', "same file as findings"),
    ('metrics = "."', "this is a folder")])
def test_files_and_folders_that_get_in_each_others_way_are_refused(file, lines, says):
    assert any(says in line for line in mistakes(file(f'[watch]\n{lines}\n[[firewall]]\nname = "shop"\nweb_acl = "a"\n')))


# Traces: AWAF-SETTINGS, AWAF-HOSTILE-FILES
@pytest.mark.parametrize("content, name", [(b"[watch\n", "settings_not_toml"), (b'a = "\xff"', "settings_not_toml"), (None, "no_settings_file"), (b"", "bad_settings"),
                                           (b"firewall = 5", "bad_settings"), (b"firewall = [5]", "bad_settings"), (b"[firewall]\nname = 'a'", "bad_settings"), (b"watch = 5\nmessages = []", "bad_settings")])
def test_a_file_that_is_no_settings_file_is_refused_with_a_text(tmp_path, content, name):
    path = tmp_path / "awaf.toml"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(Stop) as stop:
        settings.load(path)
    assert stop.value.name == name and str(path) in str(stop.value)


# Traces: AWAF-SETTINGS, AWAF-MESSAGES
def test_a_missing_file_is_named_without_an_option_that_nobody_typed(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["settings", "nofile.json"]) == 1
    said = "".join(capsys.readouterr())
    assert "nofile.json" in said and "Check the file's name" in said and "AWAF_SETTINGS" in said and "--settings" not in said


# Traces: AWAF-SETTINGS
def test_the_checking_command_needs_no_aws_and_no_secrets(file, monkeypatch, capsys):
    monkeypatch.setattr(aws_setup.boto3, "Session", lambda *a, **k: pytest.fail("the check asked AWS"))
    monkeypatch.delenv("TEAM_SLACK", raising=False)
    monkeypatch.setenv("BLOG_HOOK", "https://alerts.example/planted-secret")
    assert cli.main(["settings", file(GOOD)]) == 0
    out = capsys.readouterr().out
    assert "watches 2 firewalls" in out and "TEAM_SLACK (not set here)" in out and "BLOG_HOOK (set here)" in out and "planted-secret" not in out
    assert "shop in Production" in out and "awaf-data" not in out


PAGER = "a1" * 16


# Traces: AWAF-SETTINGS, AWAF-ALERT
@pytest.mark.parametrize("key_from", ["the file", "AWAF_PAGERDUTY_KEY", "awaf alerts"])
def test_the_pagerduty_host_in_the_file_counts_wherever_the_key_comes_from(file, tmp_path, monkeypatch, key_from):
    monkeypatch.setattr(places, "file", lambda: tmp_path / "alerts.json")
    text = GOOD.replace('slack = "TEAM_SLACK"', 'pagerduty_host = "events.eu.pagerduty.com"' + ('\npagerduty = "PAGER"' if key_from == "the file" else "")).replace('webhook = "BLOG_HOOK"', "")
    if key_from == "awaf alerts":
        places.save({"pagerduty": {"key": PAGER, "host": places.PAGERDUTY[0]}})
    elif key_from == "the file":
        monkeypatch.setenv("PAGER", PAGER)
    else:
        monkeypatch.setenv(key_from, PAGER)
    for one in settings.jobs(typed(), settings.load(file(text), settings.os.environ)):
        assert settings.find_places(*one.tables) == {"pagerduty": {"key": PAGER, "host": "events.eu.pagerduty.com"}}


# Traces: AWAF-SETTINGS
def test_a_pagerduty_host_without_any_key_is_a_mistake(file, tmp_path, monkeypatch):
    monkeypatch.setattr(places, "file", lambda: tmp_path / "alerts.json")
    text = GOOD.replace('webhook = "BLOG_HOOK"', 'pagerduty_host = "events.eu.pagerduty.com"')
    [said] = mistakes(file(text), {"TEAM_SLACK": SECRET})
    assert said.startswith("firewall 2 (blog), messages, pagerduty_host: there is no PagerDuty key") and "AWAF_PAGERDUTY_KEY" in said
    assert settings.load(file(text)).firewalls[1].messages == {"pagerduty_host": "events.eu.pagerduty.com"}
    assert settings.load(file(text), {"TEAM_SLACK": SECRET}, "shop").firewalls[0].name == "shop"


# Traces: AWAF-SETTINGS, AWAF-ALERT-SECRETS
def test_the_checking_command_shows_every_place_messages_go_to_and_where_it_comes_from(file, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(places, "file", lambda: tmp_path / "alerts.json")
    for name, value in [("TEAM_SLACK", SECRET), ("AWAF_SLACK_URL", SECRET + "-2"), ("AWAF_WEBHOOK_URL", "https://alerts.example/planted-secret")]:
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("BLOG_HOOK", raising=False)
    places.save({"pagerduty": {"key": PAGER, "host": places.PAGERDUTY[0]}})
    assert cli.main(["settings", file(GOOD)]) == 0
    out = capsys.readouterr().out
    shop, blog = [line.strip() for line in out.splitlines() if "messages go to" in line]
    assert shop == "messages go to: Slack (TEAM_SLACK), PagerDuty (not in this file: saved by `awaf alerts`), Your https address (not in this file: AWAF_WEBHOOK_URL)"
    assert blog == "messages go to: Slack (TEAM_SLACK), PagerDuty (not in this file: saved by `awaf alerts`), Your https address (BLOG_HOOK)"
    assert "planted-secret" not in out and PAGER not in out
    monkeypatch.delenv("AWAF_WEBHOOK_URL")
    monkeypatch.delenv("AWAF_SLACK_URL")
    (tmp_path / "alerts.json").unlink()
    assert cli.main(["settings", file(GOOD.replace('slack = "TEAM_SLACK"', ""))]) == 0
    assert "messages go to: no place yet" in capsys.readouterr().out


# Traces: AWAF-SETTINGS
def test_watching_stops_at_a_wrong_file_before_any_aws_call(file, monkeypatch, capsys):
    monkeypatch.setattr(aws_setup.boto3, "Session", lambda *a, **k: pytest.fail("awaf asked AWS"))
    monkeypatch.delenv("TEAM_SLACK", raising=False)
    monkeypatch.setenv("AWAF_SETTINGS", file(GOOD))
    assert cli.main(["watch", "--once"]) == 1
    out = "".join(capsys.readouterr())
    assert "TEAM_SLACK is not set" in out and "BLOG_HOOK is not set" in out
    assert cli.main(["watch", "--once", "--firewall", "shop"]) == 1
    out = "".join(capsys.readouterr())
    assert "TEAM_SLACK is not set" in out and "BLOG_HOOK" not in out


# Traces: AWAF-SETTINGS
def test_typed_words_win_over_the_file(file):
    s = settings.load(file(GOOD))
    [shop] = settings.jobs(typed("--firewall", "shop", "--no-ai", "--data", "awaf-data", "--out", "x", "--profile", "me", "--site", "www.other.example"), s)
    assert (shop.no_ai, shop.bedrock, shop.profile, shop.site) == (True, None, "me", "www.other.example")
    assert shop.state.startswith("awaf-data") and shop.out.startswith("x")
    for words, name in [(["--firewall", "nope"], "no_such_block"), (["--profile", "me"], "one_firewall_only")]:
        with pytest.raises(Stop) as stop:
            settings.jobs(typed(*words), s)
        assert stop.value.name == name and "shop, blog" in str(stop.value)


def machine(tmp_path, **files):
    for name, text in files.items():
        path = tmp_path / name.replace("__", "/").replace("_dot_", ".")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "ascii")
    return tmp_path


INFO = "MemTotal:       32000000 kB\nMemFree: 1 kB\n"


# Traces: AWAF-MEMORY
@pytest.mark.parametrize("files, memory, threads", [
    ({}, "4000MB", 4),
    ({"sys__fs__cgroup__memory_dot_max": "2000000000", "sys__fs__cgroup__cpu_dot_max": "100000 100000"}, "1000MB", 1),
    ({"sys__fs__cgroup__memory_dot_max": "max", "sys__fs__cgroup__cpu_dot_max": "max 100000"}, "4000MB", 4),
    ({"sys__fs__cgroup__memory_dot_max": "300000000"}, "500MB", 4),
    ({"sys__fs__cgroup__memory__memory_dot_limit_in_bytes": "3000000000"}, "1500MB", 4),
    ({"sys__fs__cgroup__memory__memory_dot_limit_in_bytes": "9223372036854771712"}, "4000MB", 4),
    ({"proc__self__cgroup": "0::/system.slice/awaf.service", "sys__fs__cgroup__system_dot_slice__memory_dot_max": "4000000000", "sys__fs__cgroup__system_dot_slice__awaf_dot_service__memory_dot_max": "max"}, "2000MB", 4)])
def test_the_database_gets_at_most_half_of_what_the_container_may_use(tmp_path, monkeypatch, files, memory, threads):
    monkeypatch.setattr(limits.os, "cpu_count", lambda: 16)
    monkeypatch.setattr(limits.os, "sched_getaffinity", lambda pid: set(range(16)), raising=False)
    assert limits.chosen(root=machine(tmp_path, proc__meminfo=INFO, **files)) == (memory, threads)
    assert limits.chosen("800MB", 7, tmp_path) == ("800MB", 7)


# Traces: AWAF-MEMORY
@pytest.mark.parametrize("words", [["--memory", "lots"], ["--memory", "100MB"], ["--threads", "0"], ["--threads", "x"]])
def test_a_wrong_amount_is_refused_at_the_start(words, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["watch", *words])
    assert stop.value.code == 2 and re.search('write (an amount such as "2GB"|a number from 1 to 64)|needs at least 500MB', capsys.readouterr().err)


# Traces: AWAF-STOP
def test_the_lock_is_free_again_when_the_other_run_ends_even_by_a_crash(tmp_path):
    code = "import sys, time; from awaf import lock; held = lock.take(sys.argv[1]); print('held', flush=True); time.sleep(60)"
    other = subprocess.Popen([sys.executable, "-c", code, str(tmp_path)], stdout=subprocess.PIPE)
    assert other.stdout.readline().strip() == b"held"
    assert lock.take(tmp_path) is None and lock.taken(tmp_path)
    other.kill()
    other.wait()
    # A Python from a virtual environment is two programs on Windows, and the second ends a moment later.
    until = time.monotonic() + 20
    while lock.taken(tmp_path) and time.monotonic() < until:
        time.sleep(0.1)
    lock.take(tmp_path).close()


# Traces: AWAF-HEALTH
@pytest.mark.parametrize("wrong", [OSError(errno.EROFS, "Read-only file system"), PermissionError(errno.EACCES, "Permission denied")])
def test_health_finds_out_if_awaf_runs_where_it_may_only_read(tmp_path, monkeypatch, wrong):
    def may_only_read(place, mode):
        if mode != "rb":
            raise wrong
        return open(place, mode)
    held = lock.take(tmp_path)
    monkeypatch.setattr(lock, "open", may_only_read, raising=False)
    assert lock.taken(tmp_path)
    held.close()
    assert not lock.taken(tmp_path)


# Traces: AWAF-SETTINGS, AWAF-HEALTH, AWAF-METRICS, AWAF-JSON-LOG
def test_the_page_about_settings_has_a_working_example_and_every_word(tmp_path):
    page = (REPO / "docs/SETTINGS.md").read_text(encoding="utf-8")
    example = tmp_path / "awaf.toml"
    example.write_text(re.search(r"```toml\n(.*?)```", page, re.S)[1], encoding="utf-8")
    s = settings.load(example)
    assert [f.label for f in s.firewalls] == ["shop in Production", "blog in Marketing"] and s.variables() == ["SECURITY_SLACK_URL"]

    def words(heading, column=1):
        rows = page.split(f"## {heading}\n")[1].split("\n#")[0].splitlines()
        return {w for row in rows if row.startswith("| `") and "| When |" not in row for w in re.findall(r"`([^`]+)`", row.split("|")[column])}

    assert words("`[watch]`") == set(settings.WATCH) and words("`[[firewall]]`") == set(settings.FIREWALL)
    assert all(f"`{word}`" in page or f"`{word} = " in page for word in settings.MESSAGES)
    assert words("Numbers for Prometheus") == {f"awaf_{name}" for name, _, _ in metrics.NUMBERS} | {"awaf_build_info"}
    code = "".join(p.read_text(encoding="utf-8") for p in (REPO / "awaf").glob("*.py"))
    assert words("The log as JSON") == set(re.findall(r'\blog\("(\w+)"', code)) | {"finding", "note"}
    codes = dict(re.findall(r"^\| (\d) \| (\w+)", page.split("## Is it still working?")[1], re.M))
    assert codes == {str(health.FINE): "The", str(health.LATE): "Late", str(health.NEVER): "Never", str(health.DAMAGED): "The", str(health.STOPPED): "Not"}
