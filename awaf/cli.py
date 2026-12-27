# The `awaf` command: demo, sample-logs, start, rules, watch, alerts, questions and permissions (2026-12-25)
import argparse
import contextlib
import json
import os
import pathlib
import platform
import re
import shutil
import sys
import tempfile
import time
import traceback
import webbrowser
from datetime import UTC, timedelta

from awaf import __version__, settings
from awaf.messages import PROJECT, Stop

AI_TELLS = "For each burst, except small ones that get no message, a summary goes to {}: the most common page paths, browser names, methods and status codes, the time, and counts. If it looks like part of a longer attack, the times and counts of the earlier bursts go too. Addresses, emails, phone numbers and random codes in it are blanked out where awaf can recognize them. It cannot recognize a person's name in a page path."
AI_SENDS = AI_TELLS.format("Anthropic")
AI_NOTICE = "The AI reviewers are on, which adds some seconds for each burst."
AI_QUESTION = f"Should Claude check each burst and say if it is a real attack? We recommend it: without it, some of the bursts you see will be normal traffic. {AI_SENDS} To read exactly what would be sent, run awaf questions first. To send it to AWS instead of Anthropic, start again with --bedrock and an AWS region."
AI_WAYS = [("claude_code", "Yes, through the Claude Code on this computer (recommended)"), ("ai", "Yes, through the Claude API, which bills you"), ("no_ai", "No, send nothing to anyone")]
AI_OFF = "The AI check is off, so nobody confirms the bursts. To turn it on, add --claude-code or --ai, which send a short summary of each burst to Anthropic, or --bedrock REGION, which sends it to Amazon."


# Names from AWS or a log file could hold codes that change what the terminal shows.
def say(text=""):
    print("".join(ch if ch.isprintable() or ch == "\n" else "?" for ch in str(text)), flush=True)


# Under nohup, or with the input closed, nobody can answer, and Python raises other errors than at a plain end of input.
def typed(question):
    try:
        return input(question).strip()
    except (OSError, RuntimeError):
        raise EOFError from None


def asker(yes):
    def ask(question, options, otherwise):
        if yes:
            return 0
        say(question)
        for n, option in enumerate(options, 1):
            say(f"  {n}. {option}")
        while True:
            try:
                answer = typed(f"Type a number (1 to {len(options)}): ")
            except EOFError:
                raise otherwise from None
            if answer.isdigit() and 1 <= int(answer) <= len(options):
                return int(answer) - 1
    return ask


def progress(what):
    shown = [None]
    live = sys.stdout.isatty()

    def show(done, total, size=None, total_size=None):
        from awaf.aws_setup import size as text
        percent = 100 * done // max(total, 1)
        if percent == shown[0] or not live and percent // 10 == (shown[0] or -1) // 10 and done < total:
            return
        shown[0] = percent
        extra = f", {text(size)}" if size else ""
        line = f"{what}: {percent}% ({done:,} of {total:,}{extra})"
        print(f"\r{line:<70}" if live else line, end="" if live and done < total else "\n", flush=True)
    return show


def ai_reviewer(args, told=False):
    from awaf import review
    notice = AI_NOTICE if told else f"{AI_NOTICE} {AI_SENDS}"
    if args.bedrock:
        from awaf import bedrock
        ask = bedrock.Asker(args.bedrock, args.bedrock_model, args.profile, args.bedrock_account)
        say(f"{AI_NOTICE} {AI_TELLS.format('Amazon Bedrock')} {ask.told()}")
        args.bedrock_model, args.bedrock_account = ask.model, ask.account
        return review.Reviewers(ask)
    if args.claude_code:
        from awaf import claude_code
        say(f"{notice} They are asked through the Claude Code on this computer. {claude_code.signed_in()}")
        return review.Reviewers(claude_code.Asker())
    if not args.ai:
        return None
    try:
        import anthropic
    except ImportError:
        raise Stop("no_ai") from None
    try:
        review.claude().models.list(limit=1)
    except (anthropic.AnthropicError, TypeError):
        raise Stop("no_ai_sign_in") from None
    say(notice)
    return review.Reviewers(review.ask_api)


# Asks once whether the AI should check the bursts, unless the command already says so.
def choose_ai(args):
    if args.claude_code or args.ai or args.bedrock:
        return ai_reviewer(args)
    if args.no_ai or args.yes:
        say(AI_OFF)
        return None
    while True:
        try:
            way = AI_WAYS[asker(False)(AI_QUESTION, [text for _, text in AI_WAYS], EOFError())][0]
        except EOFError:
            way = "no_ai"
        if way == "no_ai":
            say(AI_OFF)
            return None
        try:
            ai = ai_reviewer(chosen_way(way), told=True)
        except Stop as stop:
            say(f"\n{stop}\n")
            continue
        setattr(args, way, True)
        return ai


def finish(logs, args, demo=False, ai=None):
    from awaf import aws_rules, report, run
    page = report.Report(logs, args.out, demo=demo, ai=ai)
    say(f"The logs have {logs.facts['requests']:,} requests. Checking {'the last day' if logs.days == 1 else f'the last {logs.days} days'} of them..." + (" This can take several minutes." if logs.facts["requests"] > 2_000_000 else ""))
    run.run(logs.con, logs.first_day, logs.days, on_alert=page.add, fits=aws_rules.fits_for(logs.facts), on_day=progress("Days checked"))
    path = pathlib.Path(page.write()).resolve()
    ruled, limited, small = sum(bool(i["alert"].rule) for i in page.items), sum(bool(i["alert"].limit) for i in page.items), sum(report.small(i) for i in page.items)
    say()
    say(f"Done. {len(page.items)} unusual {'burst' if len(page.items) == 1 else 'bursts'} of traffic, {ruled} with a rule to try{f' and {limited} with a limit' if limited else ''}.{f' {small} of them {"is" if small == 1 else "are"} small, at the end of the report.' if small else ''}")
    if ai and page.items:
        say(f"The AI reviewers confirmed {sum(bool(i['review']) and i['review']['label'] == 'likely attack' for i in page.items)} of them as attacks.{' They do not look at small ones.' if small else ''}")
    if not ai and page.items:
        say("Not confirmed: no AI looked at them, so some may be normal traffic.")
    for why, n in (ai.failed if ai else {}).items():
        say(f"The AI reviewers did not finish {n} of them: {why}.")
    if ai and ai.failed:
        say("Next: Run the same command again, or use `--no-ai` to leave the AI out.")
    say(f"Report: {path}")
    if not args.no_open:
        webbrowser.open(path.as_uri())
    return page


# Counts only, so a volunteer can send it on: no names, pages, addresses, account or folders.
def write_summary(args, page, plan, ai, seconds):
    copied = {"files": len(plan.files), "megabytes": round(plan.size / 1024**2, 1), "from": [s.label for s in plan.sources]} if plan else {}
    way = "Amazon Bedrock" if args.bedrock else "Claude Code" if args.claude_code else "Claude API"
    reviewed = {"asked": way, "confirmed": sum(bool(i["review"]) and i["review"]["label"] == "likely attack" for i in page.items), "not_finished": sum(ai.failed.values())} if ai else {"asked": "nobody"}
    told = page.scores() | {"run": copied | {"seconds": round(seconds), "system": platform.system(), "ai": reviewed}}
    args.summary.write_text(json.dumps(told, indent=1), encoding="utf-8")
    say(f"Counts only, safe to send on: {args.summary.resolve()}")


def demo(args):
    from awaf import demo as sample
    ai = ai_reviewer(args)
    say("Building a report from the sample that comes with this tool. This takes a few seconds.")
    finish(sample.load(), args, demo=True, ai=ai)
    say("For your own site, run: awaf start")


def database(folder):
    path = folder / "awaf.duckdb"
    folder.mkdir(parents=True, exist_ok=True)
    try:
        path.unlink(missing_ok=True)
        path.with_suffix(".duckdb.wal").unlink(missing_ok=True)
    except PermissionError:
        raise Stop("file_in_use", folder=folder) from None
    return str(path)


def confirm(plan, folder, args):
    from awaf import aws_setup
    for n in aws_setup.known_gaps(plan):
        say(f"\n{n['what']} {n['next']}")
    while True:
        say()
        say(aws_setup.describe(plan, folder))
        if args.yes:
            return
        try:
            answer = typed("Copy them? Type y, n, or a smaller number of days: ").lower()
        except EOFError:
            answer = "n"
        if answer in ("y", "yes"):
            return
        if answer.isdigit() and 4 <= int(answer) < len(plan.days):
            plan.only_last(int(answer))
        elif answer.isdigit():
            say(f"Pick a number from 4 to {len(plan.days) - 1}.")
        elif answer in ("n", "no", ""):
            raise Stop("copy_said_no", command=args.command)


def write_samples(args):
    from awaf import sample_logs as made
    if pathlib.Path(made.FOLDER).is_file():
        raise Stop("file_in_the_way", folder=made.FOLDER, command=args.command)
    say("Writing made-up AWS WAF logs...")
    files, requests = made.write(made.FOLDER)
    say(f"Done. {files} small files with {requests:,} requests over {made.DAYS} days are in {pathlib.Path(made.FOLDER).resolve()}")
    say(f"One burst is planted in them, on {made.BURST_AT:%d %B %Y at %H:%M} UTC: {made.BURST} requests for old pages that don't exist, by a tool called {made.SCANNER}.")
    say(f"To see if awaf finds it, run: awaf start {made.FOLDER} --no-ai")


def log_folder(args):
    # Windows passes "C:\My logs\" with the closing quote mark still on the end.
    folder = pathlib.Path(args.folder.rstrip('"'))
    if not folder.is_dir():
        raise Stop("file_not_folder" if folder.is_file() else "no_folder", folder=folder, command=args.command)
    return folder


def start(args):
    from awaf import aws_logs
    began, plan, where = time.monotonic(), None, pathlib.Path(args.data)
    if args.folder:
        folder, notes = log_folder(args), []
        where, ai = where / "folder", choose_ai(args)
    else:
        from awaf import aws_setup
        ai = choose_ai(args)
        ask = asker(args.yes)
        say("Looking at your AWS account. This only reads.")
        aws, account = aws_setup.sign_in(args.profile, ask)
        found = aws_setup.firewalls(aws, account)
        firewall = aws_setup.pick_firewall(found, args.firewall, ask)
        say(f"Found the web ACL {firewall} in account {account}. Looking for its logs...")
        plan = aws_setup.make_plan(aws, account, firewall, args.days, args.site)
        where = where / folder_name(firewall.name)
        folder, notes = where / "logs", plan.notes
        confirm(plan, folder.resolve(), args)
        aws_setup.copy(aws, plan, folder, progress("Copying"))
    say("Reading the logs. A busy site can take several minutes.")
    path, logs = database(where), None
    try:
        logs = aws_logs.load(folder, path, args.site, notes=notes)
        page = finish(logs, args, ai=ai)
        if args.summary:
            write_summary(args, page, plan, ai, time.monotonic() - began)
    finally:
        if logs:
            logs.con.close()
        with contextlib.suppress(OSError):
            pathlib.Path(path).unlink(missing_ok=True)
            pathlib.Path(path + ".wal").unlink(missing_ok=True)
    if not args.folder:
        say(f"The copied logs are in {folder.resolve()}. They hold visitor addresses, so delete that folder when you are done.")


def copied_logs(data):
    found = sorted(p for p in pathlib.Path(data).glob("*/logs") if p.is_dir())
    if len(found) != 1:
        raise Stop("many_copied_logs" if found else "no_copied_logs", folder=pathlib.Path(data).resolve(), names=", ".join(str(p) for p in found))
    return found[0]


def follow_rules(args):
    from awaf import aws_logs, follow, run
    folder = log_folder(args) if args.folder else copied_logs(args.data)
    say("Reading the logs. A busy site can take several minutes.")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as place:
        logs = aws_logs.load(folder, str(pathlib.Path(place) / "awaf.duckdb"), args.site, rules=True)
        with contextlib.closing(logs.con):
            if not logs.facts["firewall_logs"]:
                raise Stop("no_rules_in_logs")
            alerts = run.run(logs.con, logs.first_day, logs.days)
            found = follow.follow(logs.con, logs.first_day, logs.first_day + timedelta(days=logs.days), [f for a in alerts for f in (a.flag, *a.again)])
            say(follow.page(found, aws_logs.short_site(logs.site)))


def folder_name(text):
    return re.sub(r"[^\w-]", "_", text)


def open_watched(path, args=None):
    from awaf import kept, limits
    try:
        return kept.reopen(path, path.parent / "new", *limits.chosen(getattr(args, "memory", None), getattr(args, "threads", None)))
    except Stop as stop:
        if stop.name != "file_in_use":
            raise
        raise Stop("watch_running", name=path.parent.name) from None


# After damage only the small file with what was told may be left to go on with. A file that was put aside also has visitor addresses.
GO_ON = ("watch.duckdb", "told.json")
ALL_KEPT = (*GO_ON, "watch.duckdb.wal", "health.json", "watch.damaged-*", "told.damaged-*")


def kept_files(folder, names=ALL_KEPT):
    return [p for name in names for p in folder.glob(name) if p.is_file()]


def watched(args, names=GO_ON):
    """The saved logs to go on with, or with other names to delete."""
    if getattr(args, "state", None):
        return pathlib.Path(args.state).resolve() / "watch.duckdb"
    top = pathlib.Path(args.data)
    folders = [top / folder_name(firewall_name(args.firewall))] if args.firewall else sorted(p for p in top.glob("*") if p.is_dir())
    found = [(p / "watch.duckdb").resolve() for p in folders if kept_files(p, names)]
    if len(found) > 1:
        raise Stop("many_watched", names=", ".join(p.parent.name for p in found))
    return found[0] if found else None


def firewall_name(typed):
    return typed.split("/")[2] if typed.startswith("arn:") and typed.count("/") >= 2 else typed


def delete_watched(path):
    path.unlink(missing_ok=True)
    path.with_name(path.name + ".wal").unlink(missing_ok=True)
    shutil.rmtree(path.parent / "new", ignore_errors=True)


def delete_copies(folder):
    for kind in ("waf", "access"):
        for copy in (folder / kind).glob("*.gz*"):
            copy.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            (folder / kind).rmdir()
    with contextlib.suppress(OSError):
        folder.rmdir()


def chosen_ai(args):
    return next((way for way in ("bedrock", *(way for way, _ in AI_WAYS)) if getattr(args, way)), None)


def chosen_way(way, bedrock=(None, None, None), profile=None):
    region, model, account = bedrock
    return argparse.Namespace(claude_code=way == "claude_code", ai=way == "ai", no_ai=way == "no_ai", bedrock=way == "bedrock" and region, bedrock_model=model, bedrock_account=account, profile=profile)


def set_up(args, keep=None):
    from awaf import aws_logs, aws_setup, kept, limits
    from awaf import watch as live
    again = bool(keep and keep.old)
    # What is watched for months is never a guess, so --yes only answers the question about copying.
    ai, ask, began = None if again else choose_ai(args), live.never if args.yes or args.settings else asker(False), live.utc_now()
    say("Looking at your AWS account. This only reads.")
    aws, account = aws_setup.sign_in(args.profile, ask)
    firewall = aws_setup.pick_firewall(aws_setup.firewalls(aws, account), args.firewall, ask)
    if getattr(args, "account", None) not in (None, account):
        raise Stop("wrong_account", now=account, account=args.account)
    path = watched(args) if getattr(args, "state", None) else (pathlib.Path(args.data) / folder_name(firewall.name) / "watch.duckdb").resolve()
    if keep:
        keep.hold(path.parent)
    if path.is_file():
        if k := keep.open(path) if keep else open_watched(path, args):
            have = k.get("firewall")
            k.con.close()
            if have != firewall.arn:
                raise Stop("other_site", have=have, site=firewall.arn)
            return path, ai
        delete_watched(path)
    say(f"Found the web ACL {firewall} in account {account}. Looking for its logs...")
    until = kept.midnight(began)
    plan = aws_setup.make_plan(aws, account, firewall, live.FETCH_DAYS, args.site, today=until.date())
    folder = path.parent / "logs"
    say(f"\nTo know what is normal, awaf watch needs the past week of logs. It keeps that week, with your visitors' addresses, in\n  {path}\nuntil you run `awaf watch --forget`.")
    confirm(plan, folder, args)
    if keep:
        keep.busy()
    aws_setup.copy(aws, plan, folder, progress("Copying"), keep and keep.meanwhile)
    say("Reading the logs. A busy site can take several minutes.")
    logs, (memory, threads) = None, limits.chosen(args.memory, args.threads)
    try:
        logs = aws_logs.load(folder, str(path), args.site, memory, threads, plan.notes, until)
        repeats = any(source.group for source in plan.sources)
        names = {f.name for f in plan.files}
        if repeats:
            names |= {name for _, name in aws_setup.ten_minutes([until.date() - timedelta(days=1)], began.replace(tzinfo=UTC))}
        profile = aws.session.profile_name
        made = kept.begin(logs, until=until, start=began.replace(minute=began.minute // 10 * 10, second=0, microsecond=0),
                   names=sorted(names), repeats=repeats, firewall=firewall.arn, account=account,
                   profile=None if profile == "default" else profile, asked=args.site, ai=chosen_ai(args) or "no_ai",
                   next_daily=began + timedelta(days=1), longest_gap=live.longest_gap(logs.con), tidied=until.date().isoformat())
        if keep:
            keep.give_back(made)
    except BaseException:
        if logs:
            logs.con.close()
        delete_watched(path)
        raise
    logs.con.close()
    aws_setup.delete_copied(folder, plan)
    say("Deleted the copied log files again.")
    return path, ai


def prepare(args, keep):
    """Everything one firewall needs before its first check. Gives back its watcher."""
    from awaf import aws_logs, places, service
    from awaf import watch as live
    there = keep.places()
    path = watched(args)
    if path:
        keep.hold(path.parent)
    k = keep.open(path) if path and path.is_file() else None
    if k:
        # The questions stay in the account this watcher was set up with.
        args.profile, args.bedrock_account = service.profile(args, k.get("profile")), k.get("account")
        try:
            check_same(args, k)
            ai = ai_reviewer(args)
        except Stop as stop:
            if stop.name in ("other_site", "wrong_account"):
                k.con.close()
                raise
            # Attacks still have to be looked for, so this is said and tried again at the next burst.
            ai = None
            say(f"{stop}\n\nWatching goes on. Until this is fixed, bursts are sent without the AI check.\n")
        except BaseException:
            k.con.close()
            raise
    else:
        if path:
            delete_watched(path)
            args = keep.as_before(args)
        path, ai = set_up(args, keep)
        k = keep.open(path)
    try:
        site = k.get("site")
        if args.site and args.site not in (site, aws_logs.short_site(site), k.get("asked")):
            raise Stop("other_site", have=site, site=args.site)
        way = chosen_ai(args) or k.get("ai")
        out = pathlib.Path(args.out or k.get("out") or "awaf-live").resolve()
        asked = [args.bedrock, args.bedrock_model, args.bedrock_account] if args.bedrock else k.get("bedrock", [None] * 3)
        k.set(ai=way, bedrock=asked, out=str(out), profile=service.profile(args, k.get("profile")))
        login, hooks = live.Login(k.get("profile"), k.get("account"), k.get("firewall")), keep.hooks(k)
    finally:
        k.con.close()
    if way != "no_ai" and not ai:
        ai = live.Later(lambda: ai_reviewer(chosen_way(way, asked, login.profile), told=True))
    say(f"\nWatching {keep.label or aws_logs.short_site(site)}. The report is {out / 'report.html'}")
    if there:
        say("Messages go to: " + ", ".join(places.NAMES[place] for place in there))
    else:
        say("No place to send messages is set up yet, so bursts only show here and in the report. " + ("To set one up, add it under [messages] in the settings file." if args.settings else "To set one up, run `awaf alerts` in another window."))
    if way == "no_ai":
        say(AI_OFF)
    return live.Watcher(lambda: keep.open(path), login, path.parent, out, keep.places, ai, say=say, on_error=save_error, **hooks)


def check_same(args, kept):
    arn, account = kept.get("firewall"), kept.get("account")
    typed = args.firewall if args.settings or (args.firewall or "").startswith("arn:") else None
    if typed and typed not in (arn, firewall_name(arn)) and not typed.startswith(f"{firewall_name(arn)} ("):
        raise Stop("other_site", have=arn, site=typed)
    if getattr(args, "account", None) not in (None, account):
        raise Stop("wrong_account", now=args.account, account=account)


def watch(args):
    from awaf import health, service
    health.named(args)
    if args.forget:
        return forget(args)
    return service.watch(args, prepare, open_watched, say, save_error)


def forget(args):
    from awaf import lock
    if args.settings:
        jobs = settings.jobs(args, settings.load(args.settings))
        if len(jobs) > 1:
            raise Stop("many_watched", names=", ".join(job.name for job in jobs))
        args = jobs[0]
    path = watched(args, ALL_KEPT)
    if not path or not kept_files(path.parent):
        say("Nothing is being watched from this folder, so there is nothing to delete. If you started `awaf watch` elsewhere, run this there or add `--data FOLDER`.")
        for logs in sorted(p for p in ([path.parent / "logs"] if path else pathlib.Path(args.data).glob("*/logs")) if p.is_dir()):
            say(f"{logs.resolve()} holds copied logs with visitor addresses. Delete that folder when you no longer need it.")
        return
    held = lock.take(path.parent)
    if not held:
        raise Stop("watch_running", name=path.parent.name)
    out = args.out if args.settings else None
    try:
        if k := open_watched(path) if path.is_file() else None:
            out = k.get("out")
            k.con.close()
    except Stop as stop:
        if stop.name not in ("kept_damaged", "kept_newer", "kept_no_space", "kept_not_opened"):
            raise
    finally:
        held.close()
    delete_watched(path)
    delete_copies(path.parent / "logs")
    for old in kept_files(path.parent):
        old.unlink(missing_ok=True)
    say(f"Deleted the kept logs in {path.parent}.")
    if out and pathlib.Path(out).is_dir():
        say(f"The report in {out} also has visitor addresses in it. Delete that folder too when you no longer need it.")
    say("The places for messages are kept. To change them, run `awaf alerts`.")


def check_settings(args):
    for line in settings.described(settings.load(args.file), os.environ):
        say(line)


def show_health(args):
    from awaf import health
    return health.run(health.named(args), say)


def alerts(args):
    from awaf import alerts as words
    from awaf import places
    from awaf import watch as live
    message = words.test(live.utc_now())
    if args.test:
        there = places.chosen()
        if not there:
            raise Stop("no_places")
        return 0 if places.try_out(there, message, say) else 1
    with contextlib.suppress(EOFError):
        places.menu(asker(False), say, message)


def questions(args):
    from awaf import aws_logs, aws_rules, run
    from awaf import demo as sample
    from awaf import questions as asked
    # A wrong region or model is told before a long read of the logs.
    asked.as_sent(args, "attack", {})
    bursts = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as place:
        logs = aws_logs.load(log_folder(args), str(pathlib.Path(place) / "awaf.duckdb"), args.site) if args.folder else sample.load()
        with contextlib.closing(logs.con):
            run.run(logs.con, logs.first_day, logs.days, on_alert=lambda con, alert: bursts.append(asked.collect(con, alert)), fits=aws_rules.fits_for(logs.facts))
    asked.show(args, bursts, say)


def permissions(args):
    from awaf import aws_setup
    names = "It opens only the logs you named.\n" if args.bucket or args.log_group else "Put the name of the bucket with your access logs where it says YOUR-ACCESS-LOG-BUCKET.\n"
    print("Give this AWS policy to the person or role that runs `awaf start` or `awaf watch`. It can only read.\n" + names +
          "If a bucket uses its own KMS key, kms:Decrypt on that key is needed too.\n"
          "cloudfront:GetDistributionConfig can read a CloudFront site's whole setup, including any secret headers it sends to your servers. awaf only uses the log settings from it. "
          "You can leave it out. `awaf start` then skips the access logs and finds less, and `awaf watch` reports that it cannot read them.\n", file=sys.stderr, flush=True)
    policy = aws_setup.policy(args.bucket, args.log_group)
    if args.bedrock:
        from awaf import bedrock
        print("The parts about Bedrock let it ask one Claude model. That costs money, but changes nothing.\n", file=sys.stderr, flush=True)
        policy["Statement"] += bedrock.permission(args.bedrock, bedrock.pick(args.bedrock, args.bedrock_model))
    say(json.dumps(policy, indent=2))


def days(text):
    if not text.isdigit() or not 4 <= int(text) <= 90:
        raise argparse.ArgumentTypeError("pick a number from 4 to 90")
    return int(text)


def bucket(text):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", text):
        raise argparse.ArgumentTypeError("give the bucket's name only, without s3:// or *")
    return text


def log_group(text):
    if not re.fullmatch(r"aws-waf-logs-[\w./#-]{1,499}", text, re.A):
        raise argparse.ArgumentTypeError("give the log group's full name, without *. It starts with aws-waf-logs-")
    return text


def burst(text):
    if text != "all" and not re.fullmatch("[1-9][0-9]{0,5}", text):
        raise argparse.ArgumentTypeError("pick a number from 1 up, or all")
    return text if text == "all" else int(text)


def region(text):
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", text):
        raise argparse.ArgumentTypeError("give an AWS region, such as us-east-1")
    return text


def bedrock_options(options, group, text):
    group.add_argument("--bedrock", metavar="REGION", type=region, help=text)
    options.add_argument("--bedrock-model", metavar="ID", help="another Claude model ID or inference profile on Amazon Bedrock")
    options.set_defaults(bedrock_account=None)


# The demo has its own folder, so it never replaces a real report.
def ai_options():
    options = argparse.ArgumentParser(add_help=False)
    ask = options.add_mutually_exclusive_group()
    ask.add_argument("--claude-code", action="store_true", help="ask three AI reviewers about each burst, through the Claude Code on this computer")
    ask.add_argument("--ai", action="store_true", help="the same, through the Claude API, which bills you")
    ask.add_argument("--no-ai", action="store_true", help="do not ask any AI")
    bedrock_options(options, ask, "the same, through Amazon Bedrock, which sends them to AWS and bills your AWS account")
    return options


def output(folder):
    out = argparse.ArgumentParser(add_help=False, parents=[ai_options()])
    out.add_argument("--out", default=folder, metavar="FOLDER", help=f"where to put the report (default: {folder})")
    out.add_argument("--no-open", action="store_true", help="do not open the report in the browser")
    return out


def parser():
    top = argparse.ArgumentParser(prog="awaf", description="Finds unusual traffic in your AWS WAF logs and writes count-only rules for it. It never changes anything in AWS.")
    top.add_argument("--version", action="version", version=__version__)
    commands = top.add_subparsers(dest="command", metavar="COMMAND")
    show = commands.add_parser("demo", parents=[output("awaf-demo")], help="show a report made from built-in sample data, no AWS needed")
    show.add_argument("--profile", help="the AWS profile to use, only for --bedrock")
    show.set_defaults(run=demo, own=show)
    made = commands.add_parser("sample-logs", help="write a folder of made-up AWS WAF logs, to try `awaf start FOLDER` with")
    made.set_defaults(run=write_samples, own=made)
    go = commands.add_parser("start", parents=[output("awaf-report")], help="make a report from your own logs")
    go.add_argument("folder", nargs="?", metavar="FOLDER", help="a folder of log files you already have (leave out to find them in AWS)")
    go.add_argument("--profile", help="the AWS profile to use")
    go.add_argument("--firewall", metavar="NAME", help="the web ACL to use, if you have several")
    go.add_argument("--site", metavar="NAME", help="the distribution or load balancer to report on (default: the busiest)")
    go.add_argument("--days", type=days, help="how many days of logs to copy (default: 14, or 8 if they are big)")
    go.add_argument("--data", default="awaf-data", metavar="FOLDER", help="where to keep the copied logs (default: awaf-data)")
    go.add_argument("--summary", metavar="FILE", type=pathlib.Path, help="also write a small file with counts only, which is safe to send to somebody")
    go.add_argument("--yes", action="store_true", help="copy without asking, and take the first choice everywhere")
    go.set_defaults(run=start, own=go)
    added = commands.add_parser("rules", help="show what the rules you added have counted, and what to do next with each")
    added.add_argument("folder", nargs="?", metavar="FOLDER", help="a folder of AWS WAF log files (leave out for the logs `awaf start` copied)")
    added.add_argument("--site", metavar="NAME", help="the distribution or load balancer to look at (default: the busiest)")
    added.add_argument("--data", default="awaf-data", metavar="FOLDER", help="where `awaf start` keeps the copied logs (default: awaf-data)")
    added.set_defaults(run=follow_rules, own=added)
    live = commands.add_parser("watch", parents=[ai_options()], help="keep checking the newest logs and tell you when something unusual starts")
    live.add_argument("--profile", metavar="NAME", help="the AWS profile to sign in with")
    live.add_argument("--firewall", metavar="NAME", help="the web ACL to watch")
    live.add_argument("--site", metavar="NAME", help="the site to watch, when the web ACL protects several")
    live.add_argument("--settings", metavar="FILE", help="a settings file, for several firewalls or a server (or set AWAF_SETTINGS)")
    live.add_argument("--data", default=settings.Default("awaf-data"), metavar="FOLDER", help="where to keep the past week of logs (default: awaf-data)")
    live.add_argument("--out", metavar="FOLDER", help="where to put the report (default: awaf-live)")
    live.add_argument("--yes", action="store_true", help="copy the past week of logs without asking first")
    live.add_argument("--once", action="store_true", help="check once and stop, for running it from a scheduler")
    live.add_argument("--forget", action="store_true", help="delete the kept week of logs")
    live.add_argument("--memory", type=settings.option(settings.memory), metavar="SIZE", help="the most memory for the database, such as 2GB (default: half of what there is, at most 4GB)")
    live.add_argument("--threads", type=settings.option(settings.threads), metavar="N", help="how many processor threads the database may use (default: at most 4)")
    live.add_argument("--log", choices=("text", "json"), help="json writes one JSON object on each line")
    live.add_argument("--findings", metavar="FILE", help="add each burst to this file as a JSON line (docs/FINDINGS.md)")
    live.add_argument("--metrics", metavar="FILE", help="write numbers for Prometheus to this file after each check")
    live.set_defaults(run=watch, own=live)

    check = commands.add_parser("settings", help="check a settings file for `awaf watch`, without signing in to AWS")
    check.add_argument("file", metavar="FILE", help="the settings file to check")
    check.set_defaults(run=check_settings, own=check)

    fit = commands.add_parser("health", help="say if `awaf watch` still reads your logs, with an exit code for a monitor")
    fit.add_argument("--settings", metavar="FILE", help="the settings file `awaf watch` uses (or set AWAF_SETTINGS)")
    fit.add_argument("--data", default=settings.Default("awaf-data"), metavar="FOLDER", help="the folder `awaf watch` keeps its logs in (default: awaf-data)")
    fit.add_argument("--firewall", metavar="NAME", help="only look at this one")
    fit.add_argument("--late", type=settings.option(settings.minutes), default=30, metavar="MINUTES", help="how old the last good check may be (default: 30)")
    fit.add_argument("--running", action="store_true", help="only ask if `awaf watch` itself still works, for a container check")
    fit.set_defaults(run=show_health, own=fit)

    tell = commands.add_parser("alerts", help="choose where `awaf watch` sends its messages")
    tell.add_argument("--test", action="store_true", help="send a test message to every place that is set up")
    tell.set_defaults(run=alerts, own=tell)

    see = commands.add_parser("questions", help="print exactly what the AI reviewers would be sent, and send nothing")
    see.add_argument("folder", nargs="?", metavar="FOLDER", help="a folder of log files you already have (leave out for the built-in sample)")
    see.add_argument("--site", metavar="NAME", help="the distribution or load balancer to look at (default: the busiest)")
    see.add_argument("--burst", type=burst, default=1, metavar="N", help="which burst to show, or all (default: 1)")
    ways = see.add_mutually_exclusive_group()
    ways.add_argument("--claude-code", action="store_true", help="show it as Claude Code would get it (this is the default)")
    ways.add_argument("--ai", action="store_true", help="show it as the Claude API would get it")
    bedrock_options(see, ways, "show it as Amazon Bedrock would get it")
    see.set_defaults(run=questions, own=see)

    allow = commands.add_parser("permissions", help="print the read-only AWS policy that `awaf start` and `awaf watch` need")
    allow.add_argument("--bucket", metavar="NAME", type=bucket, action="append", default=[], help="open only this bucket with firewall or access logs. Repeat it for each bucket")
    allow.add_argument("--log-group", metavar="NAME", type=log_group, action="append", default=[], help="open only this CloudWatch log group with firewall logs. Repeat it for each group")
    bedrock_options(allow, allow, "add the permission to ask the AI through Amazon Bedrock in this region")
    allow.set_defaults(run=permissions, own=allow)
    return top


# The saved file has no log contents: only the kind of error and where in the code it happened.
def save_error(error):
    path = pathlib.Path("awaf-error.txt")
    places = [f"{pathlib.Path(f.filename).name}:{f.lineno} {f.name}" for f in traceback.extract_tb(error.__traceback__)]
    try:
        path.write_text("\n".join([f"awaf {__version__}, Python {sys.version.split()[0]}, {sys.platform}", type(error).__name__, *places]) + "\n", encoding="utf-8")
    except OSError:
        return None
    return path.resolve()


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    top = parser()
    args, extra = top.parse_known_args(argv)
    wrong = [x for x in extra if x.startswith("-")]
    if wrong or extra and not getattr(args, "folder", None):
        (args.own if args.command else top).error(f"unrecognized arguments: {' '.join(wrong or extra)}\nNext: run `awaf {f'{args.command} ' if args.command else ''}--help` to see what fits.")
    if not args.command:
        top.print_help()
        say("\nTo see what it does, run: awaf demo")
        return 0
    if getattr(args, "bedrock_model", None) and not args.bedrock:
        top.error("--bedrock-model only works together with --bedrock REGION")
    try:
        if extra:
            raise Stop("extra_words", command=args.command, extra=" ".join(extra), whole=" ".join([args.folder, *extra]))
        return args.run(args) or 0
    except Stop as stop:
        say(f"\n{stop}")
    except KeyboardInterrupt:
        say("\nStopped. Nothing was changed in AWS. Run the same command to start again.")
    except Exception as error:  # noqa: BLE001 - a person must never see a raw error
        file = save_error(error)
        then = f"this is a bug in awaf. Read {file} (it has no log contents in it), then add it to a new issue: {PROJECT}/issues" if file else "check that the disk has free space and that you can write in this folder, then try again."
        say(f"\nSomething went wrong that this tool did not expect ({type(error).__name__}).\nNext: {then}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
