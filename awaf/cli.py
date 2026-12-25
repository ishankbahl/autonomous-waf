# The `awaf` command: demo, start and permissions (2026-12-25)
import argparse
import contextlib
import json
import pathlib
import re
import sys
import traceback
import webbrowser

from awaf import __version__
from awaf.messages import Stop

AI_NOTICE = "The AI reviewers are on, which adds some seconds for each burst. For each one, a summary goes to Anthropic: the most common page paths, browser names, methods and status codes, the time, and counts. Addresses, emails, phone numbers and random codes in it are blanked out where awaf can recognize them. It cannot recognize a person's name in a page path."


# Names from AWS or a log file could hold codes that change what the terminal shows.
def say(text=""):
    print("".join(ch if ch.isprintable() or ch == "\n" else "?" for ch in str(text)), flush=True)


def asker(yes):
    def ask(question, options, otherwise):
        if yes:
            return 0
        say(question)
        for n, option in enumerate(options, 1):
            say(f"  {n}. {option}")
        while True:
            try:
                answer = input(f"Type a number (1 to {len(options)}): ").strip()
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


def ai_reviewer(args):
    from awaf import review
    if args.claude_code:
        from awaf import claude_code
        say(f"{AI_NOTICE} They are asked through the Claude Code on this computer. {claude_code.signed_in()}")
        return review.Reviewers(claude_code.Asker())
    if not args.ai:
        return None
    try:
        import anthropic
    except ImportError:
        raise Stop("no_ai") from None
    try:
        anthropic.Anthropic().models.list(limit=1)
    except (anthropic.AnthropicError, TypeError):
        raise Stop("no_ai_sign_in") from None
    say(AI_NOTICE)
    return review.Reviewers(review.ask_api)


def finish(logs, args, demo=False, ai=None):
    from awaf import aws_rules, report, run
    page = report.Report(logs, args.out, demo=demo, ai=ai)
    say(f"The logs have {logs.facts['requests']:,} requests. Checking {'the last day' if logs.days == 1 else f'the last {logs.days} days'} of them..." + (" This can take several minutes." if logs.facts["requests"] > 2_000_000 else ""))
    run.run(logs.con, logs.first_day, logs.days, on_alert=page.add, fits=aws_rules.fits, on_day=progress("Days checked"))
    path = pathlib.Path(page.write()).resolve()
    ruled = sum(bool(i["alert"].rule) for i in page.items)
    say()
    say(f"Done. {len(page.items)} unusual {'burst' if len(page.items) == 1 else 'bursts'} of traffic, {ruled} with a rule to try.")
    for why, n in (ai.failed if ai else {}).items():
        say(f"The AI reviewers did not finish {n} of them: {why}.")
    say(f"Report: {path}")
    if not args.no_open:
        webbrowser.open(path.as_uri())
    return path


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


def confirm(plan, folder, yes):
    from awaf import aws_setup
    for n in aws_setup.known_gaps(plan):
        say(f"\n{n['what']} {n['next']}")
    while True:
        say()
        say(aws_setup.describe(plan, folder))
        if yes:
            return
        try:
            answer = input("Copy them? Type y, n, or a smaller number of days: ").strip().lower()
        except EOFError:
            answer = "n"
        if answer in ("y", "yes"):
            return
        if answer.isdigit() and 4 <= int(answer) < len(plan.days):
            plan.only_last(int(answer))
        elif answer.isdigit():
            say(f"Pick a number from 4 to {len(plan.days) - 1}.")
        elif answer in ("n", "no", ""):
            raise Stop("copy_said_no")


def start(args):
    from awaf import aws_logs
    where, ai = pathlib.Path(args.data), ai_reviewer(args)
    if args.folder:
        # Windows passes "C:\My logs\" with the closing quote mark still on the end.
        folder, notes = pathlib.Path(args.folder.rstrip('"')), []
        if not folder.is_dir():
            raise Stop("file_not_folder" if folder.is_file() else "no_folder", folder=folder)
        where = where / "folder"
    else:
        from awaf import aws_setup
        ask = asker(args.yes)
        say("Looking at your AWS account. This only reads.")
        aws, account = aws_setup.sign_in(args.profile, ask)
        found = aws_setup.firewalls(aws, account)
        firewall = aws_setup.pick_firewall(found, args.firewall, ask)
        say(f"Found the web ACL {firewall} in account {account}. Looking for its logs...")
        plan = aws_setup.make_plan(aws, account, firewall, args.days, args.site)
        where = where / re.sub(r"[^\w-]", "_", firewall.name)
        folder, notes = where / "logs", plan.notes
        confirm(plan, folder.resolve(), args.yes)
        aws_setup.copy(aws, plan, folder, progress("Copying"))
    say("Reading the logs. A busy site can take several minutes.")
    path, logs = database(where), None
    try:
        logs = aws_logs.load(folder, path, args.site, notes=notes)
        finish(logs, args, ai=ai)
    finally:
        if logs:
            logs.con.close()
        with contextlib.suppress(OSError):
            pathlib.Path(path).unlink(missing_ok=True)
            pathlib.Path(path + ".wal").unlink(missing_ok=True)
    if not args.folder:
        say(f"The copied logs are in {folder.resolve()}. They hold visitor addresses, so delete that folder when you are done.")


def permissions(args):
    from awaf import aws_setup
    print("Give this AWS policy to the person or role that runs `awaf start`. It can only read.\n"
          "Put the name of the bucket with your access logs where it says YOUR-ACCESS-LOG-BUCKET.\n"
          "If a bucket uses its own KMS key, kms:Decrypt on that key is needed too.\n", file=sys.stderr, flush=True)
    say(json.dumps(aws_setup.policy(), indent=2))


def days(text):
    if not text.isdigit() or not 4 <= int(text) <= 90:
        raise argparse.ArgumentTypeError("pick a number from 4 to 90")
    return int(text)


# The demo has its own folder, so it never replaces a real report.
def output(folder):
    out = argparse.ArgumentParser(add_help=False)
    out.add_argument("--out", default=folder, metavar="FOLDER", help=f"where to put the report (default: {folder})")
    out.add_argument("--no-open", action="store_true", help="do not open the report in the browser")
    ask = out.add_mutually_exclusive_group()
    ask.add_argument("--claude-code", action="store_true", help="ask three AI reviewers about each burst, through the Claude Code on this computer")
    ask.add_argument("--ai", action="store_true", help="the same, through the Claude API, which bills you")
    return out


def parser():
    top = argparse.ArgumentParser(prog="awaf", description="Finds unusual traffic in your AWS WAF logs and writes count-only rules for it. It never changes anything in AWS.")
    top.add_argument("--version", action="version", version=__version__)
    commands = top.add_subparsers(dest="command", metavar="COMMAND")
    show = commands.add_parser("demo", parents=[output("awaf-demo")], help="show a report made from built-in sample data, no AWS needed")
    show.set_defaults(run=demo, own=show)
    go = commands.add_parser("start", parents=[output("awaf-report")], help="make a report from your own logs")
    go.add_argument("folder", nargs="?", metavar="FOLDER", help="a folder of log files you already have (leave out to find them in AWS)")
    go.add_argument("--profile", help="the AWS profile to use")
    go.add_argument("--firewall", metavar="NAME", help="the web ACL to use, if you have several")
    go.add_argument("--site", metavar="NAME", help="the distribution or load balancer to report on (default: the busiest)")
    go.add_argument("--days", type=days, help="how many days of logs to copy (default: 14, or 8 if they are big)")
    go.add_argument("--data", default="awaf-data", metavar="FOLDER", help="where to keep the copied logs (default: awaf-data)")
    go.add_argument("--yes", action="store_true", help="copy without asking, and take the first choice everywhere")
    go.set_defaults(run=start, own=go)
    allow = commands.add_parser("permissions", help="print the read-only AWS policy that `awaf start` needs")
    allow.set_defaults(run=permissions, own=allow)
    return top


# The saved file has no log contents: only the kind of error and where in the code it happened.
def save_error(error):
    path = pathlib.Path("awaf-error.txt")
    places = [f"{pathlib.Path(f.filename).name}:{f.lineno} {f.name}" for f in traceback.extract_tb(error.__traceback__)]
    path.write_text("\n".join([f"awaf {__version__}, Python {sys.version.split()[0]}, {sys.platform}", type(error).__name__, *places]) + "\n", encoding="utf-8")
    return path.resolve()


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    top = parser()
    args, extra = top.parse_known_args(argv)
    wrong = [x for x in extra if x.startswith("-")]
    if wrong or extra and not getattr(args, "folder", None):
        (args.own if args.command else top).error(f"unrecognized arguments: {' '.join(wrong or extra)}")
    if not args.command:
        top.print_help()
        say("\nTo see what it does, run: awaf demo")
        return 0
    try:
        if extra:
            raise Stop("extra_words", extra=" ".join(extra), whole=" ".join([args.folder, *extra]))
        args.run(args)
        return 0
    except Stop as stop:
        say(f"\n{stop}")
    except KeyboardInterrupt:
        say("\nStopped.")
    except Exception as error:
        say(f"\nSomething went wrong that this tool did not expect ({type(error).__name__}).\nNext: send {save_error(error)} to whoever gave you this tool. It has no log contents in it.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
