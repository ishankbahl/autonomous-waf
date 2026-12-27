"""The settings file of `awaf watch`. It is checked whole before anything else happens (2026-12-27)."""
import argparse
import difflib
import os
import pathlib
import re
import tomllib
from dataclasses import dataclass, field

from awaf import places
from awaf.messages import Stop

VARIABLE = "AWAF_SETTINGS"
SMALLEST = 500
AI = {"off": "no_ai", "claude-code": "claude_code", "api": "ai", "bedrock": "bedrock"}
SECRETS = {"slack": ("slack", "url"), "webhook": ("webhook", "url"), "pagerduty": ("pagerduty", "key")}
UNITS = {"MB": 1, "GB": 1000, "MIB": 1.048576, "GIB": 1073.741824}


# Its text is what the default folder names have, so a typed name can be told from a default.
class Default(str):
    pass


@dataclass
class Firewall:
    name: str = ""
    web_acl: str = ""
    profile: str | None = None
    account: str | None = None
    account_name: str | None = None
    site: str | None = None
    messages: dict = field(default_factory=dict)

    @property
    def label(self):
        return f"{self.name} in {self.account_name}" if self.account_name else self.name

    @property
    def folder(self):
        return folder_name(self.name)


@dataclass
class Settings:
    file: pathlib.Path
    firewalls: list = field(default_factory=list)
    data: str = "awaf-data"
    out: str = "awaf-live"
    ai: str = "off"
    bedrock_region: str | None = None
    bedrock_model: str | None = None
    copy_without_asking: bool = False
    memory: str | None = None
    threads: int | None = None
    log: str = "text"
    findings: str | None = None
    metrics: str | None = None
    messages: dict = field(default_factory=dict)

    def variables(self):
        return list(dict.fromkeys(name for table in (self.messages, *(f.messages for f in self.firewalls)) for place, name in table.items() if place in SECRETS))


def folder_name(text):
    return re.sub(r"[^\w-]", "_", text)


# No text here repeats a value: somebody may have typed a secret into the wrong place.
def text(value):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError("write some text between quotes")
    return value.strip()


def name(value):
    if not re.fullmatch(r"[\w][\w .&/-]{0,59}", text(value)):
        raise ValueError("write a name of at most 60 letters, digits, spaces and . _ & / -")
    return value.strip()


def yes_no(value):
    if not isinstance(value, bool):
        raise ValueError("write true or false, without quotes")
    return value


def one_of(*words):
    def check(value):
        if value not in words:
            raise ValueError("write " + ", ".join(f'"{w}"' for w in words[:-1]) + f' or "{words[-1]}"')
        return value
    return check


def memory(value):
    found = re.fullmatch(r"(\d{1,6}(?:\.\d{1,3})?) ?([MG]I?B)", value.strip().upper()) if isinstance(value, str) else None
    if not found:
        raise ValueError('write an amount such as "2GB" or "800MB"')
    if (amount := int(float(found[1]) * UNITS[found[2]])) < SMALLEST:
        raise ValueError(f"awaf needs at least {SMALLEST}MB for its database")
    return f"{amount}MB"


def threads(value):
    if isinstance(value, bool) or not str(value).isdigit() or not 1 <= int(value) <= 64:
        raise ValueError("write a number from 1 to 64")
    return int(value)


def minutes(value):
    if not str(value).isdigit() or not 1 <= int(value) <= 100_000:
        raise ValueError("write a number of minutes, from 1 to 100000")
    return int(value)


def region(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", value):
        raise ValueError("write an AWS region, such as us-east-1")
    return value


def account(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{12}", value):
        raise ValueError("write the 12 digits of the AWS account between quotes")
    return value


def variable(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,99}", value) or re.fullmatch("[A-Za-z0-9]{32}", value):
        raise ValueError('write only the name of an environment variable that holds it, such as "MY_SLACK_URL". A secret does not belong in this file. If one is in it now, replace that secret')
    return value


WATCH = {"data": text, "out": text, "ai": one_of(*AI), "bedrock_region": region, "bedrock_model": text, "copy_without_asking": yes_no,
         "memory": memory, "threads": threads, "log": one_of("text", "json"), "findings": text, "metrics": text}
MESSAGES = {**dict.fromkeys(SECRETS, variable), "pagerduty_host": one_of(*places.PAGERDUTY)}
FIREWALL = {"name": name, "web_acl": text, "profile": text, "account": account, "account_name": name, "site": text}


def table(found, known, where, wrong, inside=()):
    if not isinstance(found, dict):
        wrong.append(f"{where}: this has to be a table of settings. Start it with its name between brackets, on a line of its own.")
        return {}
    good = {}
    for key, value in found.items():
        if key in known:
            try:
                good[key] = known[key](value)
            except ValueError as why:
                wrong.append(f"{where}, {key}: {why}.")
        elif key not in inside:
            near = difflib.get_close_matches(key, [*known, *inside], 1)
            wrong.append(f"{where}, {key[:40]}: awaf does not know this word. " + (f"Did you mean {near[0]}?" if near else f"It knows {', '.join([*known, *inside])}."))
    return good


def parse(path):
    try:
        return tomllib.loads(pathlib.Path(path).read_bytes().decode("utf-8-sig"))
    except OSError as error:
        raise Stop("no_settings_file", file=path, why=error.strerror) from None
    except UnicodeDecodeError:
        raise Stop("settings_not_toml", file=path, why="it is not saved as UTF-8 text") from None
    except tomllib.TOMLDecodeError as error:
        raise Stop("settings_not_toml", file=path, why=error) from None


def load(path, env=None, only=None):
    """The checked settings. With env, the variables it names must be set there and hold something usable. Only names the one firewall that is watched."""
    found, wrong = parse(path), []
    for key in [k for k in found if k in WATCH]:
        del found[key]
        wrong.append(f"the file, {key}: this belongs below the line [watch]. Move it there.")
    table(found, {}, "the file", wrong, ("watch", "messages", "firewall"))
    s = Settings(pathlib.Path(path), **table(found.get("watch", {}), WATCH, "[watch]", wrong))
    s.messages = table(found.get("messages", {}), MESSAGES, "[messages]", wrong)
    blocks = found.get("firewall", [])
    if isinstance(blocks, dict):
        wrong.append("[firewall]: write it with two brackets on each side, [[firewall]], once for each firewall.")
    elif not isinstance(blocks, list) or not blocks:
        wrong.append("the file: there is no firewall in it. Add a [[firewall]] block with a name and a web_acl for each one.")
    else:
        for n, block in enumerate(blocks, 1):
            called = block.get("name") if isinstance(block, dict) else None
            where = f"firewall {n}" + (f" ({called[:60]})" if isinstance(called, str) and called.isprintable() else "")
            f = Firewall(**table(block, FIREWALL, where, wrong, ("messages",)))
            if isinstance(block, dict):
                f.messages = table(block.get("messages", {}), MESSAGES, f"{where}, messages", wrong)
                wrong += [f"{where}: {key} is missing. {what}" for key, what in (("name", "Give the firewall a short name. It is used in messages and for its folder."), ("web_acl", "Write the name or the ARN of the web ACL.")) if key not in block]
            s.firewalls.append(f)
    wrong += together(s)
    if env is not None:
        wrong += variables(s, env, only)
    if wrong:
        raise Stop("bad_settings", file=path, count="1 mistake" if len(wrong) == 1 else f"{len(wrong)} mistakes", list="\n".join(f"  {n}. {line}" for n, line in enumerate(wrong, 1)))
    return s


def spot(n, f):
    return f"firewall {n} ({f.name})" if f.name else f"firewall {n}"


def arn(f):
    part = f.web_acl.split(":", 5)
    return (part[4], part[3], part[5].split("/")[2]) if len(part) == 6 and part[2] == "wafv2" and part[5].count("/") >= 3 else None


def same(a, b):
    if a.site and b.site and a.site != b.site:
        return False
    if arn(a) and arn(b) or a.web_acl == b.web_acl:
        return a.web_acl == b.web_acl and (arn(a) is not None or (a.profile, a.account) == (b.profile, b.account))
    one, other = (a, b) if arn(a) else (b, a)
    return arn(one) is not None and arn(one)[2] == other.web_acl and one.profile == other.profile and other.account in (None, arn(one)[0])


def together(s):
    wrong = []
    if s.ai == "bedrock" and not s.bedrock_region:
        wrong.append("[watch], bedrock_region: this is missing. Asking the AI through Bedrock needs the region of your account that is asked.")
    if s.ai != "bedrock":
        wrong += [f'[watch], {key}: this only works together with ai = "bedrock". Add that, or remove this line.' for key in ("bedrock_region", "bedrock_model") if getattr(s, key)]
    numbered = list(enumerate(s.firewalls, 1))
    for n, f in numbered:
        if (at := arn(f)) and f.account and f.account != at[0]:
            wrong.append(f"{spot(n, f)}: the account is not the one in the ARN of the web ACL. Correct one of them.")
        for m, g in numbered[:n - 1]:
            if f.web_acl and g.web_acl and same(f, g):
                wrong.append(f"{spot(n, f)}: this is the same web ACL as {spot(m, g)}. Remove one, or give both a site if the web ACL protects several.")
            if f.name and f.folder.casefold() == g.folder.casefold():
                wrong.append(f"{spot(n, f)}: it would share the folder {f.folder} with {spot(m, g)}. Give one of them another name.")
    return wrong + folders(s, [f for _, f in numbered if f.name])


def full(path):
    return pathlib.Path(os.path.normcase(pathlib.Path(path).resolve()))


# A report folder inside a folder with saved state would be mistaken for another firewall's.
def folders(s, named):
    state, wrong = {full(pathlib.Path(s.data) / f.folder): f for f in named}, []
    for f in named:
        report = full(pathlib.Path(s.out) / f.folder)
        wrong += [f"firewall {f.name}: its report would go into the folder with the saved logs of {state[p].name}. Choose another folder for out in [watch]." for p in (report, *report.parents) if p in state]
    files = [(key, full(getattr(s, key))) for key in ("findings", "metrics") if getattr(s, key)]
    if len(files) == 2 and files[0][1] == files[1][1]:
        wrong.append("[watch], metrics: this is the same file as findings. Use two files.")
    return wrong + [f"[watch], {key}: this is a folder. Write the name of a file in it." for key, path in files if path.is_dir()]


def variables(s, env, only):
    wrong = []
    for n, f in enumerate(s.firewalls, 1):
        if only in (None, f.name, f.web_acl) and "pagerduty_host" in (names := s.messages | f.messages) and "pagerduty" not in names and "pagerduty" not in places.chosen():
            where = f"{spot(n, f)}, messages" if "pagerduty_host" in f.messages else "[messages]"
            wrong.append(f"{where}, pagerduty_host: there is no PagerDuty key to use it with. Add pagerduty = \"NAME\" with the name of the variable that holds the key, or set AWAF_PAGERDUTY_KEY.")
    wrong = list(dict.fromkeys(wrong))
    for where, names in [("[messages]", s.messages), *((f"{spot(n, f)}, messages", f.messages) for n, f in enumerate(s.firewalls, 1) if only in (None, f.name, f.web_acl))]:
        for place in (p for p in SECRETS if p in names):
            if not env.get(names[place], "").strip():
                wrong.append(f"{where}, {place}: the variable {names[place]} is not set. Set it where awaf runs, for instance from your secret store.")
                continue
            try:
                one_place(place, names, env)
            except ValueError as why:
                wrong.append(f"{where}, {place}: the variable {names[place]} cannot be used: {why}. Correct it where awaf runs.")
    return wrong


def one_place(place, names, env):
    kind, key = SECRETS[place]
    return places.check(kind, {key: env[names[place]].strip(), "host": names.get("pagerduty_host", "")})


def find_places(*tables, env=None):
    """Where messages go: what the settings name wins over AWAF_SLACK_URL and over what `awaf alerts` saved."""
    env, there = os.environ if env is None else env, places.chosen()
    names = {k: v for t in tables for k, v in t.items()}
    for place in (p for p in SECRETS if p in names):
        try:
            there[SECRETS[place][0]] = one_place(place, names, env)
        except (KeyError, ValueError) as why:
            raise Stop("bad_alert_setting", names=names[place], why=why if isinstance(why, ValueError) else "it is not set") from None
    if "pagerduty" in there and names.get("pagerduty_host"):
        there["pagerduty"]["host"] = names["pagerduty_host"]
    return there


def sources(names, env):
    """Each place messages go to, and where its address or key comes from."""
    here = {SECRETS[p][0]: names[p] for p in SECRETS if p in names}
    for place in (p for p in places.NAMES if p in here or p in places.chosen()):
        given = [v for v in places.FROM_ENVIRONMENT[place].values() if env.get(v)]
        yield f"{places.NAMES[place]} ({here.get(place) or 'not in this file: ' + (' and '.join(given) or 'saved by `awaf alerts`')})"


def option(check):
    def convert(value):
        try:
            return check(value)
        except ValueError as why:
            raise argparse.ArgumentTypeError(str(why)) from None
    return convert


def pick(found, typed):
    if not typed:
        return found
    named = [f for f in found if typed in (f.name, f.web_acl)]
    if not named:
        raise Stop("no_such_block", name=typed, names=", ".join(f.name for f in found))
    return named


def jobs(args, s):
    """One set of command words for each firewall in the file. Words that were typed win."""
    found = pick(s.firewalls, args.firewall)
    if len(found) > 1 and (args.site or args.profile):
        raise Stop("one_firewall_only", names=", ".join(f.name for f in found))
    ai = {} if any((args.claude_code, args.ai, args.no_ai, args.bedrock)) else {"claude_code": s.ai == "claude-code", "ai": s.ai == "api", "no_ai": s.ai == "off", "bedrock": s.ai == "bedrock" and s.bedrock_region, "bedrock_model": s.bedrock_model}
    data = s.data if isinstance(args.data, Default) else args.data
    made = []
    for f in found:
        own = {"profile": args.profile or f.profile, "firewall": f.web_acl, "site": args.site or f.site, "account": f.account or (arn(f) or [None])[0], "label": f.label, "name": f.name,
               "state": str(pathlib.Path(data) / f.folder), "out": str(pathlib.Path(args.out or s.out) / f.folder), "yes": args.yes or s.copy_without_asking,
               "account_name": f.account_name, "tables": (s.messages, f.messages), "data": data}
        made.append(argparse.Namespace(**vars(args) | own | ai))
    return made


def described(s, env):
    """What `awaf settings` prints about a file that is fine."""
    yield f"{s.file} is fine. It watches {'one firewall' if len(s.firewalls) == 1 else f'{len(s.firewalls)} firewalls, one after another'}:"
    for f in s.firewalls:
        yield f"  {f.label}: web ACL {f.web_acl}" + (f", site {f.site}" if f.site else "") + (f", signed in with the profile {f.profile}" if f.profile else "")
        yield f"    saved logs: {(pathlib.Path(s.data) / f.folder).resolve()}\n    report: {(pathlib.Path(s.out) / f.folder).resolve()}"
        yield f"    messages go to: {', '.join(sources(s.messages | f.messages, env)) or 'no place yet'}"
    if names := s.variables():
        yield "These variables must be set where awaf runs: " + ", ".join(f"{n} ({'set' if env.get(n) else 'not set'} here)" for n in names)
