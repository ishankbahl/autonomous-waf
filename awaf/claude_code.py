# Asks the AI reviewers through the Claude Code program on this computer, which its owner signed in to (2026-12-26)
import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from awaf import review
from awaf.messages import Stop

# No tools, plugins or hooks: visitors typed part of the text, so whatever reads it must not be able to act.
LOCKED = ("-p", "--tools", "", "--safe-mode", "--strict-mcp-config", "--no-session-persistence", "--output-format", "stream-json", "--verbose")
NEARLY_FULL = 0.9
AN_HOUR = 3600
LONGEST = 90
THROUGH_AWS = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_MANTLE", "CLAUDE_CODE_USE_ANTHROPIC_AWS")
KEPT = ("CLAUDE_CONFIG_DIR", "CLAUDE_CODE_GIT_BASH_PATH", *THROUGH_AWS)
AWS_KEYS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


def surroundings():
    # Started from inside Claude Code, these describe that session and confuse a second one.
    inside = "CLAUDECODE" in os.environ
    passed = {k: v for k, v in os.environ.items() if not inside or k in KEPT or not k.startswith(("CLAUDE", "ANTHROPIC"))}
    # These hold the addresses and passwords for the messages.
    passed = {k: v for k, v in passed.items() if not k.upper().startswith("AWAF_")}
    # The keys that read the logs are no business of Claude Code, unless it needs them for its own sign-in.
    if not any(k in passed for k in THROUGH_AWS):
        passed = {k: v for k, v in passed.items() if k not in AWS_KEYS}
    return passed


# On Windows the program is often a small script around the real one, and stopping only the script leaves the real one running.
def end(process):
    if sys.platform == "win32":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True)  # noqa: S603, S607
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    process.kill()


def run(*args, data=""):
    program = shutil.which("claude")
    if not program:
        raise Stop("no_claude_code")
    # An empty folder, so it cannot pick up a project's files or settings.
    with tempfile.TemporaryDirectory() as empty:
        with subprocess.Popen([program, *args],  # noqa: S603
                              env=surroundings(), cwd=empty, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, encoding="utf-8", start_new_session=os.name != "nt") as process:
            try:
                out, err = process.communicate(data, timeout=LONGEST)
            except BaseException:
                end(process)
                raise
        return subprocess.CompletedProcess(process.args, process.returncode, out, err)


# It only asks Claude Code how it is signed in. It never sees the sign-in itself.
def signed_in():
    try:
        status = json.loads(run("auth", "status").stdout)
        if status["loggedIn"] and "--safe-mode" not in run("--help").stdout:
            raise ValueError
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired):
        raise Stop("old_claude_code") from None
    if not status["loggedIn"]:
        raise Stop("no_claude_code_sign_in")
    if status.get("authMethod") == "claude.ai":
        return "The questions count towards your own Claude plan."
    return f"Claude Code is not using a Claude plan (its sign-in is: {status.get('authMethod')}), so the questions may be billed."


# Text from visitors goes in as the message, never on the command line.
def question(role, data):
    return [*LOCKED, "--model", review.MODEL, "--effort", "low", "--system-prompt", review.PROMPTS[role], "--json-schema", json.dumps(review.schema(role))], json.dumps(data, ensure_ascii=True)


class Asker:
    def __init__(self):
        self.stopped, self.used, self.models, self.cost = None, 0, set(), 0
        # Two at once can renew the same sign-in at the same moment, which can sign the person out.
        self.one_at_a_time = threading.Lock()

    # Limits reset, so it asks again after an hour.
    @property
    def stop(self):
        return self.stopped is not None and time.monotonic() - self.stopped < AN_HOUR

    def __call__(self, role, data):
        if self.stop:
            raise review.NoAnswer("your Claude plan is close to its limit, so awaf stopped asking")
        options, typed = question(role, data)
        try:
            with self.one_at_a_time:
                done = run(*options, data=typed)
        except subprocess.TimeoutExpired:
            raise review.NoAnswer("Claude Code took too long to answer") from None
        said = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
        for message in said:
            self.note(message)
        if any(m.get("error") == "authentication_failed" for m in said):
            raise review.NoAnswer("Claude Code is not signed in any more, so run `claude auth login` on the computer that runs awaf")
        reply: dict = next((m for m in said if m.get("type") == "result"), {})
        if reply.get("is_error") or not reply.get("structured_output"):
            raise review.NoAnswer("your Claude plan is at its limit" if self.stop else "Claude Code gave no usable answer")
        return reply["structured_output"]

    # Stops near a plan limit, so a long run cannot lock people out of their own plan.
    def note(self, message):
        kind = message.get("type")
        if kind == "rate_limit_event":
            limit = message["rate_limit_info"]
            used = max([limit.get("utilization") or 0, *(w.get("utilization") or 0 for w in (limit.get("unifiedWindows") or {}).values())])
            self.used = max(self.used, used)
            if used >= NEARLY_FULL or limit.get("isUsingOverage") or limit.get("status") == "rejected":
                self.stopped = time.monotonic()
        elif kind == "assistant":
            self.models.add(message["message"]["model"])
        elif kind == "result":
            self.cost += message.get("total_cost_usd") or 0
        elif kind == "system" and set(message.get("tools") or ()) - {"StructuredOutput"}:
            raise review.NoAnswer("Claude Code would not switch its tools off")
