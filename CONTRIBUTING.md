# Contributing

Thanks for helping. Small fixes can go straight to a pull request. For anything that changes what awaf does, open an issue first so we can agree on it.

## Never share real logs

Firewall logs hold your visitors' addresses. Don't put log lines, reports or screenshots of them in an issue, a pull request or a test. Make up a small example instead. `awaf sample-logs` writes a folder of made-up firewall logs that awaf can read, and `awaf/sample_logs.py` shows how they are made.

## Set up

You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/).

```
git clone https://github.com/ishankbahl/autonomous-waf
cd autonomous-waf
uv sync --all-extras
uv run pytest -n auto
uv run ruff check .
uv run mypy
```

No AWS account and no AI key are needed. The tests make their own logs and never call the internet.

## How a change is made

1. **The spec comes first.** `specs/awaf/spec.md` says what awaf must do, and each rule has a name such as `AWAF-NO-IP`. If your change alters behaviour, change the spec in the same pull request.
2. **A bug gets a failing test before its fix.** Tests name the rule they check, like `# Traces: AWAF-NO-IP`.
3. **Keep it small.** One change per pull request, no new package unless there is no good way without it.
4. **Comments say why, not what,** in one short line.

GitHub runs the tests on Linux, Windows and Mac, and scans the code, the packages and the history for secrets.

## Changes to what counts as an attack

These need more than passing tests, because it is easy to make one site better and another worse. Run the benchmark on the tuning part and put the table before and after in the pull request:

```
uv run --group bench python -m bench.parts tune
uv run --group bench python -m bench.stages tune
uv run --group bench python -m bench.measure tune
```

`uv run --group bench python -m bench.data` says which public files you still have to download, and `bench/README.md` tells the rest. Never tune on a part named `final`. Those are scored once, and every try is written in `bench/TRIES.md`, the bad ones too.

## Lines we don't cross

- awaf never writes to AWS. It suggests a rule, and a person adds it.
- The AI never writes a rule. Ordinary code does, and the rule is tried on the past week first.
- No visitor address in a rule, a message or a question to the AI.
- Every suggested rule starts by counting, not blocking.

## Versions

We follow [semantic versioning](https://semver.org). While the version starts with 0, a middle number going up can change commands or settings, and the change log says how to move. A new version always opens the saved state of the one before it.

The steps for making one are in [docs/RELEASING.md](docs/RELEASING.md).

## Security problems

Please don't open a public issue. `SECURITY.md` says how to report one.
