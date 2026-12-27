# Security

awaf reads text that attackers wrote, so mistakes in it matter. This page says how to report one, what to expect, and how to check that a built copy really comes from this code.

## Report a problem

Please do not put the details in a public issue.

GitHub has a private report form, but **it is not switched on for this project yet**. Until it is:

1. Open a [normal issue](https://github.com/ishankbahl/autonomous-waf/issues/new) that says only: "I have a security report, please open a private place for it." No details, no example log lines.
2. The maintainer opens a private security advisory on GitHub and adds you to it. Write the details there.

When the form is on, it will be at [Report a vulnerability](https://github.com/ishankbahl/autonomous-waf/security/advisories/new), and this page will say so.

Helpful in a report: the version (`awaf --version`), your system, what you did, what happened, and the smallest made-up log line that shows it. Never send real logs. They hold your visitors' addresses.

## What to expect

One person looks after this project in their own time. There is no paid support and no reward for reports. The aim is:

- an answer within 7 days
- a fix, or a public warning with a way to avoid the problem, within 90 days
- your name in the notes if you want it there

These are aims, not a contract.

## What counts

A security problem is anything that breaks a promise in [the threat model](docs/THREAT-MODEL.md). For example:

- text in a log that runs as code, shows as a live link or script in the report, or changes your terminal
- a file written outside the folders awaf was given
- a connection that is not in [the list of connections](docs/NETWORK.md)
- a call to AWS that changes something
- a visitor's address, or one of your keys, in a message, in the text sent to an AI, or on the screen when it should not be
- a rule that does something other than what the report says it does

An attack that awaf missed, or a burst it should not have flagged, is not a security problem in awaf. Please open a normal issue for that.

## Which versions get fixes

Only the newest code on the `main` branch. There are no older versions with fixes, and no releases yet.

## Get the right program

There is no package to download from PyPI, the public store for Python packages. Install awaf from a copy of this project, as the [README](README.md#install-it-and-try-it) says.

**`pip install awaf` and `uvx awaf` give you a different program by somebody else.** It has the same short name and is not connected to this project. The full name of this one, `autonomous-waf`, is not on PyPI either. If you see it there and this page still says so, it is not from us.

## Check a build

Each change is built by GitHub in the [package workflow](https://github.com/ishankbahl/autonomous-waf/actions/workflows/package.yml). It builds twice and compares every byte, lists the packages that awaf installs, and has GitHub sign the files. We hold no signing key, so there is none to steal. The files stay on the workflow run's page for 90 days. You need a GitHub sign-in to download them.

To check a file you downloaded, use the [GitHub command line tool](https://cli.github.com):

```
gh attestation verify autonomous_waf-0.2.0-py3-none-any.whl --repo ishankbahl/autonomous-waf --signer-workflow ishankbahl/autonomous-waf/.github/workflows/package.yml --source-ref refs/heads/main
```

It fails if one byte is different, if another project or workflow signed the file, or if it was not built from `main`.

You can also check the code you already have. In your copy of the project, on Linux:

```
uv build --build-constraints tools/build-packages.txt --require-hashes
```

Then run the first command on the two files in `dist`. If they pass, your copy makes exactly the files that GitHub built and signed. On Windows only the `.tar.gz` file is the same, because the `.whl` file also records which system it was made on. This was not tried on a Mac.

What a signature does not tell you: that the code is safe. It only tells you which code the file came from.

### The list of packages

`packages.cdx.json` in the same download is the list in the CycloneDX format, for tools that read such lists. `packages.txt` is the same list for uv, with a hash for every file.

A normal install takes the newest versions that awaf allows, which can be newer than the list. To get exactly the listed files, and have every hash checked:

```
uv venv awaf-exact
uv pip install --python awaf-exact --require-hashes -r packages.txt
uv pip install --python awaf-exact --no-deps autonomous_waf-0.2.0-py3-none-any.whl
```

The list names Python packages only. Two of them, `duckdb` and `awscrt`, also hold compiled code from other projects. That code is not on the list.

## Who has checked it

No outside security firm has reviewed awaf. What we test ourselves, and what we do not, is in [the threat model](docs/THREAT-MODEL.md). How we do on a public checklist is in [the Scorecard page](docs/SCORECARD.md).
