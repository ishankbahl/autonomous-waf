# Security

awaf reads text that attackers wrote, so mistakes in it matter. This page says how to report one, what to expect, and how to check that a built copy really comes from this code.

## Report a problem

Please do not put the details in a public issue.

Use GitHub's private form, [Report a vulnerability](https://github.com/ishankbahl/autonomous-waf/security/advisories/new). If GitHub says the page can't be found, the form isn't switched on yet. Then:

1. Open a [normal issue](https://github.com/ishankbahl/autonomous-waf/issues/new) that says only: "I have a security report, please open a private place for it." No details, no example log lines.
2. The maintainer opens a private security advisory on GitHub and adds you to it. Write the details there.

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

## Questions an auditor may ask

**Who approves a rule?** A person at your company. awaf can't change your firewall. It writes a rule into a file, and each rule starts by only counting. Adding it, and later letting it challenge or block, are [steps you take yourself](docs/RULES.md), so your normal way of approving changes applies. awaf doesn't record who approved what.

**Who ran awaf, and when?** awaf keeps no record of that. AWS can: [CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html), its record of calls to your account, shows for 90 days many of the calls awaf makes, and which sign-in made them. It doesn't record the reading of files in S3 [unless you turn that on](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html), and AWS charges for it. Give awaf a sign-in or role of its own, so its calls are easy to tell apart.

**How long is data kept?** What `awaf start` makes stays until you delete it or run it again, which replaces the report. `awaf watch` keeps the last 8 to 9 days: older log lines are deleted from its database, and older bursts from its report, with their files. `awaf watch --forget` deletes all the logs it keeps. Until you run that, awaf also keeps [saved logs that got damaged](docs/SETTINGS.md#when-the-kept-logs-are-damaged). It never deletes lines from a [findings file](docs/FINDINGS.md). If you need a report as evidence, copy it to where you keep evidence, and set the time yourself. [This list](docs/REPORT.md#the-files) says which files hold visitors' addresses. awaf doesn't encrypt them. For what goes to an AI, see [who keeps it, and how long](docs/AI.md#who-gets-it-and-how-long-they-keep-it).

**Can it feed our security monitoring?** `awaf watch` can. `awaf start` only makes a report. Your tools can collect:

- **Each burst it finds**, as [one line of JSON](docs/FINDINGS.md) in a file (`--findings FILE`) or between its log lines (`--log json`). That includes the bursts you got no message about, because they were small or the AI didn't confirm them. A line has the rule, what the AI said and some text that visitors sent, but no visitor addresses.
- **Numbers about awaf itself**, such as when it last read the logs and how many messages failed, in [a file for Prometheus](docs/SETTINGS.md#numbers-for-prometheus) (`--metrics FILE`).
- **Whether it still works**, from [the exit code of `awaf health`](docs/SETTINGS.md#is-it-still-working): 0 is fine, 3 means that awaf runs but an attack could go by without a message, because the logs stopped or are read late, awaf runs into an error, or messages don't arrive, 4 that nothing was read yet, 5 that the kept logs are damaged, and 6 that awaf isn't running.
- **The messages about attacks and problems**, sent as JSON to [a web address of yours](docs/WATCH.md). A message about a burst has the same data as the line in the file.

It isn't a full record. The lines begin when you turn them on. When the same thing comes back and isn't much bigger, there is no new line, only a count in the report. Anyone who can write to the folder can change the files, so have your own log tool collect them. We haven't tried them with a particular one, and they don't follow a shared format such as OCSF.

**What if the maintainer stops?** One person looks after awaf, nobody else checks their changes, and there is no plan for a successor. awaf runs on your side and needs no server of ours, so your copy keeps working, but it gets no more fixes. The [license](LICENSE) lets you or others change it and carry on.

## Who has checked it

No outside security firm has reviewed awaf. What we test ourselves, and what we do not, is in [the threat model](docs/THREAT-MODEL.md). How we do on a public checklist is in [the Scorecard page](docs/SCORECARD.md).
