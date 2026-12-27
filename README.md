# awaf

awaf reads the logs that AWS WAF, the AWS firewall for websites, saves about your site. It learns what normal traffic looks like there and finds short bursts that don't fit. Where it can, it writes a firewall rule for the burst. The rule only counts requests, and awaf first checks it against your own normal traffic from the 7 days before.

awaf only reads from AWS. Adding a rule, and later letting it stop anyone, is your step.

## Install it and try it

awaf runs on Linux, Windows and Mac. You need git and [uv](https://docs.astral.sh/uv/getting-started/installation/), a small installer for Python programs. awaf takes about 100 MB of disk space, and more if uv has to download Python too. Then:

```
git clone https://github.com/ishankbahl/autonomous-waf
cd autonomous-waf
uv tool install .
awaf demo
```

No git? On the [project page](https://github.com/ishankbahl/autonomous-waf), press **Code**, then **Download ZIP**. Unpack it, open a terminal in the folder that has `pyproject.toml` in it, and run the last two lines.

The demo makes a report from a public web log with some attacks added. It needs no AWS account. It writes a folder called `awaf-demo` where you are, and opens the report from it in your browser. `awaf demo --no-open` keeps the browser closed. If your terminal can't find `awaf`, run `uv tool update-shell` and open a new terminal. You can [remove awaf](docs/QUESTIONS.md#how-do-i-remove-it) with one command.

![What the demo prints](docs/demo.svg)

The picture shows what `awaf demo` prints. `uvx autonomous-waf demo`, which needs no install first, will work once awaf is on PyPI, the public store for Python packages. It isn't there yet. The package called `awaf` on PyPI is somebody else's.

## How well it works

<!-- benchmark: made by tools/readme_table.py, so don't edit it here -->
Our first test was on 2026-12-25, with 60 recorded attacks in the log of one site. A plain limit on failed requests did about as well as awaf, or better. Such a limit blocks a visitor for 4 hours after too many failed requests in 5 minutes.

| First test | Attacks caught | Normal requests hit |
|---|---|---|
| awaf, as it was then | 24 of 60 | 0.0064% |
| Limit of 50 failed requests, chosen before the test | 15 of 60 | 0% |
| Limit of 20 failed requests, tried after the test | 34 of 60 | 0.0154%, over the 0.01% we allow |

13 of the 24 that awaf caught were one tool that came back 13 times. With each tool counted once, the limit of 50 did better: 7.4 of 17 tools, against 6.0 for awaf. awaf also gave 1.14 false alarms a day, and we had allowed 1. So [our advice at the time](bench/RESULT.md) was to stop working on awaf.

We did go on. awaf now has [a new way to find bursts](CHANGELOG.md), and a new, larger test, with a part that is never used for tuning, is being run now. There is no comparison with AWS Managed Rules, Amazon's IP reputation list or Bot Control. AWS runs those on live requests and doesn't publish the exact rules, so nobody can run them on old public logs.
<!-- end of benchmark -->

If your site has no limit on failed requests yet, [start with that](docs/QUESTIONS.md#isnt-a-simple-rate-limit-enough). A rate rule in AWS WAF can't count failed requests, so that page also says what to do if AWS WAF is all you have.

## What you need

- At least 4 full days of AWS WAF logs, saved to S3 or CloudWatch. 8 or more is better: awaf learns what is normal from the 7 days before the ones it checks. With only 4 it learns from 3, so expect more false alarms. If your firewall doesn't save its logs yet, [turn that on first](docs/START.md#if-your-firewall-doesnt-save-its-logs-yet).
- An AWS sign-in that can read those logs, or the log files in a folder on your computer. `awaf permissions` prints the read-only policy it needs. [One of the permissions can be left out](docs/START.md#1-let-awaf-read-your-logs).
- Access logs from CloudFront or the load balancer are optional. They show which requests failed, so awaf finds more with them.

## Try it on log files, without AWS

```
awaf sample-logs
awaf start awaf-sample-logs --no-ai
```

The first command writes a folder called `awaf-sample-logs` where you are. It holds nine days of made-up logs, in the files AWS WAF would write, for a shop that doesn't exist. One burst is planted in them.

The second command reads that folder the way it would read your own logs. It should end with `Done. 1 unusual burst of traffic, 1 with a rule to try.` and open the report, `awaf-report/report.html`. The burst in it is the planted one: 300 requests from 60 visitors within 10 minutes, for old pages that don't exist, by a tool called `sample-scanner/1.0`. `--no-ai` leaves the AI check off, so nothing leaves your computer.

This shows you how awaf works. It says nothing about how well it finds real attacks.

## Run it on your site

```
awaf start
```

It finds your firewall and its logs, and says how much it would copy and the most that can cost. It copies nothing until you say yes. Then it opens a report. For each burst, the report shows what was asked for, by how many visitors, the rule, and how many of your normal requests the rule would have hit.

| Command | What it does |
|---|---|
| `awaf start` | Makes a report from your logs in AWS |
| `awaf start FOLDER` | The same, from [log files you already have](docs/START.md#if-you-cant-sign-in-to-aws-from-this-computer). Works with no AWS access and no network |
| `awaf sample-logs` | Writes a folder of made-up logs to try that on |
| `awaf start --summary FILE` | Also writes a small file with counts only, [made for passing on](docs/REPORT.md#what-you-can-send-to-somebody) |
| `awaf rules` | About a week after you add a rule, once `awaf start` has copied the new logs: says what the rule has counted and [what to do next](docs/RULES.md) |
| `awaf alerts` | Sets up where messages go: Slack, PagerDuty, email or any https address |
| `awaf watch` | Checks the newest logs every 5 minutes and sends a message when a burst starts. It needs an AWS sign-in |
| `awaf settings FILE` | Checks a [settings file](docs/SETTINGS.md), which lets one `awaf watch` look after several firewalls |
| `awaf health` | Says if `awaf watch` is still running and getting logs to check, for a monitor |
| `awaf questions` | Prints, word for word, what the AI check would send about the first burst in the sample, and sends nothing. [Other bursts and your own logs](docs/AI.md#what-it-sends) |
| `awaf permissions` | Prints the AWS policy it needs |

The AI check is optional, and awaf asks before it uses it. `--no-ai` leaves it off without asking. Three AI reviewers read a short summary of each burst and say if it looks like an attack. It sends that summary to Anthropic, or to AWS if you choose Amazon Bedrock. [What is sent, who keeps it for how long, and what it costs](docs/AI.md).

Using Claude Code? Open it in the project's folder and paste in [prompt.txt](prompt.txt). It takes you through a first check that copies no logs.

## What it never does

- It never changes anything in AWS. It refuses every AWS call that isn't on its short list of reads. You don't have to trust that: give it a role with only the policy from `awaf permissions`, and AWS itself stops any change.
- It never adds a rule or turns on blocking. Every rule it writes starts by counting, and you add it yourself.
- The AI never writes or changes a rule. Ordinary code does that.
- It is never in the path of your traffic, so it can't slow your site down or block a visitor.
- It sends nothing out unless you turn on the AI check or set up a place for messages. Your logs stay on the computer that runs awaf. [Every connection it makes](docs/NETWORK.md).
- It starts no other program except the ones [on this list](docs/NETWORK.md#programs-it-starts): your browser to show the report, Claude Code if you pick that for the AI check, a sign-in program that your AWS profile names, and two small ones that come with Windows.

## What it can't see

It looks for bursts: a lot more of something than usual, mostly within 10 minutes. It misses most slow attacks. It does notice some slow password guessing, when a page gets far more forms than usual within an hour or a day. It doesn't see a single bad request, and it can miss an attack that was already going on in the days it learns from. A burst can also be harmless, such as a sale or a new partner, so look before you block. Don't use awaf as your only defence. [The threat model](docs/THREAT-MODEL.md) says how somebody could get around it.

## What hasn't been done yet

awaf is new, and it was built with AI help. No outside security firm has reviewed it.

It has only been tested on public and made-up logs, with real and made-up attacks mixed in. It has never watched a company's live site, read from a real AWS account, asked Amazon Bedrock a question, or sent a message to a real Slack, PagerDuty or mail server. Those parts were tested against stand-ins on our own computer. If you try one, please [say how it went](https://github.com/ishankbahl/autonomous-waf/issues).

Rules on connection fingerprints haven't been tested on the real visitors of a live site. A fingerprint is a short code for how a program opens its secure connection. The public logs have none, so we added them ourselves, in our tests and in the demo. The demo finds four bursts, and both of the rules it suggests rest on fingerprints. One of the other two bursts gets a limit. The last one gets no advice, because its visitors look like normal readers.

The code is plain Python in the `awaf` folder, so your team can read it first.

## Read more

- [Run it on your site](docs/START.md): the sign-in, the permissions, turning on logs, big sites and cost
- [Read the report](docs/REPORT.md)
- [From a suggested rule to one that stops an attack](docs/RULES.md)
- [Keep it watching](docs/WATCH.md): the messages, and the `AWAF_` settings for a server
- [Run it in a container](docs/CONTAINER.md), with Docker or Terraform
- [Run it for months, over several firewalls](docs/SETTINGS.md), and [findings as JSON lines](docs/FINDINGS.md)
- [The AI check](docs/AI.md)
- [Common questions](docs/QUESTIONS.md), and how to remove it
- [How it differs from Cloudflare's Autonomous WAF](docs/CLOUDFLARE.md)
- [Report a security problem, or check a build](SECURITY.md), and [our marks on a public checklist](docs/SCORECARD.md)
- [Help with the project](CONTRIBUTING.md)

## Licence

Apache 2.0. The sample data is a changed copy of [a public dataset](https://doi.org/10.5281/zenodo.3477932) by Lagopoulos and Tsoumakas, used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

This is a personal project. It is not connected to AWS, Cloudflare or Anthropic.
