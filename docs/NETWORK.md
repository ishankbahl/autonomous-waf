# What awaf connects to

This is the full list of places awaf can connect to, and of the programs it can start. A test runs every command, stops each connection before it leaves the computer, and writes down where it was going. It fails if a place is not on this page, and it also fails if this page names a place that was never tried.

`awaf demo` and `awaf start FOLDER` work with no network. They only connect to anything if you say yes to the AI check. `awaf rules` never connects to anything.

`awaf settings`, `awaf health` and `awaf sample-logs` connect to nothing. The metrics and the findings of `awaf watch` are files on your computer, and awaf opens no port for them.

awaf has no usage statistics, no crash reports and no update check. The project has no server, so there is nothing for awaf to report to.

## Where it connects

`<region>` stands for an AWS region such as `eu-west-1`, and `<bucket>` for the bucket your logs are in. All connections use https, except where the table says something else.

| Place | When | What for, and what is sent | How to avoid it |
|---|---|---|---|
| `sts.<region>.amazonaws.com` | `awaf start` without a folder, `awaf watch`, and anything with `--bedrock` | Asks which AWS account you are signed in to. If your profile uses a role, it also asks for that role's short-lived keys. With several firewalls in a settings file, it does this for each profile. | Copy the logs yourself and run `awaf start FOLDER` |
| `cloudfront.amazonaws.com` | the same | Asks which sites a firewall protects, and where their access logs are saved. | the same |
| `wafv2.<region>.amazonaws.com` | the same | Lists your firewalls and where each one saves its logs. This is asked in every region, because a firewall can be in any of them. | the same |
| `logs.<region>.amazonaws.com` | the same | Asks where CloudFront delivers its logs, and reads firewall logs that are kept in CloudWatch. | the same |
| `elasticloadbalancing.<region>.amazonaws.com` | the same, for a firewall on a load balancer | Asks where the load balancer saves its access logs. | the same |
| `<bucket>.s3.<region>.amazonaws.com`, `<bucket>.s3.amazonaws.com`, `s3.<region>.amazonaws.com`, `s3.amazonaws.com` | the same | Lists and copies the log files. Which of the four names is used depends on the region and on the name of the bucket. | the same |
| `portal.sso.<region>.amazonaws.com`, `oidc.<region>.amazonaws.com` | the same, if your profile signs in with `aws sso login` | Swaps your saved sign-in for short-lived keys. | Use another kind of profile |
| `<region>.signin.aws.amazon.com` | the same, if you signed in with `aws login` | Renews the short-lived keys. | Use another kind of profile |
| `169.254.169.254`, `169.254.170.2`, `169.254.170.23` | the same, if no other AWS sign-in is found | Asks the AWS machine that awaf runs on for its role. These addresses never leave that machine or its own network. They use http, because AWS offers nothing else there. | Set `AWS_EC2_METADATA_DISABLED=true` for the first one. The other two are only used if AWS has set them for a container. |
| `api.anthropic.com` | only with `--ai`, or if you pick the Claude API when asked | Sends a short summary of each burst to the AI reviewers. The page about the AI check says [what is in it](AI.md#what-it-sends). | `--no-ai` |
| `bedrock-runtime.<region>.amazonaws.com` | only with `--bedrock REGION` | Sends the same summary to the AI reviewers through Amazon Bedrock. It goes to AWS, [which can keep it for a while](AI.md#who-gets-it-and-how-long-they-keep-it). | `--no-ai` |
| `hooks.slack.com`, `hooks.slack-gov.com` | `awaf watch` and `awaf alerts --test`, if you set up Slack | Sends the message about a burst. | Don't set up Slack |
| `events.pagerduty.com`, `events.eu.pagerduty.com` | the same, if you set up PagerDuty | Opens or closes an incident. | Don't set up PagerDuty |
| `<your https address>` | the same, if you set up an address of your own | Sends the message as JSON. Plain http is refused, except to your own computer. | Don't set it up |
| `<your mail server>` | the same, if you set up email | Sends the message by email. The connection is encrypted before the password or the message is sent, except to a mail server on your own computer. | Don't set it up |
| `<this computer's own name>` | the same, if you set up email | A name lookup only. Python's mail library looks up this computer's full name and tells it to the mail server. | Don't set up email |
| `<your proxy>` | if your system has a proxy set | Everything above goes through it. | Unset `HTTPS_PROXY` |

## Programs it starts

| Program | When | How to avoid it |
|---|---|---|
| your web browser (`open`, `xdg-open`, `xdg-settings`, `osascript`) | At the end of `awaf demo` and `awaf start`, to show the report. The report is a file on your computer and loads nothing from the internet. | `--no-open` |
| Claude Code (`claude`) | Only with `--claude-code`, or if you pick Claude Code when asked. Its tools are switched off. | `--no-ai` |
| `taskkill` | On Windows, only to stop a Claude Code that awaf started and that takes too long. | `--no-ai` |
| `cmd` | Only on Windows, and only sometimes. Python runs `ver` in it to learn the version of Windows, which Amazon's and Anthropic's libraries put in their requests. | It cannot be switched off. It connects to nothing. |
| your own sign-in program | If your AWS profile names one under `credential_process`. Amazon's library starts it. | Use another kind of profile |

## Files that can connect

Only these files of awaf load something that can open a connection or start a program. The test compares this table with the code, so a new one has to be added here first.

| File | What it loads | What for |
|---|---|---|
| `aws_setup.py` | `boto3`, `botocore` | Amazon's own library, for reading AWS |
| `bedrock.py` | `botocore` | Asking the AI reviewers through Amazon Bedrock |
| `claude_code.py` | `subprocess` | Starting Claude Code |
| `cli.py` | `anthropic`, `webbrowser` | Checking the Claude API sign-in, and opening the report |
| `places.py` | `http`, `smtplib`, `ssl`, `urllib.request` | Sending messages |
| `review.py` | `anthropic` | Asking the AI reviewers through the Claude API |

## What the database can do

awaf reads the logs with DuckDB. DuckDB can fetch files and add-ons from the internet, and awaf switches that off before it reads anything:

- Add-ons are never fetched or loaded by themselves, and add-ons made by other people are refused.
- For the logs, DuckDB is held to the one folder awaf gives it. Web addresses and all other folders are refused, and these settings are locked, so nothing in a log can switch them back on.

## What this page cannot promise

- **Name lookups.** Before each connection your computer looks up the name with the name server it is set up to use. That server sees the names in the first table.
- **Your own AWS settings.** Settings such as `AWS_ENDPOINT_URL`, FIPS or dual-stack addresses change the AWS names above. awaf follows them, as the AWS command line does. AWS in China and AWS GovCloud use other names too, and have not been tried.
- **Claude Code.** It is a separate program with its own connections, and it follows its own settings. The test sees that it is started, not what it connects to.
- **Code that is not Python.** The test uses a check that is built into Python. It cannot see inside the parts of DuckDB and of Amazon's library that are written in C and C++. For those, the test shows that the settings above are on, and that Amazon's C library never starts its own connections.
- **One local port.** When Amazon's library loads, it opens and closes one port on this computer to find out if IPv6 works. Nothing is sent.
- **Installing.** `uv` and `pip` download awaf and the packages it needs from the internet. That happens before awaf runs, and is not part of this list.

## Check it yourself

From a clone of the project:

```
uv run python tools/network_calls.py
```

It prints what each command tried to reach. To check without trusting our test, run `awaf demo` with the network switched off, or watch it with a tool of your own, such as `strace -f -e trace=network` on Linux.
