# awaf

awaf reads your AWS WAF logs, learns what normal traffic looks like on your site, and shows you the bursts that are not normal. Where it finds a safe one, it writes a firewall rule or a limit on requests for the burst and tests it on your own past traffic, so you can see how many normal requests it would have hit. It can also keep watching, and send you a message when an attack starts.

It only reads. It never changes anything in AWS, and the rules it writes only count requests, they do not block. It runs on your computer. Nothing is sent anywhere unless you say yes to the AI check or set up messages. See [Is it safe to run?](#is-it-safe-to-run)

Using Claude Code? Clone this project, open Claude Code in its folder and paste in [prompt.txt](prompt.txt). It takes you through a first check that copies no logs, then helps you write down how it went.

## 1. Install

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), a small installer for Python tools. If you do not have it:

- Windows: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`, or `winget install --id astral-sh.uv -e`
- Mac or Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh`

Then open a new terminal and run:

```
git clone https://github.com/ishankbahl/autonomous-waf
cd autonomous-waf
uv tool install .
```

No git? On the [project page](https://github.com/ishankbahl/autonomous-waf), press **Code**, then **Download ZIP**. Unpack it, open a terminal in the folder that has `pyproject.toml` in it, and run the last line.

If your terminal then says it cannot find `awaf`, run `uv tool update-shell` and open a new terminal.

## 2. See a sample report

```
awaf demo
```

This needs no AWS account. It opens a report made from a public web log that comes with the tool.

![What the demo prints](docs/demo.svg)

The picture shows the command for a machine with nothing installed. It works once the package is on PyPI, which it isn't yet. Until then, use `awaf demo` after the install above.

## 3. Run it on your site

Sign in to AWS the way you normally do for the `aws` command. If you have never done that, install the [AWS command line](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and run `aws login`. Then:

```
awaf start
```

It finds your firewall and its logs, tells you how much it would copy, and asks before copying anything. It also asks once if Claude should check the bursts. Say yes if your company allows it: [the AI check](#the-ai-check) is what tells real attacks from busy days. Then it opens the report. If something is missing, it says what and how to fix it.

Already have the log files, or cannot sign in from this computer? Put them in one folder and run `awaf start FOLDER`. If the folder name has a space in it, put quotes around it.

**What it needs:** at least 4 full days of AWS WAF logs, saved to S3 or CloudWatch. 8 days or more is better. Access logs from CloudFront or the load balancer are optional, but they show which requests failed, so it finds more with them.

**Big sites:** 10 million requests took 7 minutes on a 16-core PC, with 4 GB of memory and 6 GB of free disk. It checks the free disk before it copies.

## 4. Read the report

The report is `awaf-report/report.html`. For each burst, say if it was a real attack. To try a rule, follow the steps under "How to try a rule" on the page. A week later, `awaf rules` says what it counted and what to do next: [from a suggested rule to one that stops an attack](docs/RULES.md). Running `awaf start` again replaces the report, so save your scores first, or add `--out OTHER_FOLDER`. The first days of your logs, up to 7, are only used to learn what is normal, so bursts on those days are not listed. The button at the end saves `scores.json`, which holds counts and your answers, and no addresses, pages, browser names or site name. If someone asked you to test awaf, send them that file.

The copied logs are in `awaf-data`, and `awaf-report/requests` lists the requests in each burst. Both hold visitor addresses, so do not share them, and delete both folders when you are done.

## 5. Keep it watching

```
awaf alerts
awaf watch
```

`awaf alerts` asks where messages should go: Slack, PagerDuty, email through your own mail server, or any https address. It can send a test message.

`awaf watch` asks before it copies the past week of logs, then checks every 5 minutes until you press Ctrl+C. It keeps the report in `awaf-live/report.html` up to date and sends you:

- **A message for each attack:** what happened, how serious it is, the rule or limit to try, how much of the burst it covers, and how many normal requests it would have hit last week. If no rule or limit is safe, it says why. If the burst looks like part of a longer attack, it lists the earlier parts. With the AI check on, you only get a message when it confirms an attack. Without it, every burst is sent, marked "not confirmed", except small ones.
- **One message a day:** that it is still watching, how much it read, the bursts the AI check did not confirm, and the small ones: under 50 requests, with no safe rule or limit. If this message does not come, `awaf watch` is not running. PagerDuty does not get this one, because it would page someone every day.
- **A message when something is wrong,** such as no new logs, an AWS sign-in that ran out, or a full disk, and one more when it is fixed. Where it can, it goes on watching with what still works.

You get at most 6 attack messages an hour. The rest are counted in one line and listed in the report. An attack that goes on is one message. If it comes back more than 5 times as big, you get another.

Good to know:

- **It only watches while it is running.** Close the window or let the computer sleep, and it stops. Run `awaf watch` again from the same folder and it goes on from where it was. It catches up on up to a day of missed logs, and tells you if it missed more.
- **For watching day and night,** run it on a small server that is always on, with the read-only role from `awaf permissions`. An AWS sign-in on a laptop runs out after some hours. For the AI check on a server, use the Claude API with a key. Claude plans are meant for one person's normal use.
- **It is not instant.** AWS saves firewall logs in files, about every 5 minutes. Expect a message about 10 to 30 minutes after a burst starts. That is worked out from how AWS saves logs, not measured on a real account. CloudFront's access logs usually come within an hour, but can take a day, so a burst that only shows up as failed requests can take that long too.
- **It keeps a week of logs,** with your visitors' addresses, in `awaf-data`. `awaf watch --forget` deletes them. If that file is ever damaged, awaf says so. Delete it the same way and start again.
- **Busy sites:** we tested with made-up logs on a 16-core PC. At 8 million requests a day a normal check took about 2 seconds. Once a day awaf works out again what is normal, which took 1.5 minutes, or 3.5 with other heavy work running. The kept logs took about 300 MB of disk for each million requests a day, and stopped growing once old days were dropped. Real logs can need more.

<details><summary>Running it without questions, on a server</summary>

`awaf watch --yes` copies the logs without asking. Add `--ai` for the AI check. `awaf watch --once` checks one time and stops, for use with a scheduler. It ends with exit code 1 if something was wrong, and 0 if not.

Set the places for messages in the environment, so no password is typed or saved:

- Slack: `AWAF_SLACK_URL`
- PagerDuty: `AWAF_PAGERDUTY_KEY`. For an EU account, also set `AWAF_PAGERDUTY_HOST` to `events.eu.pagerduty.com`.
- Any https address: `AWAF_WEBHOOK_URL`
- Email: `AWAF_SMTP_HOST`, `AWAF_SMTP_PORT`, `AWAF_SMTP_USER`, `AWAF_SMTP_PASSWORD`, `AWAF_SMTP_FROM`, `AWAF_SMTP_TO`

`awaf alerts --test` sends a test message to each of them.

</details>

## The AI check

Three AI reviewers each read a short summary of a burst and answer one question about it. Two small models that come with awaf then turn their answers into one decision: attack or not. For an attack, the AI also writes the short explanation you see. It never writes or changes a rule. Ordinary code does that.

Bursts that are not confirmed stay in the report, after the confirmed ones. If the AI fails, takes too long, or has checked 50 bursts that day, `awaf watch` still sends the message, marked "not confirmed", so a broken AI check cannot hide an attack.

In our test, on bursts it had not learned from, it confirmed all 41 attacks and wrongly confirmed 1 of 4 false alarms. That is a small test on one public log. Read [how far to trust it](bench/MODELS.md).

**What it sends:** the summary goes to Anthropic, or to Amazon Bedrock if you choose that. It holds the most common page paths, browser names, methods and status codes in the burst, its time, and counts. The counts include how its visitors behaved, such as how many were refused and then got in. If the burst looks like part of a longer attack, the times and counts of the earlier parts go too. Small bursts that get no message are not sent to the AI. Anything after a `?` in a page address is left out. Visitor addresses, emails, phone numbers and random codes are blanked out where awaf can recognize them, which is most of the time but not always. It cannot recognize a person's name in a page path, such as `/users/jane-smith`. Check that your company is fine with that. To read every word that would be sent, run `awaf questions` for the sample or `awaf questions FOLDER` for your own log files. It sends nothing.

**How to turn it on:** say yes when `awaf start` or `awaf watch` asks, or add one of these:

- **With your Claude plan:** `awaf start --claude-code`. You need [Claude Code](https://code.claude.com/docs/en/setup) on this computer, signed in. It is started with its tools off. Your password and sign-in token are never read, only which kind of sign-in it is. AWS keys set in the terminal are not passed to it, unless you use Claude Code through AWS. The questions count towards your plan, and the asking stops when a limit is 90% used. On a Free, Pro or Max plan, Anthropic can train on what you send if [that setting](https://code.claude.com/docs/en/data-usage) is on in your account.
- **With the Claude API:** `awaf start --ai`. You pay for it. The three reviewers cost about 4 cents a burst in our test, and the explanation adds one more question for each confirmed attack. Install with `uv tool install . --with anthropic`, then sign in: `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`

- **With Amazon Bedrock, inside your own AWS account:** `awaf start --bedrock us-east-1`, with the region you want. It uses the same AWS sign-in as the rest of awaf, and AWS bills you for it.
  - It needs one more permission. `awaf permissions --bedrock us-east-1` prints it with the others.
  - The questions go to the region you name, but AWS may answer them in another one. For the US regions that is `us-east-1`, `us-east-2` or `us-west-2`. Outside the US and Canada, AWS only has this model in a version that can answer in any region in the world, so awaf asks you to name it yourself: `--bedrock-model global.anthropic.claude-opus-5-6`.
  - AWS needs the data retention setting `aws_review` on your account for this model, and can then keep the questions for up to 30 days to look for misuse.
  - This is built to AWS's documentation and tested against a stand-in, but nobody has used it with a real Bedrock account yet. If you do, please say how it went.

To see what it does first, run `awaf demo --claude-code`, which only uses the sample. To turn it off without being asked, add `--no-ai`.

## Is it safe to run?

- **It cannot change your AWS account if you give it read-only access.** The tool refuses every AWS call that is not on its short list of reads. You do not have to trust that: run `awaf permissions`, have your AWS admin make a role with only that policy, and run `awaf start --profile NAME` with it. AWS then blocks any change itself.
- **It can run with no AWS access at all.** Copy the log files yourself and run `awaf start FOLDER`. That works with the network off.
- **It adds nothing to your site.** It reads saved logs, so it is not in the path of your traffic and cannot slow it down or block anyone.
- **Your logs stay on your computer.** `awaf-data`, `awaf-report` and `awaf-live` hold visitor addresses and page paths, so delete them when you are done. `scores.json` is the only file made for sharing.
- **Messages go only to the places you set up.** They hold the same kind of summary the AI check gets, with visitor addresses, emails, phone numbers and random codes blanked out where awaf can recognize them. Anyone who can read that Slack channel or mailbox can read them. The secret addresses and passwords are saved in a file in your home folder that only you can read, and are never printed.
- **Log text is treated as hostile**, because visitors choose what goes in it. The database that reads your logs can only open files in the log folder, and cannot go online.
- **It starts no other program**, except your browser to show the report, and Claude Code if you ask for its AI check. If your AWS profile uses `credential_process`, Amazon's own library runs that command to sign you in.
- **You can check these points.** [The threat model](docs/THREAT-MODEL.md) says how somebody could attack awaf, what stops them and what does not. [This list](docs/NETWORK.md) has every connection it makes. [SECURITY.md](SECURITY.md) says how to report a problem and how to check a build, and [the Scorecard page](docs/SCORECARD.md) explains our low marks on a public checklist.
- **What has not been done:** it is new, no outside security firm has reviewed it, and it has not yet run on a real AWS account or sent a message to a real Slack, PagerDuty or mail server. Those were tested with stand-ins on our own computer. The code is plain Python in the `awaf` folder, so your team can read it first.

## Common questions

<details><summary>My firewall does not save its logs yet</summary>

In the AWS WAF console, open your web ACL (AWS now also calls it a protection pack), find **Logging**, and turn it on with an S3 bucket whose name starts with `aws-waf-logs-`. Or with the command line:

```
aws wafv2 put-logging-configuration --logging-configuration ResourceArn=WEB_ACL_ARN,LogDestinationConfigs=arn:aws:s3:::aws-waf-logs-YOURNAME
```

For a CloudFront firewall, add `--region us-east-1`. AWS charges for storing the logs. Come back after 4 full days. [AWS guide](https://docs.aws.amazon.com/waf/latest/developerguide/logging-s3.html)

</details>

<details><summary>How do I turn on access logs?</summary>

- **CloudFront:** open the distribution, then **Logging**, **Add**, **Amazon S3**, and pick JSON as the output format. [AWS guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging.html)
- **Load balancer:** open it in the EC2 console, then **Attributes**, **Edit**, and turn on **Access logs**. The bucket needs a policy first, which the [AWS guide](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html) shows.

</details>

<details><summary>Which AWS permissions does it need?</summary>

Only permission to read. `awaf permissions` prints this policy, ready to send to whoever manages your AWS account. Put the name of the bucket with your access logs where it says `YOUR-ACCESS-LOG-BUCKET`. If a bucket uses its own KMS key, `kms:Decrypt` on that key is needed too.

`cloudfront:GetDistributionConfig` can read a CloudFront site's whole setup, including any secret headers it sends to your servers. The tool only uses the log settings from it. You can leave it out: the tool then skips the access logs and finds less.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cloudfront:GetDistributionConfig",
        "cloudfront:ListDistributionsByWebACLId",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "logs:DescribeDeliveries",
        "logs:DescribeDeliverySources",
        "logs:GetDeliveryDestination",
        "wafv2:ListLoggingConfigurations",
        "wafv2:ListResourcesForWebACL",
        "wafv2:ListWebACLs"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": [
        "arn:aws:s3:::aws-waf-logs-*",
        "arn:aws:s3:::YOUR-ACCESS-LOG-BUCKET"
      ]
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": [
        "arn:aws:s3:::aws-waf-logs-*/*",
        "arn:aws:s3:::YOUR-ACCESS-LOG-BUCKET/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": "logs:FilterLogEvents",
      "Resource": [
        "arn:aws:logs:*:*:log-group:aws-waf-logs-*"
      ]
    }
  ]
}
```

</details>

<details><summary>What does it cost?</summary>

awaf is free. AWS charges a little for listing and reading files, and for copying data out of AWS once you pass the [100 GB that are free each month](https://aws.amazon.com/ec2/pricing/on-demand/). `awaf start` shows the size before it copies. `awaf watch` looks in the log folders every 5 minutes and copies only new files. The AI check is extra, see [above](#the-ai-check).

</details>

<details><summary>Can a rule use the visitor's network?</summary>

Yes, if your logs have it. AWS only writes down the network number (ASN) once a rule on your firewall uses one. The report comes with a ready-made rule for that, `rules/awaf-log-networks.json`. It only counts, and matches almost nothing. Without it, everything works the same, but no rule can use the network. If your site is behind another proxy, the network would be the proxy's, so awaf does not use it.

</details>

<details><summary>How is this different from Cloudflare's Autonomous WAF?</summary>

It follows the same steps as [Cloudflare describes](https://blog.cloudflare.com/autonomous-waf/): compare 10 minutes of traffic with the site's own past week, let a small model, several AI reviewers and a second small model decide, build the rule with ordinary code, test it on the past 7 days, and leave the last step to a person. These parts differ:

- **Slower.** Cloudflare sees its own traffic directly. AWS hands over logs in files, so there is a wait before awaf can look at them.
- **No bot or attack score.** Cloudflare gives every request one. AWS does not, unless you pay for those rule groups.
- **The first small model does not throw bursts away.** It ranks them and feeds the second model. As a filter it only caught more attacks when we also lowered the first alarm level, and then false alarms went up from 1.14 to 1.50 a day. At the normal level it filtered nothing ([numbers](bench/MODELS.md)).
- **Count, not challenge.** Cloudflare's advice is often to challenge visitors. On AWS that blocks every app and API that is not a browser, so our rules only count until you decide.
- **The AI check asks first.** It sends a summary to Anthropic, or to Amazon Bedrock if you choose that, and can cost you money, so it is not on by default.
- **Much less training.** Cloudflare learns from many sites. Our models learned from one public log.

</details>

<details><summary>What can it miss?</summary>

It looks for bursts: a lot more of something than usual within 10 minutes. It does not see slow attacks, a single bad request, or an attack that was already going on in the days it learns from. It has only been tested on public logs, with real and made-up attacks mixed in. There, a plain limit on failed requests did about as well or better ([full results](bench/RESULT.md)), so the report shows what that limit would have done for each burst. A burst can also be harmless, such as a sale or a new partner, so always look before you block.

</details>

<details><summary>How do I remove it?</summary>

`uv tool uninstall autonomous-waf`, then delete the `awaf-data`, `awaf-report`, `awaf-live` and `awaf-demo` folders, and the `.awaf` folder in your home folder if you set up messages.

</details>

## Licence

Apache 2.0. The sample data is a changed copy of [a public dataset](https://doi.org/10.5281/zenodo.3477932) by Lagopoulos and Tsoumakas, used under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

This is a personal project. It is not connected to AWS, Cloudflare or Anthropic.
