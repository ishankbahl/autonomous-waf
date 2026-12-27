# The AI check

The AI check is optional. Three AI reviewers each read a short summary of a burst. One looks for signs of an attack, one looks for a harmless reason, and one judges the damage to your site and its visitors. Two small models that come with awaf turn the answers into one decision, attack or not. For an attack, the AI also writes the short explanation you see.

The AI never writes or changes a rule. Ordinary code does that, with the AI check on or off.

Bursts that aren't confirmed stay in the report, after the confirmed ones.

One kind is never sent at once: a few addresses that copy your public pages. In the logs, a partner's tool and a stranger who copies the site look the same, and only you know which it is. So you get a line in the daily message that asks "is this yours?". If you want a message each time, turn the AI check off: then every burst is sent, except small ones.

## How far to trust it

In our test, on bursts it had not learned from, it confirmed all 41 attacks and wrongly confirmed 1 of 4 false alarms. That is a small test on one public log. [How we tested it](../bench/MODELS.md).

## What it sends

The summary goes to Anthropic, or to Amazon Bedrock if you choose that. It holds:

- the most common page paths, browser names, methods and status codes in the burst
- the time of the burst, and counts
- how its visitors behaved, as counts, such as how many were refused and then got in
- the times and counts of earlier bursts, if this one looks like part of a longer attack

Anything after a `?` in a page address is left out. Visitor addresses, emails, phone numbers and random codes are blanked out where awaf can recognize them, which is most of the time but not always. It can't recognize a person's name in a page path, such as `/users/jane-smith`. Check that your company is fine with that.

Small bursts, with under 50 requests and no safe rule or limit, are not sent.

To read every word that would be sent, run one of these. Neither sends anything:

```
awaf questions
awaf questions FOLDER
```

The first uses the sample, the second your own log files. After `awaf start`, that folder is `awaf-data/<firewall>/logs`. It shows the first burst. Add `--burst 2` for the second, or `--burst all`. The text is in the form that Claude Code gets. For the other two ways below, add `--ai` or `--bedrock us-east-1`.

## Turn it on

`awaf start` and `awaf watch` ask once if you want it. You can also choose with an option, and try it on the sample first, for example with `awaf demo --claude-code`. `--no-ai` turns it off without asking.

### With your Claude plan

```
awaf start --claude-code
```

You need [Claude Code](https://code.claude.com/docs/en/setup) on this computer, signed in. awaf starts it with its tools off. It never reads your password or sign-in token, only which kind of sign-in it is. AWS keys set in the terminal are not passed on, unless you use Claude Code through AWS.

On a Free, Pro or Max plan, Anthropic can train on what you send if [that setting](https://code.claude.com/docs/en/data-usage) is on in your account.

### With the Claude API

Install awaf again with one more package, from the project's folder. Then sign in with `ant auth login`, from [Anthropic's command line tool](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart), or set `ANTHROPIC_API_KEY`.

```
uv tool install . --with anthropic
awaf start --ai
```

### With Amazon Bedrock

This keeps the questions inside your own AWS account. Name the region you want:

```
awaf start --bedrock us-east-1
```

It uses the same AWS sign-in as the rest of awaf, and needs one more permission. `awaf permissions --bedrock us-east-1` prints it with the others.

The questions go to the region you name, but AWS may answer them in another one. For the US regions that is `us-east-1`, `us-east-2` or `us-west-2`. Outside the US and Canada, AWS only has this model in a version that can answer in any region in the world. So awaf asks you to name it yourself, with `--bedrock-model global.anthropic.claude-opus-5-6`.

AWS needs the data retention setting `aws_review` on your account for this model. It can then keep the questions for up to 30 days to look for misuse.

This part is built to AWS's documentation and tested against a stand-in. Nobody has used it with a real Bedrock account yet. If you do, please [say how it went](https://github.com/ishankbahl/autonomous-waf/issues).

## What it costs

- With a Claude plan, the questions count towards your plan. awaf stops asking when a limit of the plan is 90% used.
- With the Claude API, you pay Anthropic. The three reviewers cost about 4 cents a burst in our test. The explanation adds one more question for each confirmed attack.
- With Bedrock, AWS bills you. We haven't measured the cost.
