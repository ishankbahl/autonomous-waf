# The AI check

The AI check is optional. Three AI reviewers each read a short summary of a burst. One looks for signs of an attack, one looks for a harmless reason, and one judges the damage to your site and its visitors. Two small models that come with awaf turn the answers into one decision, attack or not. For an attack, the AI also writes the short explanation you see.

The AI never writes or changes a rule. Ordinary code does that, with the AI check on or off.

Bursts that aren't confirmed stay in the report, after the confirmed ones.

One kind waits for the daily message unless the reviewers think it does a lot of harm: a few addresses that read many of your public pages. In the logs, a partner's tool and a stranger who copies the site look the same, and only you know which it is. So the daily message asks you "is this yours?". To know that the pages were public, awaf needs the answer codes from your access logs. CloudFront delivers those later than the firewall logs, so `awaf watch` waits for them, up to 60 minutes, before it asks the reviewers about such a burst. If they still aren't there, the reviewers judge without them. Such a burst can then go out as a confirmed attack, and the message says that the answer codes were missing. If you want a message without the wait and the question, turn the AI check off: then no reviewer can hold a burst back. You still get no message of its own for a small burst, for more than 6 in an hour, and for most repeats, as [the page about watching](WATCH.md#what-it-sends-you) says.

## How far to trust it

In our test, on bursts it had not learned from, it confirmed all 41 attacks and wrongly confirmed 1 of 4 false alarms. That is a small test on one public log. [How we tested it](../bench/MODELS.md).

## What it sends

The summary goes to Anthropic, or to Amazon Bedrock if you choose that. It holds:

- the most common page paths, browser names, methods and status codes in the burst
- the time of the burst, and counts
- how its visitors behaved, as counts, such as how many were refused and then got in
- the times and counts of earlier bursts, if this one looks like part of a longer attack

Anything after a `?` in a page address is left out. Before the rest is sent, awaf blanks out:

- visitor addresses and emails
- numbers of 7 or more digits, such as account and phone numbers, and sort codes such as 20-00-00
- shorter numbers, from 3 digits up, after a word such as `customer`, `account` or `order`
- random codes of 12 or more letters and digits, and about half of the ones with 8 to 11

It misses some private text. A number of 6 digits or fewer after any other word is sent, such as `/find/482133`. So is a person's name, such as `/users/jane-smith`. Check that your company is fine with that.

Small bursts, with under 50 requests and no safe rule or limit, are not sent.

To read every word that would be sent, run one of these. Neither sends anything:

```
awaf questions
awaf questions FOLDER
```

The first uses the sample, the second your own log files. After `awaf start`, that folder is `awaf-data/<firewall>/logs`. It shows the first burst. Add `--burst 2` for the second, or `--burst all`. The text is in the form that Claude Code gets. For the other two ways below, add `--ai` or `--bedrock us-east-1`.

## Who gets it, and how long they keep it

This is what the companies' own pages said on 27 December 2026 about Claude Opus 5.6, the model awaf asks. The pages can change, so read them again before you rely on this.

| How you ask | Who gets it | How long it is kept | Used to train AI? |
|---|---|---|---|
| `--claude-code` with a Free, Pro, Max or Ultra plan | Anthropic, under its [consumer terms](https://www.anthropic.com/legal/consumer-terms) | [30 days, or 5 years](https://code.claude.com/docs/en/data-usage) if you allow training | Only if [that setting](https://claude.ai/settings/data-privacy-controls) is on in your account |
| `--claude-code` with a Team or Enterprise plan, or an API account | Anthropic, under its [commercial terms](https://www.anthropic.com/legal/commercial-terms) | [30 days](https://code.claude.com/docs/en/data-usage) | [No](https://code.claude.com/docs/en/data-usage), unless your company agreed to it |
| `--ai` | Anthropic, under the same commercial terms | [30 days](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) | No, unless your company agreed to it |
| `--bedrock` | AWS, under your agreement with AWS. AWS [doesn't share it with Anthropic](https://docs.aws.amazon.com/bedrock/latest/userguide/data-retention.html) | [Up to 30 days](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-6.html) | [No](https://repost.aws/knowledge-center/amazon-bedrock-model-data-use) |

- **What looks like misuse can be kept longer, or read by a person.** Anthropic can keep it for [up to 2 years](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data), and its own safety scores for up to 7. At AWS, staff can read it. The summary describes attacks, so we can't rule out that this happens.
- **In which country:** Anthropic [stores the data of companies and API accounts in the US](https://privacy.claude.com/en/articles/7996890-where-are-your-servers-located-do-you-host-your-models-on-eu-servers), and may answer from other parts of the world. With an API account you can [allow only the US](https://platform.claude.com/docs/en/manage-claude/data-residency) for answers. For Bedrock, see [below](#with-amazon-bedrock). We haven't looked this up for the Free, Pro, Max and Ultra plans.
- **Nothing kept at all:** some companies have an agreement for this with Anthropic or AWS, called zero data retention. Ask them if yours can get it.
- **Claude Code through AWS, Google or Microsoft:** if yours is set up that way, that company's terms count instead.

Ask your company before you send its logs through a personal plan.

## Turn it on

`awaf start` and `awaf watch` ask once if you want it. You can also choose with an option, and try it on the sample first, for example with `awaf demo --claude-code`. `--no-ai` turns it off without asking.

### With your Claude plan

```
awaf start --claude-code
```

You need [Claude Code](https://code.claude.com/docs/en/setup) on this computer, signed in. awaf starts it with its tools off. It never reads your password or sign-in token, only which kind of sign-in it is. AWS keys set in the terminal are not passed on, unless you use Claude Code through AWS.

awaf tells Claude Code not to save these questions on your computer. What Anthropic keeps, and if it can train on it, [depends on your plan](#who-gets-it-and-how-long-they-keep-it).

### With the Claude API

Install awaf again with one more package, from the project's folder. Then sign in with `ant auth login`, from [Anthropic's command line tool](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart), or set `ANTHROPIC_API_KEY`.

```
uv tool install . --with anthropic
awaf start --ai
```

### With Amazon Bedrock

The questions go to AWS, not to Anthropic, and AWS bills your own AWS account. Name the region you want:

```
awaf start --bedrock us-east-1
```

It uses the same AWS sign-in as the rest of awaf, and needs one more permission. `awaf permissions --bedrock us-east-1` prints it with the others.

The questions go to the region you name, but AWS may answer them in another one. For the US regions that is `us-east-1`, `us-east-2` or `us-west-2`. Outside the US and Canada, AWS only has this model in a version that can answer in any region in the world. So awaf asks you to name it yourself, with `--bedrock-model global.anthropic.claude-opus-5-6`.

For this model, AWS needs the data retention setting `aws_review` on your account, in the region you name. It allows AWS to keep the questions and answers for up to 30 days, and lets its staff read them, to look for misuse. They are [kept in the region that answered](https://repost.aws/knowledge-center/amazon-bedrock-model-data-use), which may not be the one you named.

This part is built to AWS's documentation and tested against a stand-in. Nobody has used it with a real Bedrock account yet. If you do, please [say how it went](https://github.com/ishankbahl/autonomous-waf/issues).

## What it costs

- With a Claude plan, the questions count towards your plan. awaf stops asking when a limit of the plan is 90% used.
- With the Claude API, you pay Anthropic. The three reviewers cost about 4 cents a burst in our test. The explanation adds one more question for each confirmed attack.
- With Bedrock, AWS bills you. We haven't measured the cost.
