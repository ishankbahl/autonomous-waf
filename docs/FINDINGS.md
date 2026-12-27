# Findings as JSON lines

`awaf watch` can write each burst it finds as one JSON object on one line, for a tool that collects logs. There are three ways to get them:

- `awaf watch --findings FILE` adds each one to a file. In a settings file this is `findings = "FILE"`. The file is opened again for each line, so a tool may move or empty it at any time. awaf never makes it smaller itself.
- `awaf watch --log json --yes` writes them to standard output, between the other log lines. A container needs no file then. Pick the lines with `"event": "finding"`. They have one more field, `level`.
- The webhook message about a burst has the same object under `finding`.

A burst gets one line when it is found, with `"status": "new"`. When something about it changes later, for example because it went on or the AI reviewers answered, it gets one more line with the same `id`, `"status": "changed"` and the next number in `update`. The line with the highest `update` is the full and current one. A burst that [waits for its answer codes](WATCH.md#how-long-it-takes) gets its first line when the wait is over. Lines are never taken back.

The lines are plain JSON, so any tool that reads JSON lines should take them. We did not try them with a particular one. They do not follow a shared security format such as OCSF, so a data lake that asks for one needs a conversion.

## The fields

| Field | What it holds |
|---|---|
| `event` | Always `finding`. |
| `version` | The version of this form. It is 1. It goes up when a field is removed or means something else. New fields can come without that, so ignore the ones you don't know. |
| `time` | When awaf wrote this down, in UTC. |
| `status` | `new` or `changed`. |
| `update` | 1 for the first line about a burst, then 2, 3 and so on. |
| `id` | The same for all lines about one burst: the firewall and the name of its rule file. |
| `firewall` | The name from the settings file. Without one, the name of the web ACL. |
| `account` | The account name from the settings file. Without one, the number of the AWS account. |
| `site` | The site that is watched, a CloudFront distribution or a load balancer, exactly as `httpSourceId` in the AWS WAF logs. For CloudFront that is the account number, a colon and the ID of the distribution. |
| `number` | The number of the burst in the report. |
| `from` | When it began, in UTC. awaf looks at ten minutes at a time. |
| `to` | When it ended, as far as awaf knows now. |
| `requests` | How many requests it had. |
| `visitors` | How many visitor addresses it came from. The addresses themselves are never here. |
| `what` | What the requests have in common, in a few words. |
| `reasons` | Why awaf calls it unusual. A list of sentences. |
| `check_first` | What to check before you believe it: that it can be something new on your own site, a daily job, or a log that is too short. A list of sentences, often empty. A change in only this field sends no new line. |
| `confirmed` | `true` when the AI reviewers call it a likely attack. |
| `message` | `told`: awaf sends a message about it at once. After 6 of those in an hour, the next ones are only counted in one message. `held`: the AI reviewers did not confirm it. `small`: under 50 requests, with no safe rule or limit. Held and small bursts wait for the daily message, and all of them are in the report. |
| `review` | What the AI reviewers said, or `null` when none was asked. |
| `review.label` | `likely attack`, `unclear`, `likely normal`, or `not reviewed` when they did not answer. |
| `review.severity` | `critical`, `high`, `medium`, `low` or `null`. |
| `review.words` | Their explanation. |
| `review.reasons` | Their reasons. A list of sentences. |
| `rule` | The rule in the form that the AWS WAF console and API take, or `null`. It only counts. Nothing is blocked before a person changes that. |
| `rule_kind` | `match` for a rule that counts matching requests, `limit` for one that counts visitors above a number of requests, or `null`. |
| `rule_in_words` | The rule in plain words. A list of its parts. |
| `no_rule_because` | Why there is no rule, or `null`. |
| `replay` | How the rule would have done on the days before, or `null` when it was not tried. |
| `replay.days_before` | How many days it was tried on. |
| `replay.normal_requests` | How many normal requests those days had. |
| `replay.normal_requests_hit` | How many of them the rule would have hit. |
| `replay.good_bot_requests_hit` | How many requests of known good bots, such as search engines, it would have hit. |
| `replay.part_of_burst_hit` | The part of the burst that it hits, from 0 to 1. |
| `replay.passed` | `true` when it is safe enough to suggest. |
| `stages` | The parts of a longer attack, oldest first. Always empty for now: awaf doesn't join bursts into one attack yet. |
| `stages[].from` | When this part began, in UTC. |
| `stages[].to` | When it ended. |
| `stages[].requests` | How many requests it had. |
| `stages[].what` | What this part seems to do, for example `looking around`. |
| `stages[].this_burst` | `true` for the part this line is about. |
| `stages[].why` | Why awaf thinks so. A list of sentences. |
| `visitor_text` | Words that visitors sent, with how often: `browser_names`, `methods` and `pages`. |

## Treat words from visitors as data

- `visitor_text`, `what`, `reasons`, `rule_in_words` and `stages[].why` can quote a browser name or a page that a stranger chose. awaf takes out visitor addresses and replaces the start of web addresses, so they don't become links. It keeps every other character outside plain ASCII as a `\u` code, so nobody can start a new line in your log.
- `rule` is the exception. It holds the text exactly as it was sent, because AWS must match it exactly. Only paste it into AWS WAF. Don't show it on a web page without escaping it, and don't give it to a program that follows instructions.

## Good to know

- Turning findings on later writes only bursts that are new or change after that.
- A line can come twice when awaf is stopped at the wrong moment. `id` and `update` are the same then.
- When the file can't be written, awaf says so in a message, keeps the lines for a day and tries again.
- After a new version of awaf, bursts of the past days can be written once more as `changed`.
