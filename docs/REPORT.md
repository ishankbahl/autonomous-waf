# Read the report

`awaf start` writes the report to `awaf-report/report.html`. To see one without your own logs, run `awaf demo`.

The first days of your logs, up to 7, are only used to learn what is normal. Bursts on those days are not listed.

## What it says about each burst

- When it began, how many requests it had and from how many visitors, and what stood out. The time is in UTC. The report compares the burst with the busiest 10 minutes like it in the days before. A slow burst is compared with the busiest hour or day like it.
- What to check first, if it can be something ordinary: a new page or app of your own, a daily job, or a log that is too short.
- What a simple limit on failed requests would have stopped. Many sites already have such a limit. If it stops the burst as well as the rule does, you may not need the rule.
- What was asked for: the pages, browser names, methods and status codes.
- A rule or a limit that counts this traffic, if awaf found a safe one. A limit only acts on a visitor who sends more than a set number of requests. If neither is safe, the report says why. It also gives no rule when the visitors look like normal readers, and says so.
- How many normal requests the rule would have hit in the 7 days before. In the sample, the last rule "would have hit 0 of 94,713 normal requests (0%), and 99% of this burst".

With [the AI check](AI.md) on, the report also says if the reviewers think that the burst is an attack, and why. Bursts they didn't confirm come after the ones they did. Small bursts, with under 50 requests and no safe rule or limit, are at the end.

Some rules match the program that made the connection. The report calls this a connection fingerprint. It is a short code for how a browser or a tool sets up its secure connection, so it stays the same when an attacker changes the browser name.

## Decide if it was an attack

A burst can be harmless. The last one in the sample is a partner that collects library records. A rule on its browser name would hit no normal visitor, and still be a mistake. So look at the pages and the browser names first, and ask whoever runs the site if they know them.

Then answer "Was this a real attack?" for each burst. The answers stay in your browser until you press "Save scores".

## Try a rule

Follow the steps under "How to try a rule or a limit" at the end of the report. The rule only counts at first. A week later, `awaf rules` says what it counted and what to do next: [from a suggested rule to one that stops an attack](RULES.md).

## The files

| File | What it is | Has visitor addresses |
|---|---|---|
| `awaf-report/report.html` | The report | No |
| `awaf-report/requests/*.csv` | The requests in each burst | Yes |
| `awaf-report/rules/*.json` | Each rule, for the AWS console | No |
| `awaf-report/rules/*.tf` | The same rules, for Terraform | No |
| `awaf-data` | The logs that `awaf start` copied | Yes |

Running `awaf start` again replaces the report. Save your scores first, or add `--out OTHER_FOLDER`.

## What you can send to somebody

Two files are made for sharing. Both hold only counts, with no addresses, pages, browser names or site name.

- `scores.json` comes from the "Save scores" button and has your answers in it. If someone asked you to test awaf, send them this one.
- `awaf start --summary FILE` writes a file with how much was read, how long it took, and how many bursts and rules there were. It has no answers, so it works on a server too.

Keep everything else to yourself, and delete `awaf-report` and `awaf-data` when you are done.
