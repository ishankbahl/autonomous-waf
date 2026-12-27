# Change log

What changed for people who use awaf. Newest first. Versions follow [semantic versioning](https://semver.org).

## Not released yet

Finding bursts

- A new detector. It looks for signs of an attack, such as many failed requests or pages that only scanning tools ask for, and no longer only for something new. [The benchmark](bench/README.md) has the numbers.
- A new benchmark compares awaf with eleven simple methods, such as a limit on failed requests and the OWASP lists. Its final part is locked and is scored once. It also measures awaf without its rule from the OWASP name list, and the simple methods on attacks in several stages.
- Many visitors who share a name or a fingerprint that is new to your site are flagged as one tool, also when each of them sends only one or two requests.
- Some slow password guessing is flagged too: 30 forms or more to one page within an hour, or 100 within a day, when that is at least 3 times as many as in the busiest hour or day of the past week. Most slower attacks are still missed.
- A program with a new name that copies your pages is flagged, even if every page exists. It has to ask for 100 pages or more, and for twice as many within ten minutes or an hour as your busiest reader asks for in ten minutes. Slower copying, or copying under a browser's name, is mostly missed.
- When no rule is safe, awaf can suggest a limit on requests from one visitor.
- A rule is not suggested when it would have hit more than one in ten of the good answers on any page that people use. Turned into a block, such a rule could lock everybody out of a small page, such as the sign-in page. Pages too small to judge alone are counted together, and a limit is checked page by page too.
- Many visitors who behave like ordinary readers, with a browser's name, a few requests each and normal answers, are still listed. But awaf suggests no limit for them, and no rule except one on file names that attackers are known to ask for.
- An alert has a "Check first" note when something ordinary could explain it: a new page or app of your own, a search engine or partner with a new name, a daily job, or too few days of logs.
- Small bursts without safe advice are listed once a day. They don't send a message of their own.
- A crawler's name is trusted only from its owner's own addresses.
- A visitor's address is taken from a proxy header only when the request came from Cloudflare's or CloudFront's own addresses. Before, a visitor could send that header and choose the address that awaf believed.

Rules

- Each suggested rule is also written as Terraform code. Like the AWS JSON, it only counts.
- `awaf rules` says what a rule you added has counted, and what to do next.
- Behind Cloudflare, a limit counts by the visitor's address and no longer by Cloudflare's. Behind CloudFront, awaf gives no limit and says why. If `awaf watch` already runs behind Cloudflare, run `awaf watch --forget` once to get limits again.

AI check

- It can use Amazon Bedrock. We tested this against a stand-in, not yet against the real service.
- `awaf questions` prints exactly what would be sent, and sends nothing.
- The page about the AI check says [who gets the summary, how long they keep it and if it is used for training](docs/AI.md#who-gets-it-and-how-long-they-keep-it), for each way of asking. It no longer says that Bedrock keeps the questions inside your AWS account. AWS can keep them for up to 30 days, also in another region.
- The security page answers [what an auditor may ask](SECURITY.md#questions-an-auditor-may-ask): who approves a rule, who ran awaf, how long data is kept, and what happens if the maintainer stops. Some answers are "awaf doesn't do that".
- The threat model no longer says that every burst is sent when the AI is off. Small bursts, more than 6 attacks in an hour and most repeats get no message of their own.
- More private numbers are blanked out of what is sent, and out of alerts: 7 digits or more instead of 9, sort codes, short numbers after a word such as `customer`, and some short codes.
- A burst is never confirmed when the reviewer who looks for an attack found little.
- The AI check is told how the visitors behaved, such as how many were refused and then got in, so it holds back more harmless busy moments.
- Up to 10 addresses on one or two networks that only read many different pages, most of which work, are now "unclear" instead of an attack, unless the AI check says the harm is high. The daily message and the report ask you "Is this yours?".
- On CloudFront the answer codes come later than the firewall logs. So `awaf watch` now waits for them, up to 60 minutes, before it asks the AI about a burst that seems to only read pages. If they don't come in time, the message says so. No other burst waits. [How long it takes](docs/WATCH.md#how-long-it-takes).
- A burst that wasn't confirmed gets its answer codes in the report when they come after the AI check, and the next daily message asks "Is this yours?" about it, once.

Running it

- `awaf sample-logs` writes nine days of made-up AWS WAF logs with one planted burst, so you can try `awaf start FOLDER` without an AWS account.
- `awaf settings` with a file that isn't there no longer talks about `--settings`, which you didn't type.
- A container that runs as an ordinary user on a read-only disk, and a Terraform module for AWS Fargate. We ran it against a fake AWS, not yet on a real account.
- `awaf permissions --bucket NAME` and `--log-group NAME` print a policy that opens only the logs you name. The Terraform module's role can no longer read CloudWatch log groups, which it never needed.
- The Terraform module can encrypt the saved state and awaf's output with a KMS key of your own (`kms_key_arn`).
- `awaf start` says what the copy from AWS can cost before it asks to go on.
- When your firewall hides cookies, the `Authorization` header or the query string from its logs, awaf no longer asks you to stop. It doesn't use them.
- A broken log file is skipped by name, and dropped lines are counted.
- On Windows, a log named `a.log.` or `a.log ` no longer makes awaf count `a.log` twice.

Running it for months

- `awaf watch --settings FILE` reads everything from one file and can watch several firewalls in several AWS accounts. If one fails, the others go on. `awaf settings FILE` only checks the file.
- `awaf watch` never guesses which web ACL or AWS profile you mean, also with `--yes`. If several fit, it stops and lists them.
- `awaf health` says if your site is still watched, with an exit code for a monitor. The code is also not 0 when no new logs come in or an error keeps awaf from looking for attacks. The container's health check, `awaf health --running`, only asks if awaf itself goes round.
- Each burst can be written as a JSON line with its whole rule: to a file with `--findings`, to the log with `--log json`, and in the webhook message.
- `--metrics` writes numbers for Prometheus to a file. `--memory` and `--threads` limit the database. By default it now takes half of the memory, at most 4 GB.
- If the saved state is damaged, awaf puts it aside, tells you, reads the past week again and doesn't repeat old messages. Before, it stopped.
- `awaf watch` says how many log lines and files it could not read, and that it leaves out access logs in parquet form.
- When something stops awaf, the message names the exact command or option to try next.
- Ctrl+C now also stops it in the middle of a check. A second `awaf watch` on the same folder is refused from the first moment.

Trust

- [How awaf could be attacked](docs/THREAT-MODEL.md), [every connection it makes](docs/NETWORK.md) and [how to report a problem](SECURITY.md).
- Every test runs on Linux, Windows and Mac. Builds come with a package list and a signature you can check.

## 0.2.0, 2026-12-26

- `awaf watch` keeps watching and sends a message for each attack.
- `awaf alerts` sets up Slack, PagerDuty, email or any https address.
- With the AI check on, you get a message only when it confirms an attack.
- More private text is hidden from the AI check, and the README says what can still get through.

## 0.1.2, 2026-12-26

- First public version: read AWS WAF logs, find unusual bursts, suggest a rule for each and show them in a report.
