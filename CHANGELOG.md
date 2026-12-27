# Change log

What changed for people who use awaf. Newest first. Versions follow [semantic versioning](https://semver.org).

## Not released yet

Finding bursts

- A new detector. It looks for signs of an attack, such as many failed requests or pages that only scanning tools ask for, and no longer only for something new. [The benchmark](bench/README.md) has the numbers.
- When no rule is safe, awaf can suggest a limit on requests from one visitor.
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
- A burst is never confirmed when the reviewer who looks for an attack found little.
- The AI check is told how the visitors behaved, such as how many were refused and then got in, so it holds back more harmless busy moments.
- Up to 10 addresses on one or two networks that only read many different pages, most of which work, are now "unclear" instead of an attack, unless the AI check says the harm is high.

Running it

- A container that runs as an ordinary user on a read-only disk, and a Terraform module for AWS Fargate. We ran it against a fake AWS, not yet on a real account.
- `awaf start` says what the copy from AWS can cost before it asks to go on.
- A broken log file is skipped by name, and dropped lines are counted.
- On Windows, a log named `a.log.` or `a.log ` no longer makes awaf count `a.log` twice.

Running it for months

- `awaf watch --settings FILE` reads everything from one file and can watch several firewalls in several AWS accounts. If one fails, the others go on. `awaf settings FILE` only checks the file.
- `awaf watch` never guesses which web ACL or AWS profile you mean, also with `--yes`. If several fit, it stops and lists them.
- `awaf health` says if the logs are still read, with an exit code for a monitor. The container uses it as its health check.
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
