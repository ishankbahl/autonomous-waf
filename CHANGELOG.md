# Change log

What changed for people who use awaf. Newest first. Versions follow [semantic versioning](https://semver.org).

## Not released yet

- `awaf watch --settings FILE` reads everything from one file and can watch several firewalls in several AWS accounts. If one fails, the others go on. `awaf settings FILE` only checks the file.
- `awaf watch` never guesses which web ACL or AWS profile you mean, also with `--yes`. If several fit, it stops and lists them.
- `awaf health` says if the logs are still read, with an exit code for a monitor. The container uses it as its health check.
- Each burst can be written as a JSON line with its whole rule: to a file with `--findings`, to the log with `--log json`, and in the webhook message.
- `--metrics` writes numbers for Prometheus to a file. `--memory` and `--threads` limit the database. By default it now takes half of the memory, at most 4 GB.
- If the saved state is damaged, awaf puts it aside, tells you, reads the past week again and doesn't repeat old messages. Before, it stopped.
- `awaf watch` says how many log lines and files it could not read, and that it leaves out access logs in parquet form.
- Ctrl+C now also stops it in the middle of a check. A second `awaf watch` on the same folder is refused from the first moment.

## 0.2.0, 2026-12-26

- `awaf watch` keeps watching and sends a message for each attack.
- `awaf alerts` sets up Slack, PagerDuty, email or any https address.
- With the AI check on, you get a message only when it confirms an attack.
- More private text is hidden from the AI check, and the README says what can still get through.

## 0.1.2, 2026-12-26

- First public version: read AWS WAF logs, find unusual bursts, suggest a rule for each and show them in a report.
