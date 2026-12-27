# Run `awaf watch` for a long time

This page is for the person who keeps awaf running: one settings file, several firewalls and accounts, and how to notice when something stops. To try awaf first, see the [README](../README.md). For Docker, see [the container page](CONTAINER.md).

## The settings file

Without a file everything works as [Keep it watching](WATCH.md) says. With one, everything `awaf watch` can be told is in one place that you can keep in git, because no secret is ever in it.

```toml
[watch]
data = "/var/lib/awaf"
out = "/var/lib/awaf-report"
copy_without_asking = true
log = "json"
metrics = "/var/lib/node_exporter/awaf.prom"

[messages]
slack = "SECURITY_SLACK_URL"

[[firewall]]
name = "shop"
account_name = "Production"
web_acl = "arn:aws:wafv2:us-east-1:111111111111:global/webacl/shop/11111111-2222-3333-4444-555555555555"
profile = "production"

[[firewall]]
name = "blog"
account_name = "Marketing"
web_acl = "blog-acl"
profile = "marketing"
```

```sh
awaf settings awaf.toml
awaf watch --settings awaf.toml
```

`awaf settings` only checks the file. It needs no AWS sign-in and no secrets, so it can run in a build pipeline. It shows every mistake at once and ends with exit code 1 if there is one. `awaf watch` does the same check before it asks AWS anything.

You can also name the file in the variable `AWAF_SETTINGS`. awaf never looks for a settings file by itself. What you type after `awaf watch` wins over the file. With `--firewall NAME` it only watches that one.

### `[watch]`

| Setting | What it does | Without it |
|---|---|---|
| `data` | The folder for the kept week of logs. Each firewall gets its own folder in it. | `awaf-data` |
| `out` | The folder for the reports, also one for each firewall. | `awaf-live` |
| `copy_without_asking` | `true` copies the past week of logs without a question, as a server needs. The logs hold visitor addresses. | `false` |
| `ai` | The AI check: `"off"`, `"claude-code"`, `"api"` or `"bedrock"`. | `"off"` |
| `bedrock_region`, `bedrock_model` | For `ai = "bedrock"`: the region to ask in, and another model if you want one. | |
| `memory` | The most memory for the database, such as `"2GB"`. At least 500 MB. | half of what the container or computer has, at most 4 GB. On Windows always 4 GB |
| `threads` | How many processor threads the database may use. | as many as there are, at most 4 |
| `log` | `"text"`, or `"json"` for one JSON object on each line. | `"text"` |
| `findings` | A file that gets [each burst as a JSON line](FINDINGS.md). | none |
| `metrics` | A file with numbers for Prometheus. | none |

### `[messages]`

Each line has the name of an environment variable, never the address or key itself: `slack`, `webhook` and `pagerduty`. For a PagerDuty account in the EU, add `pagerduty_host = "events.eu.pagerduty.com"`.

**Places that are not in the file are used too.** awaf also sends to every place from [the `AWAF_...` variables](WATCH.md#run-it-day-and-night), and to every place that `awaf alerts` saved for this user on this computer. That is how email is set up. For the same kind of place the file wins. `awaf settings awaf.toml` shows each place messages go to and where it comes from. Run it where awaf runs, because a build machine has other variables.

A firewall can have its own `[firewall.messages]` below its block. What stands there wins over `[messages]`.

### `[[firewall]]`

| Setting | What it is |
|---|---|
| `name` | Needed. A short name of your choice. It is in every message, and names the folders. With a new name awaf starts a new week. |
| `web_acl` | Needed. The name or the ARN of the web ACL. If two web ACLs with this name save their logs, awaf stops and shows the ARN of each. Then use the ARN. |
| `account_name` | What you call the AWS account. It is in every message. |
| `account` | The 12 digits of the AWS account. awaf stops if the sign-in is for another one. An ARN has them already. |
| `profile` | The AWS profile to sign in with. Without it awaf uses the sign-in that other AWS tools find there: variables, the role of the container, or the default profile. If that finds none and there are several profiles, awaf stops and lists them. |
| `site` | The site to watch, if the web ACL protects several. awaf keeps the site it began with, so for another one use a new `name`. |

## Several AWS accounts

awaf has no setting for a role. It uses the profiles of the AWS command line, and those can take on a role. So there is one place that says who may read what, and awaf needs nothing new.

1. In each account, make a role with the policy that `awaf permissions` prints there. Let only the role of your server or task take it on.
2. Let the role of your server or task call `sts:AssumeRole` for exactly these roles. This is the one right that `awaf permissions` does not list, because one account doesn't need it.
3. Write one profile for each in the AWS config file:

   ```ini
   [profile marketing]
   role_arn = arn:aws:iam::222222222222:role/awaf-read
   credential_source = Ec2InstanceMetadata
   region = us-east-1
   ```

   In an ECS task it is `credential_source = EcsContainer`. `AWS_CONFIG_FILE` can name another place for this file.

Amazon's own library does the sign-in. We did not try this on real accounts.

## What happens with several firewalls

- They take turns. Every five minutes awaf checks one after the other, and only that one is open in memory. With 1.5 million made-up requests in the past week for each, one firewall needed 307 MB at most and four needed 319 MB. All four at once needed about 1 GB. The first start of a firewall reads the whole week and needs more: 793 MB for the same week, or 559 MB with `memory = "500MB"`. We measured this on Windows.
- Each has its own normal traffic, saved state, report and messages.
- When one fails, because its sign-in ran out or its logs are gone, you get a message about it, and the others go on. awaf tries again at the next check and tells you when it works.
- If a round takes longer than five minutes, awaf says so. Then run it twice, with half of the firewalls in each file, another `data` folder and another `metrics` file.

## Is it still working?

```sh
awaf health --settings awaf.toml
```

It prints one plain line for each firewall. It reads small files that `awaf watch` writes, so it needs no network and no AWS sign-in.

| Exit code | Meaning |
|---|---|
| 0 | The logs of every firewall were read in the last 30 minutes, and nothing below is wrong. `--late MINUTES` changes the 30. |
| 3 | Late or blind: awaf runs, but an attack could go by without a message. No new firewall logs come in, an error inside awaf keeps it from looking for attacks, or for longer than those minutes it could not read the logs or a place such as Slack took no message. The line says which. |
| 4 | Never checked: nothing was read yet. |
| 5 | The kept logs are damaged, and awaf could not mend them. |
| 6 | Not running. |

With several problems, the highest number counts. The code 1 means that the command itself failed, for example over a mistake in the settings file, and 2 that a word was mistyped.

The code turns 3 for missing logs at the same moment as awaf sends you the message about them: when the newest log line is older than an hour, or than three times the longest quiet time of the past week if that is more. So a site with few visitors stays at 0. For an error inside awaf it is the second check in a row that fails. `--late` changes neither. Other problems, such as access logs that no longer come, are named in the line, but the code stays 0.

`awaf health --running` only asks if the program still goes round, and ends with 0, 4 or 6. Use this one where a wrong answer restarts awaf: a restart does not mend an AWS sign-in that ran out, or logs that stopped. It ends with 6 when no round of any firewall has ended for 30 minutes, or for 3 hours while there are days of logs to read. That is the copy of the past week, and the first round after a start when awaf never read the logs before or last read them more than a day ago.

**The disk needs file locks.** That is how `awaf health` sees that awaf runs, and how a second run on the same folder is refused. Some network disks have none. There `awaf health` always says "not running", with exit code 6, also when all is well. Keep the `data` folder on another disk then, or watch the metrics file or the daily message in place of `awaf health`.

Also have something outside this computer look, because a computer that is off can't say so. The daily message is made for that: if it doesn't come, awaf isn't running.

## Numbers for Prometheus

With `metrics`, awaf writes the file again after each check. A second `awaf watch` that is refused, because one already runs, leaves the file alone. Two that run side by side each need a file of their own. awaf opens no port. The form is the one that Prometheus' node exporter reads from its textfile folder. The name of the file must end in `.prom` there, and node exporter must be allowed to read it.

Every number has the labels `firewall` and `account`.

| Name | What it is |
|---|---|
| `awaf_last_check_timestamp_seconds` | When awaf last finished a check. |
| `awaf_last_log_read_timestamp_seconds` | When AWS last let awaf look for new log files, also when there were none. So it moves on when logging is turned off. |
| `awaf_newest_log_line_timestamp_seconds` | The time of the newest firewall log line. |
| `awaf_log_lag_seconds` | How old that line was at the last check. |
| `awaf_open_problems` | Problems the last check ran into, such as no new firewall logs, an error inside awaf, or a message that did not arrive. |
| `awaf_state_bytes` | Size of the saved state on disk. |
| `awaf_requests_read_total` | Requests read. |
| `awaf_bursts_total` | Bursts found. |
| `awaf_messages_sent_total`, `awaf_messages_failed_total` | Messages sent, and tries that failed. The label `place` says where to. |
| `awaf_unread_log_lines_total`, `awaf_unread_log_files_total` | What awaf could not read and left out. |
| `awaf_errors_total` | Errors inside awaf. |
| `awaf_build_info` | Always 1. The label `version` has the version. |

These alarms are worth having:

- `time() - awaf_last_log_read_timestamp_seconds > 1800`: awaf stopped, or AWS doesn't let it look for logs. The file stays when awaf stops, so an alarm on a missing number would not notice.
- `min_over_time(awaf_open_problems[15m]) > 0`: something has been wrong for 15 minutes. That includes logs that no longer come in, by awaf's own limit for your site, and errors inside awaf.
- `awaf_log_lag_seconds > 3600`: the newest firewall log line is more than an hour old. If your site has longer quiet times, such as at night, set it higher than the longest one.
- `increase(awaf_messages_failed_total[1h]) > 3`: messages don't arrive.

`awaf health` says in words what is wrong and what to do.

## The log as JSON

With `log = "json"`, every line on standard output and standard error is one JSON object with `time`, `level` (`info`, `warning` or `error`), `event` and `text`, and with `firewall` and `account` where they fit. awaf can't ask questions then, so it also needs `copy_without_asking = true` or `--yes`.

| `event` | When |
|---|---|
| `start`, `stopped` | awaf starts and stops. |
| `check` | A check is done. `read` has the number of new requests and `bursts` the new bursts. |
| `finding` | A burst, with its whole rule. See [findings](FINDINGS.md). |
| `message` | A message that is sent. `kind` says which. |
| `waiting` | A burst that seems to only read pages [waits for its answer codes](WATCH.md#how-long-it-takes) before the AI is asked. |
| `problem` | Something went wrong. awaf goes on where it can. |
| `unread`, `left_out` | Log lines or files it could not read, or does not read. |
| `late` | A round took longer than five minutes. |
| `error` | awaf stops because of this. |
| `note` | Anything else, also what a library prints. |

No line has a visitor address, the part of a page address after the `?`, or a secret. A test runs real watching over logs with planted ones and searches everything awaf writes for them, except the kept logs and the request lists of the report, which are your logs.

## When the kept logs are damaged

A full disk, a hard switch-off or a bad disk can damage the saved state, and an older awaf can't read the state of a newer one. awaf then:

1. moves the file aside. Its name says `damaged` and when. It holds visitor addresses, so delete it when you don't need it. awaf doesn't do that by itself. Only `awaf watch --forget` deletes it, together with everything else it keeps for that firewall.
2. tells you in a message.
3. reads the past week of logs again and goes on.

It doesn't send the old alerts again, because it keeps what it told in a small file of its own, `told.json`. If the new state breaks within a day too, awaf says that the disk may be failing, and waits for the day to end before it mends it again. A full disk doesn't count as damage: awaf says that the disk is full and goes on once there is room.

## Stopping and starting

Ctrl+C, `docker stop` and `systemctl stop` all stop it cleanly, and the next start goes on from there. Two runs can't use one `data` folder: the second one says so and stops.
