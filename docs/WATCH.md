# Keep it watching

```
awaf alerts
awaf watch
```

`awaf alerts` asks where messages should go: Slack, PagerDuty, email through your own mail server, or any https address. It can send a test message.

`awaf watch` asks before it copies the past week of logs. Then it checks every 5 minutes until you press Ctrl+C, and keeps the report in `awaf-live/report.html` up to date.

## What it sends you

A message for each burst says what happened, how serious it is, and which rule or limit to try. It also says how much of the burst the rule covers, and how many normal requests it would have hit last week. If no rule or limit is safe, it says why.

With [the AI check](AI.md) on, you get a message when the reviewers confirm an attack. If the AI fails, takes too long, or has checked 50 bursts that day, the message still goes out, marked "not confirmed", so a broken AI check can't hide an attack. With the AI check off, you get a message for every burst except the small ones, also marked "not confirmed". A small burst has under 50 requests and no safe rule or limit.

Once a day, a message says that awaf is still watching, how much it read, and which bursts were small or not confirmed. When a few addresses read many of your pages, it asks "Is this yours?", because only you know if that was a tool of yours or of a partner. If the answer codes for such a burst come too late for one daily message, a later one asks, once. If this message doesn't come, `awaf watch` isn't running. PagerDuty doesn't get it, because it would page someone every day.

When something is wrong, such as no new logs, an AWS sign-in that ran out or a full disk, you get a message, and one more when it is fixed. Where it can, awaf goes on watching with what still works.

You get at most 6 attack messages an hour. The rest are counted in one line and listed in the report. An attack that goes on is one message. If it comes back more than 5 times as big, you get another.

## How long it takes

AWS saves firewall logs in files, about every 5 minutes. Expect a message about 10 to 30 minutes after a burst starts. We worked that out from how AWS saves logs, and haven't measured it on a real account. CloudFront's access logs usually come within an hour, but can take a day. A burst that only shows up as failed requests can take that long too.

With the AI check on, one kind of burst waits: a few addresses that seem to do nothing but read many different pages. To judge those, awaf needs the answer codes (such as 200 or 404) from your access logs. If they aren't there yet, it waits for them, at most 60 minutes after it found the burst. Then it asks the AI with what it has, and the message says that the codes were missing. Because awaf checks every 5 minutes, the longest delay is about 65 minutes on top of the usual 10 to 30, so 75 to 95 minutes after the burst starts. It can only be longer if awaf was off, or if you run `awaf watch --once` less often than every 5 minutes. No other burst waits, and nothing waits if you have no access logs.

## Run it day and night

It only watches while it is running. If you close the window or let the computer sleep, it stops. Run `awaf watch` again from the same folder and it goes on from where it was. It catches up on up to a day of missed logs, and tells you if it missed more.

An AWS sign-in on a laptop runs out after some hours. So use a small server that is always on, with the read-only role from `awaf permissions`. [Run it in a container](CONTAINER.md) has the steps for Docker and Terraform.

On a server nobody is there to answer questions:

- `awaf watch --yes` copies the logs without asking.
- `awaf watch --once` checks one time and stops, for use with a scheduler. It ends with exit code 1 if something was wrong, and 0 if not.
- Look at the first start yourself. If AWS can't be reached or refuses before awaf was ever set up, awaf prints why, ends with exit code 1 and sends no message. That is on purpose: a container that starts again every minute would send you one each time. Once awaf has been set up, it goes on running through such a problem and sends a message.
- With a settings file and a `data` folder that is kept, one message comes at the second start in a row that fails for the same reason. Without them none comes, so let whatever starts awaf tell you when it ends with a code that is not 0.
- For several firewalls or AWS accounts, a health check for your monitoring and logs as JSON, use [a settings file](SETTINGS.md).
- For the AI check, add `--ai` and use the Claude API with a key. Claude plans are meant for one person's normal use.

Set the places for messages in the environment, so that no password is typed or saved:

| Place | Settings |
|---|---|
| Slack | `AWAF_SLACK_URL` |
| PagerDuty | `AWAF_PAGERDUTY_KEY`. For an EU account, also set `AWAF_PAGERDUTY_HOST` to `events.eu.pagerduty.com` |
| Any https address | `AWAF_WEBHOOK_URL` |
| Email | `AWAF_SMTP_HOST`, `AWAF_SMTP_PORT`, `AWAF_SMTP_USER`, `AWAF_SMTP_PASSWORD`, `AWAF_SMTP_FROM`, `AWAF_SMTP_TO` |

`awaf alerts --test` sends a test message to each of them.

## What it keeps

awaf keeps a week of logs in `awaf-data`, with your visitors' addresses in them. `awaf watch --forget` deletes them. Run it from the folder where you started `awaf watch`. If that file is ever damaged, awaf puts it aside, tells you, and reads the week again.

The messages hold the same kind of summary that the AI check gets. Visitor addresses, emails, account and phone numbers and random codes are blanked out where awaf can recognize them ([what it misses](AI.md#what-it-sends)). Anyone who can read that Slack channel or mailbox can read the rest.

If you type the secret addresses and passwords into `awaf alerts`, they are saved in the `.awaf` folder in your home folder, in a file that only you can read. awaf never prints them.

## Busy sites

We tested with made-up logs on a 16-core PC. At 8 million requests a day, a normal check took about 2 seconds. Once a day awaf works out again what is normal. That took 1.5 minutes, or 3.5 with other heavy work running. The kept logs took about 300 MB of disk for each million requests a day, and stopped growing once old days were dropped. Real logs can need more.
