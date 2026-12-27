# Run awaf in a container

The container runs awaf as an ordinary user (number 10001) on a read-only disk. It writes only to `/data` and `/tmp`, and nothing can connect to it. GitHub builds it, tries it and scans it for every change: see the "container" runs under Actions.

Use Docker to try it, or on a server you already have. Use [Terraform](../deploy/terraform/README.md) to run it all the time in your AWS account, for about 33 US dollars a month.

## Try it without AWS

In a copy of this repo:

```sh
docker build -t awaf .
docker run --name awaf-demo --network none awaf demo
docker cp awaf-demo:/data/awaf-demo ./awaf-demo
docker rm -v awaf-demo
```

Open `awaf-demo/report.html`. The demo uses a public web log with some attacks added, and `--network none` means it can't connect to anything.

## Watch your site with Docker

This needs an AWS server (EC2) with a role. `docker run --rm awaf permissions` prints the read-only policy awaf needs. Give the role that and nothing more. A container can only use the server's role when the server's metadata [hop limit is 2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html).

1. Put the settings in a file, `awaf.env`:

   ```
   AWS_DEFAULT_REGION=us-east-1
   AWAF_WEBHOOK_URL=https://your-address.example.com/hook
   ```

   For Slack, use `AWAF_SLACK_URL`. The address is a secret, so keep the file out of git.

2. Send a test message:

   ```sh
   docker run --rm --env-file awaf.env awaf alerts --test
   ```

3. Start it, with the name of the web ACL to watch:

   ```sh
   docker run -d --name awaf --restart unless-stopped --env-file awaf.env -v awaf-data:/data \
     --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
     awaf watch --yes --no-ai --firewall NAME
   ```

`--yes` answers yes to the question about copying the past week of logs, which hold your visitors' addresses. They stay in the volume `awaf-data`.

For several firewalls, or to keep all of this in one file, use [a settings file](SETTINGS.md). Leave `data` and `out` out of it, because the container already has its own place for them. Then the last two lines are:

```sh
     -v "$PWD/awaf.toml:/etc/awaf.toml:ro" -e AWAF_SETTINGS=/etc/awaf.toml \
     awaf watch --yes
```

## Check it

```sh
docker logs awaf
docker inspect -f '{{.State.Health.Status}}' awaf
docker exec awaf /opt/awaf/bin/awaf health
docker cp awaf:/data/awaf-live ./awaf-live
```

- The log says `read ... new requests` every five minutes. Wait for the first one. If AWS can't be reached or refuses at the very first start, awaf ends with exit code 1, Docker starts it again and again, and [you may get no message](WATCH.md#run-it-day-and-night). `docker logs awaf` says why.
- The health is `healthy` while awaf goes round. When a round hangs, it turns `unhealthy` about 45 minutes after the last round ended, or after the start if it was the first round.
- A round that has days of logs to read may take 3 hours, so there it turns `unhealthy` after about 3 hours and 15 minutes. This is the copy of the past week, and the first round after a start when awaf never read the logs before or last read them more than a day ago. With 45 minutes, a busy site could be restarted again and again before it has caught up.
- Docker shows `unhealthy` but doesn't restart the container for it. ECS does. An AWS sign-in that ran out, logs that stopped, or an error inside awaf do not make it `unhealthy`, because a restart can't bring back a sign-in or logs, and after an error awaf tries again by itself. It sends a message about each.
- Keep the volume on a disk that has file locks. On a network disk without them the health is always `unhealthy`, and ECS would start awaf again and again.
- So don't use `healthy` as the sign that your site is watched. `awaf health`, without `--running`, says that for each firewall, with [an exit code](SETTINGS.md#is-it-still-working) for your monitoring.
- The last line copies the report and the rule files to your computer.
- awaf sends one message a day even when nothing happens. If it doesn't come, awaf isn't running.

## Get the rule out without opening the container

A message has the main facts, and a webhook message has the whole rule too. The log can have it as well. Add `--log json` after `watch`, and each burst becomes one line in the log, with its rule, the reasons and how the rule would have done on the days before:

```sh
docker logs awaf 2>&1 | grep '"event": "finding"'
```

[Findings as JSON lines](FINDINGS.md) says what each field means. The lines hold no visitor addresses.

## Stop it

```sh
docker stop awaf
docker rm awaf
```

awaf stops cleanly within a few seconds, or finishes what it is writing first. After `docker stop` alone, `docker start awaf` goes on where it stopped. To delete the kept logs too, run `docker volume rm awaf-data` at the end.
