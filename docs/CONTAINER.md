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

Open `awaf-demo/report.html`. The demo uses a changed copy of a public log with four made-up bursts, and `--network none` means it can't connect to anything.

## Watch your site with Docker

This needs an AWS server (EC2) with a role. `docker run --rm awaf permissions` prints the smallest policy awaf needs. Give the role that and nothing more. A container can only use the server's role when the server's metadata [hop limit is 2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html).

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

## Check it

```sh
docker logs awaf
docker inspect -f '{{.State.Health.Status}}' awaf
docker cp awaf:/data/awaf-live ./awaf-live
```

- The log says `read ... new requests` every five minutes.
- The health is `healthy` while checks finish. It turns `unhealthy` about 45 minutes after they stop. Docker shows this but doesn't restart the container for it. ECS does.
- The last line copies the report and the rule files to your computer.
- awaf sends one message a day even when nothing happens. If it doesn't come, awaf isn't running.

## Stop it

```sh
docker stop awaf
docker rm awaf
```

After `docker stop` alone, `docker start awaf` goes on where it stopped. To delete the kept logs too, run `docker volume rm awaf-data` at the end.
