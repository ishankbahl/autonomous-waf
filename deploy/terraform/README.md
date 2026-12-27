# Run awaf all the time on AWS

This module runs `awaf watch` as one small task on AWS Fargate. It reads the logs of one web ACL, checks them every five minutes, and sends a message about each unusual burst to an address of yours. It never changes your firewall. The AI check is off.

Why Fargate: the checks need Python, a few GB of memory and saved state, and they never stop. A Lambda function is cut off after 15 minutes, and a server of your own needs updates and a sign-in. One Fargate task has neither, and nothing can connect to it.

## What it makes

- One ECS service with one task. It runs as an ordinary user, its own disk is read-only, it has no extra Linux rights, and it has no open port. It can connect out on port 443 only, and to its own storage.
- Two roles. The task's own role holds the actions that `awaf permissions --bucket NAME` prints for your log buckets, and nothing else. The other role is only used by ECS to start the task: it pulls the image, reads the one secret, and writes awaf's output.
- An encrypted EFS file system for what awaf remembers between restarts. Only this task can connect to it.
- A log group with awaf's output, kept for 30 days unless you change it. It holds every message in full: which pages and browser names a burst used, and the advice. It holds no visitor addresses and no log lines.

## Before you start

You need Terraform 1.9 or newer, Docker, the AWS command line, and WAF logs that already go to an S3 bucket.

1. **An image.** Build it from this repo and push it to a registry of your own. Change the account and the region:

   ```sh
   docker build -t awaf .
   aws ecr create-repository --repository-name awaf --image-tag-mutability IMMUTABLE
   aws ecr get-login-password | docker login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com
   docker tag awaf 123456789012.dkr.ecr.us-east-1.amazonaws.com/awaf:1
   docker push 123456789012.dkr.ecr.us-east-1.amazonaws.com/awaf:1
   ```

   The last line of the push shows the digest, `sha256:` and 64 characters. The module only takes an image with its digest, so nobody can swap it later. On a Mac with an Apple chip, also set `cpu_architecture = "ARM64"`.

2. **The message address, as a secret.** Put the address in a file, so it doesn't stay in your command history, and delete the file afterwards:

   ```sh
   aws secretsmanager create-secret --name awaf/webhook --secret-string file://address.txt
   ```

   The file must hold only the address. Terraform gets the secret's name. It never reads the address, so the address is not in its state.

## Try it

```sh
cd deploy/terraform/examples/simple
terraform init
terraform plan
terraform apply
```

Fill in the lines marked CHANGE in `main.tf` first. Read the plan before you say yes. It should add things and change or destroy nothing.

The first start copies about a week of logs, so give it time. Then:

```sh
aws logs tail /awaf/awaf --follow
```

Every line is one JSON object. You should see one with `"event": "check"` every five minutes, and get one message a day even when nothing happens. If the daily message stops, awaf isn't running. ECS restarts the task by itself about 45 minutes after awaf stops going round. Copying the first week, and the first check after more than a day without reading the logs, may take up to 3 hours before it does that. It doesn't restart the task when your logs stop or the AWS role is refused, because that wouldn't help. awaf sends you a message then. The very first start is different: if AWS refuses before awaf was ever set up, the task ends, ECS starts it again and again, and you may get no message. The log says why. For plain lines instead, set `log_form = "text"`.

## Get a rule out

Nothing can connect to the task, so awaf writes each burst to its output, with the whole rule. This shows the ones of the last day:

```sh
aws logs filter-log-events --log-group-name /awaf/awaf --filter-pattern '{ $.event = "finding" }' \
  --start-time $(( ($(date +%s) - 86400) * 1000 )) --query 'events[].message' --output text
```

The field `rule` is what the AWS WAF console takes in its JSON editor. It only counts. [Findings as JSON lines](../../docs/FINDINGS.md) explains the rest. A webhook message has the same object under `finding`. For the report as a page, run `awaf start` on your own computer.

## What it costs

About **33 US dollars a month** with the settings as they are, in us-east-1. Prices are from [AWS's public price list](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json), read on 2026-12-27, for a month of 730 hours. Tax and free tiers are left out.

| Part | Price | A month |
|---|---|---|
| Half a processor | $0.04048 per processor and hour | $14.78 |
| 4 GB of memory | $0.004445 per GB and hour | $12.98 |
| Public IPv4 address | $0.005 per hour | $3.65 |
| Secret | $0.40 each | $0.40 |
| Saved state, if it is 3 GB | $0.30 per GB | $0.90 |
| awaf's own output, reading the logs | $0.50 per GB written, $0.0004 per 1,000 files read, $0.005 per 1,000 lists | under $1 for most sites |

The size of the state and the last line are guesses: they depend on your traffic. An ARM image (`cpu_architecture = "ARM64"`) brings the first two lines down to $22.21 together. Without a public address you need a NAT gateway or your own way out, which can cost more than it saves. Reading a bucket in another region adds a charge per GB.

## Where AWS forces a `*`

No action has a `*`. These have `*` as the resource, because AWS's [list of actions](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) names no resource they can be limited to:

| Action | What it shows |
|---|---|
| `wafv2:ListWebACLs`, `wafv2:ListLoggingConfigurations` | Names of your web ACLs, and where they log |
| `cloudfront:ListDistributionsByWebACLId` | Which CloudFront sites use the web ACL |
| `elasticloadbalancing:DescribeLoadBalancerAttributes` | Settings of load balancers, such as where they log |
| `logs:DescribeDeliverySources`, `logs:DescribeDeliveries` | Where AWS services deliver their logs |
| `ecr:GetAuthorizationToken` | A sign-in for the image registry. It gives no right to any image. Only the starting role has it. |

Everything else is limited to your web ACL, your log buckets, or your own account. The file system's policy names `*` as who may connect, and then only allows connections through awaf's own access point, encrypted, from inside your network. The firewall rule around it only lets the awaf task in.

## Use a key of your own

AWS always encrypts the saved state and awaf's output, with keys that AWS holds. To use a KMS key of your own, set `kms_key_arn` to the full ARN of a symmetric key in the same region. Do it before the first `terraform apply` if you can: naming or changing the key later deletes the saved state, and awaf then reads about a week of logs again. The log group uses the new key only for what is written from then on.

The key's own policy has to allow this:

- Whoever runs Terraform needs `kms:DescribeKey`, `kms:CreateGrant`, `kms:Decrypt` and `kms:GenerateDataKeyWithoutPlaintext`. The policy AWS gives a new key lets your account's administrators do this.
- CloudWatch Logs, and the role that writes awaf's output, need the two statements below. Change the region, the account, and `awaf` if you set another `name`.
- Everyone who reads awaf's output needs the same rights as in the second statement.

```json
[
  {
    "Effect": "Allow",
    "Principal": { "Service": "logs.us-east-1.amazonaws.com" },
    "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"],
    "Resource": "*",
    "Condition": {
      "ArnEquals": { "kms:EncryptionContext:aws:logs:arn": "arn:aws:logs:us-east-1:123456789012:log-group:/awaf/awaf" }
    }
  },
  {
    "Effect": "Allow",
    "Principal": { "AWS": "*" },
    "Action": ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"],
    "Resource": "*",
    "Condition": {
      "StringEquals": {
        "kms:ViaService": "logs.us-east-1.amazonaws.com",
        "aws:PrincipalArn": "arn:aws:iam::123456789012:role/awaf-start"
      }
    }
  }
]
```

In a key's policy, `"Resource": "*"` means this key only. The second statement names the role in its condition, because the role doesn't exist yet the first time.

If the key is turned off or deleted, awaf can't read its state and nobody can read its output. With `keep_state = false`, the copied logs are on the task's own disk, which always uses a key AWS holds. The rights are from AWS's pages on [CloudWatch Logs](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html) and [EFS](https://docs.aws.amazon.com/efs/latest/ug/EFSKMS.html), read on 2026-12-27. We have not tried them on a real AWS account.

## Good to know

- **The saved state is on a network disk.** The database awaf uses, DuckDB, [advises against that](https://duckdb.org/docs/2.0/guides/performance/environment) for files it writes to. One task at a time uses the file, and the old task stops before a new one starts. This has not been tried on a real AWS account. If the state is ever damaged, awaf puts the file aside, says so in a message, reads the past week again and goes on. The damaged file stays on the disk, which costs a little. If it happens twice in a day, use a new disk: `terraform apply -replace='module.awaf.aws_efs_file_system.state[0]'`. To do without the network disk, set `keep_state = false`. Every restart then reads the week again, and says nothing about a burst that happened while it was down.
- **The log group holds findings.** They have no visitor addresses, but they name pages of your site and how your rules work. Decide who may read the group.
- **Code 137 means it ran out of memory.** Raise `memory`. awaf gives its database half of what the task has.
- **One module watches one web ACL.** Use the module once for each. The [settings file](../../docs/SETTINGS.md) for several is for a server or Docker.
- **Anyone who can read secrets or ECS tasks in your account** may be able to see the message address or the output. The module doesn't change who that is.
- **Change something, such as the image:** edit, then `terraform apply` again. There is a gap of a few minutes while the task restarts. No logs are missed, because they wait in the bucket.

## Remove it

```sh
terraform destroy
```

This deletes everything the module made, including the saved state and awaf's output. Your web ACL and your logs are not touched. Two things are yours to delete, because you made them yourself:

```sh
aws secretsmanager delete-secret --secret-id awaf/webhook
aws ecr delete-repository --repository-name awaf --force
```

## Settings

`variables.tf` lists each setting with what it means and checks what you enter. These are needed: `image`, `web_acl_arn`, `waf_log_bucket`, `webhook_secret_name`, `vpc_id`, `subnet_ids`. Often useful:

- `access_log_bucket`: lets awaf see more of each request than the WAF logs hold.
- `log_kms_key_arns`: needed when a log bucket is encrypted with a key of your own.
- `kms_key_arn`: encrypts the saved state and awaf's output with [a key of your own](#use-a-key-of-your-own).
- `webhook_kind = "slack"`: when the address is a Slack one.
- `log_form = "text"`: plain lines instead of JSON, without the rules in them.
- `assign_public_ip = false`: for subnets with a NAT gateway.
