# Run awaf on your site

This page starts where the [README](../README.md#install-it-and-try-it) stops: `awaf demo` works on your computer, and you want a report on your own traffic.

## 1. Let awaf read your logs

Sign in to AWS the way you normally do for the `aws` command. If you have never done that, install the [AWS command line](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and run `aws login`.

awaf uses the sign-in it finds, and it only reads. You don't have to trust that: have your AWS admin make a role with only the policy below, and AWS itself stops any change. Use that role with `--profile`:

```
awaf start --profile NAME
```

`awaf permissions` prints this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cloudfront:GetDistributionConfig",
        "cloudfront:ListDistributionsByWebACLId",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "logs:DescribeDeliveries",
        "logs:DescribeDeliverySources",
        "logs:GetDeliveryDestination",
        "wafv2:ListLoggingConfigurations",
        "wafv2:ListResourcesForWebACL",
        "wafv2:ListWebACLs"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": [
        "arn:aws:s3:::aws-waf-logs-*",
        "arn:aws:s3:::YOUR-ACCESS-LOG-BUCKET"
      ]
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": [
        "arn:aws:s3:::aws-waf-logs-*/*",
        "arn:aws:s3:::YOUR-ACCESS-LOG-BUCKET/*"
      ]
    },
    {
      "Effect": "Allow",
      "Action": "logs:FilterLogEvents",
      "Resource": [
        "arn:aws:logs:*:*:log-group:aws-waf-logs-*"
      ]
    }
  ]
}
```

Better: name your logs, and the policy opens nothing else. Repeat `--bucket` for each bucket with firewall or access logs. If your firewall logs go to CloudWatch, use `--log-group` with the group's name.

```
awaf permissions --bucket aws-waf-logs-shop --bucket shop-access-logs
```

Before you use the policy above:

- Put the name of the bucket with your access logs where it says `YOUR-ACCESS-LOG-BUCKET`. If you have no access logs, take out those two lines and the comma before each.
- If a log bucket uses its own KMS key, the role also needs `kms:Decrypt` on that key.
- `cloudfront:GetDistributionConfig` can read a CloudFront site's whole setup, including any secret headers it sends to your servers. awaf only uses the log settings from it. You can leave it out. awaf then skips the access logs and finds less, and `awaf watch` reports that it can't read them.

## 2. Make a report

```
awaf start
```

awaf looks up your firewall, which AWS calls a web ACL or a protection pack. If several of them save logs, it asks which one. It then lists the logs it found, how many days and how much it would copy, and the most the copying can cost at AWS's list price in US East. For logs in CloudWatch, AWS doesn't tell the size beforehand, so awaf says that the cost isn't known.

Then it asks. Type `y` to copy, `n` to stop, or a smaller number of days. It also asks once if [the AI check](AI.md) should look at the bursts. If something is missing, awaf stops and says what to do.

When it is done, it opens `awaf-report/report.html`. [How to read the report](REPORT.md).

| Option | What it does |
|---|---|
| `--firewall NAME` | Picks the firewall, if you have several |
| `--site NAME` | Picks the CloudFront distribution or load balancer, if the firewall protects several. Without it, awaf reports on the busiest |
| `--days N` | How many days to copy, from 4 to 90. Without it, 14, or 8 if the logs are over 10 GB or in CloudWatch |
| `--out FOLDER` | Puts the report in another folder than `awaf-report` |
| `--data FOLDER` | Puts the copied logs in another folder than `awaf-data` |
| `--summary FILE` | Also writes [a small file with counts only](REPORT.md#what-you-can-send-to-somebody) |
| `--no-ai` | Skips the AI check without asking |
| `--no-open` | Doesn't open the report in your browser |
| `--yes` | Copies without asking, and takes the first choice everywhere. The AI check stays off unless you name one |

## If you can't sign in to AWS from this computer

Copy the log files into one folder yourself and run:

```
awaf start FOLDER
```

If the folder's name has a space in it, put quotes around it. The folder can hold the firewall's logs, the access logs, or both, also in folders inside it. Leave the files as AWS wrote them. Firewall logs are `.log.gz` files. This needs no AWS access, and works with the network off.

To see it work first, use made-up logs:

```
awaf sample-logs
awaf start awaf-sample-logs --no-ai
```

They are firewall logs only, so the report says that it had no access logs, fingerprints or networks to go by. That is expected here.

## If your firewall doesn't save its logs yet

In the AWS WAF console, open your web ACL, find **Logging**, and turn it on with an S3 bucket whose name starts with `aws-waf-logs-`. Or use the command line:

```
aws wafv2 put-logging-configuration --logging-configuration ResourceArn=WEB_ACL_ARN,LogDestinationConfigs=arn:aws:s3:::aws-waf-logs-YOURNAME
```

For a CloudFront firewall, add `--region us-east-1`. AWS charges for storing the logs. Come back after 4 full days. More in [AWS's guide](https://docs.aws.amazon.com/waf/latest/developerguide/logging-s3.html).

The logs hold every request header, sign-in cookies too. On the same page, under **Redacted fields**, hide the query string and the `Cookie` and `Authorization` headers. awaf doesn't use them. It does need the page address (`UriPath`), the method and the `User-Agent` header, and also `X-Forwarded-For` or `CF-Connecting-IP` if another proxy sits in front.

## Turn on access logs, if you can

Access logs come from CloudFront or the load balancer, and show which requests failed. awaf finds more with them.

- For CloudFront, open the distribution, then **Logging**, **Add**, **Amazon S3**, and pick JSON as the output format. More in [AWS's guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging.html).
- For a load balancer, open it in the EC2 console, then **Attributes**, **Edit**, and turn on **Access logs**. The bucket needs a policy first, which [AWS's guide](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html) shows.

## Big sites

10 million requests took 7 minutes on a 16-core PC, with 4 GB of memory and 6 GB of free disk. awaf checks the free disk before it copies. If your logs are large, start with `awaf start --days 4`.

## What it costs

awaf is free. AWS charges a little for listing and reading files, and for copying data out of AWS once you pass the [100 GB that are free each month](https://aws.amazon.com/ec2/pricing/on-demand/). `awaf start` shows the size and the most it can cost before it copies. The AI check costs extra, see [its page](AI.md#what-it-costs).

## When you are done

`awaf-data` holds the copied logs (nothing, if you gave awaf your own folder), and `awaf-report/requests` lists the requests in each burst. Both have your visitors' addresses in them. Don't share them, and delete both folders when you are done.
