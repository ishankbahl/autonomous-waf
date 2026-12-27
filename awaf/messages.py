# Every message a person can get when something is missing: what is wrong, then the exact next step (2026-12-25)

SHARE_PERMISSIONS = "Run `awaf permissions` and send what it prints to whoever manages your AWS account. It only allows reading."
PROJECT = "https://github.com/ishankbahl/autonomous-waf"
BUG = f"This is a bug in awaf. Please report it: {PROJECT}/issues"


class Stop(Exception):
    def __init__(self, name, /, **facts):
        what, self.next = (t.format(**facts) for t in STOPS[name])
        self.name, self.what = name, what
        super().__init__(f"{what}\nNext: {self.next}")


def note(name, /, **facts):
    return {"name": name, "what": NOTES[name][0].format(**facts), "next": NOTES[name][1].format(**facts)}


STOPS = {
    "no_sign_in": ("You are not signed in to AWS on this computer.",
                   "Sign in the way you normally do for the AWS command line (`aws login`, or `aws sso login --profile NAME`), then run the same command. If you use a profile, add `--profile NAME`. If this computer has no `aws` command yet, install it first: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html. If you already have the log files, run `awaf start FOLDER` instead: that needs no sign-in."),
    "sign_in_expired": ("Your AWS sign-in has expired.", "Sign in again (`aws login`, or `aws sso login --profile NAME`), then run the same command."),
    "bad_sign_in_setting": ("Your AWS settings name a sign-in program or file that does not work.", "Look at `credential_process` and `web_identity_token_file` in the settings for your profile (`~/.aws/config`), then run the same command."),
    "no_profile": ("There is no AWS profile called {profile} on this computer.", "Run it again with `--profile` and one of these: {names}."),
    "no_profiles": ("There is no AWS profile called {profile} on this computer, and no others are set up.", "Set one up with `aws login`, `aws configure sso` or `aws configure`, then run the same command. If you already have the log files, run `awaf start FOLDER` instead: that needs no sign-in."),
    "no_key": ("The files in {place} are encrypted with a KMS key that your AWS sign-in cannot use.", "Ask the person who manages AWS to allow `kms:Decrypt` on that key for you, then run the same command."),
    "gone": ("{place} is not there any more.", "Run the same command again. It lists the files afresh."),
    "no_permission": ("Your AWS sign-in is not allowed to do {action}.", SHARE_PERMISSIONS),
    "no_firewall": ("There is no AWS WAF web ACL in account {account}.", "If the firewall is in another account, run the same command with `--profile NAME` and that account's profile. If you have none yet, make one in the AWS WAF console, turn on its logging, and come back after 4 full days."),
    "no_such_firewall": ("There is no web ACL called {name}.", "Run it again with `--firewall` and one of these: {names}."),
    "many_profiles": ("There are several AWS profiles on this computer.", "Run it again with `--profile` and one of these: {names}."),
    "many_firewalls": ("Several web ACLs save their logs.", "Run it again with `--firewall` and one of these: {names}."),
    "same_name": ("Several web ACLs are called {name}, and each saves its logs: {names}.", "Say which one with its ARN, after `--firewall` or as `web_acl` in the settings file: {arns}."),
    "no_connection": ("This computer could not reach AWS.", "Check the internet connection, and the company VPN or proxy if there is one. Then run the same command again."),
    "aws_error": ("AWS answered {action} with an error: {code}.", "Run the same command again. If it keeps happening, copy the logs to a folder yourself and run `awaf start FOLDER`."),
    "logging_off": ("The web ACL {acl} does not save its logs, so there is nothing to read yet.",
                    "Turn logging on: AWS WAF console, open {acl}, Logging, and send the logs to an S3 bucket whose name starts with aws-waf-logs-. Come back after 4 full days (8 is better) and run `awaf start` again."),
    "firehose": ("The web ACL {acl} sends its logs through Firehose ({stream}), and this tool cannot tell where they end up.",
                 "Find the S3 bucket that Firehose stream writes to, copy the last 14 days with `aws s3 sync s3://BUCKET/PATH awaf-logs`, then run `awaf start awaf-logs`."),
    "no_logs_in_bucket": ("Logging is on for {acl}, but there are no log files for the last {days} days in {place}.", "If logging was only just turned on, come back after 4 full days. Otherwise check in the AWS WAF console where {acl} sends its logs."),
    "no_folder": ("The folder {folder} does not exist.", "Check the spelling, or drag the folder onto this window to paste its full path."),
    "extra_words": ("`awaf {command}` takes one folder, but got more words after it: {extra}.", 'If the folder name has a space in it, put quotes around it: awaf {command} "{whole}"'),
    "file_in_the_way": ("There is a file called {folder} here, and the made-up logs need a folder with that name.", "Rename that file or move it, then run `awaf {command}` again."),
    "file_not_folder": ("{folder} is a file, not a folder.", "Put the log files in a folder, and run `awaf {command}` with the name of that folder."),
    "no_files": ("There are no AWS log files in {folder}.", "Put the AWS WAF log files (.log.gz) in it. CloudFront or load balancer access logs also work, alone or beside them."),
    "damaged_files": ("Some log files are damaged, only partly copied, or packed in an unusual way: {files}.", "Copy them again, unpack them or delete them, then run it again."),
    "only_parquet": ("The log files in {folder} are Parquet files, which this tool cannot read.", "In the log delivery settings, choose JSON as the output format, or ask for the AWS WAF logs instead."),
    "no_such_site": ("The logs have no site called {site}.", "Run it again with `--site` and one of these: {names}."),
    "no_visitor_requests": ("The logs only have requests the firewall already stopped, so there is no normal traffic to compare with.",
                            "Check the logging filter in the AWS WAF console: it must also keep allowed requests. Come back after 4 full days."),
    "too_few_days": ("The logs cover {have} full days. At least {need} are needed: {history} to learn what is normal and 1 to check.", "If older logs exist, add `--days` to `awaf start`, or put their files in the folder you named. Otherwise come back when there are {need} full days."),
    "wrong_shape": ("The first files from {place} do not look like AWS logs.", "Check that nothing rewrites the files after AWS saves them. If they were converted, use the original files."),
    "disk_full": ("There is not enough free space: the logs need about {need} and {folder} has {free}.", "Free some space, run it with `--days 8`, or pick another drive with `--data FOLDER`."),
    "file_in_use": ("Another run is still using {folder}.", "Wait for it to finish, or pick another folder with `--data FOLDER`."),
    "no_copied_logs": ("There are no copied logs in {folder} yet.", "Run `awaf start` first, which copies them, or name a folder of AWS WAF logs: `awaf rules FOLDER`."),
    "many_copied_logs": ("There are copied logs of several firewalls.", "Say which ones to read: `awaf rules FOLDER`, with one of these folders: {names}."),
    "no_rules_in_logs": ("These are access logs, and only the firewall logs say which rule matched a request.", "Add the AWS WAF log files to the folder, or run `awaf start`, which copies them."),
    "bad_alert_file": ("{file} cannot be read. It holds where your alerts go.", "Delete that file, then run `awaf alerts` to set it up again."),
    "bad_alert_setting": ("The setting {names} cannot be used: {why}", "Fix it, or remove it and run `awaf alerts` instead."),
    "no_places": ("No place for alerts is set up yet.", "Run `awaf alerts` in your own terminal."),
    "no_terminal": ("This asks for secrets, so it only runs in a terminal where you can type.", f"Open a terminal yourself and run `awaf alerts` there. On a server, set the AWAF_ settings instead: {PROJECT}/blob/main/docs/WATCH.md"),
    "wrong_account": ("You are signed in to AWS account {now}, but this watcher was set up for {account}.", "Sign in to {account}, or use the profile for it: `awaf watch --profile NAME`."),
    "many_watched": ("Several firewalls are set up here: {names}.", "Say which one: `awaf watch --firewall NAME`."),
    "other_site": ("This watcher was set up for {have}, not {site}.", "Run `awaf watch --forget` first, or use another folder: `--data FOLDER`."),
    "kept_no_space": ("There is no free space left to open the kept logs in {folder}.", "Free some space, then run it again."),
    "kept_closed": ("The user that runs awaf may not open or change the kept logs in {folder}.", "Give that user the right to read and write there."),
    "kept_breaks": ("The kept logs in {folder} are damaged for the second time in a day.", "The disk may be failing. Check it, or use a folder on another disk. awaf tries to mend it again after a day. To start afresh now, run `awaf watch --forget`, then `awaf watch`."),
    "json_needs_yes": ("With a log of JSON lines, awaf cannot ask questions.", "Add `--yes`, or `copy_without_asking = true` in the settings file. It then copies the past week of logs without asking."),
    "kept_newer": ("The kept logs in {folder} were saved by a newer version of awaf.", "Use that version again, or start afresh with `awaf watch --forget`."),
    "kept_not_opened": ("The kept logs in {folder} could not be opened: {why}.", "The file was not changed. Check the disk it is on, and how many files this user may have open."),
    "kept_damaged": ("The kept logs in {folder} cannot be opened. The file seems to be damaged.", "Delete them with `awaf watch --forget`, then run `awaf watch` again. It copies the past week again and goes on from there."),
    "watch_running": ("Another `awaf watch` is already running for {name}.", "Leave that one running, or stop it first with Ctrl+C."),
    "no_settings_file": ("The settings file {file} cannot be read ({why}).", "Check the file's name, and that this user may read it. The name is the one you typed, or the one in the variable AWAF_SETTINGS."),
    "settings_not_toml": ("The settings file {file} is not written the way TOML needs it: {why}.", "Correct that place. Text goes between quotes. Write Windows folders with / instead of \\."),
    "bad_settings": ("The settings file {file} has {count}:\n{list}", "Correct them, then check the file with `awaf settings FILE`. Nothing was read from AWS."),
    "no_such_block": ("No firewall in the settings file is called {name}. It has: {names}.", "Give one of these names after `--firewall`."),
    "one_firewall_only": ("`--site` and `--profile` only fit one firewall, and the settings file has several: {names}.", "Add `--firewall NAME` to pick one, or write the site and the profile into the file."),
    "copy_said_no": ("Nothing was copied.", "Run `awaf {command}` again when you are ready, or `awaf demo` to see what the result looks like."),
    "copy_failed": ("Copying stopped after {done} of {total} files: {why}.", "Run the same command again. It carries on where it stopped."),
    "no_ai_sign_in": ("The AI reviewers need a Claude API sign-in, and none works on this computer.", "Run `ant auth login`, or set ANTHROPIC_API_KEY, or run without `--ai`. How to: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart"),
    "no_claude_code": ("`--claude-code` needs the Claude Code program, and it is not on this computer.", "Install it (https://code.claude.com/docs/en/setup), run `claude` once to sign in, or run without `--claude-code`."),
    "no_claude_code_sign_in": ("Claude Code is not signed in on this computer.", "Run `claude auth login`, or run without `--claude-code`."),
    "old_claude_code": ("The Claude Code on this computer did not answer as expected, most likely because it is an older version.", "Run `claude update`, or run without `--claude-code`."),
    "bedrock_name_model": ("In {region}, Amazon Bedrock only has {model} in a version that can answer in any AWS region in the world, so awaf does not pick it for you.", "If that is fine, add `--bedrock-model global.{model}`. If the questions have to stay in the US or Canada, use `--bedrock` with one of these: {regions}."),
    "bedrock_not_claude": ("{model} is not the name of a Claude model on Amazon Bedrock.", "Use a model ID with `anthropic.` in it, or the ARN of an inference profile, or leave out `--bedrock-model`."),
    "bedrock_other_region": ("{model} is not in {region}.", "Give `--bedrock` the region that is in the ARN, or leave out `--bedrock-model`."),
    "bedrock_other_account": ("You are signed in to AWS account {now}, but the AI questions were set up for account {account}. Nothing was sent.", "Sign in to {account}, or use the profile for it: `--profile NAME`."),
    "no_ai": ("The AI reviewers need an extra package that is not installed.", "Run the install command again with `--with anthropic` added, or run without `--ai`."),
}

NOTES = {
    "short_history": ("Only {days} days of history were available for the first days checked, instead of 7.", "Expect more false alarms. Run it again when there are 8 or more full days."),
    "filtered": ("The firewall is set to keep only some of its logs.", "Results only cover what was kept. To see everything, remove the logging filter in the AWS WAF console."),
    "redacted": ("The firewall hides {fields} in its logs.", "awaf reads these, so it will miss some attacks and suggest fewer rules. If your policy allows it, stop hiding them in the AWS WAF console. Keep hiding everything else you hide: awaf doesn't use it."),
    "no_access_logs": ("There are no access logs, so the tool cannot see which requests failed.", "It still works, but misses some attacks and cannot compare with a failed-request limit. Turn on access logs for the CloudFront distribution or load balancer to fix both."),
    "access_logs_closed": ("The access logs were skipped. {why}", "Results are better with them. Run `awaf permissions` to see what is needed."),
    "access_parquet": ("The access logs of {site} are Parquet files, which this tool cannot read.", "Choose JSON as the output format in its log delivery settings, then run this again after 4 full days."),
    "some_status": ("Only {share} of requests could be matched with the access logs.", "The rest count as not failed. Check that both kinds of log cover the same days."),
    "only_access_logs": ("There are no firewall logs, only access logs.", "Copying the AWS WAF logs too adds connection fingerprints, which catch attacks that copy a normal browser name."),
    "alb_only": ("These are load balancer logs. If CloudFront or another proxy sits in front, every visitor looks like that proxy.", "In that case use the CloudFront logs instead."),
    "no_ja4": ("These logs have no connection fingerprints (JA4).", "You do not need to do anything. The report still works, but an attack that copies a normal browser name is shown without a rule. AWS only writes them in the firewall logs, for secure (HTTPS) connections to CloudFront and load balancers."),
    "no_networks": ("These logs do not say which network each visitor came from, so no rule can use it.", "If you want that, paste the rule in rules/awaf-log-networks.json into your web ACL once. It only counts, and AWS starts to log the networks when a rule looks at them."),
    "ids_differ": ("The firewall logs and access logs use different request ids, so they were matched by time, visitor and page.", "Nothing to do. Please mention this when you send back your scores."),
    "proxy": ("Cloudflare is in front of this site. A request from its published addresses counts for the visitor in its CF-Connecting-IP header. Connection fingerprints and networks are ignored, because they would be Cloudflare's own.", "Let nobody but Cloudflare reach your site, with Cloudflare Tunnel or with Authenticated Origin Pulls and your own certificate. Somebody who reaches it another way can make up that header."),
    "proxy_open": ("Cloudflare is in front of this site, but {n} came in without it. Somebody who goes around Cloudflare can make up the address that AWS would count, so awaf gives no limits. It ignores connection fingerprints and networks, because they would be Cloudflare's own.", "Let nobody but Cloudflare reach your site, with Cloudflare Tunnel or with Authenticated Origin Pulls and your own certificate. Then run awaf again on logs from after that."),
    "proxy_cloudfront": ("CloudFront is in front of this firewall. A request from its published addresses counts for the last address in the X-Forwarded-For header, which CloudFront adds. AWS would count the first one, which a visitor can make up, so awaf gives no limits. It ignores connection fingerprints and networks, because they would be CloudFront's own.", "Put a web ACL on the CloudFront distribution itself and give awaf its logs. There AWS sees every visitor's own address."),
    "proxy_unknown": ("Most requests came through another proxy, and awaf can't tell which one from its address. So it counts the address that connected, which may be the proxy's own.", "Don't block that address if many visitors share its address. If the proxy is CloudFront, the logs of a web ACL on the distribution itself give better results."),
    "gaps": ("The logs have {hours} hours with no requests at all.", "If the site was up, some log files are missing. Copy them and run it again."),
    "other_sites": ("The logs cover {n} sites. This report is about {site}, the busiest.", "For another one, run it again with `--site NAME`: {names}."),
    "no_wholly_new": ("Nothing unusual was found.", "That is a normal result for a quiet week. Your scores are still useful."),
    "blocked_already": ("Your firewall already stopped {n} requests. They are left out, because they are already dealt with.", "Nothing to do."),
    "unread_files": ("{n} in the log folder could not be read as AWS logs and were left out: {names}.", "If one of them should be a log, copy it again and run this again."),
    "unread_lines": ("{n} in the log files could not be read and were left out of the count.", "A few are harmless. If there are many, copy the log files again."),
    "far_away": ("{n} came more than {days} days before or after the rest and were left out.", "To check those days, put their log files in a folder of their own."),
    "partial_days": ("Days that were not complete were left out.", "Nothing to do."),
}
