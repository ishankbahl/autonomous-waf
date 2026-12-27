# AWAF: alert and rule drafting for cloud firewalls

Home repo: autonomous-waf. Applies to: autonomous-waf unless noted.
`awaf start` reads one site's AWS WAF and access logs, on the user's own computer, and writes a report there. `awaf watch` does the same all the time, and sends messages.
It never changes anything in AWS.

### AWAF-BASELINE: Compare with the same site's past week
**Verification:** test

Each 10-minute window is compared with the 7 days before that day, for the same site only.

**Acceptance criteria:**
- Traffic from the day being scored is not part of its own baseline.
- A user agent sending its usual volume to its usual pages is not flagged.
- A day with hardly any requests in the log is not history: fewer than 300, and fewer than a twentieth of the busiest day's. The number of days an alert names leaves such days out.
- What a scanner did in the past week, and every burst people were told about, stays out of the usual traffic. A tool that attacked yesterday is still unusual today.
- Refused requests on a page people use are compared with the usual day and not with the busiest one. So guessing that grows from day to day does not become normal.
- A page that refuses many requests every day is not flagged for a few more.
- Forms sent to one page by 12 or more visitors are also flagged when there are more than ever in the past week and 10 times as many as on the usual day. A page that got its first forms this week has no usual day yet.

Known limits: an attacker who looks like a common browser and gets answers that look fine is not flagged while page requests grow to less than 20 times as many a day, or forms from fewer than 12 visitors to less than 3 times. Neither are refused requests that grow to less than about 1.8 times as many a day.

### AWAF-FLAG: Flag before any AI call
**Verification:** test

A window is flagged by plain arithmetic. If nothing is flagged, no reviewer is called.

**Acceptance criteria:**
- One client requesting many pages the site has never served is flagged: 8 different missing pages in ten minutes are enough.
- One visitor who is refused on many pages that people do read is flagged, even though the same requests with normal answers would not be.
- One user agent spread over many clients, one request each, is flagged.
- A quiet window gives no flags.
- A new version of a browser the site already sees is compared with that browser, not treated as new.
- When a name and a fingerprint fit a burst equally well, the burst is told by its name.
- One visitor who asks 30 times or more in ten minutes for missing pages is flagged, even when it is only one page and readers of the site are much busier.
- One visitor who loads or sends one page 100 times or more in ten minutes is flagged when nobody came near that in the past week. Below 100 that alone means nothing: a shopper who puts 30 things in a cart is left alone.
- A program with a name that is new to the site is flagged when it asks for twice as many pages in ten minutes as the busiest reader of the past week, and for 100 or more, even if all these pages exist. A browser's name is never flagged for that alone.
- Requests without a visitor address are flagged by their name, page or fingerprint, never as one visitor. No limit is suggested for them, because a limit counts by address.
- A big file fetched in pieces counts as one request, so watching a film is not flagged. For the same reason a flood made only of pieces of one file is not seen.

### AWAF-SPREAD: One attack from many addresses
**Verification:** test

An attack can come from hundreds of addresses, each with one or two requests. No address stands out then, but the crowd does.

**Acceptance criteria:**
- 12 or more visitors in ten minutes who share a name or a fingerprint that the site has not seen in the past week are flagged as one tool. 30 requests together are enough when they go to at most about 10 pages that people use. About 42 are needed when each of them is for another such page, because that looks more like readers.
- A new version of a known browser on many visitors is not flagged for that, and neither is its new fingerprint.
- A name seen on fewer than half of the past days, and never in such numbers, is still new.
- 30 or more forms sent to one page in ten minutes are flagged when that is 3 times as many as at any time in the past week.
- A new name on many visitors can be a rule of its own when at least half of their requests fail, or when they send about one request each to 12 or more different pages. In a log without answers, 8 or more pages that nobody asked for in the past week count as failing.
- When most of their requests get a normal answer, it can be the site's own new app, also when they only send forms. The name then gets a rule only together with pages that nobody read in the past week.
- A tool's name that was used before gets a rule only together with the page or the method of its forms. That takes 12 or more visitors who send nearly nothing but forms to one page, and a name that was used at least 10 times in the past week, hardly ever for that page.
- 12 or more visitors with fewer than 10 requests each get no rule and no limit when at least 90% of the requests came from a browser's name and got a normal answer: they behave like people who open a new page or form. The alert stays, with a note (AWAF-NOTES). A list of file names that attackers are known to ask for can still be a rule.
- When their name is no browser's name, a safe rule stays and the same note is next to it: real attacks look like that, and so does a new app of the site itself.
- A name that belongs to a browser, or that says it is a crawler, never gets such a rule. Every name that starts with Mozilla/ or Opera/ belongs to a browser, except one like "Mozilla/5.0 (compatible; Name/1.2)" that names no browser or engine.

Known limits: many visitors with a common browser name who send only a few forms each, no more than the page gets on a busy day, look like normal visitors. A fingerprint that a trained attacker showed on an earlier day is not new, because real browser updates reach people over several days.

### AWAF-SLOW: Guessing that stays small
**Verification:** test

**Acceptance criteria:**
- 30 or more forms sent to one page within an hour are flagged when that is 3 times as many as in that page's busiest hour of the past week, even if no ten minutes stand out.
- They count only from visitors for whom these forms are at least a third of all they ask for. Someone at work loads many pages between the forms.
- 30 or more forms sent under one name by 12 or more visitors within an hour are flagged when that is 3 times as many as in the busiest hour of that name's family in the past week. This also works on a busy page, or when the forms go to several pages. It is not used for a name whose visitors mostly read.
- 100 or more forms sent to one page within a day are flagged when that is 3 times as many as on that page's busiest day of the past week, and they still come at that pace in the last hour. These 24 hours reach into yesterday, so yesterday is not one of the days they are compared with. The page must have had forms in the past week, or they must come from 3 or more visitors: one person's long job is not guessing. This needs 3 known days, because fewer may hold no working day.
- A program with a new name, on one to three visitors, is also flagged when it takes up to an hour to ask for that many pages.
- Guessing that goes on for hours or days is one alert, also when a fast burst came first or midnight is in between.
- A longer burst says nothing new when earlier alerts already have 90% of its requests, so it is not added to them.
- Slow guessing does not hide behind a fast tool on the same page. When the rules and limits so far leave enough forms to be a burst of their own, those are compared with the earlier alerts, and get their own alert when these say too little about them.
- It stays out of the usual traffic of the next days.

Known limits: slower attacks, such as a few requests an hour for days, are mostly not seen. A guesser who loads 3 or more pages for each form is not counted, because people at work do the same. A program that copies pages over several hours, or under a browser's name, is not seen either. Many visitors with a new name who slowly read pages look the same as a new search engine, so they are not flagged.

### AWAF-NO-AI-RULES: AI text never reaches a rule
**Verification:** test

Rules are built by ordinary code. Every value comes from the logs. Reviewers return fixed fields only.

**Acceptance criteria:**
- Reviewer output with extra fields or out-of-range values is rejected, whichever way it was asked. That burst shows as not reviewed.
- The rule is the same whatever the reviewers' free text says.

### AWAF-CLAUDE-CODE: AI review through the person's own Claude Code
**Verification:** test

Only with `--claude-code`, or when the person picks it at the question. It starts the Claude Code program already on the computer, unchanged, with whatever sign-in its owner set up.

**Acceptance criteria:**
- Unless the person chose it, Claude Code is never started.
- It runs with no tools, plugins, hooks or project files. If it reports that a tool is on, its answer is dropped.
- Text from visitors goes in as the message, never on the command line.
- The addresses and passwords for messages are not passed on to it.
- The tool never reads or passes on a password or token, and never prints the account's email. It asks Claude Code which kind of sign-in is in use, and says if the questions may be billed instead of counting towards a Claude plan.
- AWS keys set in the terminal are not passed on, unless Claude Code is set to run through AWS.
- If Claude Code is missing, too old or not signed in, the run stops before anything is copied. If its sign-in ends later, the message, the report or the last lines printed say so and name the command that fixes it.
- It asks one question at a time, because several at once can sign the person out of Claude Code.
- It stops asking when a plan limit is 90% used. The report shows the other bursts as not reviewed, and the last lines printed say how many and why. In live watching it asks again after an hour.
- An answer that takes longer than 90 seconds is given up, and the program is ended with everything it started.

### AWAF-NO-AI-NEEDED: Complete with the AI off
**Verification:** test

The AI is off unless the person chooses it. Every command still does its whole job without it, and says plainly what was not checked.

**Acceptance criteria:**
- With no AI program and no connection, `demo` and `start` give every burst its own part in the report, its requests as a file, and a rule file when a safe rule was found.
- The rules and the request files are the same, byte for byte, as with the AI on.
- The report, the last lines printed and every message say that no AI looked at the bursts, so some may be normal traffic. None of them calls a burst an attack.
- `watch` sends every burst, marked as not confirmed, and says so when it starts. A day with nothing new is reported as "No new unusual bursts".
- `alerts`, `permissions` and `questions` never need an AI.

### AWAF-QUESTIONS: Read what would be sent, before anything is
**Verification:** test

`awaf questions` prints every question the AI reviewers would get about a burst, and sends nothing. It uses the built-in sample, or a folder of logs.

**Acceptance criteria:**
- It never starts Claude Code, opens a connection or asks an AI, whatever way of asking is chosen.
- For each way of asking, what it prints is the same, character for character, as what that way really receives.
- It prints the fixed instructions too.
- The fourth question depends on the first three answers. It shows which words can change, and every word that can be there.
- It says what the sign-in and the libraries add that it cannot show.

### AWAF-BEDROCK: AI review inside the person's own AWS account
**Verification:** test

Only with `--bedrock REGION`. The questions, the fixed answer fields and the time limit are the same as for the other two ways. Built to AWS's documentation and tested against a stand-in server. No real call to Bedrock has been made.

**Acceptance criteria:**
- Unless the person chose it, nothing is sent to Bedrock and `awaf permissions` does not mention it.
- The person names the region. Every question goes to that region, in the AWS account of the sign-in they picked. If the sign-in changes to another account later, nothing is sent.
- A Bedrock token left in the terminal is not used, because it could belong to another account.
- Before the first question it says which account and region are used, where AWS can answer the questions, and that AWS can keep them.
- A version of the model that can answer anywhere in the world is used only if the person names it.
- A model or profile that is not Claude, or an ARN from another region or account, is refused before anything is sent.
- `awaf permissions --bedrock REGION` adds the permission to ask that one model, and nothing else.
- No access, a wrong model, a limit, a timeout, an ended sign-in or an unusable answer leaves the burst marked as not reviewed, with the reason in plain words.
- `awaf watch` remembers the region, model and account.

### AWAF-RANK: A small model ranks the bursts
**Verification:** test

**Acceptance criteria:**
- Bursts are listed by a score from a small trained model, and that score goes into the final decision.
- It never drops a burst. It failed its preset mark as a filter (`bench/MODELS.md`).

### AWAF-CONFIRM: The AI decides what is an attack
**Verification:** test

With the AI check on, three reviewers answer, and a second small model turns their answers and the ranking score into one decision.

**Acceptance criteria:**
- Only a confirmed attack is sent as an alert. The others are listed after the confirmed ones in the report, and in the daily message.
- The reviewers are told that a page is new, and what share of the new pages worked. They are never told that the site lacks a page unless its status says so.
- A status that has not arrived yet is given as "unknown", never as zero failures. The shares count only the requests whose status is known, and that share is given too.
- A burst over a longer time than ten minutes is compared with the most in as long a time last week, and the reviewers are told so. They never get the peak of an hour as the peak of ten minutes.
- One missing answer still gives a decision. With two missing, the burst is "not reviewed".
- If the AI fails, is too slow, loses its sign-in or reaches its daily limit, the alert still goes out, marked "not confirmed".
- With the AI check off, every burst is sent, marked "not confirmed".
- The AI's explanation is written only for confirmed attacks, and never changes a rule.
- `awaf start` and `awaf watch` ask once whether to use the AI. No answer means no.

### AWAF-NETWORK: The visitor's network in rules
**Verification:** test

**Acceptance criteria:**
- When AWS logs the network number (ASN), a rule can use it. When it doesn't, nothing changes.
- It is not used when the site is behind another proxy.
- The report comes with a ready-made Count rule that makes AWS log it.

### AWAF-WATCH: Live watching finds the same bursts
**Verification:** test

**Acceptance criteria:**
- Logs fed in over time give the same bursts and rules as one run over all of them.
- A check reads only the log files it has not read yet.
- If 10 minutes of traffic cannot be checked, the 10 minutes after them still are.
- If the access logs cannot be read, the firewall logs are still checked.

### AWAF-LATE-LOGS: Late access logs still count
**Verification:** test

**Acceptance criteria:**
- When access logs arrive up to a day late, the 10 minutes they belong to are scored again.
- A burst that was already sent is not sent again.

### AWAF-RESTART: Stopping loses nothing
**Verification:** test

**Acceptance criteria:**
- After a restart, `awaf watch` goes on from where it was, and does not repeat a message it has saved as sent.
- `awaf watch --forget` deletes the kept logs.

### AWAF-ALERT: Messages to the places the person set up
**Verification:** test

**Acceptance criteria:**
- Slack, PagerDuty, email and any https address get the same facts: what happened, how serious it is, the rule, and how many normal requests it would have hit last week.
- Text from visitors shows as plain text, with no working links, mentions or formatting.
- At most 6 attack messages go out in an hour. The rest are counted in one line.
- A message that reached only some of the mail addresses is not sent again, and the refused ones are reported.
- PagerDuty gets no daily message.
- The terminal window shows every message whole, title included.

### AWAF-ALERT-SECRETS: Addresses and passwords stay private
**Verification:** test

**Acceptance criteria:**
- They are typed hidden or read from the environment, saved in a file only that person can read, and never printed, logged, or put in the report or an error note.
- Messages go over an encrypted connection only, and redirects are not followed.

### AWAF-SILENCE: It says when it can't watch
**Verification:** test

**Acceptance criteria:**
- Missing logs, a failed AWS sign-in, a full disk, a damaged log file, a report that could not be saved and a message that could not be sent are each reported once, and once more when fixed.
- A full disk, a closed terminal window or an open report file never stops the messages.
- `awaf watch --once` ends with exit code 1 if something was wrong.
- One message a day says it is still watching.

### AWAF-NO-IP: No visitor addresses in rules, prompts or messages
**Verification:** test

**Acceptance criteria:**
- A rule can only use user agent, method, path, connection fingerprint (JA4) and network number (ASN).
- The text sent to a reviewer or in a message has `[address]` in place of addresses.

### AWAF-REPLAY: No rule without a replay
**Verification:** test

**Acceptance criteria:**
- A rule that hits a known good bot in the past 7 days is rejected.
- A machine that anybody can rent at Amazon or Yandex Cloud does not count as DuckDuckGo's or Yandex's crawler, whatever name it uses.
- A rule that hits more than 0.01% of normal requests in the past 7 days is rejected.
- A rule on a user agent is replayed against every version of that browser, so a newly released version of a common browser is rejected.
- A name that asked for more than 10 different pages and nearly always got a normal answer is never a rule of its own, only together with pages that nobody read in the past week. It can be a program library, and other people's programs then have the same name. The replay cannot show that when none of them came in the past week.
- With under 7 days of logs, the result says how many days were used.
- A rule counts as covering a request only if AWS would match it. A request without a browser name is not covered by a rule on a browser name.

### AWAF-NOTES: What to check before believing an alert
**Verification:** test

Some ordinary things look like an attack. Each alert says so when one of them fits, next to the rule.

**Acceptance criteria:**
- With fewer than 3 full days of traffic before the burst, the note says how many there were.
- Many visitors with a few requests each and nearly only normal answers: the note says that it can be a new page, form or app of the site itself.
- A name that is new to the site and gets nearly only normal answers: the note says that it can be a search engine, a partner or a tool of the site's owner, and to find out who it is first.
- When the log has no answers, awaf can't tell such visitors from an attack. The rule or limit stays, and the note says that the log does not say how the site answered.
- When the same burst, or an earlier one that this advice would have counted too, was seen on other days, the note says how many bursts and on how many days, and that it can be a daily job of the site or a partner. It also says that the check against normal traffic can leave these bursts out.
- A note never holds a visitor's address.

### AWAF-PIECES: Rules on pieces of page names
**Verification:** test

**Acceptance criteria:**
- An attack that looks like a common browser can still get a rule, on the parts of page names that only the attack asks for.
- When it asks for the same pages as everybody else, it gets no such rule.

### AWAF-NAMES: One rule for well-known sensitive names
**Verification:** test

`awaf/sensitive_names.txt` lists names that scanners look for and readers don't, such as `.git/`. Names that this site needs are taken off before the rule is tested.

**Acceptance criteria:**
- One rule holds the whole list, so it also covers the next name on the list that somebody tries.
- Capitals are compared the way AWS does it: only A to Z.

### AWAF-QUIET: Careful on a quiet site
**Verification:** test

With fewer than 30,000 requests in the past week, a test without a single hit does not show that a rule is safe.

**Acceptance criteria:**
- No rule is made of page names alone, except the listed sensitive names.
- A visitor with a name the site never saw can get a low limit. One with a common browser name gets a limit only if most of the burst failed, and never under 100 requests.

### AWAF-LIMIT-SAFE: Limits are tested like rules
**Verification:** test

**Acceptance criteria:**
- A limit is offered only if it would have stopped at most 0.01% of the past week's normal requests.
- A limit that stops only a part of a burst is offered when nothing better is safe, if that part is at least half.

### AWAF-HOSTILE-TEXT: Log text is data
**Verification:** test

**Acceptance criteria:**
- User agents and paths go to reviewers JSON-quoted, cut to 160 characters, with control characters escaped.
- Addresses, emails, phone numbers (9 or more digits) and random codes (12 or more letters and digits) are blanked out of the text that goes to reviewers, also when they are hidden behind %-codes.
- Ordinary page names, dates and browser versions reach the reviewers unchanged.
- The tool says, before it asks the reviewers, that this does not catch everything.

Whether reviewers can be talked out of an alert is measured in `bench/`, not unit tested.

### AWAF-HOSTILE-FILES: A log file cannot make the tool do anything else
**Verification:** test

**Acceptance criteria:**
- A crafted CloudFront header line cannot add to a database command.
- While logs are read, the database cannot open a file outside the log folder and its own work file, reach a web address, install an add-on or undo these limits.
- Visitor text with script tags, formulas, database commands or terminal codes still gives a report. Nothing in it becomes a live part of the report page.
- The name of a file in a bucket never decides where its copy is saved.
- Reading a log folder changes nothing in it, and writes only to the report folder and the tool's own work file.
- Printed text cannot send control codes to the terminal. In the report page they are shown as `?`.

### AWAF-BROKEN-FILES: A broken log file is read or refused, never a crash
**Verification:** test

One visitor must not be able to stop the tool with an odd request, and nobody should think a file was checked when it was not.

**Acceptance criteria:**
- Every file in the log folder is read, or refused with one of the tool's own messages.
- A line that cannot be read, or whose clock is before 2006 or more than two days ahead, is left out. The report says how many there were.
- A file that is not an AWS log is left out. The report names it.
- Brackets, stars and question marks in a file or folder name never make the tool read another file, also when they are in the name of the log folder itself. On Linux and Mac, a file with such a name that cannot be opened because of a backslash in a name is refused by name.
- A gzip file is known by its content, not its name. Lines may end in any of the usual ways, also mixed in one file.
- A gzip file that cannot be unpacked or does not match its own checksum, a broken file of records joined on one line, or a file with a record over 16 MB stops `awaf start` with a message that names it. `awaf watch` leaves that file out and reads the others.
- Requests more than 30 days away from the rest do not stretch the period. The report says how many were left out.
- A browser name that is not valid text is kept as it stands in the log.
- `python tools/broken_files.py` makes damaged files from a printed seed and checks all this. A short run of it is part of the tests.

### AWAF-OFFLINE: No network unless asked
**Verification:** test

**Acceptance criteria:**
- `awaf demo` and `awaf start FOLDER` work with the network cut off.
- `awaf watch` sends messages only to the places the person set up.

### AWAF-CONNECTIONS: Every connection is on one page
**Verification:** test

`docs/NETWORK.md` lists every place awaf can connect to and every program it can start: when, what for, what is sent, and how to avoid it.

**Acceptance criteria:**
- Each command is run with every connection stopped and written down. A place or program that is not on the page fails the test, and so does a place on the page that was never tried.
- The page names each source file that can open a connection or start a program.
- The database cannot fetch a web address or an add-on, and nothing in a log can switch that back on.
- `python tools/network_calls.py` runs the same check and prints what each command tried to reach.

### AWAF-PACKAGE-LIST: What you install is on one list
**Verification:** test

Every build comes with a list of the packages awaf installs, in the CycloneDX format, made from `uv.lock`.

**Acceptance criteria:**
- The list names awaf itself with its version and the hash of the built file, and every other package with its version and file hashes.
- A list that lacks a package awaf asks for, or a version or hash, is refused. No list is written.
- The same build gives the same list, byte for byte.

### AWAF-SIGNED-BUILD: Anybody can check a build
**Verification:** manual

`.github/workflows/package.yml` does all of this on every push. It publishes no release and no package.

**Acceptance criteria:**
- Two builds of the same commit, from two folders, are the same byte for byte.
- GitHub signs the built files and the package list. The signature names this project, the workflow and the exact commit. No password or key of ours is involved.
- A file changed by one byte, and a signature from another workflow, fail the check.
- On Linux, Windows and Mac machines without a copy of this project, `awaf demo` runs from the built file and makes its report.

**Verification (manual):** open the last run of the `package` workflow for the commit. It must be green, with the notes Package list, Signature, Demo on Linux, Demo on Windows and Demo on Mac.

### AWAF-SCORECARD: Low marks are explained
**Verification:** test

`.github/workflows/scorecard.yml` runs the OpenSSF Scorecard, a public checklist for open source projects. The result is sent nowhere.

**Acceptance criteria:**
- Every score is printed with the reason Scorecard gives. A check it could not measure is called not measured.
- A check below 10 that has no row in `docs/SCORECARD.md` fails the run.

### AWAF-THREAT-MODEL: The threat model names its proof and its gaps
**Verification:** test

`docs/THREAT-MODEL.md` says how somebody could attack the tool, what stops them and what does not.

**Acceptance criteria:**
- Every part about an attack says what somebody could try, what stops it, how that is checked and what is not covered.
- Every requirement and every test that the page names exists.
- A part that names no test says so.

### AWAF-APPROVE: A person puts the rule in
**Verification:** manual

**Acceptance criteria:**
- The report shows each rule as text to copy. No code path sends a rule to AWS or anywhere else.
- Every rule is written with the Count action, so it stops nobody until a person changes it.

**Verification (manual):** search the code for network calls. Only the log reader (AWAF-READONLY), the optional AI reviewers and the message places (AWAF-ALERT) may make any.

### AWAF-READONLY: AWS is only read
**Verification:** test

**Acceptance criteria:**
- A call to AWS that is not on the fixed list of read calls is refused before it is sent. The one exception is asking the AI through Amazon Bedrock, and only when the person chose that.
- `awaf permissions` prints a policy with every call the tool makes and no others, and the README shows the same policy.

### AWAF-LOGS: AWS log files become one table
**Verification:** test

**Acceptance criteria:**
- AWS WAF logs, CloudFront logs (old and new style) and load balancer logs are read, alone or together.
- A request in both the firewall and access logs is counted once, matched by its ID, or by time, visitor and page when the IDs differ.
- Query text, cookies and other headers are never stored.
- Only whole days are scored.

### AWAF-JA4: Connection fingerprints
**Verification:** test

**Acceptance criteria:**
- An attack that uses a common browser name but its own fingerprint gets a rule on that fingerprint.
- A fingerprint that normal visitors use is never a rule.
- Fingerprints are ignored until the 7 days of history have them.

### AWAF-ONE-ALERT: One attack, one alert
**Verification:** test

**Acceptance criteria:**
- A scan over many new pages is one alert, not one for each page.
- A scan next to a bigger burst is one alert too.
- A scan over a few pages, by many addresses, is one alert when one rule covers it.
- Joining alerts never replaces a rule or a limit with nothing.
- A burst that would get word for word the same rule or limit as an alert of the past day joins that alert, also when the rule stops only a part of it.
- A burst under 50 requests that comes back within a week is the same alert. It never hides a far bigger one.
- An attack whose start was too small for any safe rule or limit is tried again when it is at least twice that size and bigger than ever. When there is safe advice then, that is a new alert.
- In live watching, an attack that goes on over many checks, or over a restart, is still one alert.
- In live watching, a later burst more than 5 times as big as the one already sent is a new alert. A report over past days lists it with the first one.
- A burst that was not sent stands for later ones like it for a day at most, and only while they are not more than twice as big.

### AWAF-AWS-JSON: Rules AWS accepts
**Verification:** test

**Acceptance criteria:**
- Each rule passes Amazon's own definition of a WAF rule.
- The AWS version hits the same requests as the rule that was replayed.
- A rule AWS cannot hold is not offered, and the next best rule is tried.

### AWAF-REPORT: One page that opens anywhere
**Verification:** test

**Acceptance criteria:**
- The page has no visitor addresses, and loads nothing from the internet.
- Text from visitors cannot run in the page, or as a formula in the saved request lists.
- A week with nothing unusual says so.
- Traffic that comes back within 7 days is not listed twice. Its alert says how often it came back.
- If it comes back later and gets no rule of its own, its alert points to the earlier rule that still counts it.
- A list that is cut short says so, and so does a saved request file.
- The live report keeps the past week.
- A run that is cut off leaves no page from an older run next to its files.

### AWAF-SCORES: A file that is safe to share
**Verification:** test

**Acceptance criteria:**
- `scores.json` has counts and the user's answers. It has no address, page, browser name or site name.

### AWAF-LIMIT: Compared with a plain rate limit
**Verification:** test

**Acceptance criteria:**
- The report says how much of each alert a limit of 50 failed requests in 5 minutes, then a 4-hour block, would have stopped.
- With no status codes in the logs, the report makes no such claim.

### AWAF-EASY-START: One command
**Verification:** test

**Acceptance criteria:**
- `awaf demo` makes a full report with no AWS account, and never replaces a real report.
- `awaf start` finds the firewall, site and logs, says what it will copy and how big it is, and asks before copying.
- Before it asks, it says what will be missing from the results and why, such as no access logs.
- A second run copies only what is missing.
- `awaf start` deletes its working database at the end, also when the run fails. `awaf watch` keeps its own until `--forget`.

### AWAF-MESSAGES: Every stop says what to do next
**Verification:** test

**Acceptance criteria:**
- Each missing piece (no sign-in, a sign-in program that does not work, no permission, logging off, no logs yet, too few days, full disk, a file in place of a folder, a folder name without quotes, a second `awaf watch` on the same folder, a damaged log file) gives a plain sentence and a next step, with no error trace.
- An unexpected error saves a note with the error type and code places only, and no log contents.

### AWAF-PROOF: Published results come from saved evidence
**Verification:** test

`tools/prove.py` prints what the project has shown and what it hasn't.

**Acceptance criteria:**
- A result measured on older code is refused, and the command to run again is named.
- Every mark is worked out again from the saved rows. A missed mark, or missing evidence, is never shown as done.
- A missed detection mark can only close as a limit after five different ideas, each with its own locked part, all listed in `bench/TRIES.md`, with the simple method that does as well named at the top of the README.

### AWAF-AI-BENCH: The reviewers are measured on moments and bursts anyone can check
**Verification:** test

`bench/busy.py` puts made-up harmless busy moments on top of real traffic and counts how many would be sent as an attack. `bench/old_bursts.py` asks today's reviewers about bursts whose answers were saved earlier.

**Acceptance criteria:**
- A moment goes through the same steps as real traffic: flagged, rule drafted, tried on old traffic, summarised. The reviewers see nothing extra.
- There are at least 60 final moments, at least 6 of each kind, and each kind says why it is hard. Practice moments are separate, on other days.
- The final moments are locked by their hash. A changed file is refused.
- A moment that is never flagged is counted apart from one the reviewers held back.
- Every old burst is rebuilt from its data. One that is not found again stops the comparison.
- Old and new answers are turned into a label the same way. The lower of the two old counts is the one to beat.
- Nothing is asked twice for the same question, and a changed instruction is asked again. A stopped run carries on later, and a result is saved only when every answer is in.
- `bench/busy.py` asks nothing unless told to.
