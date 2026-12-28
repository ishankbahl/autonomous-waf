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
- Refused requests on a page people use are compared with the usual day and not with the busiest one: 30 in ten minutes are flagged when that is 10 times as many as on the usual day. So guessing that grows from day to day does not become normal.
- A page that refuses many requests every day is not flagged for a few more.
- Forms sent to one page by 12 or more visitors are also flagged when there are more than ever in the past week and 10 times as many as on the usual day. A page that got its first forms this week has no usual day yet.

Known limits: an attacker who looks like a common browser and gets answers that look fine is not flagged while page requests grow to less than 20 times as many a day. Neither are forms or refused requests that grow to less than about 1.8 times as many a day, or most forms from fewer than 12 visitors before there are 100 a day (AWAF-SLOW).

### AWAF-FLAG: Flag before any AI call
**Verification:** test

A window is flagged by plain arithmetic. If nothing is flagged, no reviewer is called.

**Acceptance criteria:**
- One client requesting many pages the site has never served is flagged: 8 different missing pages in ten minutes are enough. A reader who meets 8 broken links among as many pages that work is not flagged on a site where others read much more.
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
- A new name on many visitors can be a rule of its own when at least half of their requests fail, or when they send about one request each to 12 or more different pages. That share goes by the requests whose answer code is known. When fewer than 10 are, 8 or more pages that nobody asked for in the past week count as failing.
- When most of their requests get a normal answer, it can be the site's own new app, also when they only send forms. The name then gets a rule only together with pages that nobody read in the past week.
- A tool's name that was used before gets a rule only together with the page or the method of its forms. That takes 12 or more visitors who send nearly nothing but forms to one page, and a name that was used at least 10 times in the past week, hardly ever for that page.
- 12 or more visitors with fewer than 10 requests each get no rule and no limit when at least 90% of the requests came from a browser's name and got a normal answer: they behave like people who open a new page or form. The share is worked out over the requests whose answer code is known, and at least 10 of them have to be. The alert stays, with a note (AWAF-NOTES). A list of file names that attackers are known to ask for can still be a rule.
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
- A new name on 12 or more visitors that sends 20 or more requests within a day is flagged when at least 8 in 10 of them are for missing pages that nobody asked for in the past week, even if no ten minutes stand out. The name must still be in use in the last hour. This is looked at once an hour. A name that sent 30 or more requests in some ten minutes of that day is left to the check of those ten minutes, so one burst is not told twice.
- A program with a new name, on one to three visitors, is also flagged when it takes up to an hour to ask for that many pages.
- Guessing that goes on for hours or days is one alert, also when a fast burst came first or midnight is in between.
- A longer burst says nothing new when earlier alerts already have 90% of its requests, so it is not added to them.
- Slow guessing does not hide behind a fast tool on the same page. When the rules and limits so far leave enough forms to be a burst of their own, those are compared with the earlier alerts, and get their own alert when these say too little about them.
- It stays out of the usual traffic of the next days.

Known limits: slower attacks, such as a few requests an hour for days, are mostly not seen. A guesser who loads 3 or more pages for each form is not counted, because people at work do the same. A program that copies pages over several hours, or under a browser's name, is not seen either. Many visitors with a new name who slowly read pages that exist look the same as a new search engine, so they are not flagged.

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
- It is told not to save the questions on the computer.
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
- Where the report or the terminal says how to turn the AI on, it also says that this sends a short summary of each burst, and to whom: Anthropic, or Amazon with `--bedrock`.
- `watch` sends every burst except small ones (AWAF-SMALL), marked as not confirmed, and says so when it starts. A day with nothing new is reported as "No new unusual bursts".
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
- For a small burst (AWAF-SMALL) it says that nothing is sent about it.

### AWAF-BEDROCK: AI review through the person's own AWS account
**Verification:** test

Only with `--bedrock REGION`. The questions, the fixed answer fields and the time limit are the same as for the other two ways. Built to AWS's documentation and tested against a stand-in server. No real call to Bedrock has been made.

**Acceptance criteria:**
- Unless the person chose it, nothing is sent to Bedrock and `awaf permissions` does not mention it.
- The person names the region. Every question goes to that region, in the AWS account of the sign-in they picked. If the sign-in changes to another account later, nothing is sent.
- A Bedrock token left in the terminal is not used, because it could belong to another account.
- Before the first question it says which account and region are used, where AWS can answer the questions, and that AWS can keep them.
- Nothing awaf shows says that the questions stay inside the person's account. They go to AWS.
- `docs/AI.md` says for each way of asking who gets the questions, how long they are kept and if they can be used for training, with links to the companies' own pages and the day those were read.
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
- The reviewers are told how the visitors behaved, in numbers and shares only: how many there are when told apart by address and browser name, how many browser names they used, how many requests each sent, what share of the requests came with a browser name seen in the days before, what share of everything they asked for was a page's own images, styles and scripts, how many were refused (401 or 403), and what share of those then got in to the same page.
- A file counts as a page's own only when it worked, because scanners ask for made-up names that end the same way.
- Each of these is "unknown" when it can't be known: no status has arrived, or there are no days before. The share that got in needs at least 5 refused visitors, because one guesser who gets in looks like one person who mistyped.
- The reviewers are told what a strong, fair or weak case means, that any of these numbers can be faked, and that no single one settles it.
- One missing answer still gives a decision. With two missing, the burst is "not reviewed".
- When the attack reviewer itself finds the case for an attack weak or missing, the burst is never confirmed. At most it is "unclear".
- A partner's tool and a stranger copying the site look the same in logs when at most 10 addresses on at most 2 networks only read (GET or HEAD), at least half the requests are for different pages, and at least 4 in 5 worked. If the attack reviewer calls that scraping, the burst is at most "unclear", unless the damage reviewer says the harm is high, such as private records read one by one. This never applies when a visitor was refused (401 or 403), because pages that refuse people aren't public. It also never applies when a status is missing for more than 1 in 10 requests, or when earlier bursts are linked to this one.
- When such a burst is "unclear", only the owner can say whose tool it was. So the daily message asks "Is this yours?", with how many addresses read how many different pages, how long it took, when it began, and its number in the report. It names no address. At most 3 bursts get a line of their own, and the others are named by number. The burst in the report asks the same. A burst saved by an older version, without these numbers, gets no question.
- When answer codes come after the AI check, a burst that was not confirmed takes them over. The question about it is then asked in the first daily message after its codes are in, and in one daily message only, also when an earlier daily message already named the burst.
- If the AI fails, is too slow, loses its sign-in or reaches its daily limit, the alert still goes out, marked "not confirmed".
- With the AI check off, every burst except small ones (AWAF-SMALL) is sent, marked "not confirmed".
- The AI's explanation is written only for confirmed attacks, and never changes a rule.
- `awaf start` and `awaf watch` ask once whether to use the AI. No answer means no.

### AWAF-WAIT-FOR-CODES: No verdict on a page reader before its answer codes
**Verification:** test

CloudFront delivers its access logs, with the answer codes, up to an hour or more after the firewall logs. Without them the reviewers can't tell somebody who reads pages from a scanner, and a harmless reader could go out as a confirmed attack. So `awaf watch` waits for them, and only for this kind of burst.

**Acceptance criteria:**
- A burst waits when only its answer codes are missing for the question "Is this yours?" (AWAF-CONFIRM): few addresses on few networks, mostly different pages, only GET and HEAD, and a status for fewer than 9 in 10 requests. The codes that are known must not rule the question out already.
- It waits only when the AI check is on and this site's access logs normally come. If they can't be read, or the newest ones are more than 25 hours older than the firewall logs, nothing waits.
- When the codes are in, the AI is asked once, with them. At most 60 minutes after the burst was first found, it is asked with what is known by then. The message and the report then say that the codes were missing.
- All other bursts are judged and sent as if the waiting one were not there, also those from the same 10 minutes. A small burst (AWAF-SMALL) doesn't wait, because the AI isn't asked about it. If it grows and is no longer small, it can wait from then on, and stays listed as small until it is judged.
- While it waits, a burst has no number and is not in the report. The log says that it waits.
- A waiting burst survives a restart, a stop in the middle of a check, a stop of more than a day, and damaged state that is made again (AWAF-MEND). The 60 minutes go on while awaf is off.
- When newer logs change a waiting burst so much that the detector no longer finds it, it is still judged.

### AWAF-NETWORK: The visitor's network in rules
**Verification:** test

**Acceptance criteria:**
- When AWS logs the network number (ASN), a rule can use it. When it doesn't, nothing changes.
- It is not used when the site is behind Cloudflare or CloudFront, because it would be the proxy's network.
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
- `awaf watch --forget` deletes the kept logs, also a file that was put aside as damaged and the copies left by a start that was cut off. It does so too when a file that was put aside is all that is left. It names copied logs that no watch uses, and leaves them. With several firewalls it needs `--firewall NAME`, so it never deletes more than one.
- State saved by version 0.2.0 still loads: its bursts, rules and answers stay as they were, and a burst it already sent is not sent again.
- Limits, pieces of page names, listed names and the parts of a longer attack are the same after a restart.

### AWAF-ALERT: Messages to the places the person set up
**Verification:** test

**Acceptance criteria:**
- Slack, PagerDuty, email and any https address get the same facts: what happened, how serious it is, the rule or limit, how many normal requests it would have hit last week, and how much of the burst it covers.
- With no safe rule or limit, the message says so, and why the closest one was not safe. If the only reason is that the visitors look like normal readers, it says that, how many normal requests the rule would have hit, and what to do next.
- Text from visitors shows as plain text, with no working links, mentions or formatting.
- At most 6 attack messages go out in an hour. The rest are counted in one line.
- A message that reached only some of the mail addresses is not sent again, and the refused ones are reported.
- The daily message gives a burst the same start time as the report does.
- PagerDuty gets no daily message. A problem is closed there under the name it was opened with, also when the firewall has a new name since.
- The terminal window shows every message whole, title included.

### AWAF-SMALL: Small bursts are listed, not sent
**Verification:** test

A small burst has fewer than 50 requests, no safe rule or limit, and no earlier burst whose rule still counts it. There is little to do about it, so it interrupts nobody.

**Acceptance criteria:**
- No message is sent for it, and no AI is asked about it.
- The daily message counts small bursts and names each one. The report has them in a short list of their own at the end.
- When later logs make it bigger, or make a rule or limit possible, it is sent like any other burst.
- The first message of `awaf watch` says that small bursts are not sent.

### AWAF-LIMIT-ADVICE: A limit when no rule is safe
**Verification:** test

Some attacks look like normal visitors in every way but their speed. For those the tool can suggest a limit on requests from one address. AWAF-PROXY says which address that is.

**Acceptance criteria:**
- The message and the report say the limit in plain words: how many requests, in how many minutes, on which pages, and which pages are not counted.
- They say how many normal requests would have been over it, and what share of the burst came from visitors who went over it. A limit that reaches only a part of the burst is described that way.
- The report gives the JSON file for AWS, which only counts.
- The reviewers get the same figures for a limit as for a rule, and no address.
- When AWS can't count the address that the replay counted, no limit is given. The message and the report say why, and what to do next.

### AWAF-STAGES-SHOWN: A longer attack is shown as one
**Verification:** test

The detector doesn't link bursts yet, so nobody sees this today. Before it does, `docs/AI.md` and the notice before the AI check must say that the times and counts of earlier bursts are sent too. Then each part has a time, a size, a role (looking around, guessing, using what it found) and the reasons why it belongs.

**Acceptance criteria:**
- The message says when the attack began and lists its last 5 parts in order of time.
- The report shows every part, and links to those that have their own place in it.
- The reviewers and `awaf questions` get the earlier parts, 10 at most, with a note that a link alone never proves an attack.
- The message and the report say that the link is likely, not proof.
- No part shows a visitor address. Text from visitors in a reason is treated like all other text from visitors.

### AWAF-ALERT-SECRETS: Addresses and passwords stay private
**Verification:** test

**Acceptance criteria:**
- They are typed hidden or read from the environment, saved in a file only that person can read, and never printed, logged, or put in the report or an error note.
- Messages go over an encrypted connection only, and redirects are not followed.

### AWAF-SILENCE: It says when it can't watch
**Verification:** test

**Acceptance criteria:**
- Missing logs, a failed AWS sign-in, a full disk, a damaged log file, a report that could not be saved and a message that could not be sent are each reported once, and once more when fixed.
- Firewall logs count as missing when the newest line is older than one hour, or than three times the longest quiet time of the past week if that is more.
- A full disk, a closed terminal window, a log that takes no more lines or an open report file never stops the messages. Once the log takes lines again, it says that some are missing.
- `awaf watch --once` ends with exit code 1 if something was wrong.
- One message a day says it is still watching.

### AWAF-SETTINGS: One file says how to watch
**Verification:** test

`awaf watch --settings FILE`, or the variable `AWAF_SETTINGS`, names a TOML file. No file is looked for by itself, so a file somebody leaves in the folder changes nothing.

**Acceptance criteria:**
- The file can hold everything `awaf watch` can be told: the firewalls, one block each with a name, a sign-in profile and a site, the folders, the AI choice, memory and threads, the form of the log, findings and metrics.
- It is checked whole before the first AWS call. All mistakes are shown at once, each with its place in the file and what to do.
- An unknown word, a value of the wrong kind, a firewall listed twice, two firewalls that share a folder, and a variable that is not set are such mistakes.
- It never holds a secret. It names the variable that holds a Slack or webhook address or a PagerDuty key. An address typed in its place is refused, and the text does not repeat it.
- `awaf settings FILE` only checks the file, for a build pipeline. It ends with exit code 0 or 1, needs no AWS sign-in and no secrets, and lists the variables that must be set where awaf runs. For each firewall it shows every place messages go to and where that place comes from, also those from `AWAF_...` variables and from `awaf alerts`, which are used as well.
- Nothing in the file is ignored in silence. The PagerDuty host counts wherever the key comes from, and is a mistake without a key. A profile that was taken out of the file is not used any more.
- What is watched is never a guess, with a file or with `--yes`: when two web ACLs have the name, or several web ACLs or profiles fit, awaf stops and lists them.
- Words on the command line win over the file. With `--firewall`, only the variables of that firewall must be set. Without a file everything works as before.
- The example in `docs/SETTINGS.md` is a file awaf takes, and the page names every word a file can have.

### AWAF-SEVERAL: Several firewalls and accounts in one run
**Verification:** test

**Acceptance criteria:**
- Each firewall has its own normal traffic, its own answer about what is in front of it, its own saved state, its own report and its own messages. Every message names the firewall, and the account if the file gives it a name.
- They are checked one after another, and only the one being checked is open, so the memory needed does not grow with their number.
- What is normal is worked out as often as with one firewall: once a day, and at most once an hour when late logs change it. Between two checks it lies in the saved state, and goes when the visits it came from go. A new start works it out again.
- A firewall that fails (sign-in ran out, no logs, damaged state) is told in a message and tried again at the next check. The others are checked as always.
- A firewall that could not be set up at the start is set up later, when the cause is gone, and a message says so. If none could be set up, awaf stops with exit code 1 and says why for each.
- awaf sends no message about its very first start, because something that starts it again every minute would send one each time. With a settings file and a data folder that is kept, one message comes at the second start in a row that fails for the same reason. It says that awaf has stopped, and another one follows when it works again.

### AWAF-HEALTH: One command says if the watching works
**Verification:** test

**Acceptance criteria:**
- `awaf health` prints one plain line for each firewall. Exit code 0 means that the logs of every firewall were read in the last 30 minutes, or in the time given with `--late MINUTES`. 3 means late, 4 never checked, 5 damaged, 6 not running. With several problems the highest number counts.
- The exit code is also 3 when awaf runs and reaches AWS, but attacks can go by without a message: no new firewall log line for longer than the limit of AWAF-SILENCE, or an error inside awaf while it looks for bursts. It turns 3 at the second check in a row, the same moment the message about it is sent, and stays 3 until that is over, also after a restart. The line says what is wrong, what to do next and when it began. `--late` does not change this.
- A quiet site is not a problem: until that limit the exit code stays 0.
- Other open problems, such as access logs that no longer come or a report that could not be saved, are named in the line and leave the exit code as it is.
- A place that refuses messages stays an open problem in the line until a message arrives there. When that lasts longer than the same 30 minutes, the exit code is 3.
- It reads small files that `awaf watch` writes. It uses no network and no AWS sign-in, and works while `awaf watch` runs.
- With `--running` it only asks if `awaf watch` itself still works, because a restart does not fix an AWS sign-in. It stays 0 when the logs stopped or awaf ran into an error, so nothing restarts awaf again and again for that. The container's health check uses this. A round may take 30 minutes, counted from the end of the one before or from the start. It may take 3 hours when there are days of logs to read: a copy of the past week, and the first check after a start when the logs were never read or last read more than a day ago.
- `awaf health` and `awaf health --running` also work for someone who may only read the folder, such as a monitor with a read-only mount.

### AWAF-MEMORY: Memory and threads can be limited
**Verification:** test

**Acceptance criteria:**
- `--memory` and `--threads`, or the settings file, set what the database may use. A value it cannot work with is refused at the start.
- Without them, awaf takes half of the memory the container or the computer has, but never less than 500 MB, and never more than 4 GB and 4 threads. Where it cannot find out, as on Windows, it takes 4 GB.

### AWAF-METRICS: Numbers for a monitoring system
**Verification:** test

**Acceptance criteria:**
- `--metrics FILE` writes the Prometheus text format to a file after every check. The file is replaced whole, so nobody reads half of one. awaf opens no port.
- For each firewall it has: the last check, the last time logs were read, how far the newest log line is behind, requests read, bursts, messages sent and failed, log lines and files that could not be read, errors, open problems, and the size of the saved state.
- The last time logs were read is when AWS last let awaf look for new log files, also when there were none. That logs stopped shows in how far the newest line is behind and in the open problems, and `docs/SETTINGS.md` has an alarm for each.
- It has no text from visitors. Names from the settings file cannot break its form.
- A restart, or a folder that another run uses, does not set a counted number back or take the name of the firewall away.
- A run that holds no folder writes no metrics. So a second `awaf watch` that is refused leaves the file of the one that runs as it is.

### AWAF-JSON-LOG: One JSON object per line
**Verification:** test

**Acceptance criteria:**
- With `--log json` every line on standard output and standard error is one JSON object with a time, a level and an event name. Nobody can be asked then, so it needs `--yes` or its word in the settings file.
- No line has a visitor address, a query string, or a secret.

### AWAF-FINDINGS: Every burst as a line of JSON
**Verification:** test

`docs/FINDINGS.md` describes the form. It has a version number.

**Acceptance criteria:**
- There is one line when a burst is found and one for each later change, with the rule as AWS wants it, the replay numbers, the reasons, what to check first (AWAF-NOTES), the parts of a longer attack, and what the reviewers said. A change in only what to check first sends no line.
- The lines go to the file named with `--findings`, and to the log with `--log json`. The webhook message has the same object, so the full rule leaves a container that has no shell and no open port, without anything written to AWS.
- No line has a visitor address. Text from visitors is cleaned like in a message, stays inside JSON strings, and can never start a new line.

### AWAF-MEND: Damaged state is put aside and made again
**Verification:** test

**Acceptance criteria:**
- When the saved state is cut short, has wrong bytes in it, or comes from a newer version, awaf moves it to a file with "damaged" and the time in its name, says so in a message, and reads the past week of logs again. Only `awaf watch --forget` deletes it.
- What was already told is kept in a second small file, replaced whole. After mending, old bursts are not sent again, they are still in the report, and messages that were waiting still go out.
- Traffic from the time of the last good check on is still checked, up to a day back.
- It mends once a day at most. If the new state is damaged too, the disk is probably bad: it says so and waits.
- Only words that DuckDB is known to use for a broken file count as damage. After any other error, such as a full disk, too many open files or a network disk that is away, the file stays as it is. awaf says in a message what the system answered and tries again at the next check.

### AWAF-UNREAD: It says what it could not read
**Verification:** test

**Acceptance criteria:**
- `awaf watch` counts log lines and log files it could not read, says so at that check, and puts the total in the daily message.
- It says once that it leaves out access logs in parquet form, and repeats it in the daily message and the report.

### AWAF-STOP: It stops cleanly, and never runs twice on one folder
**Verification:** test

**Acceptance criteria:**
- Ctrl+C, and SIGTERM on Linux, stop `awaf watch` with exit code 0, also in the middle of a check. The saved state opens again afterwards.
- A second `awaf watch` on the same folder stops at the start with a clear text, also while the first one is still copying its first week of logs.

### AWAF-NO-IP: No visitor addresses in rules, prompts or messages
**Verification:** test

**Acceptance criteria:**
- A rule can only use user agent, method, path, connection fingerprint (JA4) and network number (ASN).
- A limit counts the requests of each address, and names none.
- The text sent to a reviewer or in a message has `[address]` in place of addresses.

### AWAF-REPLAY: No rule without a replay
**Verification:** test

**Acceptance criteria:**
- A rule that hits a known good bot in the past 7 days is rejected.
- A machine that anybody can rent at Amazon or Yandex Cloud does not count as DuckDuckGo's or Yandex's crawler, whatever name it uses.
- A crawler's name counts only from addresses its owner publishes, or from blocks registered to that company. A name with neither, such as Baiduspider or DotBot, is treated like any visitor.
- A rule that hits more than 0.01% of normal requests in the past 7 days is rejected.
- A rule that would have hit more than one in ten of the good answers on any one page is rejected, however few requests that page gets. A sign-in page can be a tiny part of a busy site, and such a rule, turned into a block, would lock everyone out. A page counts from 10 good answers in the past 7 days, and a request whose answer code isn't known counts as one. The report names this reason.
- Spellings of a page are checked apart and together, because most sites answer them with the same page: a slash at the end, two slashes in a row, capitals and whatever follows a question mark make no other page. A name written with %-codes is still its own page.
- Pages under 10 good answers are checked together too. The small pages of one folder count like one page. And a rule that would have hit 10 or more good answers on small pages anywhere is rejected, unless that is at most one in ten of the good answers these pages got.
- Good answers to visitors who look like the burst count for a page only from 50 in the past 7 days on. Otherwise ten early requests to a page nobody uses would take every rule away. A name or a fingerprint is the burst's own look when at least 80% of the burst has it and at most 0.01% of the past week's normal requests had it. Good answers to everybody else count as before. When such answers were left out, the alert says how many (AWAF-NOTES).
- A rule that needs this exception is suggested only when no other rule passes without it. The visitors with that look can be real ones, such as a program that checks whether the site is up, and a narrower rule may leave them alone.
- A rule on a user agent is replayed against every version of that browser, so a newly released version of a common browser is rejected.
- A name that asked for more than 10 different pages and nearly always got a normal answer is never a rule of its own, only together with pages that nobody read in the past week. It can be a program library, and other people's programs then have the same name. The replay cannot show that when none of them came in the past week.
- With under 7 days of logs, the result says how many days were used.
- A rule counts as covering a request only if AWS would match it. A request without a browser name is not covered by a rule on a browser name.

### AWAF-NOTES: What to check before believing an alert
**Verification:** test

Some ordinary things look like an attack. Each alert says so when one of them fits: in the report, in the message and in the line of JSON. No note has a visitor address.

**Acceptance criteria:**
- With fewer than 3 full days of traffic before the burst, the note says how many there were.
- Many visitors with a few requests each and nearly only normal answers: the note says that it can be a new page, form or app of the site itself.
- A name that is new to the site and gets nearly only normal answers: the note says that it can be a search engine, a partner or a tool of the site's owner, and to find out who it is first. This holds for whatever the burst was found by, such as its fingerprint, when at least 90% of it came from a program's name that is new to the site.
- The share of normal answers is worked out over the requests whose answer code is known. When more than one in ten codes are missing, the note says that it goes by the answers that the log shows.
- When the log has no answers, awaf can't tell such visitors from an attack. The rule or limit stays, and the note says that the log does not say how the site answered. It says the same when fewer than one in ten codes are known and these are not nearly all normal.
- When the same burst, or an earlier one that this advice would have counted too, was seen on other days, the note says how many bursts and on how many days, and that it can be a daily job of the site or a partner. It also says that the check against normal traffic can leave these bursts out.
- When the page check left out good answers because their visitors look like the burst (AWAF-REPLAY), the note says how many. It says that this can be the attacker trying things out first or a small partner, and to find out who it is before the rule may block. For a limit the note says that it would have held these answers on pages with little use (AWAF-LIMIT-SAFE).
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
- A name comes off the list when, in the past 7 days, a known good bot or three readers asked for a page with it, or when one such page got 10 or more good answers. As for every rule, a request whose answer code isn't known counts as a good answer (AWAF-REPLAY).
- When the pages with the names that are left got 10 or more good answers together, every name with a good answer comes off.
- Fewer good answers take no name off. Otherwise one early request for each name would empty the list, on a site that answers every address with its start page. The report counts them among the normal requests the rule would have hit.
- A visitor who asked for three or more different pages with listed names, and for none of them more than twice, was looking for open files. Requests of such visitors don't count when their answer codes aren't known. Requests that are known to have worked always count.
- Only the path counts, because AWS compares nothing else. A name behind a question mark takes nothing off the list, and the rule doesn't cover it.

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
- A limit is also checked page by page. It is offered only if it would have held at most one in ten of the past week's good answers on any page people use, on all spellings of a page together, and on the small pages of a folder together (as in AWAF-REPLAY). Otherwise the next limit is tried, and when none is left there is no limit.
- For a limit a page counts as used from 50 good answers in the past 7 days on, whoever got them. A limit holds one visitor for some minutes and closes no page, and a visitor who sends a few quick requests early could otherwise take every limit away. When a limit would have held more than one in ten of the good answers of a page with 10 to 49 of them, the alert says how many (AWAF-NOTES).
- Small pages in different folders aren't added up for a limit. One fast reader of many small pages would rule out every limit.
- A limit that stops only a part of a burst is offered when nothing better is safe, if that part is at least half.

### AWAF-HOSTILE-TEXT: Log text is data
**Verification:** test

**Acceptance criteria:**
- User agents and paths go to reviewers JSON-quoted, cut to 160 characters, with control characters escaped.
- Addresses, emails and random codes of 12 or more letters and digits are blanked out of the text that goes to reviewers, also when they are hidden behind %-codes.
- So are numbers of 7 or more digits, with or without spaces and dashes, and numbers written like a sort code (20-00-00). A shorter number, from 3 digits up, is blanked when it follows a word for a person or an account, such as `/customer/4821`.
- A code of 8 to 11 letters and digits that is a whole page part is blanked when it changes often between letters and digits. That finds about half of them.
- Ordinary page names, dates, years, page numbers, status codes and browser versions reach the reviewers unchanged. So does a number of 6 digits or fewer after any other word.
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
- On Windows, a file whose name ends in a dot or a space is left out and named, because Windows would open another file in its place.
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
- A build that lacks awaf's licence, or the note on where the sample or the list of sensitive names came from, is refused in the same way.
- The same build gives the same list, byte for byte.

### AWAF-SIGNED-BUILD: Anybody can check a build
**Verification:** manual

`.github/workflows/package.yml` does all of this on every push. It publishes no release and no package.

**Acceptance criteria:**
- Two builds of the same commit, from two folders, are the same byte for byte.
- GitHub signs the built files and the package list. The signature names this project, the workflow and the exact commit. No password or key of ours is involved.
- A file changed by one byte, and a signature from another workflow, fail the check.
- The page of the package has no link or picture that only works inside this project. They point at the files of that version on GitHub.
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

### AWAF-FOLLOW: What a rule did after a person added it
**Verification:** test

`awaf rules` reads the logs that `awaf start` copied, or a folder of your own. It never changes a rule, and says so.

**Acceptance criteria:**
- It knows a rule by the name in the JSON. That name ends with a mark made from what the rule matches, so two different rules never share a name. Rules with other names are not looked at.
- For each rule it says how many requests it counted, on which days, and how many of those look like normal visitors.
- "Normal" means what it means in the replay (AWAF-REPLAY): the same requests, the same share of 0.01%, and no known good bot. There is no other mark.
- The pages are checked as in the replay too, for a limit as in AWAF-LIMIT-SAFE: at most one in ten of the good answers that normal visitors got on any page they use, or on small pages together. It is worked out over the last 7 days and over the whole time that can be judged, and the higher share counts. The output says how high it is. When answers were left out because only visitors who look like the attack used a page, it says how many.
- It gives one next step for each rule:
  - keep counting, with the date to look again: until the rule has counted for 7 days and the site has had 30,000 normal requests in that time. Fewer can't show one in 10,000
  - give it more days of logs: the rule has counted for long enough, but the logs are too short
  - leave it on Count: even 90 days of logs would hold too little normal traffic
  - safe to try as a challenge: 7 days, enough normal traffic, and no more normal requests than the replay allows, on the whole site and on every page
  - narrow or remove: it counts more normal requests than that or a good bot, with the pages and browsers, in numbers. For one page this doesn't wait until the site has had enough traffic
  - remove: it counted nothing in the last 7 days, or nothing that was part of a burst
- In the replay the rule's own burst lies outside the days that are checked. Here it lies inside. So a visitor who sent only a few requests in a burst counts as part of it, unless that visitor also read 3 or more other pages that worked. A page whose answer code isn't known counts as one that worked. The output says how many requests that is.
- It says whether the rule still counts the attack, and the last day it did.
- A rule inside a rule group is found too. A rule that already challenges or blocks is shown with what it stopped, and gets no step that would make it stricter.
- For a limit, it says that the logs show only the requests after the limit was reached.
- A rule that never counted anything leaves nothing in the logs, and the output says so.
- Logs without the matched rules are read as before, and other commands don't read them.
- `follow.daily_lines` gives the same answer as one line for each rule, for the watcher's daily message.
- No visitor address is printed. Rule names are treated as untrusted text.

### AWAF-READONLY: AWS is only read
**Verification:** test

**Acceptance criteria:**
- A call to AWS that is not on the fixed list of read calls is refused before it is sent. The one exception is asking the AI through Amazon Bedrock, and only when the person chose that.
- `awaf permissions` prints a policy with every call the tool makes and no others, and `docs/START.md` shows the same policy.
- It also says that `cloudfront:GetDistributionConfig` can read secret headers, that it can be left out, and what awaf then does without it.
- With `--bucket NAME` or `--log-group NAME`, the policy opens those logs and no others. A name with a `*` in it is refused.

### AWAF-LOGS: AWS log files become one table
**Verification:** test

**Acceptance criteria:**
- AWS WAF logs, CloudFront logs (old and new style) and load balancer logs are read, alone or together.
- A request in both the firewall and access logs is counted once, matched by its ID, or by time, visitor and page when the IDs differ. A request whose ID is in one log only is matched by time, visitor and page too, so a visitor who sends a made-up ID can't hide that a sign-in failed.
- Query text, cookies and other headers are never stored.
- Only whole days are scored.

### AWAF-PROXY: Which address is the visitor's
**Verification:** test

Behind Cloudflare or CloudFront, every request reaches the firewall from the proxy's address, and the visitor's address is in a header. Anybody can send such a header, so it counts only when the proxy really sent it.

**Acceptance criteria:**
- A header is believed only when the request came from an address that Cloudflare or CloudFront publishes as its own. The package holds a copy of both lists, with their source and date.
- From Cloudflare, the visitor is the address in `CF-Connecting-IP`. From CloudFront, it is the last address in `X-Forwarded-For`, which CloudFront adds itself. The ones before it are the visitor's own text.
- In every other case the visitor is the address that connected. When most requests have an `X-Forwarded-For` that can't be believed, a note says that a proxy may be in front, and that the connecting address is counted.
- What is in front of a site is what most requests came through on most days. So a flood on one day can't change it.
- A limit counts the same address in AWS as in the replay:
  - with no known proxy in front: the address that connected;
  - behind Cloudflare: `CF-Connecting-IP`, but only when every allowed request came through Cloudflare. A visitor who can go around Cloudflare can write any address there. `awaf watch` keeps checking this, and stops giving limits when it is no longer true;
  - behind CloudFront: no limit. AWS counts by the first address in `X-Forwarded-For`, which the visitor can choose. The next step is a web ACL on the CloudFront distribution itself, where the visitor's address is the one that connects.
- A week saved by an older version doesn't say what a limit must count by. If it says that there was a proxy, or if most addresses on most days are Cloudflare's or CloudFront's own, there is no limit. The reason says to run `awaf watch --forget`.

### AWAF-JA4: Connection fingerprints
**Verification:** test

**Acceptance criteria:**
- An attack that uses a common browser name but its own fingerprint gets a rule on that fingerprint, unless its visitors look like readers.
- They look like readers when 12 or more of them send fewer than 10 requests each and get normal answers (AWAF-SPREAD). A new browser that opens a new page looks the same, so this gets an alert with a note, and no rule. The rule comes back when they send 10 requests each or when their requests fail.
- A fingerprint that normal visitors use is never a rule.
- Fingerprints are ignored until the 7 days of history have them.

### AWAF-ONE-ALERT: One attack, one alert
**Verification:** test

**Acceptance criteria:**
- A scan over many new pages is one alert, not one for each page.
- A scan next to a bigger burst is one alert too, from three pages on. On two pages each page has its own alert.
- A scan over a few pages, by many addresses, is one alert when one rule covers it.
- Joining alerts never replaces a rule or a limit with nothing.
- A burst that would get word for word the same rule or limit as an alert of the past day joins that alert, also when the rule stops only a part of it.
- When no rule is safe for a burst, awaf remembers the rule that came closest. A later burst whose closest rule is word for word the same joins that alert, when it comes in the same ten minutes or right after them. So an attack from 20 addresses isn't an alert for each of them when its rule is turned down. A burst of 50 or more requests doesn't join an alert under 50, and one that gets a rule or a limit of its own is still an alert of its own.
- A burst under 50 requests that comes back within a week is the same alert. It never hides a far bigger one.
- An attack whose start was too small for any safe rule or limit is tried again when it is at least twice that size and bigger than ever. When there is safe advice then, that is a new alert.
- In live watching, an attack that goes on over many checks, or over a restart, is still one alert.
- In live watching, a later burst more than 5 times as big as the one already sent is a new alert. A report over past days lists it with the first one.
- A burst that was not sent stands for later ones like it for a day at most, and only while they are not more than twice as big.

### AWAF-AWS-JSON: Rules AWS accepts
**Verification:** test

**Acceptance criteria:**
- Each rule and each limit passes Amazon's own definition of a WAF rule, and only counts.
- The AWS version hits the same requests as the rule that was replayed. That holds for pieces of page names, for the list of sensitive names in any mix of capitals, and for the pages a limit counts. A limit also counts by the same address (AWAF-PROXY).
- A percent-encoded name (`%2egit`) is not the plain name (`.git`), in the replay and in AWS.
- A rule or limit AWS cannot hold is not offered, and the next best one is tried. AWS takes at most 200 characters in a text or a pattern, 5,000 capacity units, spans of 1, 2, 5 or 10 minutes, and limits from 10 requests. The API reference allows patterns of 512 characters, but the quotas page says 200, so 200 is used.
- A piece of a page name that the replay can't check, because it holds a number or cuts into a name that may hold one, is not offered.

**Known differences:**
- AWS estimates how fast an address sends, and can take a while to react. So a limit in AWS may count a little more or less than the replay.

### AWAF-TERRAFORM: The same rule as Terraform code
**Verification:** test

Next to each JSON file in the report's `rules` folder is a `.tf` file with the same name.

**Acceptance criteria:**
- The file holds a whole rule group that works on its own. The `rule` block inside it can be pasted into a web ACL. Both only count.
- Read back, the Terraform code hits the same requests as the JSON, and a limit counts by the same address.
- Text from traffic can't end the text it stands in, and can't start a piece of Terraform code.
- When Terraform can't hold a rule, the `.tf` file says so in plain words and names the JSON file. Nothing is left out silently.
- Terraform's AWS provider takes three levels of "and", "or" and "not" inside each other, and two inside a limit. A rule is first written with as few levels as possible, and with the same meaning.
- `tools/terraform_samples.py` writes a folder of `.tf` files that covers every kind of statement the tool can draft, for `terraform validate`.

### AWAF-REPORT: One page that opens anywhere
**Verification:** test

**Acceptance criteria:**
- The page has no visitor addresses, and loads nothing from the internet.
- Each burst is compared with the days before over the length of time that was counted: 10 minutes, an hour or a day. The page names it, and the facts for the AI do too.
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
- `awaf start --summary FILE` writes the same counts without a browser, plus how much was copied, how long it took and how the AI review went. It has no account number, web ACL name, folder or file name either.
- For a limit it has the number of requests and minutes, and not the pages. For a longer attack it has the number of parts and the role of this one, and not the reasons.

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
- It also says what the copy can cost at most, at AWS's list price for US East, with the price it used. When the size isn't known, it says the cost isn't known.
- Before it asks, it says what will be missing from the results and why, such as no access logs.
- When the firewall hides parts of a request from its logs, awaf only asks to see the parts it reads: the page address, the method, and the headers User-Agent, X-Forwarded-For and CF-Connecting-IP. It never questions hiding anything else, such as cookies, the Authorization header or the query string.
- A second run copies only what is missing.
- `awaf start` deletes its working database at the end, also when the run fails. `awaf watch` keeps its own until `--forget`.

### AWAF-SAMPLE-LOGS: Logs to try it on, without AWS
**Verification:** test

`awaf sample-logs` writes a folder of made-up AWS WAF logs, so that `awaf start FOLDER` can be tried with no AWS account. `awaf/sample_logs.py` makes them.

**Acceptance criteria:**
- The folder `awaf-sample-logs` has 9 full days of logs for one site, as `.log.gz` files in the folders and the format AWS uses. The files take less than 1 MB.
- The log lines are the same every time and on every system. Writing them again changes nothing.
- Every visitor address is from the ranges kept for documentation (RFC 5737), and the site is on `example.com`.
- One burst is planted on the last day: 300 requests for pages the site doesn't have, from 60 visitors, all by a tool called `sample-scanner/1.0`.
- `awaf start awaf-sample-logs --no-ai` finishes with no network, lists that burst and no other, and names its tool and its pages. Its rule counts the whole burst and none of the normal requests before it.
- The command says which burst is planted, and what to type next.
- When a file is called `awaf-sample-logs`, the command changes nothing. It names the file and says to rename or move it.

### AWAF-MESSAGES: Every stop says what to do next
**Verification:** test

**Acceptance criteria:**
- Each missing piece (no sign-in, a sign-in program that does not work, no permission, logging off, no logs yet, too few days, full disk, a file in place of a folder, a folder name without quotes, a second `awaf watch` on the same folder, a damaged log file) gives a plain sentence and a next step, with no error trace.
- The next step can be typed as it is: it names the command that was run and the option that is missing. This also holds for an unknown word, Ctrl+C, reviewers that did not finish, and nothing to delete. A missing settings file is named without an option that wasn't typed.
- A call that awaf refuses to make is a bug in awaf, and the message says where to report it.
- An unexpected error saves a note with the error type and code places only, and no log contents.

### AWAF-PROOF: Published results come from saved evidence
**Verification:** test

`tools/prove.py` prints what the project has shown and what it hasn't.

**Acceptance criteria:**
- A result measured on older code is refused, and the command to run again is named.
- Code counts as older when any file the result depends on has changed, data files too.
- A result is also refused when one of the files it must cover isn't in the repository, and that file is named.
- For the detection result that includes the scorer: `bench/measure.py`, the simple methods and their settings, the scripts that build the parts, the marks and the saved fingerprints of the parts.
- Every mark is worked out again from the saved rows. A missed mark, or missing evidence, is never shown as done.
- False alarms are shown two ways: the ones that send a message, and those plus the small bursts that are only listed. The mark is held against the higher number.
- `python tools/rename.py <name>` gives the project a new name. The command still runs, and results measured before the rename stay valid. A result still goes out of date when anything but the name changes.
- `python tools/release.py v<version>` prints the release notes, and stops when the tag, `awaf/__init__.py` and `CHANGELOG.md` don't fit together. Only a pushed version tag publishes, only the files that were signed and tried in the same run, and only when all tests passed on that commit.
- `python tools/record.py` draws `docs/demo.svg` from a real run of the demo. A test fails when the picture shows other lines than the demo prints today, or a command other than the last install step in the README.
- Every number in a launch text equals the saved evidence it names, or stands beside the address it was read at. Any other number is listed as wrong.
- `python tools/readme_table.py` writes the benchmark table in the README from the saved result, and `--check` says if the two match. The table has our share of attacks caught, the best simple method and the difference with its range, the simple methods together, the share of attack requests stopped from the moment each reacts, the normal requests hit, the false alarms and the alerts about real scanners at each site, the lines about attacks in several stages without and with fingerprints, and every mark that was missed. Beside them, held against no mark, stand awaf without its rule from the OWASP name list and the highest result of any simple method on the stage lines it can be measured on. With no saved result the README gives the numbers of the first test, those of awaf beside those of a limit on failed requests, and says what the advice was after it. Both ways it says that nothing was compared with the rules AWS manages, and why.
- Every link from one page of this project to another leads to a file that is there, and to a heading that is there. Every command on those pages is one that awaf has.
- A missed detection mark can only close as a limit after five different ideas, each with its own locked part, all listed in `bench/TRIES.md`, with the simple method that does as well named at the top of the README.

### AWAF-BENCH: The benchmark's scorer does what its page says
**Verification:** test

`bench/measure.py` scores awaf and eleven simple methods on the same mixed traffic. [METHOD.md](../../bench/METHOD.md) says how. The tests use small made-up traffic with answers worked out by hand.

**Acceptance criteria:**
- An attack is caught when one suggestion covers at least half of its requests. A limit is credited with every request of each visitor that trips it. An older rule counts, but a rule made for something else after the attack began doesn't.
- Each tool counts once, however many attacks it has. The 95% range comes from drawing the tools again.
- A limit stops a request while its visitor's count is over the limit, and for 30 seconds after, as an AWS rate-based rule does. awaf's limits and the simple ones are counted by the same line of code.
- A simple method that learns from a site's own week learns again for every scored day, from the 7 days before it, as awaf does.
- Beside the best simple method stand two more lines that decide no mark: the simple methods a careful team could run together within the limit on normal requests, and all of them with no such limit.
- A burst counts as a false alarm when no attack and no real scanner holds at least half of it. Alerts about real scanners have their own number beside it.
- The lines about attacks in several stages are given without and with fingerprints, in that order. The marks are held against the lines without.
- awaf is also scored with the rule from the OWASP name list switched off, on the same attacks and with the same yardstick. The line says how many tools it catches, the difference to the same best simple method with its range, the normal requests hit and the false alarms at each site. It decides no mark.
- The eleven simple methods are also scored on the attacks in several stages, by the same code as awaf, on the lines that need no alert: spread-out attacks caught, slow attacks caught, stages caught, attacks with a safe rule, and one rule for two or more stages. A method is safe on a day when it hits at most 0.01% of the normal requests of the 7 days before. For stages found, stages joined and wrongly joined the output says "not measured", never 0, because a simple method makes no alerts. These lines decide no mark.
- The one scoring of a locked part prints both and saves both, under names of their own. Neither changes any other number.
- A locked part is scored only when its data has the committed fingerprints, the code is committed and no earlier try stands in the way. The try is written to disk before anything is scored. A second run gives the same numbers or stops, and is written down either way.
- A part built again from the same files is the same to the last byte, whatever the page grouping in awaf is by then. The shop's parts built before 2026-12-27 are the known exception.
- Everything the benchmark needs beyond the locked packages is in the `bench` dependency group. When a data file is missing, the command says which one, where it comes from and how to build it.

### AWAF-AI-BENCH: The reviewers are measured on moments and bursts anyone can check
**Verification:** test

`bench/busy.py` puts made-up harmless busy moments on top of real traffic and counts how many would be sent as an attack. `bench/old_bursts.py` asks today's reviewers about bursts whose answers were saved earlier.

**Acceptance criteria:**
- A moment goes through the same steps as real traffic: flagged, rule drafted, tried on old traffic, summarised. The reviewers see nothing extra.
- There are at least 60 final moments, at least 6 of each kind, and each kind says why it is hard. Practice moments are separate, on other days.
- The final moments are locked by their hash. A changed file is refused.
- A moment that is never flagged is counted apart from one the reviewers held back.
- Every old burst is built again from what was saved: its time, its numbers and its texts. The detector is not asked to find it again, and the output says so. Saved numbers stay, and only new facts are added.
- An old burst that can't be built again, or could be two different ones, stops the comparison.
- Old and new answers are turned into a label the same way. The lower of the two old counts is the one to beat.
- Nothing is asked twice for the same question, and a changed instruction is asked again. A stopped run carries on later, and a result is saved only when every answer is in.
- `bench/busy.py` asks nothing unless told to.

### AWAF-CONTAINER: A container with few rights
**Verification:** test

The tests read the Dockerfile. The workflow `container.yml` builds the image and tries it on GitHub.

**Acceptance criteria:**
- Every image it is built from is named with its digest, and every package with its hash. The package itself is installed from its own built wheel.
- It runs as user 10001. It writes only to `/data` and `/tmp`, so it works with a read-only disk. It has no open port, and starting it needs no shell.
- Only the files the build needs are sent to it.
- The health check is `awaf health --running`. It fails when awaf has not gone round for 30 minutes, or for 3 hours when there are days of logs to read (AWAF-HEALTH). It does not fail when the logs stopped or awaf ran into an error, so nothing restarts the container in a loop for that.
- Only a pushed version tag publishes the image, after every check in the workflow. It publishes the image that was checked and builds nothing.

### AWAF-ALWAYS-ON: Always on in AWS, with the rights `awaf permissions` prints
**Verification:** test

The module is in `deploy/terraform`. The workflow `container.yml` also validates it, runs its own tests against a made-up AWS, and scans it.

**Acceptance criteria:**
- The task's role holds exactly the actions `awaf permissions --bucket NAME` prints, and none that write. It opens the log buckets the user names and no log group, because the module reads its logs from buckets. `kms:Decrypt` is added only for keys the user names.
- No action has a `*`. Each `*` as a resource is explained in the module's README, and each skipped check of the scanner has its reason next to it.
- The message address stays in a secret that the user made. Terraform gets the secret's name and never reads the address.
- awaf writes its log as JSON lines there, so each burst and its whole rule can be read from the log group.
- Nothing can connect to the task. It has a read-only disk and runs as the image's user. Its saved state is encrypted, and only the task can connect to it.
- The saved state and awaf's output use a KMS key of the user's own when they name one, and keys AWS holds when they don't. Naming a key gives no role more rights. The README has the policy the key needs.
- The module says what its log group holds: every message in full, without visitor addresses.
