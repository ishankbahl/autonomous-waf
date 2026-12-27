# Shows exactly what the AI reviewers would be sent, and sends nothing (2026-12-27)
import json

from awaf import model, review, run

# With these answers the fourth question is asked too, if this burst can be confirmed at all.
STRONGEST = {
    "attack": {"case_strength": "strong", "attack_type": "scan", "reason": ""},
    "business": {"case_strength": "none", "normal_cause": "none", "reason": ""},
    "damage": {"if_left_alone": "high", "if_rule_is_wrong": "none", "reason": ""},
    "writer": {"summary": ""},
}
WORDS = {name: field["enum"] for role in review.ROLES for name, field in review.SCHEMAS[role].items() if "enum" in field} | {"severity": list(model.ALERT)}
PARTS = {
    "claude_code": "Claude Code adds your sign-in and its own technical details, which awaf does not see.",
    "ai": "The Anthropic library adds your sign-in and its version number.",
    "bedrock": "The AWS library adds a signature made with your sign-in, and its version number.",
}


# The real review runs with someone who only writes the questions down, so this cannot differ from what is sent. Nothing is asked about a small burst.
def collect(con, alert):
    asked: dict = {}
    if alert.small:
        return asked

    def write_down(role, data):
        asked[role] = data
        return STRONGEST[role]
    review.review(con, alert, write_down)
    if "writer" in asked:
        found = asked["writer"]["reviewers_found"]
        asked["writer"] = asked["writer"] | {"reviewers_found": {name: f"<{name}>" for name in found}}
    return {role: asked[role] for role in (*review.ROLES, "writer") if role in asked}


def as_sent(args, role, data):
    if args.bedrock:
        from awaf import bedrock
        return [(f"Sent to Amazon Bedrock in {args.bedrock}, to the model {bedrock.pick(args.bedrock, args.bedrock_model)}:", bedrock.body(role, data))]
    if args.ai:
        # The same way of writing it as the Anthropic library.
        return [("Sent to the Claude API:", json.dumps(review.request(role, data), ensure_ascii=False, separators=(",", ":")))]
    from awaf import claude_code
    options, typed = claude_code.question(role, data)
    return [("The options `claude` is started with:", json.dumps(options)), ("What it is given to read:", typed)]


def show(args, bursts, say):
    way = "bedrock" if args.bedrock else "ai" if args.ai else "claude_code"
    say("This sends nothing. It shows what the AI reviewers would be sent for a burst of traffic.\n")
    if not bursts:
        say("There are no unusual bursts in these logs, so nothing would be sent.")
        return
    if args.burst != "all" and args.burst > len(bursts):
        say(f"There {'is' if len(bursts) == 1 else 'are'} only {len(bursts)} in these logs, so there is no burst {args.burst}.")
        return
    say("THE FIXED INSTRUCTIONS, the same for every burst")
    for role in (*review.ROLES, "writer"):
        say(f"\n[{role}]\n{review.PROMPTS[role]}")
    picked = range(1, len(bursts) + 1) if args.burst == "all" else [args.burst]
    for n in picked:
        asked = bursts[n - 1]
        if not asked:
            say(f"\n\nBURST {n} OF {len(bursts)}: fewer than {run.SMALL} requests, and no safe rule or limit. Nothing is sent about it.")
            continue
        say(f"\n\nBURST {n} OF {len(bursts)}: what the reviewers read about it\n")
        say(json.dumps(asked["attack"], indent=2))
        say(f"\nBURST {n} OF {len(bursts)}: every question, exactly as it is sent")
        for role, data in asked.items():
            say(f"\n[{role}]")
            if role == "writer":
                say("This one is only sent if the burst is confirmed. The words between < and > come from the answers, and nothing else can be there:")
                for name in data["reviewers_found"]:
                    say(f"  <{name}>: {', '.join(WORDS[name])}")
                say("One of them is left out if that reviewer gave no answer.")
            for what, text in as_sent(args, role, data):
                say(what)
                say(text)
        if "writer" not in asked:
            say("\nNo answers could confirm this burst, so the fourth question is never sent.")
    say(f"\n{PARTS[way]} Before the first question it also checks that you are signed in. That check holds nothing from your logs.")
    if args.burst != "all" and len(bursts) > 1:
        say(f"There are {len(bursts)} bursts in these logs. Add `--burst 2` for another one, or `--burst all`.")
