# Checks the container and the Terraform module without Docker or Terraform (2026-12-27)
import json
import pathlib
import re
from datetime import UTC, datetime, timedelta

import pytest

from awaf import aws_setup, cli, health, lock

ROOT = pathlib.Path(__file__).parents[3]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github" / "workflows" / "container.yml").read_text(encoding="utf-8")
MODULE = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "deploy" / "terraform").glob("*.tf")}
CODE = {name: re.sub(r"^\s*#.*$", "", text, flags=re.M) for name, text in MODULE.items()}
MINUTE, HOUR = timedelta(minutes=1), timedelta(hours=1)


def steps(text):
    """The instructions of each stage. A line that ends in a backslash goes on."""
    lines = [x for x in re.sub(r"\\\n", " ", re.sub(r"^#.*\n", "", text, flags=re.M)).splitlines() if x.strip()]
    stages = []
    for word, rest in (x.split(None, 1) for x in lines):
        if word == "FROM":
            stages.append([])
        stages[-1].append((word, rest))
    return stages


def last(word):
    found = [rest for w, rest in steps(DOCKERFILE)[-1] if w == word]
    assert len(found) == 1, f"{word}: {found}"
    return found[0]


def blocks(text, kind):
    """The body of each top-level block of a kind, by its name. `terraform fmt` puts the closing bracket at the line start."""
    return dict(re.findall(rf'^resource "{kind}" "(\w+)" {{\n(.*?)^}}', text, re.M | re.S))


def actions(text):
    said = re.findall(r"\bAction\s*=\s*(\[[^\]]*\]|\"[^\"]*\")", text)
    assert len(said) == len(re.findall(r"\bAction\b", text)), "an action is written in a way this test can't read"
    return [a for x in said for a in re.findall(r'"([^"]+)"', x)]


# Traces: AWAF-CONTAINER
def test_every_image_the_container_comes_from_is_pinned():
    named = set()
    for stage in steps(DOCKERFILE):
        for word, rest in stage:
            source = rest.split()[0] if word == "FROM" else (re.search(r"--from=(\S+)", rest) or [None, None])[1]
            assert source is None or source in named or re.fullmatch(r"[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}", source), rest
        named |= set(re.findall(r" AS (\w+)$", stage[0][1]))


# Traces: AWAF-CONTAINER
def test_every_package_in_the_container_has_a_hash():
    installs = re.findall(r"uv (?:pip install|build)[^&\n]*", DOCKERFILE)
    assert len(installs) == 3
    assert all("--require-hashes" in x or "--no-deps --no-index" in x for x in installs)
    assert "pip install" not in " ".join(rest for _, rest in steps(DOCKERFILE)[-1])


# Traces: AWAF-CONTAINER
def test_the_container_runs_as_an_ordinary_user_without_a_shell():
    user, group = last("USER").split(":")
    assert int(user) >= 1000 and int(group) >= 1000
    assert json.loads(last("VOLUME")) == ["/data", "/tmp"]
    for word in ("ENTRYPOINT", "CMD"):
        assert json.loads(last(word))
    assert json.loads(last("HEALTHCHECK").partition(" CMD ")[2]) == [*json.loads(last("ENTRYPOINT")), "health", "--running"]
    assert "EXPOSE" not in DOCKERFILE


# Traces: AWAF-CONTAINER
def test_only_named_files_reach_the_build():
    lines = [x for x in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines() if x and not x.startswith("#")]
    assert lines[0] == "*"
    allowed = {x[1:].strip("/") for x in lines if x.startswith("!")}
    copied = {x.strip("/") for word, rest in steps(DOCKERFILE)[1] if word == "COPY" and "--from" not in rest for x in rest.split()[:-1]}
    assert allowed == copied


# Traces: AWAF-CONTAINER
def test_the_image_gets_every_file_the_package_is_built_from():
    copied = {x for word, rest in steps(DOCKERFILE)[1] if word == "COPY" and "--from" not in rest for x in rest.split()[:-1]}
    for name in ("pyproject.toml", "README.md", "LICENSE", "hatch_build.py"):
        assert (ROOT / name).exists() and name in copied, name


# Traces: AWAF-CONTAINER, AWAF-HEALTH
@pytest.mark.parametrize("state, last_round, held, code", [
    ("ok", 4 * MINUTE, True, 0),
    ("ok", 29 * MINUTE, True, 0),
    ("ok", 31 * MINUTE, True, 6),
    ("ok", 4 * MINUTE, False, 6),
    ("setting up", 2 * HOUR, True, 0),
    ("setting up", 4 * HOUR, True, 6),
    ("mending", 2 * HOUR, True, 0),
    ("first check since the start", 1 * HOUR, True, 0),
    ("first check since the start", 4 * HOUR, True, 6),
    (None, None, False, 4),
])
def test_the_health_check_notices_when_the_checks_stop(state, last_round, held, code, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "awaf-data" / "shop"
    if state:
        folder.mkdir(parents=True)
        note = {"state": "ok", "starting": True} if state.startswith("first") else {"state": state}
        health.write(folder, note | {"alive": f"{datetime.now(UTC).replace(tzinfo=None) - last_round:%Y-%m-%dT%H:%M:%S}"})
    running = held and lock.take(folder)
    try:
        assert cli.main(json.loads(last("HEALTHCHECK").partition(" CMD ")[2])[1:]) == code
    finally:
        if running:
            running.close()


# Traces: AWAF-CONTAINER, AWAF-HEALTH
def test_nothing_restarts_the_container_when_the_logs_stopped_or_awaf_runs_into_an_error(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    folder, now = tmp_path / "awaf-data" / "shop", datetime.now(UTC).replace(tzinfo=None)
    folder.mkdir(parents=True)
    times = {name: f"{now - timedelta(minutes=2):%Y-%m-%dT%H:%M:%S}" for name in ("alive", "checked", "good")}
    broken = {kind: {"what": f"Planted {kind}.", "then": "Do this.", "since": f"{now - timedelta(hours=30):%Y-%m-%dT%H:%M:%S}", "times": 360} for kind in ("logs", "unexpected")}
    health.write(folder, times | {"state": "failing", "problems": [x["what"] for x in broken.values()], "unwatched": broken})
    held = lock.take(folder)
    try:
        assert cli.main(json.loads(last("HEALTHCHECK").partition(" CMD ")[2])[1:]) == health.FINE
        assert cli.main(["health"]) == health.LATE and "Planted logs. Do this. awaf first saw this 30 hours ago." in capsys.readouterr().out
    finally:
        held.close()


# Traces: AWAF-CONTAINER
def test_only_a_version_tag_publishes_and_it_publishes_what_was_checked():
    jobs = dict(re.findall(r"^  ([\w-]+):\n((?:    .*\n|\n)+)", WORKFLOW.partition("\njobs:\n")[2], re.M))
    publish = jobs.pop("publish")
    assert "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n" in publish
    assert set(re.search(r"needs: \[(.*)\]", publish)[1].split(", ")) == set(jobs)
    assert "environment: ghcr\n" in publish
    assert "docker build" not in publish and "docker load" in publish and ":latest" not in WORKFLOW
    for name, job in jobs.items():
        assert "permissions:" not in job and "docker push" not in job and "docker login" not in job, name


# Traces: AWAF-ALWAYS-ON
def test_the_role_holds_exactly_what_awaf_permissions_prints_for_logs_in_buckets():
    policies = {n: body for text in CODE.values() for n, body in blocks(text, "aws_iam_role_policy").items() if "aws_iam_role.task.id" in body}
    assert set(policies) == {"read", "log_keys"}
    printed = [a for s in aws_setup.policy(buckets=["aws-waf-logs-shop"])["Statement"] for a in ([s["Action"]] if isinstance(s["Action"], str) else s["Action"])]
    assert sorted(actions(policies["read"])) == sorted(printed)
    assert all(re.match("(Get|List|Describe|Filter)[A-Z]", a.partition(":")[2]) for a in actions(policies["read"]))
    assert actions(policies["log_keys"]) == ["kms:Decrypt"]
    assert "length(var.log_kms_key_arns) > 0 ? 1 : 0" in policies["log_keys"]


# Traces: AWAF-ALWAYS-ON
def test_no_role_gets_rights_in_another_way():
    everything = "\n".join(CODE.values())
    assert set(re.findall(r'^resource "(aws_iam_\w+)"', everything, re.M)) == {"aws_iam_role", "aws_iam_role_policy"}
    assert set(blocks(everything, "aws_iam_role")) == {"task", "start"}
    assert not re.search(r"NotAction|NotResource|managed_policy_arns|inline_policy", everything)
    start = "".join(body for body in blocks(everything, "aws_iam_role_policy").values() if "aws_iam_role.start.id" in body)
    assert sorted(actions(start)) == ["ecr:BatchGetImage", "ecr:GetAuthorizationToken", "ecr:GetDownloadUrlForLayer", "kms:Decrypt",
                                      "logs:CreateLogStream", "logs:PutLogEvents", "secretsmanager:GetSecretValue"]


# Traces: AWAF-ALWAYS-ON
def test_no_action_has_a_star_and_every_star_resource_is_explained():
    for name, text in CODE.items():
        assert not [a for a in actions(text) if "*" in a], name
    # AWS's service reference names no resource for these, so it only takes "*" (read 2026-12-27).
    forced = {
        "cloudfront:ListDistributionsByWebACLId", "elasticloadbalancing:DescribeLoadBalancerAttributes", "logs:DescribeDeliveries",
        "logs:DescribeDeliverySources", "wafv2:ListLoggingConfigurations", "wafv2:ListWebACLs", "ecr:GetAuthorizationToken",
    }
    statements = [x for text in CODE.values() for x in re.split(r"\bEffect\s*=", text)[1:]]
    anywhere = [a for x in statements if re.search(r'\bResource\s*=\s*(\[\s*)?"\*"', x) for a in actions(x)]
    assert sorted(anywhere) == sorted(forced)
    readme = (ROOT / "deploy" / "terraform" / "README.md").read_text(encoding="utf-8")
    assert not [a for a in forced if f"`{a}`" not in readme]
    skips = [x for text in [*MODULE.values(), DOCKERFILE] for x in re.findall(r"checkov:skip=(.*)", text)]
    assert skips and all(re.match(r"CKV\w+:.{20,}", x) for x in skips)


# Traces: AWAF-ALWAYS-ON
def test_the_message_address_never_reaches_terraform():
    everything = "\n".join(CODE.values())
    assert "aws_secretsmanager_secret_version" not in everything and "secret_string" not in everything
    assert not [v for v in re.findall(r'^variable "(\w+)"', everything, re.M) if re.search("url|address|token|password", v)]
    assert re.search(r"secrets\s*=\s*\[\{[^}]*valueFrom\s*=\s*data\.aws_secretsmanager_secret\.webhook\.arn", everything)


# Traces: AWAF-ALWAYS-ON
def test_nothing_can_connect_to_the_task_and_its_disk_is_locked():
    everything = "\n".join(CODE.values())
    inward = blocks(everything, "aws_vpc_security_group_ingress_rule")
    assert set(inward) == {"state"} and "aws_security_group.state[0].id" in inward["state"] and "cidr" not in inward["state"]
    assert "portMappings" not in everything and "ingress {" not in everything and "load_balancer" not in everything
    assert re.search(r"readonlyRootFilesystem\s*=\s*true", everything) and re.search(r"enable_execute_command\s*=\s*false", everything)
    user = last("USER")
    assert re.search(rf'\buser\s*=\s*"{user}"', everything)
    assert set(re.findall(r"\b(?:uid|gid|owner_uid|owner_gid)\s*=\s*(\d+)", everything)) == set(user.split(":"))
    check = json.loads(last("HEALTHCHECK").partition(" CMD ")[2])
    assert json.dumps(["CMD", *check]) in everything


# Traces: AWAF-TERRAFORM, AWAF-FINDINGS
def test_the_task_runs_a_command_awaf_knows_and_logs_every_finding():
    words = re.search(r"\bcommand\s*=\s*concat\((.*)\)\n", CODE["main.tf"])[1]
    default = re.search(r'variable "log_form" \{.*?default\s*=\s*"(\w+)"', CODE["variables.tf"], re.S)[1]
    values = {"var.web_acl_arn": '"shop"', "var.site": '"shop.example.com"', "var.log_form": f'"{default}"'}
    for name, value in values.items():
        words = words.replace(name, value)
    args = cli.parser().parse_args(re.findall(r'"([^"]*)"', words.replace('"shop.example.com" == null ? [] : ', "")))
    assert (args.command, args.yes, args.no_ai, args.firewall, args.site, args.log) == ("watch", True, True, "shop", "shop.example.com", "json")
