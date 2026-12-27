# Writes a folder of sample Terraform files, one for each kind of rule the tool can draft, for `terraform validate` (2026-12-27)
import pathlib
import sys
import textwrap

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from awaf import aws_rules, rules, terraform  # noqa: E402
from awaf.rules import Limit, Rule  # noqa: E402

JA4 = "t13d1516h2_8daaf6152771_b186095e22b6"
DRAFTS = [
    Rule(ua="sqlmap/1.7"),
    Rule(ua="-", paths=("/login",)),
    Rule(ua="sqlmap/1.7", method="POST", paths=("/login", "/item/*", "/files/*.js")),
    Rule(prefix="/admin/", method="GET"),
    Rule(ja4=JA4, asn=64500),
    Rule(parts=(("ends", ".php"), ("has", "/."), ("is", "/item/*"), ("starts", "/wp-content/")), method="POST"),
    Rule(listed=rules.known_names()),
    Limit(100),
    Limit(10, 1, Rule(ua="-")),
    Limit(1000, 10, Rule(parts=(("ends", ".php"),)), ("/shop/", "/about")),
    Limit(100, on=Rule(ua="-"), header="CF-Connecting-IP"),
    Rule(ua='"} ${file("/etc/passwd")} %{ if true } $${x} \\" \\', paths=("/${path.module}", "/a\\${b}")),
    # This one has too many levels for the provider, so its file holds only a comment.
    Limit(10, 1, Rule(ua="-", paths=("/login",))),
]
VERSIONS = """terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.100.0"
    }
  }
}
"""
WEB_ACL = """resource "aws_wafv2_web_acl" "sample" {{
  name  = "sample"
  scope = "REGIONAL"

  default_action {{
    allow {{}}
  }}

{rules}
  rule {{
    name     = "group"
    priority = 100

    override_action {{
      none {{}}
    }}

    statement {{
      rule_group_reference_statement {{
        arn = aws_wafv2_rule_group.{group}.arn
      }}
    }}

    visibility_config {{
      cloudwatch_metrics_enabled = true
      metric_name                = "group"
      sampled_requests_enabled   = true
    }}
  }}

  visibility_config {{
    cloudwatch_metrics_enabled = true
    metric_name                = "sample"
    sampled_requests_enabled   = true
  }}
}}
"""


def write(folder):
    folder = pathlib.Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    made = [aws_rules.as_aws(draft, f"awaf-20260108-{n}", n) for n, draft in enumerate(DRAFTS, 1)] + [aws_rules.LOG_NETWORKS]
    files = {rule["Name"]: terraform.file_text(rule) for rule in made}
    pasted = "\n".join(textwrap.indent(terraform.rule_block(rule), "  ") for rule in made if "resource" in files[rule["Name"]])
    files |= {"versions": VERSIONS, "web_acl": WEB_ACL.format(rules=pasted, group=made[0]["Name"])}
    for name, text in files.items():
        (folder / f"{name}.tf").write_text(text, encoding="utf-8", newline="\n")
    return made


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit("Usage: python tools/terraform_samples.py FOLDER")
    print(f"Wrote {len(write(sys.argv[1])) + 2} files to {sys.argv[1]}. Check them there with: terraform init && terraform validate")
