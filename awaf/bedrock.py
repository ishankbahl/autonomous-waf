# Asks the AI reviewers through Amazon Bedrock, in the AWS account and region the person picked (2026-12-27)
import json
import re
import threading

from botocore import exceptions as problems
from botocore.config import Config

from awaf import aws_setup, review
from awaf.messages import BUG, Stop

NAME = "anthropic." + review.MODEL
# AWS has no copy of the model that stays in one region, so these are all the places a question can go.
US = ("us-east-1", "us-east-2", "us-west-2")
GOES_TO = {**dict.fromkeys(US, US), **{region: (region, *US) for region in ("us-west-1", "ca-central-1", "ca-west-1")}}
CLAUDE = re.compile(r"(?:[a-z-]+\.)?anthropic\.[\w.:-]+|arn:aws[\w-]*:bedrock:(?P<region>[\w-]+):(?P<account>\d{12}):(?:application-)?inference-profile/[\w.:-]+")
WRONG_NAME = re.compile("model identifier|on-demand throughput|inference profile", re.I)
BUSY = {"ThrottlingException", "TooManyRequestsException", "ServiceQuotaExceededException", "ServiceUnavailableException", "ModelNotReadyException"}


# Outside these regions only the worldwide version exists, and that must be the person's own choice.
def pick(region, model=None):
    if not model and region not in GOES_TO:
        raise Stop("bedrock_name_model", region=region, model=NAME, regions=", ".join(GOES_TO))
    model = model or f"us.{NAME}"
    known = CLAUDE.fullmatch(model)
    if not known:
        raise Stop("bedrock_not_claude", model=model)
    if known["region"] not in (None, region):
        raise Stop("bedrock_other_region", model=model, region=region)
    return model


def where(region, model):
    kind = model.split(".")[0]
    if model.startswith("arn:"):
        return "the regions set in the inference profile you named"
    if kind == "global":
        return "any AWS region in the world"
    if model == f"us.{NAME}" and region in GOES_TO:
        return "one of " + ", ".join(GOES_TO[region])
    return region if kind == "anthropic" else f"a region in the AWS group called {kind}"


# Asking costs money but changes nothing, and it is allowed for this one model only.
def permission(region, model):
    ask = {"Effect": "Allow", "Action": "bedrock:InvokeModel"}
    kind, _, name = model.partition(".")
    if kind == "anthropic":
        return [ask | {"Resource": f"arn:aws:bedrock:{region}::foundation-model/{model}"}]
    profile = model if model.startswith("arn:") else f"arn:aws:bedrock:{region}:*:inference-profile/{model}"
    through = {"StringLike": {"bedrock:InferenceProfileArn": profile}}
    if model.startswith("arn:"):
        places = ["arn:aws:bedrock:*::foundation-model/anthropic.*"]
    elif model == f"us.{NAME}" and region in GOES_TO:
        places = [f"arn:aws:bedrock:{to}::foundation-model/{name}" for to in GOES_TO[region]]
    else:
        places = [f"arn:aws:bedrock:*::foundation-model/{name}"]
    return [ask | {"Resource": profile}, ask | {"Resource": places, "Condition": through}]


def body(role, data):
    return json.dumps({
        "anthropic_version": "bedrock-2023-05-31", "max_tokens": 2000, "system": review.PROMPTS[role],
        "messages": [{"role": "user", "content": json.dumps(data, ensure_ascii=True)}],
        "output_config": {"effort": "low", "format": {"type": "json_schema", "schema": review.schema(role)}},
    })


def only_asks(model, **_):
    if model.name != "InvokeModel":
        raise RuntimeError(f"Refused {model.name}: this tool only asks questions here. {BUG}")


class Asker:
    def __init__(self, region, model=None, profile=None, account=None):
        self.region, self.model, self.profile = region, pick(region, model), profile
        named = CLAUDE.fullmatch(self.model)
        self.account = named and named["account"] or account
        self.client, self.lock = None, threading.Lock()

    def sign_in(self):
        with self.lock:
            if not self.client:
                aws, account = aws_setup.sign_in(self.profile, never)
                if self.account not in (None, account):
                    raise Stop("bedrock_other_account", now=account, account=self.account)
                # Without the fixed signature, a Bedrock token left in the terminal would win and could belong to another account.
                limits = Config(connect_timeout=8, read_timeout=52, retries={"mode": "standard", "total_max_attempts": 2}, signature_version="v4")
                self.client = aws.session.client("bedrock-runtime", region_name=self.region, config=limits)
                self.client.meta.events.register_first("before-call", only_asks)
                self.account = account
            return self.client

    def told(self):
        address = self.sign_in().meta.endpoint_url.split("//")[-1]
        through = "" if address == f"bedrock-runtime.{self.region}.amazonaws.com" else f" They go through the address set on this computer, {address}."
        other = "" if self.model.endswith(NAME) else f" awaf was only tested with {review.MODEL}, so expect different answers from {self.model}."
        return (f"They are asked through Amazon Bedrock in your AWS account {self.account}, which is billed for them. The questions go to {self.region}, and AWS answers them in {where(self.region, self.model)}."
                f"{through} AWS can keep them for up to 30 days to look for misuse.{other}")

    def __call__(self, role, data):
        try:
            reply = json.loads(self.sign_in().invoke_model(modelId=self.model, body=body(role, data))["body"].read())
        except Stop as stop:
            raise review.NoAnswer(stop.what) from None
        except (problems.ClientError, problems.BotoCoreError) as error:
            raise review.NoAnswer(self.why(error)) from None
        if reply.get("stop_reason") != "end_turn":
            raise review.NoAnswer("Claude gave no usable answer")
        return json.loads(next(b["text"] for b in reversed(reply["content"]) if b["type"] == "text"))

    def why(self, error):
        said = getattr(error, "response", {}).get("Error", {})
        code, words = said.get("Code", ""), said.get("Message", "")
        if code in aws_setup.DENIED:
            return f"your AWS account does not let you ask {self.model} on Amazon Bedrock. `awaf permissions --bedrock {self.region}` prints the permission it needs"
        if code == "ResourceNotFoundException" or code == "ValidationException" and WRONG_NAME.search(words):
            return f"Amazon Bedrock has no model called {self.model} in {self.region}"
        if code == "ValidationException" and "retention" in words.lower():
            return "Amazon Bedrock refused the question because of the data retention setting of your AWS account. This model needs the setting aws_review"
        if code in BUSY:
            return "Amazon Bedrock is busy, or your AWS account is at its limit there"
        if isinstance(error, (problems.ReadTimeoutError, problems.ConnectTimeoutError)) or code == "ModelTimeoutException":
            return "Amazon Bedrock took too long to answer"
        if code in aws_setup.EXPIRED or isinstance(error, (*aws_setup.SIGN_IN_AGAIN, problems.NoCredentialsError)):
            self.client = None
            return "your AWS sign-in has expired"
        if isinstance(error, aws_setup.OFFLINE):
            return "this computer could not reach Amazon Bedrock"
        return f"Amazon Bedrock gave no usable answer ({': '.join(filter(None, (code or type(error).__name__, review.clean(words, 200))))})"


# The profile is asked for when the logs are found, never in the middle of a question.
def never(question, options, otherwise):
    raise otherwise
