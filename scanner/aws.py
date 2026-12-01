"""AWS access for the scanner.

All scanner code talks to AWS through plain boto3. In the demo there is no AWS
account, so `mock_aws_session()` runs everything inside moto (an in-process
fake of the AWS APIs) and persists the fake S3 bucket / DynamoDB table to a
directory between runs. In CI that directory is the `mock-aws-state` branch of
this repo, so the "bucket" and the "table" can be browsed on GitHub.

Set SECSCAN_REAL_AWS=1 to skip moto and use real credentials: nothing else in
the codebase changes.

Lambda and ECS are stubbed by `invoke_lambda` / `run_task`: same call shape
(function name + JSON payload), executed in-process. The stub also enforces the
per-function secret allow-list that IAM would enforce in production.
"""
from __future__ import annotations

import base64
import contextlib
import contextvars
import hashlib
import json
import os
import time
from pathlib import Path

import boto3

REGION = "us-east-1"
INTEL_BUCKET = "secscan-threat-intel"
SCANS_TABLE = "secscan-pr-scans"


def state_dir() -> Path:
    return Path(os.environ.get("MOCK_AWS_STATE_DIR", ".mockaws"))


def s3():
    return boto3.client("s3", region_name=REGION)


def dynamodb():
    return boto3.client("dynamodb", region_name=REGION)


# --------------------------------------------------------------------------- moto session

@contextlib.contextmanager
def mock_aws_session():
    if os.environ.get("SECSCAN_REAL_AWS"):
        yield
        return
    from moto import mock_aws

    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        os.environ[k] = "mock"
    os.environ["AWS_DEFAULT_REGION"] = REGION
    with mock_aws():
        _create_resources()
        _hydrate()
        try:
            yield
        finally:
            _dehydrate()


def _create_resources():
    s3().create_bucket(Bucket=INTEL_BUCKET)
    dynamodb().create_table(
        TableName=SCANS_TABLE,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )


def _safe(name: str) -> str:
    return name.replace("/", "__").replace("#", "_").replace(":", "-")


def _hydrate():
    root = state_dir()
    for f in sorted((root / "s3" / INTEL_BUCKET).rglob("*")) if (root / "s3" / INTEL_BUCKET).exists() else []:
        if f.is_file():
            key = f.relative_to(root / "s3" / INTEL_BUCKET).as_posix()
            s3().put_object(Bucket=INTEL_BUCKET, Key=key, Body=f.read_bytes())
    ddb_dir = root / "dynamodb" / SCANS_TABLE
    for f in sorted(ddb_dir.rglob("*.json")) if ddb_dir.exists() else []:
        dynamodb().put_item(TableName=SCANS_TABLE, Item=json.loads(f.read_text()))


def _dehydrate():
    root = state_dir()
    pages = s3().get_paginator("list_objects_v2").paginate(Bucket=INTEL_BUCKET)
    for page in pages:
        for obj in page.get("Contents", []):
            body = s3().get_object(Bucket=INTEL_BUCKET, Key=obj["Key"])["Body"].read()
            out = root / "s3" / INTEL_BUCKET / obj["Key"]
            out.parent.mkdir(parents=True, exist_ok=True)
            if not out.exists() or out.read_bytes() != body:
                out.write_bytes(body)
    for page in dynamodb().get_paginator("scan").paginate(TableName=SCANS_TABLE):
        for item in page["Items"]:
            out = root / "dynamodb" / SCANS_TABLE / _safe(item["pk"]["S"]) / (_safe(item["sk"]["S"]) + ".json")
            text = json.dumps(item, indent=1, sort_keys=True)
            if out.exists():
                # Audit records are write-once, here as well as in the table.
                if out.read_text() != text:
                    raise RuntimeError(f"refusing to rewrite audit record {out}")
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text)


# --------------------------------------------------------------------------- threat intel (S3)

def intel_get(key: str):
    try:
        return json.loads(s3().get_object(Bucket=INTEL_BUCKET, Key=key)["Body"].read())
    except s3().exceptions.NoSuchKey:
        return None


def intel_put(key: str, value) -> None:
    body = json.dumps(value, indent=1, sort_keys=True).encode()
    s3().put_object(Bucket=INTEL_BUCKET, Key=key, Body=body, ContentType="application/json")


# --------------------------------------------------------------------------- audit log (DynamoDB)

def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def audit_records(pk: str) -> list[dict]:
    """All records for one PR, oldest first."""
    items = []
    kwargs = dict(
        TableName=SCANS_TABLE,
        KeyConditionExpression="pk = :pk",
        ExpressionAttributeValues={":pk": {"S": pk}},
        ConsistentRead=True,
    )
    for page in dynamodb().get_paginator("query").paginate(**kwargs):
        items += page["Items"]
    return [
        {"pk": i["pk"]["S"], "sk": i["sk"]["S"], "type": i["type"]["S"], "hash": i["hash"]["S"],
         "prev_hash": i["prev_hash"]["S"], "body": json.loads(i["body"]["S"])}
        for i in items
    ]


def audit_append(pk: str, record_type: str, body: dict) -> dict:
    """Append one immutable record. Records are hash-chained per PR and written
    with a not-exists condition; there is no update or delete path. In production
    the table's IAM policy additionally denies UpdateItem/DeleteItem to every
    principal and point-in-time recovery + deletion protection are on."""
    existing = audit_records(pk)
    prev_hash = existing[-1]["hash"] if existing else "0" * 64
    body_json = json.dumps(body, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256((prev_hash + record_type + body_json).encode()).hexdigest()
    sk = f"{now_iso()}#{len(existing):04d}#{record_type}"
    dynamodb().put_item(
        TableName=SCANS_TABLE,
        Item={"pk": {"S": pk}, "sk": {"S": sk}, "type": {"S": record_type}, "hash": {"S": digest},
              "prev_hash": {"S": prev_hash}, "body": {"S": body_json}},
        ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
    )
    return {"pk": pk, "sk": sk, "type": record_type, "hash": digest, "prev_hash": prev_hash, "body": body}


def audit_verify(pk: str) -> tuple[bool, int]:
    prev = "0" * 64
    records = audit_records(pk)
    for r in records:
        body_json = json.dumps(r["body"], sort_keys=True, separators=(",", ":"))
        if r["prev_hash"] != prev or hashlib.sha256((prev + r["type"] + body_json).encode()).hexdigest() != r["hash"]:
            return False, len(records)
        prev = r["hash"]
    return True, len(records)


def audit_all_pks() -> list[str]:
    pks = set()
    for page in dynamodb().get_paginator("scan").paginate(TableName=SCANS_TABLE, ProjectionExpression="pk"):
        pks |= {i["pk"]["S"] for i in page["Items"]}
    return sorted(pks)


# --------------------------------------------------------------------------- Lambda / ECS / Secrets Manager stubs

_current_function: contextvars.ContextVar[str] = contextvars.ContextVar("function", default="")

# What each function's IAM role may read from Secrets Manager. The bot is the only
# thing holding a GitHub credential; the LLM worker holds only the model API key
# and has no way to act on the repo.
FUNCTION_SECRETS = {
    "scanning-bot": {"github-token"},
    "per-pr-analysis": {"anthropic-api-key"},
    "reproducible-analysis": set(),
    "slo-monitor": {"pager-token"},   # the alarm can page; it cannot comment on or gate PRs in production
}
# The mock pager opens a GitHub issue, so in the demo its token is the GitHub token too.
_SECRET_ENV = {"github-token": "GITHUB_TOKEN", "anthropic-api-key": "ANTHROPIC_API_KEY", "pager-token": "GITHUB_TOKEN"}


def get_secret(name: str) -> str:
    fn = _current_function.get()
    if name not in FUNCTION_SECRETS.get(fn, set()):
        raise PermissionError(f"AccessDenied: {fn or '<no function>'} may not read secret {name}")
    value = os.environ.get(_SECRET_ENV[name], "")
    if not value:
        raise RuntimeError(f"secret {name} is not set (env {_SECRET_ENV[name]})")
    return value


def _handler(name: str):
    # Imported on demand: a gate re-check only needs the bot, so that run does not
    # have to install the model SDK or Semgrep.
    if name == "scanning-bot":
        from scanner.bot.handler import handler
    elif name == "per-pr-analysis":
        from scanner.llm.handler import handler
    elif name == "reproducible-analysis":
        from scanner.reproducible.task import handler
    elif name == "slo-monitor":
        from scanner.observability import monitor_handler as handler
    else:
        raise KeyError(name)
    return handler


def _call(kind: str, name: str, payload: dict) -> dict:
    wire = json.loads(json.dumps(payload))  # payloads cross a process boundary in production
    size = len(json.dumps(wire))
    print(f"[mock-{kind}] start {name} payload={size}B", flush=True)
    token = _current_function.set(name)
    t0 = time.time()
    try:
        result = _handler(name)(wire, None)
    finally:
        _current_function.reset(token)
    print(f"[mock-{kind}] end   {name} {time.time() - t0:.1f}s", flush=True)
    return json.loads(json.dumps(result))


def invoke_lambda(function_name: str, payload: dict) -> dict:
    return _call("lambda", function_name, payload)


def run_task(task_name: str, payload: dict) -> dict:
    """Stands in for ecs.run_task + waiting on the result object."""
    return _call("ecs", task_name, payload)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()
