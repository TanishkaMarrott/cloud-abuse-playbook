"""Convert findings to the AWS Security Finding Format (ASFF) for Security Hub.

Which account goes where: with the default product ARN, Security Hub only
accepts findings whose AwsAccountId is the account calling BatchImportFindings.
So AwsAccountId is always the importing (security) account, and the sandbox
account the finding is about is listed under Resources.

Ids are deterministic. Running a detector again over the same data updates the
existing Security Hub finding instead of adding a copy.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

from .common import Finding, parse_time
from .mapping import RULES

BATCH_SIZE = 100  # BatchImportFindings limit
MAX_TITLE, MAX_DESCRIPTION = 256, 1024
MAX_FIELDS, MAX_FIELD_VALUE = 50, 2048
PRODUCT = "cloud-abuse-playbook"
REPO_URL = "https://github.com/TanishkaMarrott/cloud-abuse-playbook/blob/main"

ACCOUNT = re.compile(r"\d{12}")
# Evidence that separates two occurrences on the same entity. Rules with none
# of these (pool connections, SMTP fan-out) keep one open finding per host.
OCCURRENCE_KEYS = ("eventID", "eventTime", "eventName", "day", "first", "first_seen")
FIRST_KEYS = ("eventTime", "first", "burst_start")
LAST_KEYS = ("eventTime", "last", "burst_end")


def partition_of(region: str) -> str:
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _stamp(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _finding_id(f: Finding) -> str:
    parts = [f.rule, f.entity] + [str(f.evidence.get(k) or "") for k in OCCURRENCE_KEYS]
    if f.evidence.get("launches"):
        parts.append(min(x["eventTime"] for x in f.evidence["launches"]))
    digest = hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:32]
    return f"{PRODUCT}/{f.rule}/{digest}"


def _resources(f: Finding, partition: str) -> list[dict[str, Any]]:
    account, _, principal = f.entity.partition(":")
    if not ACCOUNT.fullmatch(account):
        account, principal = str(f.evidence.get("account_id") or ""), ""

    out: list[dict[str, Any]] = []
    kind, _, name = principal.partition("/")
    if kind in {"role", "user"} and name:
        # CloudTrail gives the name only, so an IAM path (if any) is missing here.
        arn = f"arn:{partition}:iam::{account}:{principal}"
        out.append({"Type": "AwsIamRole" if kind == "role" else "AwsIamUser", "Id": arn})
    elif f.entity.startswith("i-"):
        out.append({"Type": "AwsEc2Instance", "Id": f.entity})
    elif f.entity.startswith("eni-"):
        out.append({"Type": "AwsEc2NetworkInterface", "Id": f.entity})
    if ACCOUNT.fullmatch(account):
        out.append({"Type": "AwsAccount", "Id": f"AWS::::Account:{account}"})
    return out or [{"Type": "Other", "Id": f.entity}]


def _product_fields(f: Finding) -> dict[str, str]:
    fields = {f"{PRODUCT}/detect/rule": f.rule, f"{PRODUCT}/detect/entity": f.entity}
    for key, value in f.evidence.items():
        if value is not None and len(fields) < MAX_FIELDS:
            text = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
            fields[f"{PRODUCT}/evidence/{key}"] = _clip(text, MAX_FIELD_VALUE)
    return fields


def _observed(f: Finding, keys: Iterable[str]) -> str | None:
    return next((_stamp(parse_time(f.evidence[k])) for k in keys if f.evidence.get(k)), None)


def to_asff(
    f: Finding, account_id: str, region: str, now: datetime | None = None
) -> dict[str, Any]:
    """One ASFF finding. account_id is the account that will import it."""
    if not ACCOUNT.fullmatch(account_id):
        raise ValueError("account_id must be a 12-digit AWS account ID")
    mapping = RULES[f.rule]
    partition = partition_of(region)
    stamp = _stamp(now or datetime.now(UTC))
    severity = {"Label": f.severity.upper(), "Original": f.severity}
    types = list(mapping.asff_types)
    out: dict[str, Any] = {
        "SchemaVersion": "2018-10-08",
        "Id": _finding_id(f),
        "ProductArn": (
            f"arn:{partition}:securityhub:{region}:{account_id}:product/{account_id}/default"
        ),
        "GeneratorId": f"{PRODUCT}/{f.rule}",
        "AwsAccountId": account_id,
        "Types": types,
        "CreatedAt": stamp,
        "UpdatedAt": stamp,
        "Severity": severity,
        "FindingProviderFields": {"Severity": severity, "Types": types},
        "Title": _clip(mapping.title, MAX_TITLE),
        "Description": _clip(f.summary, MAX_DESCRIPTION),
        "Remediation": {
            "Recommendation": {
                "Text": f"Follow {mapping.runbook}",
                "Url": f"{REPO_URL}/{mapping.runbook}",
            }
        },
        "ProductFields": _product_fields(f),
        "Resources": _resources(f, partition),
        "RecordState": "ACTIVE",
    }
    if first := _observed(f, FIRST_KEYS):
        out["FirstObservedAt"] = first
    if last := _observed(f, LAST_KEYS):
        out["LastObservedAt"] = last
    return out


def asff_batches(
    findings: list[Finding], account_id: str, region: str, now: datetime | None = None
) -> Iterator[list[dict[str, Any]]]:
    """ASFF findings in lists small enough for one BatchImportFindings call."""
    now = now or datetime.now(UTC)
    for start in range(0, len(findings), BATCH_SIZE):
        chunk = findings[start : start + BATCH_SIZE]
        yield [to_asff(f, account_id, region, now) for f in chunk]
