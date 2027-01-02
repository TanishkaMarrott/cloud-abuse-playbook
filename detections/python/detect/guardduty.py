"""Triage GuardDuty findings: which playbook pattern and runbook does each belong to?

Input: GuardDuty findings, one JSON object per line. Both shapes AWS uses work:
  - `aws guardduty get-findings` output (PascalCase keys), one finding per line;
  - EventBridge events (camelCase keys, the finding is under "detail").

Archived findings are skipped. Findings whose type has no mapping are returned
separately, so the caller can report them instead of losing them.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

from .common import Finding
from .mapping import GUARDDUTY


def _get(obj: Any, *path: str) -> Any:
    """Walk a path given in PascalCase, accepting camelCase keys as well."""
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key, obj.get(key[0].lower() + key[1:]))
    return obj


def severity_label(value: float) -> str:
    """GuardDuty's documented bands: 9+ critical, 7+ high, 4+ medium, else low."""
    if value >= 9:
        return "critical"
    if value >= 7:
        return "high"
    if value >= 4:
        return "medium"
    return "low"


def _entity(rec: dict[str, Any]) -> str:
    instance = _get(rec, "Resource", "InstanceDetails", "InstanceId")
    if instance:
        return str(instance)
    account = str(_get(rec, "AccountId") or "?")
    user = _get(rec, "Resource", "AccessKeyDetails", "UserName")
    if user:
        kind = "role" if _get(rec, "Resource", "AccessKeyDetails", "UserType") == "Role" else "user"
        return f"{account}:{kind}/{user}"
    function = _get(rec, "Resource", "LambdaDetails", "FunctionName")
    if function:
        return f"{account}:function/{function}"
    return account


def triage_guardduty(records: Iterable[dict[str, Any]]) -> tuple[list[Finding], Counter[str]]:
    """Return (mapped findings, count of unmapped finding types)."""
    findings: list[Finding] = []
    unmapped: Counter[str] = Counter()
    for rec in records:
        if "detail-type" in rec and isinstance(rec.get("detail"), dict):
            rec = rec["detail"]
        kind = _get(rec, "Type")
        if not kind:
            raise ValueError("not a GuardDuty finding: no Type (one finding per line expected)")
        if _get(rec, "Service", "Archived"):
            continue
        mapping = GUARDDUTY.get(kind)
        if mapping is None:
            unmapped[kind] += 1
            continue
        findings.append(
            Finding(
                detector="guardduty",
                rule=f"guardduty_{mapping.pattern}",
                severity=severity_label(float(_get(rec, "Severity") or 0)),
                entity=_entity(rec),
                summary=f"{kind} ({mapping.strength}) -> {mapping.runbook}",
                evidence={
                    "type": kind,
                    "strength": mapping.strength,
                    "runbook": mapping.runbook,
                    "id": _get(rec, "Id"),
                    "account_id": _get(rec, "AccountId"),
                    "region": _get(rec, "Region"),
                    "first": _get(rec, "Service", "EventFirstSeen"),
                    "last": _get(rec, "Service", "EventLastSeen"),
                    "count": _get(rec, "Service", "Count"),
                },
            )
        )
    return findings, unmapped
