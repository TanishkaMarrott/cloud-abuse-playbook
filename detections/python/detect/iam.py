"""IAM backdoors around account handover.

Input: CloudTrail records (JSON lines, one record per line, i.e. the entries of
a CloudTrail log file's "Records" array). Optionally a sessions file mapping
each account to the time windows it was handed out.

Rules:
  protected_role_modified   high    a protected role (the cross-account admin
                                    role, the platform automation role) was
                                    changed by someone other than the platform
  protected_role_attempt    medium  same, but the call failed (still a signal)
  foreign_trust             high    a role now trusts an AWS account other than
                                    its own, or "*"
  persistence_credential    medium  CreateUser / CreateAccessKey / CreateLoginProfile
                                    / UpdateLoginProfile by a sandbox user;
                                    raised to high when it happens in the last
                                    minutes of a session
  activity_after_session    high    a non-platform principal made calls while
                                    no session was active on the account
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from .cloudtrail import account_of, is_trusted, load_policy, principal_name, request_param
from .common import Finding, parse_time

DEFAULT_PROTECTED_ROLES = ("OrganizationAccountAccessRole", "PlatformAutomation")
DEFAULT_TRUSTED_ROLES = ("PlatformAutomation",)

ROLE_TAMPER_EVENTS = {
    "UpdateAssumeRolePolicy",
    "PutRolePolicy",
    "DeleteRolePolicy",
    "AttachRolePolicy",
    "DetachRolePolicy",
    "PutRolePermissionsBoundary",
    "DeleteRolePermissionsBoundary",
    "UpdateRole",
    "DeleteRole",
    "TagRole",
    "UntagRole",
}

PERSISTENCE_EVENTS = {"CreateUser", "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile"}

ACCOUNT_ID = re.compile(r"\b(\d{12})\b")


def _trusted_accounts(policy: dict[str, Any]) -> set[str]:
    """Account IDs (or '*') that a trust policy lets assume the role."""
    found: set[str] = set()
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal", {})
        if principal == "*":
            found.add("*")
            continue
        aws = principal.get("AWS", []) if isinstance(principal, dict) else []
        for entry in [aws] if isinstance(aws, str) else aws:
            if entry == "*":
                found.add("*")
            found.update(ACCOUNT_ID.findall(entry))
    return found


def _load_sessions(
    sessions: Iterable[dict[str, Any]],
) -> dict[str, list[tuple[datetime, datetime]]]:
    windows: dict[str, list[tuple[datetime, datetime]]] = defaultdict(list)
    for s in sessions:
        windows[str(s["account_id"])].append((parse_time(s["start"]), parse_time(s["end"])))
    return windows


def detect_iam(
    events: Iterable[dict[str, Any]],
    sessions: Iterable[dict[str, Any]] | None = None,
    protected_roles: Iterable[str] = DEFAULT_PROTECTED_ROLES,
    trusted_roles: Iterable[str] = DEFAULT_TRUSTED_ROLES,
    handover_minutes: int = 30,
    grace_minutes: int = 5,
) -> list[Finding]:
    protected = set(protected_roles)
    trusted = set(trusted_roles)
    windows = _load_sessions(sessions) if sessions is not None else None
    grace = timedelta(minutes=grace_minutes)
    handover = timedelta(minutes=handover_minutes)

    findings: list[Finding] = []
    after_session: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for rec in events:
        if is_trusted(rec, trusted):
            continue
        account = account_of(rec)
        who = principal_name(rec)
        entity = f"{account}:{who}"
        name = rec.get("eventName", "")
        failed = bool(rec.get("errorCode"))
        when = parse_time(rec["eventTime"])
        base = {"eventTime": rec["eventTime"], "eventName": name, "eventID": rec.get("eventID")}

        role = request_param(rec, "roleName")
        if name in ROLE_TAMPER_EVENTS and role in protected:
            findings.append(
                Finding(
                    detector="iam",
                    rule="protected_role_attempt" if failed else "protected_role_modified",
                    severity="medium" if failed else "high",
                    entity=entity,
                    summary=f"{who} called {name} on protected role {role}"
                    + (f" (failed: {rec['errorCode']})" if failed else ""),
                    evidence={**base, "roleName": role},
                )
            )

        if not failed and name in {"CreateRole", "UpdateAssumeRolePolicy"}:
            doc = request_param(rec, "assumeRolePolicyDocument") or request_param(
                rec, "policyDocument"
            )
            foreign = _trusted_accounts(load_policy(doc)) - {account}
            if foreign:
                findings.append(
                    Finding(
                        detector="iam",
                        rule="foreign_trust",
                        severity="high",
                        entity=entity,
                        summary=f"{who} made role {role} assumable by {sorted(foreign)}",
                        evidence={**base, "roleName": role, "trusted": sorted(foreign)},
                    )
                )

        if not failed and name in PERSISTENCE_EVENTS:
            severity, near_end = "medium", None
            if windows is not None:
                for start, end in windows.get(account, []):
                    if start <= when <= end and end - when <= handover:
                        severity, near_end = "high", end.isoformat()
            findings.append(
                Finding(
                    detector="iam",
                    rule="persistence_credential",
                    severity=severity,
                    entity=entity,
                    summary=f"{who} called {name} for user {request_param(rec, 'userName')}"
                    + (f", within {handover_minutes} min of session end" if near_end else ""),
                    evidence={
                        **base,
                        "userName": request_param(rec, "userName"),
                        "session_end": near_end,
                    },
                )
            )

        if windows is not None:
            active = any(
                start - grace <= when <= end + grace for start, end in windows.get(account, [])
            )
            if not active:
                after_session[(account, who)].append(rec)

    for (account, who), recs in after_session.items():
        times = sorted(r["eventTime"] for r in recs)
        findings.append(
            Finding(
                detector="iam",
                rule="activity_after_session",
                severity="high",
                entity=f"{account}:{who}",
                summary=f"{who} made {len(recs)} API calls while no session was active",
                evidence={
                    "first": times[0],
                    "last": times[-1],
                    "eventNames": sorted({r.get("eventName", "") for r in recs}),
                    "sourceIPs": sorted({r.get("sourceIPAddress", "") for r in recs}),
                },
            )
        )
    return findings
