"""Small helpers for CloudTrail records."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote


def principal_name(rec: dict[str, Any]) -> str:
    """A short, stable name for who made the call.

    AssumedRole -> "role/<RoleName>", IAMUser -> "user/<UserName>", Root -> "root",
    AWSService -> "service/<invokedBy>".
    """
    ident = rec.get("userIdentity", {})
    kind = ident.get("type", "")
    if kind == "AssumedRole":
        issuer = ident.get("sessionContext", {}).get("sessionIssuer", {})
        name = issuer.get("userName")
        if not name:
            # arn:aws:sts::111122223333:assumed-role/RoleName/session
            name = ident.get("arn", "").split("/")[1] if "/" in ident.get("arn", "") else "?"
        return f"role/{name}"
    if kind == "IAMUser":
        return f"user/{ident.get('userName', '?')}"
    if kind == "Root":
        return "root"
    if kind == "AWSService":
        return f"service/{ident.get('invokedBy', '?')}"
    return f"{kind or 'unknown'}/{ident.get('principalId', '?')}"


def is_trusted(rec: dict[str, Any], trusted_roles: set[str]) -> bool:
    """Platform automation and AWS services are trusted; everyone else is not."""
    name = principal_name(rec)
    if name.startswith("service/"):
        return True
    if name.startswith("role/"):
        role = name.removeprefix("role/")
        return role in trusted_roles or role.startswith("AWSServiceRoleFor")
    return False


def account_of(rec: dict[str, Any]) -> str:
    return str(rec.get("recipientAccountId") or rec.get("userIdentity", {}).get("accountId", "?"))


def request_param(rec: dict[str, Any], key: str) -> Any:
    params = rec.get("requestParameters") or {}
    return params.get(key)


def load_policy(doc: Any) -> dict[str, Any]:
    """CloudTrail records policy documents as JSON strings; accept dicts too."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str) and doc:
        if doc.startswith("%7B"):
            doc = unquote(doc)
        try:
            return json.loads(doc)
        except json.JSONDecodeError:
            return {}
    return {}
