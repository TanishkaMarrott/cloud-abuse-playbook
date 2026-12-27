#!/usr/bin/env python3
"""Static checks for the example SCPs in guardrails/scp/.

Checks: valid JSON, policy grammar basics, the 5,120-character SCP size limit
(measured on the minified JSON, which is what the console stores), and that
every policy has an explanation file next to it.

This does not prove a policy does what you want. Test it in a non-production
OU, or with IAM Access Analyzer policy validation, before you attach it.

Usage: python guardrails/validate_scps.py [DIR]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

MAX_SCP_CHARS = 5120
EFFECTS = {"Allow", "Deny"}
STATEMENT_KEYS = {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}


def _as_list(value: object) -> list:
    return value if isinstance(value, list) else [value]


def check_policy(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"{path.name}: invalid JSON: {exc}"]

    size = len(json.dumps(policy, separators=(",", ":")))
    if size > MAX_SCP_CHARS:
        errors.append(f"{path.name}: {size} characters minified, limit is {MAX_SCP_CHARS}")
    if policy.get("Version") != "2012-10-17":
        errors.append(f"{path.name}: Version must be 2012-10-17")

    statements = _as_list(policy.get("Statement", []))
    if not statements:
        errors.append(f"{path.name}: no Statement")
    sids: set[str] = set()
    for i, st in enumerate(statements):
        where = f"{path.name} statement {st.get('Sid', i)}"
        unknown = set(st) - STATEMENT_KEYS
        if unknown:
            errors.append(f"{where}: keys not allowed in an SCP: {sorted(unknown)}")
        if st.get("Effect") not in EFFECTS:
            errors.append(f"{where}: Effect must be Allow or Deny")
        if ("Action" in st) == ("NotAction" in st):
            errors.append(f"{where}: needs exactly one of Action / NotAction")
        if "Resource" not in st and "NotResource" not in st:
            errors.append(f"{where}: needs Resource or NotResource")
        for action in _as_list(st.get("Action", st.get("NotAction", []))):
            if action != "*" and ":" not in action:
                errors.append(f"{where}: action {action!r} is not service:Action")
        sid = st.get("Sid")
        if sid:
            if not sid.isalnum():
                errors.append(f"{where}: Sid must be alphanumeric")
            if sid in sids:
                errors.append(f"{where}: duplicate Sid")
            sids.add(sid)
    if not path.with_suffix(".md").exists():
        errors.append(f"{path.name}: missing explanation file {path.with_suffix('.md').name}")
    return errors


def main(argv: list[str]) -> int:
    folder = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent / "scp"
    files = sorted(folder.glob("*.json"))
    if not files:
        print(f"no SCP files in {folder}")
        return 1
    errors = [e for f in files for e in check_policy(f)]
    for e in errors:
        print(f"ERROR {e}")
    print(f"checked {len(files)} SCP file(s), {len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
