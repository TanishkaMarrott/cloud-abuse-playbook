"""Command-line entry point: python -m detect <detector> [options].

Runs one detector over JSON-lines input and prints the findings.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from .asff import ACCOUNT, asff_batches
from .common import Finding, read_jsonl, sort_findings
from .egress import detect_egress
from .guardduty import triage_guardduty
from .iam import DEFAULT_PROTECTED_ROLES, DEFAULT_TRUSTED_ROLES, detect_iam
from .mining import detect_gpu_launches, detect_pool_connections
from .signups import detect_signup_bursts
from .smtp import detect_smtp_fanout


def _read_lines(path: str | None) -> list[str]:
    if not path:
        return []
    with open(path, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", choices=["table", "json", "asff"], default="table")
    common.add_argument(
        "--asff-account", metavar="ID", help="account that imports into Security Hub (asff only)"
    )
    common.add_argument("--asff-region", metavar="REGION", help="Security Hub region (asff only)")
    common.add_argument(
        "--fail-on-findings", action="store_true", help="exit with status 1 if anything is found"
    )
    p = argparse.ArgumentParser(prog="python -m detect", description=__doc__)
    sub = p.add_subparsers(dest="detector", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=help_text, parents=[common])

    e = add("egress", "large outbound data volume per account per day")
    e.add_argument("--flows", required=True, help="VPC Flow Log records, JSON lines")
    e.add_argument("--threshold-gb", type=float, default=50.0)
    e.add_argument("--allow-dst-cidr", action="append", default=[], metavar="CIDR")

    i = add("iam", "IAM backdoors around account handover")
    i.add_argument("--cloudtrail", required=True, help="CloudTrail records, JSON lines")
    i.add_argument("--sessions", help="account hand-out windows, JSON lines")
    i.add_argument("--protected-role", action="append", metavar="NAME")
    i.add_argument("--trusted-role", action="append", metavar="NAME")
    i.add_argument("--handover-minutes", type=int, default=30)

    m = add("mining", "mining-pool connections and GPU launches")
    m.add_argument("--flows", help="VPC Flow Log records, JSON lines")
    m.add_argument("--cloudtrail", help="CloudTrail records, JSON lines")
    m.add_argument("--min-minutes", type=float, default=30.0)
    m.add_argument("--allow-instance-type", action="append", default=[], metavar="TYPE")
    m.add_argument("--trusted-role", action="append", metavar="NAME")

    s = add("smtp", "fan-out to many mail servers on SMTP ports")
    s.add_argument("--flows", required=True, help="VPC Flow Log records, JSON lines")
    s.add_argument("--min-destinations", type=int, default=20)
    s.add_argument("--allow-relay", action="append", default=[], metavar="IP")

    g = add("signups", "sign-up bursts from new email domains")
    g.add_argument("--signups", required=True, help="sign-up events, JSON lines")
    g.add_argument("--new-days", type=int, default=7)
    g.add_argument("--window-hours", type=int, default=24)
    g.add_argument("--min-signups", type=int, default=10)
    g.add_argument("--known-domains", help="file with one trusted domain per line")

    d = add("guardduty", "map GuardDuty findings to the patterns and runbooks here")
    d.add_argument("--findings", required=True, help="GuardDuty findings, JSON lines")
    return p


def check_asff_args(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.format != "asff":
        return
    if args.detector == "guardduty":
        parser.error("guardduty: GuardDuty sends its findings to Security Hub itself; use json")
    if not args.asff_account or not args.asff_region:
        parser.error("--format asff needs --asff-account and --asff-region")
    if not ACCOUNT.fullmatch(args.asff_account):
        parser.error("--asff-account must be a 12-digit AWS account ID")


def run(args: argparse.Namespace) -> list[Finding]:
    if args.detector == "egress":
        return detect_egress(read_jsonl(args.flows), args.threshold_gb, args.allow_dst_cidr)
    if args.detector == "iam":
        sessions = list(read_jsonl(args.sessions)) if args.sessions else None
        return detect_iam(
            read_jsonl(args.cloudtrail),
            sessions=sessions,
            protected_roles=args.protected_role or DEFAULT_PROTECTED_ROLES,
            trusted_roles=args.trusted_role or DEFAULT_TRUSTED_ROLES,
            handover_minutes=args.handover_minutes,
        )
    if args.detector == "mining":
        if not args.flows and not args.cloudtrail:
            raise SystemExit("mining: give --flows, --cloudtrail or both")
        out: list[Finding] = []
        if args.flows:
            out += detect_pool_connections(read_jsonl(args.flows), args.min_minutes)
        if args.cloudtrail:
            out += detect_gpu_launches(
                read_jsonl(args.cloudtrail),
                allowed_types=args.allow_instance_type,
                trusted_roles=args.trusted_role or DEFAULT_TRUSTED_ROLES,
            )
        return out
    if args.detector == "smtp":
        return detect_smtp_fanout(read_jsonl(args.flows), args.min_destinations, args.allow_relay)
    if args.detector == "signups":
        return detect_signup_bursts(
            read_jsonl(args.signups),
            new_days=args.new_days,
            window_hours=args.window_hours,
            min_signups=args.min_signups,
            known_domains=_read_lines(args.known_domains),
        )
    if args.detector == "guardduty":
        mapped, unmapped = triage_guardduty(read_jsonl(args.findings))
        for kind, n in sorted(unmapped.items()):
            print(f"not covered by this playbook: {kind} (x{n})", file=sys.stderr)
        return mapped
    raise SystemExit(f"unknown detector {args.detector}")


def render_table(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."
    lines = [f"{'SEVERITY':<8}  {'RULE':<28}  {'ENTITY':<48}  SUMMARY"]
    for f in findings:
        lines.append(f"{f.severity.upper():<8}  {f.rule:<28}  {f.entity:<48}  {f.summary}")
    lines.append(f"\n{len(findings)} finding(s). Use --format json for evidence.")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    check_asff_args(parser, args)
    findings = sort_findings(run(args))
    if args.format == "json":
        for f in findings:
            print(json.dumps(f.to_dict(), sort_keys=True))
    elif args.format == "asff":
        for batch in asff_batches(findings, args.asff_account, args.asff_region):
            print(json.dumps(batch, sort_keys=True))
    else:
        print(render_table(findings))
    return 1 if findings and args.fail_on_findings else 0


if __name__ == "__main__":
    sys.exit(main())
