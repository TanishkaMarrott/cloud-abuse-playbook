#!/usr/bin/env python3
"""Generate the SYNTHETIC sample data used by the tests and the README examples.

Everything here is made up:
  * account IDs are AWS documentation-style IDs (111122223333 and friends),
  * public IPs come from the RFC 5737 documentation ranges
    (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and the IPv6
    documentation prefix 2001:db8::/32,
  * email domains use reserved names (example.com, *.example, *.test),
  * dates are arbitrary.

The random seed is fixed, so running this twice produces identical files.
See samples/README.md for the scenarios each file contains.

Usage: python samples/generate.py [--out DIR]
"""

from __future__ import annotations

import argparse
import json
import random
import uuid
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

SEED = 20260302
DAY1 = datetime(2026, 3, 2, tzinfo=UTC)  # arbitrary
GB = 1_000_000_000

ACCT_A = "111122223333"
ACCT_B = "444455556666"
ACCT_C = "777788889999"
ACCT_D = "123456789012"
FOREIGN = "999988887777"  # stands in for an account outside the organization

rng = random.Random(SEED)


def doc_ip(prefix: str | None = None) -> str:
    prefix = prefix or rng.choice(["192.0.2", "198.51.100", "203.0.113"])
    return f"{prefix}.{rng.randint(1, 254)}"


def epoch(dt: datetime) -> int:
    return int(dt.timestamp())


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def new_uuid() -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


# --------------------------------------------------------------------------- flows

INSTANCES = {
    # instance_id: (account, eni, private ip, role in the samples)
    "i-0aaa00000000000a1": (ACCT_A, "eni-0aaa0000000000a1", "10.0.1.11", "egress TP: proxy"),
    "i-0bbb00000000000b1": (ACCT_B, "eni-0bbb0000000000b1", "10.1.1.21", "benign: big download"),
    "i-0ddd00000000000d1": (ACCT_D, "eni-0ddd0000000000d1", "10.3.1.41", "benign: 45 GB upload"),
    "i-0ccc00000000000c1": (ACCT_C, "eni-0ccc0000000000c1", "10.2.1.31", "mining TP"),
    "i-0ddd00000000000d2": (ACCT_D, "eni-0ddd0000000000d2", "10.3.1.42", "benign: dev on 3333"),
    "i-0bbb00000000000b2": (ACCT_B, "eni-0bbb0000000000b2", "10.1.1.22", "smtp TP"),
    "i-0aaa00000000000a2": (ACCT_A, "eni-0aaa0000000000a2", "10.0.1.12", "benign: one relay"),
    "i-0aaa00000000000a3": (ACCT_A, "eni-0aaa0000000000a3", "10.0.1.13", "benign: inbound mx"),
    "i-0ccc00000000000c2": (ACCT_C, "eni-0ccc0000000000c2", "10.2.1.32", "benign: few smtp"),
}


def flow(
    instance: str,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    nbytes: int,
    start: datetime,
    seconds: int = 600,
    action: str = "ACCEPT",
    direction: str = "egress",
) -> dict:
    account, eni, _, _ = INSTANCES[instance]
    return {
        "version": 5,
        "account_id": account,
        "interface_id": eni,
        "instance_id": instance,
        "srcaddr": src,
        "dstaddr": dst,
        "srcport": sport,
        "dstport": dport,
        "protocol": 6,
        "packets": max(1, nbytes // 1200),
        "bytes": nbytes,
        "start": epoch(start),
        "end": epoch(start + timedelta(seconds=seconds)),
        "action": action,
        "log_status": "OK",
        "flow_direction": direction,
    }


def ip_of(instance: str) -> str:
    return INSTANCES[instance][2]


def make_flows() -> list[dict]:
    out: list[dict] = []
    t0 = DAY1 + timedelta(hours=8)

    # Background noise: every instance does a little HTTPS and DNS.
    for inst in INSTANCES:
        for _ in range(20):
            start = t0 + timedelta(minutes=rng.randint(0, 600))
            out.append(
                flow(
                    inst,
                    ip_of(inst),
                    doc_ip(),
                    rng.randint(32768, 60999),
                    443,
                    rng.randint(5_000, 3_000_000),
                    start,
                    seconds=rng.randint(1, 120),
                )
            )
            out.append(
                flow(
                    inst,
                    ip_of(inst),
                    "10.0.0.2",
                    rng.randint(32768, 60999),
                    53,
                    rng.randint(80, 400),
                    start,
                    seconds=1,
                )
            )

    # Egress TP: proxy / streaming relay pushing ~300 GB out in one day.
    inst = "i-0aaa00000000000a1"
    for i in range(300):
        start = DAY1 + timedelta(minutes=4 * i)
        out.append(
            flow(
                inst,
                ip_of(inst),
                doc_ip("203.0.113"),
                1080,
                rng.randint(32768, 60999),
                int(rng.uniform(0.85, 1.15) * GB),
                start,
            )
        )

    # Benign: 120 GB *inbound* dataset download plus 200 GB of internal traffic,
    # with only ~20 GB going out.
    inst = "i-0bbb00000000000b1"
    for i in range(120):
        start = DAY1 + timedelta(minutes=5 * i)
        out.append(
            flow(
                inst,
                "198.51.100.80",
                ip_of(inst),
                443,
                rng.randint(32768, 60999),
                GB,
                start,
                direction="ingress",
            )
        )
    for i in range(100):
        start = DAY1 + timedelta(minutes=5 * i)
        out.append(
            flow(inst, ip_of(inst), "10.1.2.50", rng.randint(32768, 60999), 5432, 2 * GB, start)
        )
    for i in range(20):
        start = DAY1 + timedelta(minutes=30 * i)
        out.append(
            flow(inst, ip_of(inst), "198.51.100.80", rng.randint(32768, 60999), 443, GB, start)
        )

    # Benign close call: 45 GB backup upload, just under the 50 GB default.
    inst = "i-0ddd00000000000d1"
    for i in range(45):
        start = DAY1 + timedelta(hours=1, minutes=10 * i)
        out.append(
            flow(
                inst,
                ip_of(inst),
                "192.0.2.200",
                rng.randint(32768, 60999),
                443,
                GB - 10_000_000,
                start,
            )
        )

    # Mining TP: Stratum connections held open for hours, very little data.
    inst = "i-0ccc00000000000c1"
    for pool, port in (("192.0.2.77", 3333), ("192.0.2.78", 14444)):
        sport = rng.randint(32768, 60999)
        for i in range(36):  # 36 x 10 min = 6 hours
            start = DAY1 + timedelta(hours=14, minutes=10 * i)
            out.append(
                flow(inst, ip_of(inst), pool, sport, port, rng.randint(60_000, 250_000), start)
            )

    # Benign: dev server *listening* on 3333 (inbound), one short outbound 4444
    # call, and a long-lived websocket on 443.
    inst = "i-0ddd00000000000d2"
    for i in range(36):
        start = DAY1 + timedelta(hours=9, minutes=10 * i)
        out.append(
            flow(
                inst,
                doc_ip("198.51.100"),
                ip_of(inst),
                rng.randint(32768, 60999),
                3333,
                rng.randint(10_000, 900_000),
                start,
                direction="ingress",
            )
        )
        out.append(flow(inst, ip_of(inst), "203.0.113.90", 44100, 443, 50_000, start))
    out.append(
        flow(
            inst,
            ip_of(inst),
            "203.0.113.91",
            45000,
            4444,
            4_000,
            DAY1 + timedelta(hours=10),
            seconds=120,
        )
    )

    # SMTP TP: fan-out to ~150 mail servers on port 25, mostly rejected.
    inst = "i-0bbb00000000000b2"
    targets = sorted({doc_ip() for _ in range(200)})[:150]
    for i, dst in enumerate(targets):
        start = DAY1 + timedelta(hours=20, seconds=20 * i)
        for _ in range(rng.randint(1, 3)):
            action = "REJECT" if rng.random() < 0.8 else "ACCEPT"
            out.append(
                flow(
                    inst,
                    ip_of(inst),
                    dst,
                    rng.randint(32768, 60999),
                    25,
                    rng.randint(300, 6_000),
                    start,
                    seconds=5,
                    action=action,
                )
            )

    # Benign: app sending through its single relay on 587.
    inst = "i-0aaa00000000000a2"
    for i in range(200):
        start = DAY1 + timedelta(hours=8, minutes=3 * i)
        out.append(
            flow(
                inst,
                ip_of(inst),
                "198.51.100.25",
                rng.randint(32768, 60999),
                587,
                rng.randint(2_000, 40_000),
                start,
                seconds=3,
            )
        )

    # Benign: a mail server *receiving* on 25 from many senders (inbound).
    inst = "i-0aaa00000000000a3"
    for _ in range(80):
        start = DAY1 + timedelta(minutes=rng.randint(0, 1400))
        out.append(
            flow(
                inst,
                doc_ip(),
                ip_of(inst),
                rng.randint(32768, 60999),
                25,
                rng.randint(2_000, 90_000),
                start,
                seconds=4,
                direction="ingress",
            )
        )

    # Benign close call: a learner testing mail to 5 servers on port 25.
    inst = "i-0ccc00000000000c2"
    for dst in ("203.0.113.30", "203.0.113.31", "203.0.113.32", "198.51.100.33", "192.0.2.34"):
        out.append(
            flow(
                inst,
                ip_of(inst),
                dst,
                rng.randint(32768, 60999),
                25,
                1_500,
                DAY1 + timedelta(hours=11, minutes=rng.randint(0, 50)),
                seconds=5,
                action="REJECT",
            )
        )

    out.sort(key=lambda r: (r["start"], r["interface_id"], r["dstaddr"], r["dstport"]))
    return out


# ---------------------------------------------------------------------- cloudtrail

SESSIONS = [
    {
        "account_id": ACCT_C,
        "session_id": "sess-c-001",
        "user": "learner-0193",
        "start": DAY1 + timedelta(hours=9),
        "end": DAY1 + timedelta(hours=13),
    },
    {
        "account_id": ACCT_C,
        "session_id": "sess-c-002",
        "user": "learner-0277",
        "start": DAY1 + timedelta(days=1, hours=10),
        "end": DAY1 + timedelta(days=1, hours=12),
    },
    {
        "account_id": ACCT_D,
        "session_id": "sess-d-001",
        "user": "learner-0311",
        "start": DAY1 + timedelta(hours=9),
        "end": DAY1 + timedelta(hours=11),
    },
    {
        "account_id": ACCT_D,
        "session_id": "sess-d-002",
        "user": "learner-0342",
        "start": DAY1 + timedelta(hours=14),
        "end": DAY1 + timedelta(hours=16),
    },
]


def assumed_role(account: str, role: str, session: str) -> dict:
    return {
        "type": "AssumedRole",
        "principalId": f"AROAEXAMPLE{zlib.crc32(role.encode()) % 10**8:08d}:{session}",
        "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}",
        "accountId": account,
        "sessionContext": {
            "sessionIssuer": {
                "type": "Role",
                "principalId": f"AROAEXAMPLE{role.upper()[:8]}",
                "arn": f"arn:aws:iam::{account}:role/{role}",
                "accountId": account,
                "userName": role,
            }
        },
    }


def iam_user(account: str, name: str) -> dict:
    return {
        "type": "IAMUser",
        "principalId": f"AIDAEXAMPLE{name.upper().replace('-', '')[:10]}",
        "arn": f"arn:aws:iam::{account}:user/{name}",
        "accountId": account,
        "userName": name,
        "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
    }


def aws_service(account: str, service: str) -> dict:
    return {"type": "AWSService", "invokedBy": service, "accountId": account}


def event(
    ident: dict,
    when: datetime,
    source: str,
    name: str,
    params: dict | None = None,
    region: str = "us-east-1",
    ip: str | None = None,
    error: str | None = None,
    read_only: bool = False,
) -> dict:
    rec = {
        "eventVersion": "1.09",
        "userIdentity": ident,
        "eventTime": iso(when),
        "eventSource": source,
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": ip or (ident.get("invokedBy") or doc_ip()),
        "userAgent": "aws-cli/2.15.0 Python/3.11.6 Linux/6.1 exe/x86_64",
        "requestParameters": params,
        "responseElements": None,
        "requestID": new_uuid(),
        "eventID": new_uuid(),
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": ident["accountId"],
    }
    if error:
        rec["errorCode"] = error
        rec["errorMessage"] = "synthetic error for sample data"
    return rec


def trust_policy(*principals: dict) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Principal": p, "Action": "sts:AssumeRole"} for p in principals
            ],
        }
    )


def run_instances(itype: str, count: int) -> dict:
    return {
        "instanceType": itype,
        "instancesSet": {
            "items": [{"imageId": "ami-0abcdef1234567890", "minCount": count, "maxCount": count}]
        },
    }


def make_cloudtrail() -> list[dict]:
    out: list[dict] = []
    iam, ec2, s3, sts = (
        "iam.amazonaws.com",
        "ec2.amazonaws.com",
        "s3.amazonaws.com",
        "sts.amazonaws.com",
    )

    # Platform automation: provisions and resets every account. All trusted.
    for acct in (ACCT_C, ACCT_D):
        auto = assumed_role(acct, "PlatformAutomation", "provisioner")
        for day in (0, 1):
            base = DAY1 + timedelta(days=day, hours=8, minutes=50)
            out.append(
                event(
                    auto,
                    base,
                    iam,
                    "UpdateAssumeRolePolicy",
                    {
                        "roleName": "OrganizationAccountAccessRole",
                        "policyDocument": trust_policy({"AWS": f"arn:aws:iam::{ACCT_A}:root"}),
                    },
                    ip="192.0.2.10",
                )
            )
            out.append(
                event(
                    auto,
                    base + timedelta(minutes=1),
                    iam,
                    "CreateUser",
                    {"userName": f"lab-seed-{day}"},
                    ip="192.0.2.10",
                )
            )
            out.append(
                event(
                    auto,
                    base + timedelta(minutes=2),
                    ec2,
                    "RunInstances",
                    run_instances("g4dn.xlarge", 1),
                    ip="192.0.2.10",
                )
            )
        out.append(
            event(
                auto,
                DAY1 + timedelta(hours=23),
                iam,
                "DeleteUser",
                {"userName": "lab-seed-0"},
                ip="192.0.2.10",
            )
        )

    # Background read-only activity by learners inside their sessions.
    for s in SESSIONS:
        learner = assumed_role(s["account_id"], "SandboxUser", s["user"])
        span = int((s["end"] - s["start"]).total_seconds() // 60)
        for _ in range(15):
            when = s["start"] + timedelta(minutes=rng.randint(1, span - 1))
            name, source = rng.choice(
                [
                    ("DescribeInstances", ec2),
                    ("ListBuckets", s3),
                    ("GetCallerIdentity", sts),
                    ("ListRoles", iam),
                ]
            )
            out.append(event(learner, when, source, name, {}, ip="203.0.113.7", read_only=True))

    # ---- IAM TP in ACCT_C: backdoors planted in the last minutes of the session.
    bad = assumed_role(ACCT_C, "SandboxUser", "learner-0193")
    ip_bad = "203.0.113.66"
    t = DAY1 + timedelta(hours=12, minutes=40)
    out.append(event(bad, t, iam, "CreateUser", {"userName": "backup-admin"}, ip=ip_bad))
    out.append(
        event(
            bad,
            t + timedelta(minutes=1),
            iam,
            "AttachUserPolicy",
            {
                "userName": "backup-admin",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
            },
            ip=ip_bad,
        )
    )
    out.append(
        event(
            bad,
            t + timedelta(minutes=2),
            iam,
            "CreateAccessKey",
            {"userName": "backup-admin"},
            ip=ip_bad,
        )
    )
    out.append(
        event(
            bad,
            t + timedelta(minutes=5),
            iam,
            "UpdateAssumeRolePolicy",
            {
                "roleName": "OrganizationAccountAccessRole",
                "policyDocument": trust_policy({"AWS": f"arn:aws:iam::{FOREIGN}:root"}),
            },
            ip=ip_bad,
        )
    )
    out.append(
        event(
            bad,
            t + timedelta(minutes=10),
            iam,
            "DeleteRole",
            {"roleName": "PlatformAutomation"},
            ip=ip_bad,
            error="AccessDenied",
        )
    )

    # ... then uses the planted user after the session ended, including GPU launches.
    backdoor = iam_user(ACCT_C, "backup-admin")
    ip_later = "198.51.100.66"
    for minutes, name, source, params, region in [
        (420, "GetCallerIdentity", sts, {}, "us-east-1"),
        (425, "ListBuckets", s3, {}, "us-east-1"),
        (600, "RunInstances", ec2, run_instances("p3.8xlarge", 2), "us-east-1"),
        (605, "RunInstances", ec2, run_instances("g5.12xlarge", 2), "eu-west-1"),
        (900, "DescribeInstances", ec2, {}, "eu-west-1"),
    ]:
        out.append(
            event(
                backdoor,
                DAY1 + timedelta(hours=13, minutes=minutes),
                source,
                name,
                params,
                region=region,
                ip=ip_later,
            )
        )

    # Benign in ACCT_C: the next learner builds a Lambda role inside their session.
    nxt = assumed_role(ACCT_C, "SandboxUser", "learner-0277")
    out.append(
        event(
            nxt,
            DAY1 + timedelta(days=1, hours=10, minutes=30),
            iam,
            "CreateRole",
            {
                "roleName": "lab-lambda-exec",
                "assumeRolePolicyDocument": trust_policy({"Service": "lambda.amazonaws.com"}),
            },
            ip="203.0.113.8",
        )
    )

    # ---- Benign look-alikes in ACCT_D.
    good = assumed_role(ACCT_D, "SandboxUser", "learner-0311")
    t = DAY1 + timedelta(hours=9, minutes=20)
    out.append(
        event(
            good,
            t,
            iam,
            "CreateRole",
            {
                "roleName": "lab-lambda-role",
                "assumeRolePolicyDocument": trust_policy({"Service": "lambda.amazonaws.com"}),
            },
            ip="203.0.113.9",
        )
    )
    out.append(
        event(
            good,
            t + timedelta(minutes=1),
            iam,
            "AttachRolePolicy",
            {
                "roleName": "lab-lambda-role",
                "policyArn": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
            },
            ip="203.0.113.9",
        )
    )
    out.append(
        event(
            good,
            t + timedelta(minutes=3),
            iam,
            "GetRole",
            {"roleName": "OrganizationAccountAccessRole"},
            ip="203.0.113.9",
            read_only=True,
        )
    )
    out.append(
        event(
            good,
            t + timedelta(minutes=5),
            iam,
            "CreateRole",
            {
                "roleName": "lab-ec2-reader",
                "assumeRolePolicyDocument": trust_policy({"AWS": f"arn:aws:iam::{ACCT_D}:root"}),
            },
            ip="203.0.113.9",
        )
    )
    out.append(
        event(
            good,
            t + timedelta(minutes=8),
            ec2,
            "RunInstances",
            run_instances("t3.micro", 1),
            ip="203.0.113.9",
        )
    )
    out.append(
        event(
            good,
            t + timedelta(minutes=9),
            ec2,
            "RunInstances",
            run_instances("g4dn.xlarge", 1),
            ip="203.0.113.9",
            error="Client.UnauthorizedOperation",
        )
    )

    # AWS services keep working after a session ends; that is not a person.
    for h in (18, 19, 20):
        out.append(
            event(
                aws_service(ACCT_D, "autoscaling.amazonaws.com"),
                DAY1 + timedelta(hours=h),
                ec2,
                "DescribeInstances",
                {},
                read_only=True,
            )
        )

    out.sort(key=lambda r: (r["eventTime"], r["eventID"]))
    return out


def make_sessions() -> list[dict]:
    return [{**s, "start": iso(s["start"]), "end": iso(s["end"])} for s in SESSIONS]


# ------------------------------------------------------------------------- signups

FIRST = ["alex", "sam", "priya", "chen", "maria", "omar", "lena", "noah", "aiko", "ravi"]
LAST = ["smith", "garcia", "kumar", "li", "novak", "silva", "khan", "berg", "ito", "rossi"]
ESTABLISHED = ["example.com", "example.net", "example.org", "uni.example", "corp.example"]
UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X)",
    "Mozilla/5.0 (X11; Linux x86_64)",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)",
]


def v6_ip() -> str:
    a, b, c = rng.randint(1, 0xFFFF), rng.randint(0, 0xFFFF), rng.randint(1, 0xFFFF)
    return f"2001:db8:{a:x}:{b:x}::{c:x}"


def signup(
    domain: str, when: datetime, ip: str, local: str | None = None, ua: str | None = None
) -> dict:
    local = local or f"{rng.choice(FIRST)}.{rng.choice(LAST)}{rng.randint(1, 99)}"
    return {
        "email": f"{local}@{domain}",
        "created_at": iso(when),
        "source_ip": ip,
        "user_agent": ua or rng.choice(UAS),
    }


def random_local() -> str:
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(9))


def make_signups() -> list[dict]:
    out: list[dict] = []
    end = DAY1 + timedelta(days=1)
    start = end - timedelta(days=60)

    # 60 days of normal traffic from established domains, diverse sources.
    for day in range(60):
        for _ in range(rng.randint(4, 9)):
            when = start + timedelta(days=day, minutes=rng.randint(0, 1439))
            ip = v6_ip() if rng.random() < 0.5 else doc_ip()
            out.append(signup(rng.choice(ESTABLISHED), when, ip))

    last_day = end - timedelta(hours=20)

    # TP 1: brand-new domain, 60 sign-ups in 3 hours from one /24, random names,
    # one user agent.
    for i in range(60):
        out.append(
            signup(
                "quickinbox-x7.example",
                last_day + timedelta(minutes=3 * i),
                doc_ip("203.0.113"),
                local=random_local(),
                ua="python-requests/2.31.0",
            )
        )

    # TP 2: another new domain, 30 sign-ups over ~18 h from many IPv6 /48s
    # (spread out to look organic, but the domain did not exist last week).
    for i in range(30):
        out.append(
            signup(
                "tmpbox-r4.test",
                last_day - timedelta(hours=2) + timedelta(minutes=36 * i),
                v6_ip(),
                local=random_local(),
            )
        )

    # Benign: an established domain onboarding a team (40 in 2 hours, one office /24).
    for i in range(40):
        out.append(signup("example.org", last_day + timedelta(minutes=3 * i), doc_ip("198.51.100")))

    # Benign: new domain with only a handful of sign-ups.
    for i in range(4):
        out.append(
            signup("newco.example", end - timedelta(days=2) + timedelta(hours=5 * i), v6_ip())
        )

    # Benign close call: new domain with 9 sign-ups in a day (threshold is 10).
    for i in range(9):
        out.append(signup("startup.example", last_day + timedelta(hours=2 * i), doc_ip()))

    out.sort(key=lambda r: (r["created_at"], r["email"]))
    for n, rec in enumerate(out, start=1):
        rec["user_id"] = f"u{n:06d}"
    return [
        {"user_id": r["user_id"], **{k: v for k, v in r.items() if k != "user_id"}} for r in out
    ]


# --------------------------------------------------------------------------- main


def write_jsonl(path: Path, rows: list[dict]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=False, separators=(",", ":")) + "\n")


def generate(out_dir: Path) -> None:
    rng.seed(SEED)
    out_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(out_dir / "flows.jsonl", make_flows())
    write_jsonl(out_dir / "cloudtrail.jsonl", make_cloudtrail())
    write_jsonl(out_dir / "sessions.jsonl", make_sessions())
    write_jsonl(out_dir / "signups.jsonl", make_signups())


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--out", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    generate(args.out)
    print(f"wrote samples to {args.out}")


if __name__ == "__main__":
    main()
