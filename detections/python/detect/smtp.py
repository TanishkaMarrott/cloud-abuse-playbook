"""Outbound mail spam from servers.

Input: VPC Flow Log records. A server that fans out to many distinct mail
servers on SMTP ports is almost always sending spam; a legitimate app sends
through one or two configured relays. Rejected flows are counted as well,
because they show intent even where the platform (or the cloud provider's
default port 25 restriction) blocked the traffic.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from .common import Finding, is_internal

SMTP_PORTS = frozenset({25, 465, 587, 2525})


def detect_smtp_fanout(
    flows: Iterable[dict[str, Any]],
    min_destinations: int = 20,
    allowed_relays: Iterable[str] = (),
    ports: Iterable[int] = SMTP_PORTS,
) -> list[Finding]:
    port_set = set(ports)
    relays = set(allowed_relays)
    dests: dict[str, set[str]] = defaultdict(set)
    port_seen: dict[str, set[int]] = defaultdict(set)
    accepted: dict[str, int] = defaultdict(int)
    rejected: dict[str, int] = defaultdict(int)
    accounts: dict[str, str] = {}

    for rec in flows:
        port = int(rec.get("dstport", 0))
        if port not in port_set:
            continue
        src, dst = rec["srcaddr"], rec["dstaddr"]
        if not is_internal(src) or is_internal(dst) or dst in relays:
            continue
        host = rec.get("instance_id") or rec["interface_id"]
        dests[host].add(dst)
        port_seen[host].add(port)
        if rec.get("action", "ACCEPT") == "ACCEPT":
            accepted[host] += 1
        else:
            rejected[host] += 1
        accounts[host] = str(rec["account_id"])

    findings = []
    for host, ds in dests.items():
        if len(ds) < min_destinations:
            continue
        findings.append(
            Finding(
                detector="smtp",
                rule="smtp_fanout",
                severity="high" if 25 in port_seen[host] else "medium",
                entity=host,
                summary=f"{host} contacted {len(ds)} distinct mail servers on SMTP ports",
                evidence={
                    "account_id": accounts[host],
                    "distinct_destinations": len(ds),
                    "ports": sorted(port_seen[host]),
                    "flows_accepted": accepted[host],
                    "flows_rejected": rejected[host],
                },
            )
        )
    return findings
