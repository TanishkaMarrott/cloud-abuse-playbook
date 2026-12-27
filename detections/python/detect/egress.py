"""Data egress abuse: an account sending a large volume of data to the internet.

Input: VPC Flow Log records (JSON lines, one record per line) with at least
account_id, interface_id, srcaddr, dstaddr, dstport, bytes, start, action.

A flow counts as egress when the source is internal and the destination is
not. Traffic that stays inside the VPC, and inbound downloads (where the
internet host is the source), are ignored. Totals are per account per UTC day.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from .common import Finding, is_internal, parse_time

GB = 1_000_000_000


def detect_egress(
    flows: Iterable[dict[str, Any]],
    threshold_gb: float = 50.0,
    allow_dst_cidrs: Iterable[str] = (),
) -> list[Finding]:
    allowed = [ipaddress.ip_network(c) for c in allow_dst_cidrs]
    totals: dict[tuple[str, str], int] = defaultdict(int)
    by_dest: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: defaultdict(int))
    ports: dict[tuple[str, str], dict[int, int]] = defaultdict(lambda: defaultdict(int))
    sources: dict[tuple[str, str], dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for rec in flows:
        if rec.get("action", "ACCEPT") != "ACCEPT":
            continue
        src, dst = rec["srcaddr"], rec["dstaddr"]
        if not is_internal(src) or is_internal(dst):
            continue
        if allowed and any(ipaddress.ip_address(dst) in net for net in allowed):
            continue
        day = parse_time(rec["start"]).date().isoformat()
        key = (str(rec["account_id"]), day)
        nbytes = int(rec["bytes"])
        totals[key] += nbytes
        by_dest[key][dst] += nbytes
        ports[key][int(rec.get("dstport", 0))] += nbytes
        sources[key][rec.get("instance_id") or rec["interface_id"]] += nbytes

    findings = []
    limit = threshold_gb * GB
    for (account, day), total in totals.items():
        if total < limit:
            continue
        top = sorted(by_dest[(account, day)].items(), key=lambda kv: -kv[1])[:3]
        findings.append(
            Finding(
                detector="egress",
                rule="egress_volume_over_threshold",
                severity="high" if total >= 3 * limit else "medium",
                entity=account,
                summary=(
                    f"{total / GB:.1f} GB sent to the internet on {day} "
                    f"(threshold {threshold_gb:g} GB)"
                ),
                evidence={
                    "day": day,
                    "egress_gb": round(total / GB, 2),
                    "distinct_destinations": len(by_dest[(account, day)]),
                    "top_destinations": [{"dst": d, "gb": round(b / GB, 2)} for d, b in top],
                    "top_dst_ports": [
                        p
                        for p, _ in sorted(ports[(account, day)].items(), key=lambda kv: -kv[1])[:5]
                    ],
                    "top_sources": [
                        {"source": src, "gb": round(b / GB, 2)}
                        for src, b in sorted(
                            sources[(account, day)].items(), key=lambda kv: -kv[1]
                        )[:3]
                    ],
                },
            )
        )
    return findings
