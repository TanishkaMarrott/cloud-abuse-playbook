"""Crypto-mining and GPU abuse.

Two independent signals:

1. Flow logs: long-lived outbound connections to ports that mining pools
   commonly use for the Stratum protocol. Miners hold one connection open for
   hours and send little data, so total connection time matters more than bytes.
2. CloudTrail: successful RunInstances calls for GPU / accelerator instance
   types that the lab does not need.

Port numbers alone are weak evidence (3333 and 8888 are also common dev-server
ports), which is why the flow rule only counts outbound connections to the
internet and requires a minimum total duration. Confirm with host telemetry
(process names, sustained 100% GPU/CPU) or DNS logs before acting on it alone.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from .cloudtrail import account_of, is_trusted, principal_name, request_param
from .common import Finding, is_internal

# Ports frequently seen for Stratum mining pools. Not exhaustive; tune locally.
POOL_PORTS = frozenset({3333, 4444, 5555, 7777, 9999, 14433, 14444, 45560, 45700})

# GPU / accelerator families. p = NVIDIA training, g = graphics/inference,
# inf/trn = AWS accelerators, dl = Gaudi, vt = video transcoding.
GPU_TYPE = re.compile(r"^(p\d|g\d|inf\d|trn\d|dl\d|vt\d)")


def detect_pool_connections(
    flows: Iterable[dict[str, Any]],
    min_minutes: float = 30.0,
    ports: Iterable[int] = POOL_PORTS,
) -> list[Finding]:
    port_set = set(ports)
    seconds: dict[tuple[str, str, int], int] = defaultdict(int)
    nbytes: dict[tuple[str, str, int], int] = defaultdict(int)
    accounts: dict[str, str] = {}

    for rec in flows:
        if rec.get("action", "ACCEPT") != "ACCEPT":
            continue
        port = int(rec.get("dstport", 0))
        if port not in port_set:
            continue
        if not is_internal(rec["srcaddr"]) or is_internal(rec["dstaddr"]):
            continue
        host = rec.get("instance_id") or rec["interface_id"]
        key = (host, rec["dstaddr"], port)
        seconds[key] += max(0, int(rec["end"]) - int(rec["start"]))
        nbytes[key] += int(rec["bytes"])
        accounts[host] = str(rec["account_id"])

    per_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for (host, dst, port), secs in seconds.items():
        if secs >= min_minutes * 60:
            per_host[host].append(
                {
                    "dst": dst,
                    "dstport": port,
                    "minutes": round(secs / 60, 1),
                    "mb": round(nbytes[(host, dst, port)] / 1_000_000, 2),
                }
            )

    return [
        Finding(
            detector="mining",
            rule="pool_port_connection",
            severity="high",
            entity=host,
            summary=(
                f"{host} held outbound connections to likely mining-pool ports for "
                f"{sum(c['minutes'] for c in conns):.0f} min in total"
            ),
            evidence={"account_id": accounts[host], "connections": conns},
        )
        for host, conns in per_host.items()
    ]


def _instance_count(rec: dict[str, Any]) -> int:
    items = (request_param(rec, "instancesSet") or {}).get("items", [])
    return sum(int(i.get("maxCount", i.get("minCount", 1))) for i in items) or 1


def detect_gpu_launches(
    events: Iterable[dict[str, Any]],
    allowed_types: Iterable[str] = (),
    trusted_roles: Iterable[str] = ("PlatformAutomation",),
    high_count: int = 4,
) -> list[Finding]:
    allowed = set(allowed_types)
    trusted = set(trusted_roles)
    launches: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for rec in events:
        if rec.get("eventName") != "RunInstances" or rec.get("errorCode"):
            continue
        if is_trusted(rec, trusted):
            continue
        itype = request_param(rec, "instanceType") or ""
        if not GPU_TYPE.match(itype) or itype in allowed:
            continue
        launches[(account_of(rec), principal_name(rec))].append(
            {
                "eventTime": rec["eventTime"],
                "region": rec.get("awsRegion"),
                "instanceType": itype,
                "count": _instance_count(rec),
            }
        )

    findings = []
    for (account, who), items in launches.items():
        total = sum(i["count"] for i in items)
        regions = sorted({i["region"] for i in items})
        severity = "high" if total >= high_count or len(regions) > 1 else "medium"
        findings.append(
            Finding(
                detector="mining",
                rule="gpu_instance_launch",
                severity=severity,
                entity=f"{account}:{who}",
                summary=f"{who} launched {total} GPU instance(s) in {', '.join(regions)}",
                evidence={"launches": items, "regions": regions},
            )
        )
    return findings
