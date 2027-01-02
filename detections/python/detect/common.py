"""Shared helpers: reading JSON lines, time parsing, IP classification, findings."""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# Address space we treat as "inside" the platform. Everything else counts as
# the internet. We deliberately do NOT use ipaddress.is_private: Python marks
# the RFC 5737 documentation ranges as private, and the sample data uses those
# ranges to stand in for public internet hosts.
INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",  # carrier-grade NAT, also used by some VPC setups
        "169.254.0.0/16",  # link-local, includes the instance metadata service
        "127.0.0.0/8",
    )
)


@dataclass
class Finding:
    detector: str
    rule: str
    severity: str
    entity: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def read_jsonl(path: str | Path) -> Iterator[dict[str, Any]]:
    """Yield one dict per non-empty line. Fails loudly on malformed lines."""
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc


def is_internal(addr: str) -> bool:
    """True if addr is in platform-internal address space (see INTERNAL_NETWORKS)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in net for net in INTERNAL_NETWORKS)


def parse_time(value: str | int | float) -> datetime:
    """Parse CloudTrail ISO-8601 strings or flow-log epoch seconds into aware UTC."""
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, tz=UTC)
    text = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER[f.severity], f.detector, f.entity))
