"""Bulk fake sign-ups from new disposable email domains.

Input: sign-up events (JSON lines) with email, created_at and source_ip.

A domain is flagged when it is new (first seen within --new-days of the end of
the data) and produced at least --min-signups sign-ups inside any rolling
--window-hours window. Established domains are never flagged by this rule,
however busy they get: a company onboarding a whole team at once looks like a
burst but comes from a domain with history.

Severity is high when most of the burst also comes from a few networks,
which is typical of a single operator scripting sign-ups. A "network" is a
/24 for IPv4 and a /48 for IPv6.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from .common import Finding, parse_time


def _netblock(ip: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) a source address belongs to."""
    prefix = 24 if ipaddress.ip_address(ip).version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def detect_signup_bursts(
    signups: Iterable[dict[str, Any]],
    new_days: int = 7,
    window_hours: int = 24,
    min_signups: int = 10,
    known_domains: Iterable[str] = (),
    now: datetime | None = None,
) -> list[Finding]:
    known = {d.lower() for d in known_domains}
    by_domain: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)
    latest: datetime | None = None
    for s in signups:
        domain = s["email"].rsplit("@", 1)[-1].lower()
        when = parse_time(s["created_at"])
        by_domain[domain].append((when, s))
        latest = when if latest is None or when > latest else latest
    if latest is None:
        return []
    ref = now or latest
    window = timedelta(hours=window_hours)

    findings = []
    for domain, rows in by_domain.items():
        if domain in known:
            continue
        rows.sort(key=lambda r: r[0])
        first_seen = rows[0][0]
        if ref - first_seen > timedelta(days=new_days):
            continue
        # Largest number of sign-ups in any rolling window (two pointers).
        best, best_lo, best_hi, lo = 0, 0, 0, 0
        for hi in range(len(rows)):
            while rows[hi][0] - rows[lo][0] > window:
                lo += 1
            if hi - lo + 1 > best:
                best, best_lo, best_hi = hi - lo + 1, lo, hi
        if best < min_signups:
            continue
        burst = [r[1] for r in rows[best_lo : best_hi + 1]]
        nets = Counter(_netblock(s["source_ip"]) for s in burst)
        top3_share = sum(c for _, c in nets.most_common(3)) / len(burst)
        findings.append(
            Finding(
                detector="signups",
                rule="new_domain_burst",
                severity="high" if top3_share >= 0.5 else "medium",
                entity=domain,
                summary=(
                    f"{best} sign-ups from {domain} within {window_hours} h; "
                    f"domain first seen {first_seen.date().isoformat()}"
                ),
                evidence={
                    "first_seen": first_seen.isoformat(),
                    "burst_start": rows[best_lo][0].isoformat(),
                    "burst_end": rows[best_hi][0].isoformat(),
                    "burst_size": best,
                    "total_signups": len(rows),
                    "distinct_networks": len(nets),
                    "top3_network_share": round(top3_share, 2),
                    "top_networks": nets.most_common(3),
                },
            )
        )
    return findings
