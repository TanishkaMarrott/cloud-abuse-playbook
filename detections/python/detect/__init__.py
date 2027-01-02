"""Stdlib-only detections for abuse on platforms that hand out cloud accounts and servers.

Each detector takes an iterable of dicts (one per JSON line) and returns a list
of Finding objects. See README.md for the command-line usage.
"""

from .asff import asff_batches, to_asff
from .common import Finding
from .egress import detect_egress
from .guardduty import triage_guardduty
from .iam import detect_iam
from .mining import detect_gpu_launches, detect_pool_connections
from .signups import detect_signup_bursts
from .smtp import detect_smtp_fanout

__all__ = [
    "Finding",
    "asff_batches",
    "detect_egress",
    "detect_gpu_launches",
    "detect_iam",
    "detect_pool_connections",
    "detect_signup_bursts",
    "detect_smtp_fanout",
    "to_asff",
    "triage_guardduty",
]
