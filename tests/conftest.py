from pathlib import Path

import pytest

from detect.common import read_jsonl

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture(scope="session")
def flows() -> list[dict]:
    return list(read_jsonl(SAMPLES / "flows.jsonl"))


@pytest.fixture(scope="session")
def cloudtrail() -> list[dict]:
    return list(read_jsonl(SAMPLES / "cloudtrail.jsonl"))


@pytest.fixture(scope="session")
def sessions() -> list[dict]:
    return list(read_jsonl(SAMPLES / "sessions.jsonl"))


@pytest.fixture(scope="session")
def signups() -> list[dict]:
    return list(read_jsonl(SAMPLES / "signups.jsonl"))


def keys(findings) -> set[tuple[str, str]]:
    return {(f.rule, f.entity) for f in findings}
