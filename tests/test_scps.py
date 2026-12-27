import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCP_DIR = ROOT / "guardrails" / "scp"
sys.path.insert(0, str(ROOT / "guardrails"))

from validate_scps import check_policy  # noqa: E402

SCPS = sorted(SCP_DIR.glob("*.json"))


def test_there_are_scps():
    assert len(SCPS) >= 6


@pytest.mark.parametrize("path", SCPS, ids=lambda p: p.name)
def test_scp_is_valid(path):
    assert check_policy(path) == []


@pytest.mark.parametrize("path", SCPS, ids=lambda p: p.name)
def test_every_deny_exempts_the_platform_role(path):
    for st in json.loads(path.read_text())["Statement"]:
        exempt = st["Condition"]["ArnNotLike"]["aws:PrincipalArn"]
        exempt = exempt if isinstance(exempt, list) else [exempt]
        assert "arn:aws:iam::*:role/PlatformAutomation" in exempt


def test_validator_catches_bad_policy(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"Version": "2012-10-17", "Statement": [{"Effect": "Maybe"}]}')
    errors = check_policy(bad)
    assert any("Effect" in e for e in errors)
    assert any("Action" in e for e in errors)
    assert any("explanation" in e for e in errors)
