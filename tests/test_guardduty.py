import json
import re

import pytest

from conftest import ROOT
from detect.cli import main
from detect.common import read_jsonl
from detect.guardduty import severity_label, triage_guardduty
from detect.mapping import GUARDDUTY, RULES, RUNBOOKS

EXAMPLE = ROOT / "docs" / "examples" / "guardduty.jsonl"
DOC = ROOT / "docs" / "guardduty-and-security-hub.md"


def finding(**over):
    return {"AccountId": "acct", "Type": "Backdoor:EC2/Spambot", "Severity": 5, **over}


def test_example_is_triaged():
    found, unmapped = triage_guardduty(read_jsonl(EXAMPLE))
    assert [(f.rule, f.entity, f.severity) for f in found] == [
        ("guardduty_mining", "i-0example1", "high"),
        ("guardduty_smtp", "i-0example2", "medium"),
        ("guardduty_iam", "sandbox-a:role/SandboxUser", "medium"),  # EventBridge shape
    ]
    assert unmapped == {"Recon:EC2/PortProbeUnprotectedPort": 1}


def test_archived_findings_are_skipped_in_both_shapes():
    recs = [finding(Service={"Archived": True}), finding(service={"archived": True})]
    assert triage_guardduty(recs) == ([], {})


@pytest.mark.parametrize(
    ("value", "label"),
    [(2, "low"), (3.9, "low"), (4, "medium"), (6.9, "medium"), (7, "high"), (9, "critical")],
)
def test_severity_bands(value, label):
    assert severity_label(value) == label


def test_entity_falls_back_to_user_function_then_account():
    recs = [
        finding(Resource={"AccessKeyDetails": {"UserName": "eve", "UserType": "IAMUser"}}),
        finding(Resource={"LambdaDetails": {"FunctionName": "fn"}}),
        finding(),
    ]
    found, _ = triage_guardduty(recs)
    assert [f.entity for f in found] == ["acct:user/eve", "acct:function/fn", "acct"]


def test_a_whole_get_findings_response_is_rejected():
    with pytest.raises(ValueError, match="one finding per line"):
        triage_guardduty([{"Findings": []}])


def test_cli_sorts_critical_first_and_reports_unmapped(tmp_path, capsys):
    path = tmp_path / "gd.jsonl"
    recs = [
        finding(Severity=8),
        finding(Type="AttackSequence:IAM/CompromisedCredentials", Severity=9),
        finding(Type="Made:Up/Type"),
    ]
    path.write_text("\n".join(json.dumps(r) for r in recs))
    assert main(["guardduty", "--findings", str(path), "--format", "json"]) == 0
    out, err = capsys.readouterr()
    assert [json.loads(x)["severity"] for x in out.splitlines()] == ["critical", "high"]
    assert "Made:Up/Type (x1)" in err


def test_every_runbook_exists():
    for path in RUNBOOKS.values():
        assert (ROOT / path).is_file(), path


def test_doc_table_matches_the_mapping():
    rows = [ln for ln in DOC.read_text().splitlines() if ln.startswith("| ") and "`" in ln]
    cells = [[c.strip() for c in row.strip("|").split("|")] for row in rows]
    listed = {
        (name, strength)
        for c in cells
        for strength, cell in (("direct", c[2]), ("supporting", c[3]))
        for name in re.findall(r"`([^`]+)`", cell)
    }
    assert listed == {(name, m.strength) for name, m in GUARDDUTY.items()}
    assert {r for c in cells for r in re.findall(r"`([^`]+)`", c[1])} == set(RULES)
