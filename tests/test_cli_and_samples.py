import filecmp
import json
import subprocess
import sys

from conftest import ROOT, SAMPLES
from detect.cli import main

DOC_RANGES = ("192.0.2.", "198.51.100.", "203.0.113.", "2001:db8:")


def test_cli_egress_json(capsys):
    code = main(
        [
            "egress",
            "--format",
            "json",
            "--flows",
            str(SAMPLES / "flows.jsonl"),
            "--threshold-gb",
            "50",
        ]
    )
    assert code == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [r["entity"] for r in rows] == ["111122223333"]


def test_cli_fail_on_findings(capsys):
    args = ["smtp", "--flows", str(SAMPLES / "flows.jsonl"), "--fail-on-findings"]
    assert main(args) == 1
    assert "smtp_fanout" in capsys.readouterr().out


def test_python_dash_m_entry_point():
    out = subprocess.run(
        [sys.executable, "-m", "detect", "signups", "--signups", str(SAMPLES / "signups.jsonl")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
        env={"PYTHONPATH": str(ROOT / "detections" / "python")},
    ).stdout
    assert "quickinbox-x7.example" in out


def test_samples_are_reproducible(tmp_path):
    subprocess.run(
        [sys.executable, str(SAMPLES / "generate.py"), "--out", str(tmp_path)],
        check=True,
        capture_output=True,
    )
    for name in ("flows.jsonl", "cloudtrail.jsonl", "sessions.jsonl", "signups.jsonl"):
        assert filecmp.cmp(tmp_path / name, SAMPLES / name, shallow=False), name


def test_samples_use_only_documentation_addresses_and_ids():
    allowed_accounts = {
        "111122223333",
        "444455556666",
        "777788889999",
        "123456789012",
        "999988887777",
    }
    for rec in (json.loads(x) for x in (SAMPLES / "flows.jsonl").read_text().splitlines()):
        assert rec["account_id"] in allowed_accounts
        for key in ("srcaddr", "dstaddr"):
            ip = rec[key]
            assert ip.startswith(("10.", *DOC_RANGES)), ip
    for rec in (json.loads(x) for x in (SAMPLES / "cloudtrail.jsonl").read_text().splitlines()):
        assert rec["recipientAccountId"] in allowed_accounts
        src = rec["sourceIPAddress"]
        assert src.startswith(DOC_RANGES) or src.endswith(".amazonaws.com"), src
    for rec in (json.loads(x) for x in (SAMPLES / "signups.jsonl").read_text().splitlines()):
        assert rec["source_ip"].startswith(DOC_RANGES)
        assert rec["email"].rsplit(".", 1)[-1] in {"com", "net", "org", "example", "test"}
        assert (
            rec["email"]
            .split("@")[1]
            .endswith(("example.com", "example.net", "example.org", ".example", ".test"))
        )
