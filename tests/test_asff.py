import json
from datetime import UTC, datetime

import pytest

from conftest import SAMPLES
from detect import (
    Finding,
    asff_batches,
    detect_egress,
    detect_gpu_launches,
    detect_iam,
    detect_pool_connections,
    detect_signup_bursts,
    detect_smtp_fanout,
    to_asff,
)
from detect.cli import main
from detect.mapping import RULES

SECURITY = "1" * 12
SANDBOX = "2" * 12
NOW = datetime(2026, 3, 3, 12, 0, tzinfo=UTC)

REQUIRED = {
    "AwsAccountId",
    "CreatedAt",
    "Description",
    "GeneratorId",
    "Id",
    "ProductArn",
    "Resources",
    "SchemaVersion",
    "Severity",
    "Title",
    "Types",
    "UpdatedAt",
}
# The part of the ASFF types taxonomy that this repo uses.
TAXONOMY = {
    "TTPs": {"Persistence"},
    "Effects": {"Resource Consumption"},
    "Unusual Behaviors": {"Application", "Network Flow", "User"},
}


def convert(f, region="us-east-1", now=NOW):
    return to_asff(f, SECURITY, region, now)


def smtp(entity="i-0abc", **evidence):
    return Finding("smtp", "smtp_fanout", "high", entity, "summary", evidence)


@pytest.fixture(scope="module")
def all_findings(flows, cloudtrail, sessions, signups):
    return [
        *detect_egress(flows),
        *detect_iam(cloudtrail, sessions),
        *detect_pool_connections(flows),
        *detect_gpu_launches(cloudtrail),
        *detect_smtp_fanout(flows),
        *detect_signup_bursts(signups),
    ]


def test_samples_trigger_every_mapped_rule(all_findings):
    assert {f.rule for f in all_findings} == set(RULES)


def test_output_follows_the_documented_rules(all_findings):
    for a in map(convert, all_findings):
        assert a.keys() >= REQUIRED
        assert a["AwsAccountId"] == SECURITY
        assert a["ProductArn"].endswith(f":{SECURITY}:product/{SECURITY}/default")
        assert a["Severity"]["Label"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert a["CreatedAt"] == a["UpdatedAt"] == "2026-03-03T12:00:00Z"
        assert 1 <= len(a["Resources"]) <= 32
        assert all(r["Type"] and r["Id"] for r in a["Resources"])
        for t in a["Types"]:
            namespace, category = t.split("/")
            assert category in TAXONOMY[namespace]
        assert len(a["ProductFields"]) <= 50
        for k, v in a["ProductFields"].items():
            assert isinstance(v, str) and len(k) <= 128 and len(v) <= 2048


def test_ids_are_unique_and_stable_across_runs(all_findings):
    later = datetime(2026, 3, 4, tzinfo=UTC)
    ids = [convert(f)["Id"] for f in all_findings]
    assert len(set(ids)) == len(ids)
    assert ids == [convert(f, now=later)["Id"] for f in all_findings]


@pytest.mark.parametrize(
    ("entity", "evidence", "expected"),
    [
        (SANDBOX, {}, [("AwsAccount", f"AWS::::Account:{SANDBOX}")]),
        (
            "i-0abc",
            {"account_id": SANDBOX},
            [("AwsEc2Instance", "i-0abc"), ("AwsAccount", f"AWS::::Account:{SANDBOX}")],
        ),
        ("eni-0abc", {}, [("AwsEc2NetworkInterface", "eni-0abc")]),
        (
            f"{SANDBOX}:role/SandboxUser",
            {},
            [
                ("AwsIamRole", f"arn:aws:iam::{SANDBOX}:role/SandboxUser"),
                ("AwsAccount", f"AWS::::Account:{SANDBOX}"),
            ],
        ),
        (f"{SANDBOX}:root", {}, [("AwsAccount", f"AWS::::Account:{SANDBOX}")]),
        ("new-domain.example", {}, [("Other", "new-domain.example")]),
    ],
)
def test_resources(entity, evidence, expected):
    got = convert(smtp(entity, **evidence))["Resources"]
    assert [(r["Type"], r["Id"]) for r in got] == expected


def test_partition_follows_the_region():
    a = convert(smtp(f"{SANDBOX}:user/eve"), region="us-gov-west-1")
    assert a["ProductArn"].startswith("arn:aws-us-gov:securityhub:us-gov-west-1:")
    assert a["Resources"][0]["Id"].startswith("arn:aws-us-gov:iam::")
    assert convert(smtp(), region="cn-north-1")["ProductArn"].startswith("arn:aws-cn:")


def test_long_values_are_clipped():
    f = smtp(blob="x" * 5000, **{f"k{i}": i for i in range(80)})
    f.summary = "y" * 5000
    a = convert(f)
    assert len(a["Description"]) == 1024
    assert len(a["ProductFields"]) == 50
    assert max(map(len, a["ProductFields"].values())) == 2048


def test_observed_times_come_from_the_evidence():
    f = smtp(first="2026-03-02T20:00:00Z", last="2026-03-03T04:00:00+00:00")
    a = convert(f)
    assert a["FirstObservedAt"] == "2026-03-02T20:00:00Z"
    assert a["LastObservedAt"] == "2026-03-03T04:00:00Z"
    assert "FirstObservedAt" not in convert(smtp())


def test_batches_respect_the_api_limit():
    batches = list(asff_batches([smtp(f"i-{n}") for n in range(201)], SECURITY, "us-east-1"))
    assert [len(b) for b in batches] == [100, 100, 1]
    assert list(asff_batches([], SECURITY, "us-east-1")) == []


def test_bad_account_is_rejected():
    with pytest.raises(ValueError, match="12-digit"):
        to_asff(smtp(), "123", "us-east-1")


SMTP_ARGS = ["smtp", "--flows", str(SAMPLES / "flows.jsonl"), "--format", "asff"]


def test_cli_prints_one_array_per_line(capsys):
    assert main([*SMTP_ARGS, "--asff-account", SECURITY, "--asff-region", "us-east-1"]) == 0
    (line,) = capsys.readouterr().out.splitlines()
    (finding,) = json.loads(line)
    assert finding["GeneratorId"] == "cloud-abuse-playbook/smtp_fanout"


@pytest.mark.parametrize(
    "args",
    [
        SMTP_ARGS,
        [*SMTP_ARGS, "--asff-account", SECURITY],
        [*SMTP_ARGS, "--asff-account", "123", "--asff-region", "us-east-1"],
        ["guardduty", "--findings", "x", "--format", "asff"],
    ],
)
def test_cli_rejects_bad_asff_options(args, capsys):
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2
    assert "error:" in capsys.readouterr().err
