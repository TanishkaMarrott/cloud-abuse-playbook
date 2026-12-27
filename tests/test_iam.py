from conftest import keys
from detect.iam import detect_iam

BAD = "777788889999:role/SandboxUser"
BACKDOOR = "777788889999:user/backup-admin"


def test_flags_exactly_the_true_positives(cloudtrail, sessions):
    assert keys(detect_iam(cloudtrail, sessions=sessions)) == {
        ("persistence_credential", BAD),
        ("protected_role_modified", BAD),
        ("foreign_trust", BAD),
        ("protected_role_attempt", BAD),
        ("activity_after_session", BACKDOOR),
    }


def test_persistence_near_session_end_is_high(cloudtrail, sessions):
    creds = [
        f for f in detect_iam(cloudtrail, sessions=sessions) if f.rule == "persistence_credential"
    ]
    assert {f.evidence["eventName"] for f in creds} == {"CreateUser", "CreateAccessKey"}
    assert all(f.severity == "high" for f in creds)


def test_without_sessions_persistence_is_medium_and_no_session_rule(cloudtrail):
    findings = detect_iam(cloudtrail)
    assert "activity_after_session" not in {f.rule for f in findings}
    assert all(f.severity == "medium" for f in findings if f.rule == "persistence_credential")


def test_foreign_trust_names_the_outside_account(cloudtrail, sessions):
    (f,) = [f for f in detect_iam(cloudtrail, sessions=sessions) if f.rule == "foreign_trust"]
    assert f.evidence["trusted"] == ["999988887777"]


def test_benign_principals_are_never_flagged(cloudtrail, sessions):
    entities = {f.entity for f in detect_iam(cloudtrail, sessions=sessions)}
    assert not any("PlatformAutomation" in e for e in entities)
    assert not any(e.startswith("123456789012") for e in entities)


def test_untrusting_automation_surfaces_its_changes(cloudtrail):
    # Sanity check that the trust list is what keeps automation quiet.
    findings = detect_iam(cloudtrail, trusted_roles=[])
    assert any(f.entity.endswith("role/PlatformAutomation") for f in findings)
