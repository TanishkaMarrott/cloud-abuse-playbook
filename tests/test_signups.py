from conftest import keys
from detect.signups import detect_signup_bursts


def test_flags_new_domain_bursts_only(signups):
    findings = detect_signup_bursts(signups)
    assert keys(findings) == {
        ("new_domain_burst", "quickinbox-x7.example"),
        ("new_domain_burst", "tmpbox-r4.test"),
    }
    sev = {f.entity: f.severity for f in findings}
    assert sev == {"quickinbox-x7.example": "high", "tmpbox-r4.test": "medium"}


def test_established_domain_burst_is_ignored(signups):
    entities = {f.entity for f in detect_signup_bursts(signups, min_signups=2)}
    assert "example.org" not in entities
    assert "startup.example" in entities  # 9 sign-ups: only with a lower bar


def test_known_domains_are_skipped(signups):
    findings = detect_signup_bursts(signups, known_domains=["tmpbox-r4.test"])
    assert {f.entity for f in findings} == {"quickinbox-x7.example"}
