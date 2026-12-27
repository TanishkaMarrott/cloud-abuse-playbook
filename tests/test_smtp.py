from conftest import keys
from detect.smtp import detect_smtp_fanout


def test_flags_only_the_spammer(flows):
    findings = detect_smtp_fanout(flows)
    assert keys(findings) == {("smtp_fanout", "i-0bbb00000000000b2")}
    (f,) = findings
    assert f.severity == "high"
    assert f.evidence["distinct_destinations"] == 150
    assert f.evidence["flows_rejected"] > f.evidence["flows_accepted"]


def test_relay_and_inbound_mail_are_not_flagged(flows):
    hosts = {f.entity for f in detect_smtp_fanout(flows, min_destinations=2)}
    assert "i-0aaa00000000000a2" not in hosts  # one relay
    assert "i-0aaa00000000000a3" not in hosts  # inbound only
    assert "i-0ccc00000000000c2" in hosts  # 5 servers: visible only with a low bar
