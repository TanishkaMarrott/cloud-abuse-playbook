from conftest import keys
from detect.egress import detect_egress


def test_flags_proxy_account_only(flows):
    findings = detect_egress(flows, threshold_gb=50)
    assert keys(findings) == {("egress_volume_over_threshold", "111122223333")}
    (f,) = findings
    assert f.severity == "high"
    assert 290 < f.evidence["egress_gb"] < 310
    assert f.evidence["top_sources"][0]["source"] == "i-0aaa00000000000a1"


def test_inbound_and_internal_traffic_is_not_egress(flows):
    # 444455556666 moves 120 GB in and 200 GB internally but only ~20 GB out.
    findings = detect_egress(flows, threshold_gb=25)
    assert "444455556666" not in {f.entity for f in findings}


def test_close_call_is_just_under_default(flows):
    entities = {f.entity for f in detect_egress(flows, threshold_gb=40)}
    assert "123456789012" in entities  # ~44.6 GB
    assert "123456789012" not in {f.entity for f in detect_egress(flows, threshold_gb=50)}


def test_allow_listed_destinations_are_skipped(flows):
    findings = detect_egress(flows, threshold_gb=50, allow_dst_cidrs=["203.0.113.0/24"])
    assert findings == []
