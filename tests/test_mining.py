from conftest import keys
from detect.mining import detect_gpu_launches, detect_pool_connections


def test_pool_connections_flag_only_the_miner(flows):
    findings = detect_pool_connections(flows)
    assert keys(findings) == {("pool_port_connection", "i-0ccc00000000000c1")}
    ports = {c["dstport"] for c in findings[0].evidence["connections"]}
    assert ports == {3333, 14444}


def test_short_outbound_pool_port_call_needs_low_threshold(flows):
    # The dev server's 2-minute call to 4444 only shows up if we drop the bar.
    hosts = {f.entity for f in detect_pool_connections(flows, min_minutes=1)}
    assert "i-0ddd00000000000d2" in hosts
    assert "i-0ddd00000000000d2" not in {f.entity for f in detect_pool_connections(flows)}


def test_gpu_launches(cloudtrail):
    findings = detect_gpu_launches(cloudtrail)
    assert keys(findings) == {("gpu_instance_launch", "777788889999:user/backup-admin")}
    (f,) = findings
    assert f.severity == "high"
    assert f.evidence["regions"] == ["eu-west-1", "us-east-1"]


def test_gpu_allow_list(cloudtrail):
    findings = detect_gpu_launches(cloudtrail, allowed_types=["p3.8xlarge", "g5.12xlarge"])
    assert findings == []
