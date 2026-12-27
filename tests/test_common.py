import pytest

from detect.common import is_internal, parse_time


@pytest.mark.parametrize(
    "addr, expected",
    [
        ("10.1.2.3", True),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("192.168.1.1", True),
        ("100.64.0.1", True),
        ("169.254.169.254", True),
        ("192.0.2.10", False),  # documentation range stands in for the internet
        ("198.51.100.10", False),
        ("203.0.113.10", False),
        ("not-an-ip", False),
    ],
)
def test_is_internal(addr, expected):
    assert is_internal(addr) is expected


def test_parse_time_formats_agree():
    assert parse_time("2026-03-02T00:00:00Z") == parse_time(1772409600)
