from unittest import mock

import pytest
from packaging import version

from pyshark.capture import live_capture


@pytest.fixture
def make_live_capture():
    with mock.patch.object(live_capture, "get_tshark_interfaces", return_value=["eth0"]):
        def _make(**kwargs):
            capture = live_capture.LiveCapture(interface="eth0", **kwargs)
            capture._get_tshark_version = lambda: version.parse("4.0.0")
            return capture
        yield _make


def test_dumpcap_parameters_default(make_live_capture):
    capture = make_live_capture()
    assert capture._get_dumpcap_parameters() == ["-q", "-i", "eth0", "-w", "-"]


def test_dumpcap_parameters_include_custom_dumpcap_parameters(make_live_capture):
    capture = make_live_capture(custom_dumpcap_parameters=["-F", "pcap"])
    assert capture._get_dumpcap_parameters() == ["-q", "-F", "pcap", "-i", "eth0", "-w", "-"]
