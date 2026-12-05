"""Encryption classification and robustness of 802.11 information-element parsing."""

from __future__ import annotations

import pytest
from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap
from scapy.packet import Raw

from airwarden.models import Encryption
from airwarden.pcap_analyzer import _iter_elts, _rsn_info, analyze_frames
from tests.wifi_factory import (
    AP,
    RSN_ENTERPRISE,
    RSN_OWE,
    RSN_PSK,
    RSN_PSK_PMF,
    RSN_SAE,
    RSN_TRANSITION,
    _radio,
    beacon,
)


def _rsn_tlv(body: bytes) -> bytes:
    return b"\x30" + bytes([len(body)]) + body


def _frame_with_broken_ie_then_rsn(rsn: bytes) -> RadioTap:
    """A beacon whose IE stream contains a truncated RSN element first.

    Scapy parses the declared structure rather than the declared length, so that
    element makes it resynchronise two bytes off and the real RSN element behind
    it is lost. It must still be found, otherwise a WPA2 network is reported as
    WEP just because one element was malformed.
    """
    broken = b"\x30\x04\x01\x00\x00\x00"  # RSN IE that claims 4 bytes of version only
    frame = (
        _radio(6)
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=AP, addr3=AP)
        / Dot11Beacon(cap=0x0011)
        / Dot11Elt(ID="SSID", info=b"corp-net")
        / Dot11Elt(ID="DSset", info=b"\x06")
        / Raw(load=broken + _rsn_tlv(rsn))
    )
    return RadioTap(bytes(frame))


@pytest.mark.parametrize(
    ("rsn", "pmf", "expected"),
    [
        (RSN_PSK, False, Encryption.WPA2),
        (RSN_PSK_PMF, True, Encryption.WPA2),
        (RSN_SAE, False, Encryption.WPA3),
        (RSN_TRANSITION, False, Encryption.WPA3),
        (RSN_ENTERPRISE, False, Encryption.ENTERPRISE),
        (RSN_OWE, False, Encryption.WPA2),  # OWE is flagged separately
    ],
)
def test_rsn_ie_drives_encryption(rsn, pmf, expected) -> None:
    enc, pmf_seen = _rsn_info(beacon("corp-net", rsn=rsn))
    assert enc is expected
    assert pmf_seen is pmf


def test_privacy_without_rsn_is_wep_and_no_privacy_is_open() -> None:
    assert _rsn_info(beacon("corp-net", rsn=None, privacy=True))[0] is Encryption.WEP
    assert _rsn_info(beacon("corp-net", rsn=None, privacy=False))[0] is Encryption.OPEN


def test_rsn_behind_an_undissectable_element_is_still_found() -> None:
    frame = _frame_with_broken_ie_then_rsn(RSN_PSK)
    ids = [int(elt.ID) for elt in _iter_elts(frame)]
    assert ids.count(48) == 2  # the broken one and the real one
    assert _rsn_info(frame)[0] is Encryption.WPA2


def test_wpa2_beacon_is_not_reported_as_wep_end_to_end() -> None:
    assessments, meta = analyze_frames([beacon("corp-net", wps=True)])
    assert meta["aps_total"] == 1
    assert assessments[0].ap.encryption is Encryption.WPA2
    assert assessments[0].ap.ssid == "corp-net"
