"""Tests for handshake / PMKID detection (presence only, no cracking).

The frames come from :mod:`tests.wifi_factory`, which serializes real on-air bytes
and lets Scapy dissect them. Hand-built EAPOL bodies used to reproduce the
parser's own offset/bit-mask mistakes, so these tests passed while every real
capture produced zero handshakes.
"""

from __future__ import annotations

from scapy.all import Dot11, RadioTap

from airwarden import eapol
from airwarden.handshake_detector import detect_frames, material_by_bssid
from tests.wifi_factory import AP, CLIENT, beacon, eapol_key


def test_parser_matches_wireshark_message_numbers() -> None:
    # key_info values and expected numbers as reported by tshark -V.
    cases = [(1, 0x008A), (2, 0x010A), (3, 0x13CA), (4, 0x030A)]
    for message, key_info in cases:
        frame = eapol_key(message)
        parsed = eapol.parse(bytes(frame["EAPOL"].payload))
        assert parsed is not None
        assert parsed.key_info == key_info
        assert parsed.message == message


def test_complete_handshake_detected() -> None:
    frames = [eapol_key(1, replay=5), eapol_key(2, replay=5, from_ap=False)]
    ev = detect_frames(frames)
    assert len(ev) == 1
    e = ev[0]
    assert e.bssid == AP and e.client == CLIENT
    assert e.messages == [1, 2]
    assert e.complete_handshake
    assert e.frames == [1, 2]
    assert e.wireshark_filter == f"eapol && wlan.bssid == {AP}"
    assert not e.pmkid
    assert not e.partial_pair


def test_m3_m4_pair_is_complete() -> None:
    frames = [eapol_key(3, replay=9), eapol_key(4, replay=9, from_ap=False)]
    ev = detect_frames(frames)
    assert ev[0].messages == [3, 4]
    assert ev[0].complete_handshake


def test_single_frame_is_partial_not_complete() -> None:
    ev = detect_frames([eapol_key(1)])
    assert ev and not ev[0].complete_handshake and ev[0].messages == [1]
    assert not ev[0].partial_pair


def test_halves_from_different_attempts_are_not_complete() -> None:
    # M1 and M2 with different replay counters belong to different connections.
    frames = [eapol_key(1, replay=1), eapol_key(2, replay=2, from_ap=False)]
    ev = detect_frames(frames)
    assert ev[0].messages == [1, 2]
    assert not ev[0].complete_handshake
    assert ev[0].partial_pair


def test_pmkid_detected() -> None:
    ev = detect_frames([eapol_key(1, pmkid=True)])
    assert ev[0].pmkid is True


def test_material_by_bssid() -> None:
    frames = [eapol_key(1, replay=3), eapol_key(2, replay=3, from_ap=False)]
    material = material_by_bssid(detect_frames(frames))
    assert material[AP]["handshake"] is True
    assert material[AP]["clients"] == [CLIENT]


def test_no_eapol_no_evidence() -> None:
    assert detect_frames([beacon("corp")]) == []


def test_wep_beacon_is_wep_not_open() -> None:
    from airwarden.pcap_analyzer import extract_aps

    aps = extract_aps([beacon("legacy", rsn=None, privacy=True)])
    assert aps[AP].encryption.value == "wep"


def test_beacon_without_privacy_is_open() -> None:
    from airwarden.pcap_analyzer import extract_aps

    aps = extract_aps([beacon("guest", rsn=None)])
    assert aps[AP].encryption.value == "open"


def test_hidden_ssid_is_revealed_by_probe_response() -> None:
    from airwarden.pcap_analyzer import extract_aps

    hidden = beacon("", bssid=AP, channel=1)
    reveal = beacon("corp-secret", bssid=AP, channel=1, probe_response=True)
    aps = extract_aps([hidden, reveal])
    assert aps[AP].ssid == "corp-secret"


def test_probe_request_only_is_not_a_frame_type_mismatch() -> None:
    # A probe request has no BSSID; detection must ignore it, not crash.
    plain = RadioTap() / Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff")
    assert detect_frames([plain]) == []
