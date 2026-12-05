"""Tests for case assembly across files and the watch-mode delta reporting."""

from __future__ import annotations

import json

from airwarden.case import CaseWatcher, build_case
from tests.wifi_factory import AP, AP2, CLIENT, at, beacon, eapol_key, write_pcap

TS = 1_700_000_000.0

_HEADER = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
    "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
)
_STATIONS = (
    "\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, "
    "Probed ESSIDs\n"
)


def _csv_text(bssid: str, ssid: str, channel: int, client: str | None = CLIENT) -> str:
    ap_row = (
        f"{bssid.upper()}, t, t, {channel}, 54, WPA2, CCMP, PSK, -28, 276, 688, "
        f"0.0.0.0, {len(ssid)}, {ssid},\n"
    )
    station = f"{client.upper()}, t, t, -52, 27, {bssid.upper()}, {ssid}\n" if client else ""
    return _HEADER + ap_row + _STATIONS + station


def _handshake_pcap(path, *, ssid: str = "corp-net", bssid: str = AP, channel: int = 6):
    frames = [
        at(beacon(ssid, bssid=bssid, channel=channel, wps=True), TS),
        at(eapol_key(1, bssid=bssid, replay=1), TS + 1),
        at(eapol_key(2, bssid=bssid, replay=1, from_ap=False), TS + 1.1),
        at(eapol_key(3, bssid=bssid, replay=2), TS + 1.2),
        at(eapol_key(4, bssid=bssid, replay=2, from_ap=False), TS + 1.3),
    ]
    return write_pcap(path, frames)


def test_case_merges_capture_and_csv_into_one_target(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "scan-01.cap")
    csv_path = tmp_path / "scan-01.csv"
    csv_path.write_text(_csv_text(AP, "corp-net", 6))

    case = build_case([pcap, str(csv_path)])
    assert len(case.inventory) == 1
    record = case.ap(AP)
    assert record is not None
    assert record.ssid == "corp-net"
    assert record.handshake is True
    assert record.clients == {CLIENT}
    assert {"scan-01.cap", "scan-01.csv"} <= record.sources  # recorded as names
    assert [r.verdict for r in case.relations] == ["related"]

    target = case.targets()[0]
    assert target.bssid == AP
    assert target.channel == 6
    assert target.has_material


def test_mismatched_files_are_surfaced_as_a_warning(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "scan-01.cap")
    csv_path = tmp_path / "scan-01.csv"
    csv_path.write_text(_csv_text(AP2, "cafe-wifi", 11, client=None))

    case = build_case([pcap, str(csv_path)])
    assert len(case.inventory) == 2
    assert [r.verdict for r in case.relations] == ["unrelated"]
    assert any("scan-01.cap and scan-01.csv look unrelated" in w for w in case.warnings)
    assert any("same airodump run" in w for w in case.relations[0].warnings)


def test_a_shared_client_only_earns_likely_related(tmp_path) -> None:
    """A MAC seen in both files is weaker evidence than a shared BSSID/SSID."""
    pcap = _handshake_pcap(tmp_path / "scan.cap")
    csv_path = tmp_path / "other.csv"
    csv_path.write_text(_csv_text(AP2, "cafe-wifi", 11))

    case = build_case([pcap, str(csv_path)])
    relation = case.relations[0]
    assert relation.verdict == "likely_related"
    assert relation.confidence == "low"
    assert "clients overlap" in relation.explanation


def test_target_selection_by_ssid_bssid_and_rank(tmp_path) -> None:
    pcap = write_pcap(
        tmp_path / "two.cap",
        [
            at(beacon("corp-net", bssid=AP), TS),
            at(beacon("Cafe-FREE", bssid=AP2, rsn=None), TS + 1),
        ],
    )
    case = build_case([pcap])

    assert case.select_target(bssid=AP.upper()).ssid == "corp-net"
    assert case.select_target(ssid="cafe-free").bssid == AP2
    assert case.select_target(ssid="cafe").bssid == AP2  # substring match
    assert case.select_target(ssid="does-not-exist") is None
    # An open network is the softer target, so it ranks above a plain WPA2 one.
    assert case.targets()[0].bssid == AP2


def test_playbook_is_built_for_the_chosen_target(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "scan-01.cap")
    case = build_case([pcap])
    commands = case.playbook()
    tools = [c.tool for c in commands]
    assert tools[0] == "airodump-ng"  # single-channel capture: widen the sweep first
    assert "hashcat" in tools
    assert any(AP in c.command for c in commands)
    assert any("/usr/share/wordlists/rockyou.txt" in c.command for c in commands)


def test_case_to_dict_is_json_serialisable(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "scan-01.cap")
    csv_path = tmp_path / "scan-01.csv"
    csv_path.write_text(_csv_text(AP, "corp-net", 6))

    payload = build_case([pcap, str(csv_path)]).to_dict()
    text = json.dumps(payload)
    assert "corp-net" in text
    assert payload["inventory"][AP]["handshake"] is True
    assert payload["files"][0]["profile"]["mode"] == "single_channel"


def test_watcher_reports_only_what_changed(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "live-01.cap")
    watcher = CaseWatcher([pcap])

    case, first = watcher.poll()
    assert case is not None
    assert first  # everything is new on the first pass
    assert {e.kind for e in first} >= {"finding", "profile"}

    _case, second = watcher.poll()
    assert second == []  # nothing changed, nothing repeated

    # A second network appears in the file while the capture keeps running.
    write_pcap(
        pcap,
        [
            at(beacon("corp-net", bssid=AP), TS),
            at(eapol_key(1, replay=1), TS + 1),
            at(beacon("Cafe-FREE", bssid=AP2, channel=11, rsn=None), TS + 2),
        ],
    )

    _case, third = watcher.poll()
    assert any(e.kind == "finding" and AP2 in e.message for e in third)
    # Findings already reported are never repeated, even though the file changed.
    assert not any("HANDSHAKE_CAPTURED" in e.message for e in third)
