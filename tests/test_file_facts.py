"""Tests for per-file inventory and the "do these two files belong together" verdict."""

from __future__ import annotations

import os

from airwarden.file_facts import (
    compare_all,
    cross_file_duplicates,
    detect_kind,
    facts_from_csv,
    facts_from_path,
    facts_from_pcap,
    relate,
)
from tests.wifi_factory import AP, AP2, CLIENT, at, beacon, eapol_key, probe_request, write_pcap

AP3 = "f0:9f:c2:00:00:03"

TS = 1_700_000_000.0

_HEADER = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
    "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
)
_STATIONS = (
    "\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, "
    "Probed ESSIDs\n"
)


def _csv(bssid: str, ssid: str, channel: int, *, client: str | None = None) -> str:
    rows = (
        f"{bssid.upper()}, 2026-10-08 02:13:20, 2026-10-08 02:27:40, {channel}, 54, "
        f"WPA2, CCMP, PSK, -28, 276, 688, 0.0.0.0, {len(ssid)}, {ssid},\n"
    )
    stations = (
        f"{client.upper()}, t, t, -52, 27, {bssid.upper()}, {ssid}\n" if client else ""
    )
    return _HEADER + rows + _STATIONS + stations


def _handshake_pcap(path, *, bssid: str = AP, ssid: str = "corp-net", channel: int = 6):
    frames = [
        at(beacon(ssid, bssid=bssid, channel=channel, wps=True), TS),
        at(eapol_key(1, bssid=bssid, replay=1), TS + 1),
        at(eapol_key(2, bssid=bssid, replay=1, from_ap=False), TS + 1.1),
        at(eapol_key(3, bssid=bssid, replay=2), TS + 1.2),
        at(eapol_key(4, bssid=bssid, replay=2, from_ap=False), TS + 1.3),
    ]
    return write_pcap(path, frames)


def test_detect_kind_prefers_content_over_extension(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "capture.bin")
    assert detect_kind(pcap) == "pcap"

    csv_like = tmp_path / "notes.txt"
    csv_like.write_text(_csv(AP, "corp-net", 6))
    assert detect_kind(str(csv_like)) == "csv"

    iw_like = tmp_path / "scan.log"
    iw_like.write_text("BSS f0:9f:c2:6a:88:26(on wlan0)\n\tSSID: corp-net\n")
    assert detect_kind(str(iw_like)) == "iw"

    assert detect_kind(str(tmp_path / "missing.pcap")) == "unknown"


def test_pcap_facts_include_ssid_channel_encryption_and_material(tmp_path) -> None:
    facts = facts_from_pcap(_handshake_pcap(tmp_path / "cap-01.cap"))
    assert facts.kind == "pcap"
    assert facts.bssids == {AP}
    assert facts.ssids == {"corp-net"}
    assert facts.channels == {6}
    assert facts.encryption[AP] == "wpa2"
    assert facts.material == {AP}  # full 4-way handshake in the file
    assert facts.frames == 5
    assert facts.start_ts == TS and facts.end_ts == TS + 1.3


def test_csv_facts_link_clients_and_encryption(tmp_path) -> None:
    path = tmp_path / "cap-01.csv"
    path.write_text(_csv(AP, "corp-net", 6, client=CLIENT))
    facts = facts_from_csv(str(path))
    assert facts.kind == "csv"
    assert facts.bssids == {AP}
    assert facts.ssids == {"corp-net"}
    assert facts.channels == {6}
    assert facts.encryption[AP] == "wpa2"
    assert CLIENT in facts.clients
    assert facts.associations[AP] == {CLIENT}
    assert facts.frames is None  # a CSV has no frames, only observations


def test_facts_from_path_dispatches_on_kind(tmp_path) -> None:
    path = _handshake_pcap(tmp_path / "anything.dat")
    assert facts_from_path(path).kind == "pcap"


def test_matching_cap_and_csv_are_related(tmp_path) -> None:
    pcap = _handshake_pcap(tmp_path / "scan-01.cap")
    csv_path = tmp_path / "scan-01.csv"
    csv_path.write_text(_csv(AP, "corp-net", 6, client=CLIENT))
    # Pretend the CSV was written while the capture was still running.
    os.utime(csv_path, (TS + 300, TS + 300))

    rel = relate(facts_from_pcap(pcap), facts_from_csv(str(csv_path)))
    assert rel.verdict == "related"
    assert rel.confidence == "medium"  # one shared BSSID
    assert rel.shared_bssids == [AP]
    assert rel.shared_ssids == ["corp-net"]
    names = {s.name for s in rel.signals}
    assert {"shared_bssid", "filename_pair", "time_coherent"} <= names
    assert rel.warnings == []


def test_same_names_but_different_content_is_called_out(tmp_path) -> None:
    """The failure mode a hand-over actually produces: scan-01.cap + scan-01.csv
    from two different runs."""
    pcap = _handshake_pcap(tmp_path / "scan-01.cap", bssid=AP, ssid="corp-net")
    csv_path = tmp_path / "scan-01.csv"
    csv_path.write_text(_csv(AP2, "cafe-wifi", 11))
    os.utime(csv_path, (TS + 60, TS + 60))

    rel = relate(facts_from_pcap(pcap), facts_from_csv(str(csv_path)))
    assert rel.verdict == "unrelated"
    assert rel.confidence == "medium"
    assert any("same airodump run" in w for w in rel.warnings)


def test_one_empty_file_is_uncertain_not_unrelated(tmp_path) -> None:
    # A file with no AP/SSID inventory at all: nothing to compare against.
    pcap = write_pcap(tmp_path / "empty.cap", [at(probe_request("corp-net"), TS)])
    csv_path = tmp_path / "other.csv"
    csv_path.write_text(_csv(AP2, "cafe-wifi", 11))

    rel = relate(facts_from_pcap(pcap), facts_from_csv(str(csv_path)))
    assert rel.verdict == "uncertain"
    assert rel.confidence == "low"
    assert "No comparable inventory" in rel.explanation


def test_sharing_an_ssid_only_is_likely_related(tmp_path) -> None:
    """A second adapter sees the same SSID under a different BSSID (roamed/repeated)."""
    pcap = write_pcap(tmp_path / "wlan0.cap", [at(beacon("corp-net", bssid=AP), TS)])
    other = write_pcap(
        tmp_path / "wlan1.cap", [at(beacon("corp-net", bssid=AP2, channel=44), TS)]
    )
    rel = relate(facts_from_pcap(pcap), facts_from_pcap(other))
    assert rel.verdict == "likely_related"
    assert rel.shared_ssids == ["corp-net"]
    assert rel.shared_bssids == []


def test_duplicates_across_files(tmp_path) -> None:
    a = write_pcap(
        tmp_path / "a.cap",
        [at(beacon("corp-net", bssid=AP), TS), at(probe_request("corp-net"), TS + 1)],
    )
    b = write_pcap(
        tmp_path / "b.cap",
        [at(beacon("corp-net", bssid=AP2), TS), at(probe_request("corp-net"), TS + 1)],
    )
    facts = [facts_from_pcap(a), facts_from_pcap(b)]
    dups = cross_file_duplicates(facts)
    kinds = {(d.kind, d.value) for d in dups}
    assert ("ssid", "corp-net") in kinds
    assert ("client", CLIENT) in kinds
    assert not any(d.kind == "bssid" for d in dups)


def test_compare_all_is_pairwise(tmp_path) -> None:
    a = write_pcap(tmp_path / "a.cap", [at(beacon("corp-net", bssid=AP), TS)])
    b = write_pcap(tmp_path / "b.cap", [at(beacon("corp-net", bssid=AP2), TS)])
    c = write_pcap(tmp_path / "c.cap", [at(beacon("cafe-wifi", bssid=AP3), TS)])
    relations = compare_all([facts_from_pcap(p) for p in (a, b, c)])
    assert len(relations) == 3
    assert [r.verdict for r in relations].count("likely_related") == 1
    assert [r.verdict for r in relations].count("unrelated") == 2
