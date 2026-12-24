"""Tests for airwarden.focus — ranking channels/targets from a wide scan CSV."""
from __future__ import annotations

from pathlib import Path

from airwarden.focus import (
    BR_ENTERPRISE,
    BR_OPEN,
    BR_OWE,
    BR_WEP,
    BR_WPA2,
    BR_WPA3,
    BR_WPA3_TRANSITION,
    branch_for,
    build_focus,
    encryption_of,
    render_focus,
)

_HEADER = (
    "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
    "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n"
)
_CLIENTS_HEADER = (
    "Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n"
)

_CSV = _HEADER + (
    "F0:9F:C2:6A:88:26, t, t, 6, 54, WPA2, CCMP, PSK, -40, 120, 0, 0.0.0.0, 8, Corp Net,\n"
    "AA:BB:CC:DD:EE:01, t, t, 6, 54, OPN, , , -50, 40, 0, 0.0.0.0, 9, Cafe-Free,\n"
    "F0:9F:C2:00:00:11, t, t, 11, 54, WPA2, CCMP, PSK, -60, 80, 0, 0.0.0.0, 7, wifi-IT,\n"
    "F0:9F:C2:00:00:44, t, t, 44, 54, WPA2, CCMP, MGT, -55, 60, 0, 0.0.0.0, 11, wifi-global,\n"
    "F0:9F:C2:00:00:01, t, t, 1, 54, WEP, WEP, , -70, 30, 120, 0.0.0.0, 10, legacy-net,\n"
    "\n"
) + _CLIENTS_HEADER + (
    "AA:BB:CC:DD:EE:99, t, t, -54, 12, F0:9F:C2:6A:88:26,\n"
    "AA:BB:CC:DD:EE:98, t, t, -49, 30, (not associated), OldNet\n"
)


def _write(tmp_path: Path, text: str = _CSV) -> Path:
    path = tmp_path / "scan-01.csv"
    path.write_text(text, encoding="utf-8")
    return path


def test_encryption_and_branch_labels() -> None:
    assert encryption_of("OPN") == "open"
    assert encryption_of("WEP") == "wep"
    assert encryption_of("WPA2") == "wpa2"
    assert encryption_of("WPA3") == "wpa3"
    assert encryption_of("WPA2/WPA3") == "wpa3"
    assert encryption_of("WPA2", auth="MGT") == "enterprise"
    assert encryption_of("", auth="OWE") == "owe"
    assert encryption_of("WEP", cipher="WEP") == "wep"
    assert encryption_of("OWE") == "owe"
    assert encryption_of("") == "open"
    assert encryption_of("XYZ") == "unknown"

    assert branch_for("open") == BR_OPEN
    assert branch_for("wep") == BR_WEP
    assert branch_for("wpa2") == BR_WPA2
    assert branch_for("wpa3") == BR_WPA3
    assert branch_for("wpa3", transition=True) == BR_WPA3_TRANSITION
    assert branch_for("enterprise") == BR_ENTERPRISE
    assert branch_for("owe") == BR_OWE


def test_open_channel_ranks_first_and_carries_capture_command(tmp_path: Path) -> None:
    plan = build_focus(str(_write(tmp_path)), iface="wlan1", workdir="/tmp/caps")

    assert plan.total_aps == 5
    assert plan.total_clients == 2
    channels = [c.channel for c in plan.channels]
    assert channels[0] == 6
    assert channels[1] == 1  # WEP beats WPA2
    assert channels.index(11) < channels.index(44)  # PSK before enterprise

    ch6 = plan.channel(6)
    assert ch6 is not None
    assert ch6.best is not None
    assert ch6.best.ssid == "Cafe-Free"  # open outranks WPA2 inside the channel
    assert ch6.best.branch == BR_OPEN
    assert ch6.capture_command == "sudo airodump-ng --band bg -c 6 -w /tmp/caps/scan-01-c6 wlan1"
    assert ch6.client_count == 1
    assert ch6.ap_count == 2
    assert ch6.why

    ch44 = plan.channel(44)
    assert ch44 is not None
    assert ch44.band == "5GHz"
    assert "--band a " in ch44.capture_command
    assert ch44.best is not None and ch44.best.branch == BR_ENTERPRISE


def test_targets_have_reasons_and_probe_attached(tmp_path: Path) -> None:
    plan = build_focus(str(_write(tmp_path)), iface="wlan0mon", workdir="~/wifi")
    ch6 = plan.channel(6)
    assert ch6 is not None
    by_ssid = {t.ssid: t for t in ch6.targets}
    corp = by_ssid["Corp Net"]
    assert corp.clients == ["aa:bb:cc:dd:ee:99"]
    assert corp.branch == BR_WPA2
    assert any("client" in reason for reason in corp.why)
    assert any("Cafe-Free" != t.ssid and "deauth" in " ".join(t.why) for t in ch6.targets)

    ch1 = plan.channel(1)
    assert ch1 is not None and ch1.best is not None
    assert ch1.best.branch == BR_WEP
    assert any("WEP" in reason for reason in ch1.best.why)


def test_top_limits_channels_but_keeps_totals(tmp_path: Path) -> None:
    plan = build_focus(str(_write(tmp_path)), top=1)
    assert len(plan.channels) == 1
    assert plan.channels[0].channel == 6
    assert plan.total_aps == 5


def test_notes_cover_probes_and_empty_input(tmp_path: Path) -> None:
    plan = build_focus(str(_write(tmp_path)))
    assert any("OldNet" in note for note in plan.notes)

    empty = tmp_path / "empty.csv"
    empty.write_text(
        "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, "
        "Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n",
        encoding="utf-8",
    )
    plan = build_focus(str(empty))
    assert plan.channels == []
    assert plan.notes


def test_render_and_json_are_serialisable(tmp_path: Path) -> None:
    plan = build_focus(str(_write(tmp_path)))
    text = render_focus(plan)
    assert "channel 6" in text
    assert "scan-01-c6" in text
    data = plan.to_dict()
    assert data["channels"][0]["targets"][0]["ssid"] == "Cafe-Free"
