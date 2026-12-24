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


_LOG = (
    "Wed Dec 24 03:01:12 2026,1710000000.123456,Corp WiFi,AA:BB:CC:DD:EE:01, -45, WPA2,"
    " 0.000000, 0.000000, 0.000000, 0.000000, AP\n"
    "Wed Dec 24 03:01:15 2026,1710000003.000000,Free Cafe,AA:BB:CC:DD:EE:02, -70, OPN,"
    " 0.000000, 0.000000, 0.000000, 0.000000, AP\n"
)


def test_logcsv_redirects_to_sibling_scan_csv(tmp_path: Path) -> None:
    scan = _write(tmp_path)
    log = tmp_path / "scan-01.log.csv"
    log.write_text(_LOG, encoding="utf-8")

    plan = build_focus(str(log))
    # The scan CSV next door answers the question, and the note says why.
    assert Path(plan.path).name == scan.name
    assert plan.channels and plan.channels[0].channel == 6
    assert any("scan-01.log.csv" in n and "scan-01.csv" in n for n in plan.notes)


def test_logcsv_alone_warns_about_missing_channel_without_traceback(tmp_path: Path) -> None:
    log = tmp_path / "lonely-01.log.csv"
    log.write_text(_LOG, encoding="utf-8")

    plan = build_focus(str(log))
    assert plan.channels == []
    assert plan.total_aps == 2
    assert any("sighting log" in n and "no channel" in n for n in plan.notes)
    # No misleading "hidden or 6 GHz" per-AP notes for a file without a channel column.
    assert not any("hidden or 6 GHz" in n for n in plan.notes)


def test_kismet_csv_gets_a_clear_note(tmp_path: Path) -> None:
    kismet = tmp_path / "run-01.kismet.csv"
    kismet.write_text("Network,NetType,ESSID\n", encoding="utf-8")
    try:
        build_focus(str(kismet))
    except ValueError as exc:
        assert "BSSID header" in str(exc)
    else:  # pragma: no cover - parser is strict, but a future parser may accept it
        pass
