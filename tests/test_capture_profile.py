"""Tests for the capture channel-scope verdict (single channel vs sweep)."""

from __future__ import annotations

import pytest
from scapy.all import Ether

from airwarden.capture_profile import (
    band_of,
    channel_from_freq,
    describe,
    profile_frames,
    profile_pcap,
)
from tests.wifi_factory import AP, AP2, at, beacon, probe_request, write_pcap

AP3 = "f0:9f:c2:00:00:01"
AP5G = "f0:9f:c2:00:00:24"


def _parked(channel: int = 6, count: int = 40, start: float = 1_700_000_000.0):
    return [
        at(beacon("corp-net", bssid=AP, channel=channel), start + i * 0.5)
        for i in range(count)
    ]


def _sweep(channels=(1, 6, 11), rounds: int = 20, dwell_frames: int = 3):
    """A hopping radio: it parks on each channel just long enough for a few frames."""
    bssids = {1: AP, 6: AP2, 11: AP3}
    frames = []
    ts = 1_700_000_000.0
    for _ in range(rounds):
        for ch in channels:
            bssid = bssids.get(ch, f"f0:9f:c2:00:00:{ch:02x}")
            for _ in range(dwell_frames):
                frames.append(at(beacon(f"net-{ch}", bssid=bssid, channel=ch), ts))
                ts += 0.05
            ts += 0.15  # retune gap before the next channel
    return frames


def test_locked_capture_is_single_channel() -> None:
    prof = profile_frames(_parked())
    assert prof.mode == "single_channel"
    assert prof.is_single_channel
    assert prof.primary_channel == 6
    assert prof.dominant_share == 1.0
    assert prof.channel_changes == 0
    assert prof.confidence >= 0.9
    assert any("only channel 6" in rec for rec in prof.recommendations)


def test_short_locked_capture_has_low_confidence() -> None:
    prof = profile_frames(_parked(count=5))
    assert prof.mode == "single_channel"
    assert prof.confidence < 0.9
    assert any("long" in w or "weak" in w for w in prof.warnings)


def test_channel_hopping_is_detected() -> None:
    prof = profile_frames(_sweep())
    assert prof.mode == "channel_hopping"
    assert prof.is_hopping
    assert len(prof.channels) == 3
    assert prof.channel_changes > 20
    assert prof.changes_per_second and prof.changes_per_second > 1.0
    assert prof.median_dwell_s is not None and prof.median_dwell_s < 1.0


def test_wide_scan_with_many_channels() -> None:
    prof = profile_frames(_sweep(channels=(1, 6, 11, 36, 40, 44, 48)))
    assert prof.mode in ("channel_hopping", "wide_scan")
    assert len(prof.channels) == 7
    assert prof.bands["2.4GHz"] == 180  # 3 channels x 20 dwells x 3 frames
    assert prof.bands["5GHz"] == 240  # 4 channels x 20 dwells x 3 frames


def test_two_radios_capture_simultaneously() -> None:
    """One radio cannot hear channel 6 and channel 36 at the same instant."""
    frames = []
    ts = 1_700_000_000.0
    for i in range(20):
        frames.append(at(beacon("corp-net", bssid=AP, channel=6), ts + i * 0.1))
        frames.append(at(beacon("corp-5g", bssid=AP5G, channel=36), ts + i * 0.1 + 0.001))
    prof = profile_frames(frames)
    assert prof.mode == "multi_radio"
    assert prof.is_multi_radio
    assert prof.simultaneous_events >= 3
    assert any("more than one capture" in w for w in prof.warnings)


def test_pcap_round_trip_keeps_the_verdict(tmp_path) -> None:
    path = write_pcap(tmp_path / "parked-01.cap", _parked())
    prof = profile_pcap(path)
    assert prof.mode == "single_channel"
    assert prof.primary_channel == 6
    assert prof.duration_s == pytest.approx(19.5)
    assert "single_channel" in describe(prof)


def test_non_wifi_capture() -> None:
    prof = profile_frames([Ether() / b"\x00" * 20 for _ in range(3)])
    assert prof.mode == "no_wifi"
    assert prof.wifi_frames == 0
    assert prof.channels == []


def test_frames_without_channel_metadata() -> None:
    # Dropping RadioTap leaves a valid 802.11 frame with no channel information,
    # which is what a capture taken on a non-radiotap interface looks like.
    stripped = [probe_request("corp-net").payload, probe_request("corp-net").payload]
    prof = profile_frames(stripped)
    assert prof.wifi_frames == 2
    assert prof.mode == "unknown"
    assert any("Channel scope cannot be determined" in w for w in prof.warnings)


def test_generator_input_does_not_crash() -> None:
    prof = profile_frames(iter(_parked(count=30)))
    assert prof.mode == "single_channel"
    assert prof.frames_total == 0  # generator: length is unknown up front


def test_band_and_frequency_mapping() -> None:
    assert channel_from_freq(2437) == 6
    assert channel_from_freq(2484) == 14
    assert channel_from_freq(5180) == 36
    assert channel_from_freq(5955) == 1
    assert channel_from_freq(0) == 0
    assert band_of(6) == "2.4GHz"
    assert band_of(36) == "5GHz"
    assert band_of(1, 5955) == "6GHz"
