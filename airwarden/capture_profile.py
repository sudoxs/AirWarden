"""Describe the *scope* of a capture: one channel, a few, or a hopping sweep.

The question this answers is the first thing a tester needs to know about a
handed-over ``.cap``: **was this radio parked on one channel, or sweeping?**
Everything downstream depends on it. A capture locked to channel 11 cannot contain
a handshake from an AP on channel 36, so "no handshake found" means "not covered"
rather than "not crackable".

Signals used (all passive, no transmission):

``per-channel share``
    Frames per channel as a fraction of all 802.11 frames.
``channel runs``
    Consecutive frames on one channel, in capture order. The median run duration
    is the radio's dwell time; a sweep shows many short runs, a parked radio one
    long run.
``channel changes per second``
    Hopping switches every ~0.1-1 s; a parked radio never switches.
``simultaneous channels``
    Frames on two different channels within a few milliseconds of each other. One
    radio cannot receive two channels at once, so this is evidence of two capture
    interfaces (e.g. ``wlan0mon`` + ``wlan1mon``) rather than a sweep.
"""

from __future__ import annotations

import statistics
from dataclasses import asdict, dataclass, field
from typing import Any

from scapy.all import Dot11, Dot11Beacon, RadioTap, rdpcap

BAND_24 = "2.4GHz"
BAND_5 = "5GHz"
BAND_6 = "6GHz"
BAND_UNKNOWN = "unknown"

# Bump the dBm/time window used to call two frames "simultaneous".
_SIMULTANEOUS_WINDOW_S = 0.005
# Below this many frames any channel conclusion is a guess.
_MIN_FRAMES_FOR_VERDICT = 20
_SHORT_CAPTURE_S = 5.0


def channel_from_freq(freq: int) -> int:
    """Convert a centre frequency in MHz to an 802.11 channel number (0 if unknown)."""
    if not freq:
        return 0
    if freq == 2484:  # channel 14 is the one off-grid 2.4 GHz exception
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2407) // 5
    if 4910 <= freq <= 5895:  # 5 GHz
        return (freq - 5000) // 5
    if 5925 <= freq <= 7125:  # 6 GHz (Wi-Fi 6E)
        return (freq - 5950) // 5
    return 0


def band_of(channel: int, freq: int = 0) -> str:
    if freq >= 5925:
        return BAND_6
    if freq >= 4900:
        return BAND_5
    if 1 <= channel <= 14:
        return BAND_24
    if 32 <= channel <= 177:
        return BAND_5
    if 1 <= channel <= 233:
        return BAND_6
    return BAND_UNKNOWN


def frame_channel(frame: Any) -> tuple[int, int]:
    """Return ``(channel, frequency_mhz)`` for one frame, best effort."""
    try:
        rt = frame.getlayer(RadioTap)
    except Exception:
        rt = None
    if rt is not None:
        try:
            freq = int(getattr(rt, "ChannelFrequency", 0) or 0)
        except Exception:
            freq = 0
        if freq:
            return channel_from_freq(freq), freq
    try:
        ch = int(getattr(frame.getlayer(Dot11), "channel", 0) or 0)
    except Exception:
        ch = 0
    return ch, 0


def _timestamp(frame: Any) -> float | None:
    try:
        ts = float(frame.time)
    except Exception:
        return None
    return ts if ts > 0 else None


@dataclass
class ChannelUse:
    """How one channel was used during the capture."""

    channel: int
    band: str
    frames: int = 0
    beacons: int = 0
    data: int = 0
    runs: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    bssids: set[str] = field(default_factory=set)

    @property
    def dwell_s(self) -> float | None:
        if self.first_ts is None or self.last_ts is None:
            return None
        return max(0.0, self.last_ts - self.first_ts)


@dataclass
class CaptureProfile:
    """Channel-scope verdict for one capture."""

    frames_total: int = 0
    wifi_frames: int = 0
    duration_s: float | None = None
    channels: list[ChannelUse] = field(default_factory=list)
    bands: dict[str, int] = field(default_factory=dict)
    mode: str = "unknown"
    confidence: float = 0.0
    primary_channel: int | None = None
    dominant_share: float = 0.0
    channel_changes: int = 0
    changes_per_second: float | None = None
    median_dwell_s: float | None = None
    simultaneous_events: int = 0
    bssid_channels: dict[str, list[int]] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    @property
    def is_single_channel(self) -> bool:
        """True when the capture is effectively parked on one channel."""
        return self.mode in ("single_channel", "mostly_single_channel")

    @property
    def is_hopping(self) -> bool:
        return self.mode in ("channel_hopping", "wide_scan")

    @property
    def is_multi_radio(self) -> bool:
        return self.mode == "multi_radio"

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for ch in data["channels"]:
            ch["bssids"] = sorted(ch["bssids"])
        return data


def _build_channels(counts: dict[int, dict[str, Any]]) -> list[ChannelUse]:
    out: list[ChannelUse] = []
    for channel, c in counts.items():
        out.append(
            ChannelUse(
                channel=channel,
                band=c["band"],
                frames=c["frames"],
                beacons=c["beacons"],
                data=c["data"],
                runs=c["runs"],
                first_ts=c["first_ts"],
                last_ts=c["last_ts"],
                bssids=c["bssids"],
            )
        )
    out.sort(key=lambda c: (-c.frames, c.channel))
    return out


def profile_frames(frames) -> CaptureProfile:
    """Compute a :class:`CaptureProfile` from an in-memory frame iterable."""
    prof = CaptureProfile(frames_total=len(frames) if hasattr(frames, "__len__") else 0)

    counts: dict[int, dict[str, Any]] = {}
    order: list[tuple[float | None, int]] = []  # (timestamp, channel) in capture order
    runs: list[dict[str, Any]] = []
    current_run: dict[str, Any] | None = None
    bssid_channels: dict[str, set[int]] = {}
    first_ts: float | None = None
    last_ts: float | None = None
    unknown_channel = 0

    for frame in frames:
        try:
            if not frame.haslayer(Dot11):
                continue
        except Exception:
            continue
        prof.wifi_frames += 1
        ts = _timestamp(frame)
        ch, freq = frame_channel(frame)
        if ts is not None:
            first_ts = ts if first_ts is None else min(first_ts, ts)
            last_ts = ts if last_ts is None else max(last_ts, ts)
        if ch <= 0:
            unknown_channel += 1
            continue
        band = band_of(ch, freq)
        c = counts.setdefault(
            ch,
            {
                "band": band,
                "frames": 0,
                "beacons": 0,
                "data": 0,
                "runs": 0,
                "first_ts": ts,
                "last_ts": ts,
                "bssids": set(),
            },
        )
        if band != BAND_UNKNOWN and c["band"] == BAND_UNKNOWN:
            c["band"] = band
        c["frames"] += 1
        if ts is not None:
            c["first_ts"] = ts if c["first_ts"] is None else min(c["first_ts"], ts)
            c["last_ts"] = ts if c["last_ts"] is None else max(c["last_ts"], ts)
        try:
            if frame.haslayer(Dot11Beacon):
                c["beacons"] += 1
            else:
                c["data"] += 1
            bssid = (frame.getlayer(Dot11).addr3 or "").lower()
        except Exception:
            bssid = ""
        if bssid and bssid != "ff:ff:ff:ff:ff:ff":
            c["bssids"].add(bssid)
            bssid_channels.setdefault(bssid, set()).add(ch)

        order.append((ts, ch))
        if current_run is None or current_run["channel"] != ch:
            current_run = {"channel": ch, "frames": 0, "first_ts": ts, "last_ts": ts}
            runs.append(current_run)
            c["runs"] += 1
        current_run["frames"] += 1
        if ts is not None:
            current_run["last_ts"] = ts

    prof.channels = _build_channels(counts)
    prof.bssid_channels = {b: sorted(v) for b, v in sorted(bssid_channels.items())}

    for c in prof.channels:
        prof.bands[c.band] = prof.bands.get(c.band, 0) + c.frames

    if first_ts is not None and last_ts is not None:
        prof.duration_s = max(0.0, last_ts - first_ts)

    total = sum(c.frames for c in prof.channels)
    prof.channel_changes = max(0, len(runs) - 1)
    if prof.duration_s and prof.duration_s > 0:
        prof.changes_per_second = round(prof.channel_changes / prof.duration_s, 3)

    dwells = [
        r["last_ts"] - r["first_ts"]
        for r in runs
        if r["frames"] >= 3 and r["first_ts"] is not None and r["last_ts"] is not None
    ]
    if dwells:
        prof.median_dwell_s = round(statistics.median(dwells), 3)

    prof.simultaneous_events = _simultaneous_events(order)
    prof.dominant_share = round(prof.channels[0].frames / total, 4) if total else 0.0
    prof.primary_channel = prof.channels[0].channel if prof.channels else None

    _classify(prof, total, unknown_channel)
    return prof


def _simultaneous_events(order: list[tuple[float | None, int]]) -> int:
    """Count adjacent frames on different channels within the time window."""
    events = 0
    prev: tuple[float | None, int] | None = None
    for ts, ch in order:
        if prev is not None:
            prev_ts, prev_ch = prev
            if (
                prev_ch != ch
                and ts is not None
                and prev_ts is not None
                and abs(ts - prev_ts) <= _SIMULTANEOUS_WINDOW_S
            ):
                events += 1
        prev = (ts, ch)
    return events


def _classify(prof: CaptureProfile, total: int, unknown_channel: int) -> None:
    """Fill mode / confidence / evidence / warnings / recommendations."""
    if prof.wifi_frames == 0:
        prof.mode = "no_wifi"
        prof.evidence.append("no 802.11 frames in this capture")
        prof.recommendations.append(
            "Check the capture interface: a monitor-mode interface is required for 802.11."
        )
        return
    if total == 0:
        prof.mode = "unknown"
        prof.evidence.append(
            "802.11 frames present but none carry a channel (no radiotap/DS parameter)"
        )
        prof.warnings.append(
            "Channel scope cannot be determined: capture without radiotap headers?"
        )
        return

    n_ch = len(prof.channels)
    share = prof.dominant_share
    ch = prof.primary_channel
    prof.evidence.append(
        f"{total} channel-tagged frames across {n_ch} channel(s); "
        f"channel {ch} holds {share * 100:.1f}%"
    )
    if prof.median_dwell_s is not None:
        prof.evidence.append(f"median channel dwell {prof.median_dwell_s:.2f}s")
    if prof.changes_per_second is not None:
        prof.evidence.append(f"{prof.channel_changes} channel changes "
                             f"({prof.changes_per_second:.2f}/s)")
    if prof.simultaneous_events:
        prof.evidence.append(
            f"{prof.simultaneous_events} near-simultaneous frames on different channels"
        )
    if unknown_channel:
        prof.evidence.append(f"{unknown_channel} frames had no channel metadata")

    sim_ratio = prof.simultaneous_events / max(1, prof.channel_changes)
    if prof.simultaneous_events >= 3 and sim_ratio >= 0.25:
        prof.mode = "multi_radio"
        prof.confidence = round(min(0.95, 0.5 + sim_ratio), 2)
        prof.warnings.append(
            "Frames arrive on two channels at the same instant: more than one capture "
            "interface was likely used. Treat per-channel counts as merged, not swept."
        )
    elif n_ch == 1:
        prof.mode = "single_channel"
        prof.confidence = 0.98 if total >= _MIN_FRAMES_FOR_VERDICT else 0.6
    elif share >= 0.95:
        prof.mode = "mostly_single_channel"
        prof.confidence = 0.85
        prof.warnings.append(
            f"{share * 100:.1f}% of frames are on channel {ch}; the rest is off-channel "
            "leakage or a brief scan. Do not treat other channels as fully covered."
        )
    elif share >= 0.8 and n_ch <= 3:
        prof.mode = "mostly_single_channel"
        prof.confidence = 0.7
        prof.warnings.append(
            f"Capture is centred on channel {ch} but also holds {n_ch - 1} other channel(s)."
        )
    elif prof.changes_per_second is not None and (
        prof.changes_per_second >= 0.2 or (prof.median_dwell_s or 99) <= 2.0
    ) and n_ch >= 3:
        prof.mode = "channel_hopping"
        prof.confidence = 0.85 if n_ch >= 6 else 0.7
    elif n_ch <= 5:
        prof.mode = "multi_channel_fixed"
        prof.confidence = 0.75
    else:
        prof.mode = "wide_scan"
        prof.confidence = 0.8

    prof.evidence.append(f"verdict: {prof.mode} (confidence {prof.confidence:.0%})")

    if prof.duration_s is not None and prof.duration_s < _SHORT_CAPTURE_S:
        prof.warnings.append(
            f"Capture is only {prof.duration_s:.1f}s long; a channel verdict from this "
            "window is weak."
        )
    if prof.bands and BAND_24 not in prof.bands:
        prof.warnings.append("No 2.4 GHz frames: 2.4 GHz-only APs are invisible here.")
    if prof.bands and BAND_5 not in prof.bands:
        prof.warnings.append("No 5 GHz frames: 5 GHz APs are invisible in this capture.")
    if prof.bands and BAND_6 in prof.bands:
        prof.evidence.append("6 GHz (Wi-Fi 6E) frames present")

    multi_band = {b: chs for b, chs in prof.bssid_channels.items() if len(chs) > 1}
    if multi_band:
        shown = ", ".join(f"{b} on {chs}" for b, chs in list(multi_band.items())[:3])
        prof.warnings.append(
            f"BSSID(s) seen on several channels ({shown}): multi-band AP, or a capture "
            "mixing two engagements. Confirm with `inspect --relate`."
        )

    if prof.mode in ("single_channel", "mostly_single_channel"):
        prof.recommendations.append(
            f"Locked capture: only channel {ch} is covered. Re-capture with "
            "`airodump-ng --band abg` (or `-c 1,6,11`) to see neighbouring channels."
        )
    elif prof.mode in ("channel_hopping", "wide_scan", "multi_channel_fixed"):
        prof.recommendations.append(
            "Sweeping capture: good for inventory, weak for handshakes. To collect a "
            "handshake, park the radio: `iw dev <iface> set channel "
            f"{ch}` and re-run with `-c {ch}`."
        )


def profile_pcap(path: str) -> CaptureProfile:
    """Read a pcap/pcapng from disk and profile its channel scope."""
    return profile_frames(rdpcap(path))


def describe(prof: CaptureProfile) -> str:
    """One-line human summary, e.g. ``single_channel ch=11 (98%)``."""
    if prof.mode == "single_channel":
        return f"single_channel ch={prof.primary_channel} (100%)"
    if prof.mode == "mostly_single_channel":
        return f"mostly_single_channel ch={prof.primary_channel} ({prof.dominant_share:.0%})"
    if prof.mode == "multi_radio":
        return f"multi_radio across {len(prof.channels)} channels"
    if prof.mode == "channel_hopping":
        return f"channel_hopping ({len(prof.channels)} channels, dwell {prof.median_dwell_s}s)"
    if prof.mode == "wide_scan":
        return f"wide_scan ({len(prof.channels)} channels)"
    if prof.mode == "multi_channel_fixed":
        return f"multi_channel_fixed ({len(prof.channels)} channels)"
    return prof.mode
