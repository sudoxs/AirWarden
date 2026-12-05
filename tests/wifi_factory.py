"""Build realistic 802.11 frames for tests.

Earlier fixtures wrote EAPOL bodies as if ``frame[EAPOL].payload`` still contained
the 4-byte EAPOL header (``bytes([0, 3, 0, 0, 0, ki_hi, ki_lo])``).  That layout
cannot occur on the air — Scapy consumes the header — so the fixtures agreed with
the broken parser and hid the bug.  Everything here is serialized to bytes and
re-dissected, exactly like a frame read from a pcap, so a fixture can no longer
silently match a wrong offset.
"""

from __future__ import annotations

from pathlib import Path

from scapy.all import raw as to_bytes
from scapy.all import wrpcap
from scapy.layers.dot11 import (
    Dot11,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeResp,
    Dot11QoS,
    RadioTap,
)
from scapy.layers.eap import EAPOL
from scapy.layers.l2 import LLC, SNAP
from scapy.packet import Raw

AP = "f0:9f:c2:6a:88:26"
CLIENT = "ba:49:a9:53:a1:8c"
AP2 = "f0:9f:c2:71:22:11"

# key_info values exactly as they appear in real 4-way messages.
# 0x13c2 is the *group-key* variant (Key Type bit clear); the pairwise M3 that
# follows an M2 is 0x13ca.  Wireshark labels 0x13c2 as group/"message 1".
KEY_INFO = {1: 0x008A, 2: 0x010A, 3: 0x13CA, 4: 0x030A}

# RSN information elements (body only; Dot11Elt adds ID 48 / length).
# Every cipher/AKM suite is a 4-byte value: OUI (00-0f-ac) + suite type, and the
# list that holds it is preceded by a 2-byte count. Dropping one byte here makes
# Scapy abandon the element mid-parse, so the RSN IE must be laid out exactly.
_CCMP = b"\x00\x0f\xac\x04"
_PSK = b"\x00\x0f\xac\x02"
_SAE = b"\x00\x0f\xac\x08"
_8021X = b"\x00\x0f\xac\x01"
_OWE = b"\x00\x0f\xac\x12"

RSN_PSK = (
    b"\x01\x00"  # version 1
    + _CCMP  # group cipher
    + b"\x01\x00" + _CCMP  # 1 pairwise suite
    + b"\x01\x00" + _PSK  # 1 AKM suite
    + b"\x00\x00"  # capabilities
)
# RSN capabilities are little-endian: MFPC (0x0080) is on the wire as 80 00.
RSN_PSK_PMF = RSN_PSK[:-2] + b"\x80\x00"
RSN_TRANSITION = (
    b"\x01\x00" + _CCMP + b"\x01\x00" + _CCMP
    + b"\x02\x00" + _PSK + _SAE  # PSK + SAE
    + b"\x00\x00"
)
RSN_SAE = (
    b"\x01\x00" + _CCMP + b"\x01\x00" + _CCMP
    + b"\x01\x00" + _SAE  # SAE only
    + b"\x00\x00"
)
RSN_ENTERPRISE = (
    b"\x01\x00" + _CCMP + b"\x01\x00" + _CCMP
    + b"\x01\x00" + _8021X  # 802.1X
    + b"\x00\x00"
)
RSN_OWE = (
    b"\x01\x00" + _CCMP + b"\x01\x00" + _CCMP
    + b"\x01\x00" + _OWE
    + b"\x00\x00"
)


def at(frame, ts: float):
    """Set the capture timestamp (Scapy uses ``frame.time`` for pcap writes)."""
    frame.time = ts
    return frame


def write_pcap(path, frames) -> str:
    """Write frames to ``path`` and return the path as a string."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(path), list(frames))
    return str(path)


def freq_of(channel: int) -> int:
    """Centre frequency in MHz for a channel (2.4 GHz and 5 GHz)."""
    if channel >= 32:
        return 5000 + channel * 5
    return 2412 + (channel - 1) * 5


def _radio(channel: int) -> RadioTap:
    return RadioTap(
        present="Flags+Rate+Channel",
        ChannelFrequency=freq_of(channel),
        ChannelFlags=0x00A0,
    )


def _llc() -> object:
    """LLC/SNAP header that carries EAPOL (ethertype 0x888e)."""
    return LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0, code=0x888E)


def eapol_key(
    message: int,
    *,
    bssid: str = AP,
    client: str = CLIENT,
    from_ap: bool = True,
    replay: int = 1,
    nonce: bytes | None = None,
    pmkid: bool = False,
    key_info: int | None = None,
    channel: int = 6,
) -> object:
    """One EAPOL-Key frame of the 4-way handshake, built as on-air bytes."""
    a1, a2 = (client, bssid) if from_ap else (bssid, client)
    info = KEY_INFO[message] if key_info is None else key_info
    key_data = b""
    if pmkid:
        # Key Data = RSN PMKID KDE (OUI 00-0f-ac, type 4, 16-byte PMKID).
        key_data = b"\xdd\x14\x00\x0f\xac\x04" + b"\x11" * 16
    nonce = nonce if nonce is not None else bytes([message]) * 32
    body = (
        bytes([2])  # key descriptor type: RSN
        + info.to_bytes(2, "big")
        + (16).to_bytes(2, "big")  # key length
        + replay.to_bytes(8, "big")
        + nonce
        + b"\x00" * 16  # key IV
        + b"\x00" * 8  # key RSC
        + b"\x00" * 8  # key ID
        + b"\x00" * 16  # key MIC
        + len(key_data).to_bytes(2, "big")
        + key_data
    )
    pkt = (
        _radio(channel)
        / Dot11(type=2, subtype=8, addr1=a1, addr2=a2, addr3=bssid)
        / Dot11QoS()  # subtype 8 is QoS Data: the two-byte control field is part of it
        / _llc()
        / EAPOL(version=2, type=3)
        / Raw(load=body)
    )
    return RadioTap(to_bytes(pkt))


def beacon(
    ssid: str,
    *,
    bssid: str = AP,
    channel: int = 6,
    rsn: bytes | None = RSN_PSK,
    privacy: bool = False,
    wps: bool = False,
    probe_response: bool = False,
    extra_elts: list | None = None,
) -> object:
    """A beacon (or probe response) on ``channel`` with optional RSN/WPS IEs."""
    # A WPA/WPA2/WPA3 beacon always sets the Privacy bit; only open/OWE beacons clear it.
    cap = 0x0011 if (privacy or rsn is not None) else 0x0001  # ESS | Privacy
    layer = Dot11ProbeResp(cap=cap) if probe_response else Dot11Beacon(cap=cap)
    frame = (
        _radio(channel)
        / Dot11(
            type=0,
            subtype=5 if probe_response else 8,
            addr1="ff:ff:ff:ff:ff:ff",
            addr2=bssid,
            addr3=bssid,
        )
        / layer
    )
    frame = frame / Dot11Elt(ID="SSID", info=ssid.encode())
    frame = frame / Dot11Elt(ID="DSset", info=bytes([channel]))
    if rsn is not None:
        frame = frame / Dot11Elt(ID=48, info=rsn)
    if wps:
        frame = frame / Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04" + b"\x10\x4a\x00\x01\x10")
    for elt in extra_elts or []:
        frame = frame / elt
    return RadioTap(to_bytes(frame))


def probe_request(ssid: str, *, client: str = CLIENT, channel: int = 6) -> object:
    frame = (
        _radio(channel)
        / Dot11(
            type=0,
            subtype=4,
            addr1="ff:ff:ff:ff:ff:ff",
            addr2=client,
            addr3="ff:ff:ff:ff:ff:ff",
        )
        / Dot11Elt(ID="SSID", info=ssid.encode())
    )
    return RadioTap(to_bytes(frame))
