"""Offset-correct EAPOL-Key parsing shared by every detection path.

Why this module exists
----------------------
Scapy consumes the 4-byte EAPOL header (``version``, ``type``, ``len``) inside the
``EAPOL`` layer and binds ``EAPOL_KEY`` when ``type == 3``.  Therefore
``bytes(frame[EAPOL].payload)`` starts at **key_descriptor_type**, not at the
EAPOL header::

    payload[0]     key_descriptor_type
    payload[1:3]   key_info          (big endian)
    payload[3:5]   key_length
    payload[5:13]  replay_counter
    payload[13:45] nonce

The ``key_info`` masks are the ones Wireshark's dissector uses (confirmed by
feeding known frames through ``tshark -V``): Key ACK ``0x0080``, Key MIC
``0x0100``, Secure ``0x0200``, Install ``0x0040``, Encrypted Key Data
``0x1000``.  Shifting these by one bit (ACK ``0x0100``, MIC ``0x0200``, Secure
``0x0400``) makes a real M1 read as "no message" and a real M3 as a group key.

Parsing ``key_info`` at ``payload[5:7]`` (a natural but wrong guess) reads the
replay counter, so ``ack``/``mic``/``secure`` never match a real frame and a
capture full of handshakes yields no handshake.  Everything here is derived from
:func:`parse`, which accepts either form (a full EAPOL frame or a bare
EAPOL-Key body) so callers cannot reintroduce the off-by-four.
"""

from __future__ import annotations

from dataclasses import dataclass

#: RSN PMKID key-data encapsulation (OUI 00-0f-ac, type 4, length 20).
PMKID_KDE = b"\xdd\x14\x00\x0f\xac\x04"

_HEADER_LEN = 4
# descriptor(1) + key_info(2) + key_length(2) + replay(8) + nonce(32) = 45
_MIN_BODY = 45

_ACK = 0x0080
_MIC = 0x0100
_SECURE = 0x0200
_INSTALL = 0x0040
_ENCRYPTED_KEY_DATA = 0x1000


@dataclass(frozen=True)
class EapolKey:
    """One parsed EAPOL-Key frame."""

    message: int | None  # 1..4, or None when the flags match no 4-way message
    key_info: int
    replay_counter: int
    nonce: bytes
    descriptor_type: int
    pmkid: bool
    body: bytes

    @property
    def has_key_data(self) -> bool:
        return self.key_info & _ENCRYPTED_KEY_DATA != 0


def key_body(raw: bytes) -> bytes | None:
    """Return the EAPOL-Key body starting at ``key_descriptor_type``.

    Accepts a bare body (what ``frame[EAPOL].payload`` gives) or a complete
    EAPOL frame (``version``/``type``/``len`` prefix), which is stripped.
    """
    if len(raw) < 3:
        return None
    if raw[1] == 3 and len(raw) >= _HEADER_LEN:
        declared = int.from_bytes(raw[2:4], "big")
        if declared == len(raw) - _HEADER_LEN:
            return raw[_HEADER_LEN:]
    return raw


def _classify(key_info: int) -> int | None:
    ack = bool(key_info & _ACK)
    mic = bool(key_info & _MIC)
    secure = bool(key_info & _SECURE)
    install = bool(key_info & _INSTALL)
    if ack and not mic and not secure:
        return 1
    if not ack and mic and not secure:
        return 2
    if ack and mic and (install or secure):
        return 3
    if not ack and mic and secure:
        return 4
    return None


def parse(raw: bytes) -> EapolKey | None:
    """Parse an EAPOL-Key body/frame. Returns ``None`` for any other EAPOL type."""
    body = key_body(raw)
    if body is None or len(body) < _MIN_BODY:
        return None
    descriptor_type = body[0]
    if descriptor_type not in (1, 2, 3):  # WPA, RSN, RSN-SHA256
        return None
    key_info = int.from_bytes(body[1:3], "big")
    return EapolKey(
        message=_classify(key_info),
        key_info=key_info,
        replay_counter=int.from_bytes(body[5:13], "big"),
        nonce=body[13:45],
        descriptor_type=descriptor_type,
        pmkid=PMKID_KDE in body,
        body=body,
    )


def classify_message(raw: bytes) -> int | None:
    """Return 1..4 for a 4-way EAPOL-Key message, else ``None``."""
    parsed = parse(raw)
    return parsed.message if parsed is not None else None


def complete_pair(messages: set[int], replays: dict[int, int] | None = None) -> bool:
    """True when the captured messages form a crackable pair.

    ``(M1, M2)`` or ``(M3, M4)`` must both be present.  When replay counters are
    known they must agree inside the pair, otherwise two halves of *different*
    connection attempts would be reported as one complete handshake.
    """
    for first, second in ((1, 2), (3, 4)):
        if first in messages and second in messages:
            if replays is None:
                return True
            if replays.get(first, 0) == replays.get(second, 0):
                return True
    return False
