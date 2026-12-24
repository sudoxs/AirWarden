"""Facts about one evidence file, and whether two files describe the same engagement.

A `.cap` and the `.csv` next to it are usually one airodump-ng run, but nothing in
the file format guarantees it: people paste caps from different days into the same
folder, rename them, or hand over a CSV whose rows come from another adapter.
Analysing them as one engagement then produces confident nonsense (channels that do
not match, handshakes attributed to the wrong BSSID).

:func:`facts_from_path` extracts a comparable inventory from a pcap, an
airodump-ng CSV, or an ``iw dev`` scan dump. :func:`relate` compares two of them and
returns a verdict plus the individual signals, so a "not related" answer can be
argued with rather than trusted blindly.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from scapy.all import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, rdpcap

from airwarden.capture_profile import frame_channel
from airwarden.models import Encryption
from airwarden.pcap_analyzer import _rsn_info, _ssid_of, detect_handshakes, detect_pmkid

KIND_PCAP = "pcap"
KIND_CSV = "csv"
KIND_IW = "iw"
KIND_UNKNOWN = "unknown"

_PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0d\x0d\x0a")
_MAC_RE = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"
_GROUP_MAC = re.compile(_MAC_RE)


@dataclass
class FileFacts:
    """Everything the correlator needs to know about one file."""

    path: str
    kind: str = KIND_UNKNOWN
    size_bytes: int = 0
    mtime: float = 0.0
    bssids: set[str] = field(default_factory=set)
    ssids: set[str] = field(default_factory=set)
    channels: set[int] = field(default_factory=set)
    clients: set[str] = field(default_factory=set)
    probes: set[str] = field(default_factory=set)
    encryption: dict[str, str] = field(default_factory=dict)
    ap_ssid: dict[str, str] = field(default_factory=dict)  # BSSID -> SSID (CSV / iw)
    ap_channel: dict[str, int] = field(default_factory=dict)  # BSSID -> channel (CSV / iw)
    material: set[str] = field(default_factory=set)  # BSSIDs with handshake or PMKID
    associations: dict[str, set[str]] = field(default_factory=dict)  # BSSID -> clients
    frames: int | None = None
    start_ts: float | None = None
    end_ts: float | None = None
    notes: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return Path(self.path).name

    @property
    def ap_count(self) -> int:
        return len(self.bssids)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("bssids", "ssids", "clients", "probes", "material"):
            data[key] = sorted(data[key])
        data["channels"] = sorted(self.channels)
        data["associations"] = {k: sorted(v) for k, v in sorted(self.associations.items())}
        return data


def detect_kind(path: str) -> str:
    """Classify a file by content first, extension second."""
    p = Path(path)
    try:
        with p.open("rb") as fh:
            head = fh.read(4096)
    except OSError:
        return KIND_UNKNOWN
    if head.startswith(_PCAP_MAGIC):
        return KIND_PCAP
    text = head.decode("utf-8", errors="ignore")
    if "BSSID, First time seen" in text or re.search(r"^BSSID,FST", text, re.M):
        return KIND_CSV
    if re.search(r"^\s*BSS [0-9a-fA-F:]{17}", text, re.M):
        return KIND_IW
    suffix = p.suffix.lower()
    if suffix in (".pcap", ".pcapng", ".cap"):
        return KIND_PCAP
    if suffix == ".csv":
        return KIND_CSV
    if suffix in (".txt", ".iw", ".scan"):
        return KIND_IW
    return KIND_UNKNOWN


def _is_group(mac: str) -> bool:
    return bool(mac) and (int(mac.split(":")[0], 16) & 0x01) == 1


def _facts_from_frames(frames, facts: FileFacts) -> FileFacts:
    facts.frames = len(frames) if hasattr(frames, "__len__") else None
    ssids: set[str] = set()
    for frame in frames:
        try:
            ts = float(frame.time)
        except Exception:
            ts = None
        if ts and ts > 0:
            facts.start_ts = ts if facts.start_ts is None else min(facts.start_ts, ts)
            facts.end_ts = ts if facts.end_ts is None else max(facts.end_ts, ts)
        try:
            d = frame.getlayer(Dot11)
        except Exception:
            d = None
        if d is None:
            continue
        ch, _freq = frame_channel(frame)
        if ch:
            facts.channels.add(ch)
        if frame.haslayer(Dot11Beacon) or frame.haslayer(Dot11ProbeResp):
            bssid = (d.addr3 or "").lower()
            if not bssid or bssid == "ff:ff:ff:ff:ff:ff":
                continue
            facts.bssids.add(bssid)
            ssid = _ssid_of(frame)
            if ssid:
                ssids.add(ssid)
                facts.ssids.add(ssid)
            enc, _pmf = _rsn_info(frame)
            if enc != Encryption.UNKNOWN:
                prev = facts.encryption.get(bssid)
                if prev is None or _enc_rank(enc) > _enc_rank(prev):
                    facts.encryption[bssid] = enc.value
        elif frame.haslayer(Dot11ProbeReq):
            ssid = _ssid_of(frame)
            if ssid:
                facts.probes.add(ssid)
            if d.addr2:
                facts.clients.add(d.addr2.lower())
        elif d.type == 2:  # data frame: one side is a client
            bssid = (d.addr3 or "").lower()
            for addr in (d.addr1, d.addr2):
                low = (addr or "").lower()
                if low and low != bssid and not _is_group(low) and _GROUP_MAC.match(low):
                    facts.clients.add(low)
                    if bssid and bssid != "ff:ff:ff:ff:ff:ff":
                        facts.associations.setdefault(bssid, set()).add(low)

    facts.material = detect_handshakes(frames) | detect_pmkid(frames)
    return facts


def _enc_rank(enc: Encryption) -> int:
    order = {
        Encryption.UNKNOWN: 0,
        Encryption.OPEN: 1,
        Encryption.WEP: 2,
        Encryption.WPA: 3,
        Encryption.ENTERPRISE: 4,
        Encryption.WPA2: 5,
        Encryption.WPA3: 6,
    }
    return order.get(enc, 0)


def facts_from_pcap(path: str) -> FileFacts:
    """Read a pcap once and collect comparable facts."""
    facts = FileFacts(path=str(path), kind=KIND_PCAP, **_stat(path))
    frames = rdpcap(str(path))
    return _facts_from_frames(frames, facts)


def _stat(path: str) -> dict[str, Any]:
    try:
        st = Path(path).stat()
    except OSError:
        return {}
    return {"size_bytes": st.st_size, "mtime": st.st_mtime}


def _norm_enc(label: str | None) -> str:
    """Normalise airodump labels (``OPN``/``WPA2``) to the pcap vocabulary."""
    if not label:
        return Encryption.UNKNOWN.value
    low = label.strip().lower()
    if low in ("opn", "open", "none"):
        return Encryption.OPEN.value
    if "wpa3" in low:
        return Encryption.WPA3.value
    if "wpa2" in low:
        return Encryption.WPA2.value
    if low.startswith("wpa"):
        return Encryption.WPA.value
    if "wep" in low:
        return Encryption.WEP.value
    return Encryption.UNKNOWN.value


def facts_from_csv(path: str) -> FileFacts:
    """Collect facts from an airodump-ng CSV using the existing ingestor."""
    facts = FileFacts(path=str(path), kind=KIND_CSV, **_stat(path))
    from airwarden.scan_ingestor import ingest

    result = ingest(str(path))
    for bssid, ap in result.aps.items():
        facts.bssids.add(bssid)
        if ap.essid:
            facts.ssids.add(ap.essid)
            facts.ap_ssid[bssid] = ap.essid
        if ap.channel:
            facts.channels.add(ap.channel)
            facts.ap_channel[bssid] = ap.channel
        facts.encryption[bssid] = _norm_enc(ap.enc)
        facts.clients.update(c.lower() for c in ap.clients)
        if ap.clients:
            facts.associations[bssid] = {c.lower() for c in ap.clients}
        facts.probes.update(ap.probe_ssids)
    for client in result.clients:
        facts.clients.add(client.station.lower())
        facts.probes.update(client.probes)
    return facts


def facts_from_iw(path: str) -> FileFacts:
    """Collect facts from an ``iw dev <iface> scan`` text dump."""
    facts = FileFacts(path=str(path), kind=KIND_IW, **_stat(path))
    text = Path(path).read_text(errors="ignore")
    current: str | None = None
    for line in text.splitlines():
        m = re.match(r"^\s*BSS ([0-9a-fA-F:]{17})", line)
        if m:
            current = m.group(1).lower()
            facts.bssids.add(current)
            continue
        if current is None:
            continue
        s = re.match(r"^\s*SSID:\s*(.+)$", line)
        if s:
            ssid = s.group(1).strip()
            facts.ssids.add(ssid)
            facts.ap_ssid[current] = ssid
            continue
        c = re.match(r"^\s*DS Parameter set:\s*channel\s*(\d+)", line)
        if c:
            channel = int(c.group(1))
            facts.channels.add(channel)
            facts.ap_channel[current] = channel
            continue
        d = re.search(r"^\s*\* primary channel:\s*(\d+)", line)
        if d:
            channel = int(d.group(1))
            facts.channels.add(channel)
            facts.ap_channel[current] = channel
    return facts


def facts_from_frames(frames, path: str = "<memory>") -> FileFacts:
    """Collect facts from frames already in memory (avoids a second pcap read)."""
    facts = FileFacts(path=path, kind=KIND_PCAP, **_stat(path))
    return _facts_from_frames(frames, facts)


def facts_from_path(path: str) -> FileFacts:
    """Dispatch on the file's real kind (content sniff, not just extension)."""
    kind = detect_kind(path)
    if kind == KIND_PCAP:
        return facts_from_pcap(path)
    if kind == KIND_CSV:
        return facts_from_csv(path)
    if kind == KIND_IW:
        return facts_from_iw(path)
    facts = FileFacts(path=str(path), kind=KIND_UNKNOWN, **_stat(path))
    facts.notes.append("unrecognised file type: no comparable inventory extracted")
    return facts


# ---------------------------------------------------------------------------
# relations
# ---------------------------------------------------------------------------


@dataclass
class Signal:
    """One piece of evidence for/against two files belonging together."""

    name: str
    score: float  # -1 (contradicts) .. +1 (supports)
    detail: str


@dataclass
class Relation:
    """Verdict for one pair of files."""

    a: str
    b: str
    verdict: str = "uncertain"  # related | likely_related | uncertain | unrelated
    score: float = 0.0  # 0..1 affinity
    confidence: str = "low"  # low | medium | high
    signals: list[Signal] = field(default_factory=list)
    shared_bssids: list[str] = field(default_factory=list)
    shared_ssids: list[str] = field(default_factory=list)
    shared_clients: list[str] = field(default_factory=list)
    explanation: str = ""
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["signals"] = [asdict(s) for s in self.signals]
        return data


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def _stem_pair(a: str, b: str) -> bool:
    """True for an airodump-ng pair such as ``scan-01.cap`` + ``scan-01.csv``."""
    pa, pb = Path(a), Path(b)
    if pa.stem == pb.stem:
        return True
    sa = re.sub(r"-\d+$", "", pa.stem)
    sb = re.sub(r"-\d+$", "", pb.stem)
    return bool(sa) and sa == sb and {pa.suffix.lower(), pb.suffix.lower()} <= {
        ".cap",
        ".pcap",
        ".pcapng",
        ".csv",
        ".kismet.csv",
        ".netxml",
    }


def relate(a: FileFacts, b: FileFacts) -> Relation:
    """Compare two file inventories and decide whether they belong together."""
    rel = Relation(a=a.path, b=b.path)
    if Path(a.path).resolve() == Path(b.path).resolve():
        rel.verdict = "related"
        rel.score = 1.0
        rel.confidence = "high"
        rel.explanation = "Both entries point at the same file."
        return rel

    rel.shared_bssids = sorted(a.bssids & b.bssids)
    rel.shared_ssids = sorted(a.ssids & b.ssids)
    rel.shared_clients = sorted(a.clients & b.clients)

    bssid_j = _jaccard(a.bssids, b.bssids)
    ssid_j = _jaccard(a.ssids, b.ssids)
    client_j = _jaccard(a.clients, b.clients)

    if rel.shared_bssids:
        rel.signals.append(
            Signal(
                "shared_bssid",
                1.0,
                f"{len(rel.shared_bssids)} BSSID(s) in common, e.g. {rel.shared_bssids[0]}",
            )
        )
    if rel.shared_ssids:
        rel.signals.append(
            Signal("shared_ssid", 0.7, f"{len(rel.shared_ssids)} SSID(s) in common")
        )
    if rel.shared_clients:
        rel.signals.append(
            Signal("shared_client", 0.6, f"{len(rel.shared_clients)} client MAC(s) in common")
        )
    if _stem_pair(a.path, b.path):
        rel.signals.append(
            Signal(
                "filename_pair",
                0.5,
                "filenames follow the airodump-ng <run>-01.cap/.csv pattern",
            )
        )

    shared_ch = a.channels & b.channels
    if shared_ch:
        rel.signals.append(
            Signal("shared_channel", 0.3, f"{len(shared_ch)} channel(s) in common")
        )

    channel_conflicts = [
        bssid
        for bssid in rel.shared_bssids
        if bssid in a.encryption
        and bssid in b.encryption
        and a.encryption[bssid] != b.encryption[bssid]
    ]
    if channel_conflicts:
        rel.signals.append(
            Signal(
                "encryption_conflict",
                -0.6,
                f"{len(channel_conflicts)} shared BSSID(s) advertise different encryption",
            )
        )
        rel.warnings.append(
            "Shared BSSIDs disagree on encryption: probably captured at different times "
            "or configured differently."
        )

    if a.end_ts and b.mtime:
        delta = abs(a.end_ts - b.mtime)
        if delta <= 3600:
            rel.signals.append(
                Signal(
                    "time_coherent",
                    0.4,
                    f"pcap end and file mtime are {delta / 60:.0f} min apart",
                )
            )
        elif delta >= 86400:
            rel.signals.append(
                Signal(
                    "time_gap",
                    -0.5,
                    f"pcap ended {delta / 86400:.1f} days before the other file was written",
                )
            )
            rel.warnings.append(
                "The two files are far apart in time; they may be from different runs."
            )

    # ---- verdict -------------------------------------------------------
    a_has_intel = bool(a.bssids or a.ssids)
    b_has_intel = bool(b.bssids or b.ssids)
    if not (a_has_intel and b_has_intel):
        rel.verdict = "uncertain"
        rel.score = 0.2
        rel.confidence = "low"
        missing = a.name if not a_has_intel else b.name
        rel.explanation = (
            f"No comparable inventory in {missing} (no APs or SSIDs found); "
            "cannot prove or disprove a link."
        )
        return rel

    if bssid_j >= 0.5 or (rel.shared_bssids and ssid_j >= 0.4):
        rel.verdict = "related"
        rel.score = round(min(1.0, 0.6 + 0.4 * max(bssid_j, ssid_j)), 2)
        rel.confidence = "high" if len(rel.shared_bssids) >= 2 else "medium"
        rel.explanation = (
            f"Shared inventory ({len(rel.shared_bssids)} BSSIDs, {len(rel.shared_ssids)} SSIDs): "
            "these files describe the same engagement."
        )
    elif rel.shared_ssids or rel.shared_clients:
        overlap = max(ssid_j, client_j)
        rel.verdict = "likely_related"
        rel.score = round(0.4 + 0.3 * overlap, 2)
        rel.confidence = "medium" if len(rel.shared_ssids) >= 2 else "low"
        rel.explanation = (
            "No shared BSSID, but SSIDs/clients overlap — same environment, possibly a "
            "different capture interface or a later run."
        )
    elif min(a.ap_count, b.ap_count) >= 1 and not rel.shared_bssids and not rel.shared_ssids:
        rel.verdict = "unrelated"
        rel.score = 0.05
        rel.confidence = "high" if min(a.ap_count, b.ap_count) >= 3 else "medium"
        rel.explanation = (
            f"Zero overlap: {a.ap_count} AP(s) in {a.name} vs {b.ap_count} in {b.name}, "
            "and no SSID or client is shared."
        )
        if _stem_pair(a.path, b.path):
            rel.warnings.append(
                "Filenames suggest the same airodump run, but the contents do not match. "
                "One of them was probably replaced or renamed."
            )
    else:
        rel.verdict = "uncertain"
        rel.score = round(max(bssid_j, ssid_j) * 0.5, 2)
        rel.confidence = "low"
        rel.explanation = "Overlap is too weak to decide either way."
    return rel


def compare_all(facts: list[FileFacts]) -> list[Relation]:
    """Pairwise relation check for every file in a case."""
    out: list[Relation] = []
    for i, a in enumerate(facts):
        for b in facts[i + 1 :]:
            out.append(relate(a, b))
    return out


@dataclass
class Duplicate:
    """Something seen in more than one file."""

    kind: str  # bssid | ssid | client | material
    value: str
    files: list[str]
    note: str = ""


def cross_file_duplicates(facts: list[FileFacts]) -> list[Duplicate]:
    """Report BSSIDs/SSIDs/clients that appear in several files of the same case."""
    out: list[Duplicate] = []
    for kind, attr in (("bssid", "bssids"), ("ssid", "ssids"), ("client", "clients")):
        seen: dict[str, list[str]] = {}
        for f in facts:
            for value in getattr(f, attr):
                seen.setdefault(value, []).append(f.name)
        for value, names in sorted(seen.items()):
            if len(names) < 2:
                continue
            out.append(Duplicate(kind=kind, value=value, files=sorted(set(names))))

    material: dict[str, list[str]] = {}
    for f in facts:
        for bssid in f.material:
            material.setdefault(bssid, []).append(f.name)
    for bssid, names in sorted(material.items()):
        if len(names) > 1:
            out.append(
                Duplicate(
                    kind="material",
                    value=bssid,
                    files=sorted(set(names)),
                    note="handshake/PMKID material duplicated across files",
                )
            )
    return out
