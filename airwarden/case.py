"""Assemble several evidence files into one case: inventory, targets, playbook.

A case is what a tester actually holds: a ``.cap``, the ``.csv`` beside it, maybe an
``iw`` dump, sometimes two captures from two adapters. This module reads each file
once, keeps per-file attribution (so a finding can be traced back to the file that
proves it), merges the inventory, picks the most useful target, and generates the
command plan.

:class:`CaseWatcher` does the same continuously for files that are still being
written by airodump-ng: each poll re-reads only what changed and reports *new*
findings per file, so a live session does not re-print the same lines.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from scapy.all import rdpcap

from airwarden.capture_profile import CaptureProfile, profile_frames
from airwarden.file_facts import (
    KIND_CSV,
    KIND_PCAP,
    Duplicate,
    FileFacts,
    Relation,
    compare_all,
    cross_file_duplicates,
    detect_kind,
    facts_from_csv,
    facts_from_frames,
    facts_from_path,
)
from airwarden.handshake_detector import HandshakeEvidence, detect_frames, material_by_bssid
from airwarden.models import TargetAssessment
from airwarden.pcap_analyzer import analyze_frames
from airwarden.pcap_extractor import extract_scapy_frames
from airwarden.playbook import PlannedCommand, Target, build_commands

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class FileAnalysis:
    """One evidence file and everything derived from it (never merged)."""

    path: str
    facts: FileFacts
    profile: CaptureProfile | None = None
    assessments: list[TargetAssessment] = field(default_factory=list)
    handshakes: list[HandshakeEvidence] = field(default_factory=list)
    artifacts: list[Any] = field(default_factory=list)
    error: str | None = None

    @property
    def name(self) -> str:
        return Path(self.path).name

    @property
    def kind(self) -> str:
        return self.facts.kind


@dataclass
class ApRecord:
    """Merged view of one BSSID across every file in the case."""

    bssid: str
    ssid: str = ""
    channels: set[int] = field(default_factory=set)
    encryption: str = "unknown"
    clients: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    handshake: bool = False
    pmkid: bool = False
    wps: bool = False
    pmf: bool = False
    transition: bool = False
    findings: set[str] = field(default_factory=set)
    risk_score: float = 0.0

    @property
    def hidden(self) -> bool:
        return not self.ssid or self.ssid == "<hidden>"

    @property
    def has_material(self) -> bool:
        return self.handshake or self.pmkid

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in ("channels", "clients", "sources", "findings"):
            data[key] = sorted(data[key])
        return data


@dataclass
class Case:
    """Every file plus the cross-file conclusions."""

    files: list[FileAnalysis] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    duplicates: list[Duplicate] = field(default_factory=list)
    inventory: dict[str, ApRecord] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    iface: str = "wlan0mon"
    wordlist: str = "/usr/share/wordlists/rockyou.txt"

    # -- convenience ----------------------------------------------------
    @property
    def pcaps(self) -> list[FileAnalysis]:
        return [f for f in self.files if f.kind == KIND_PCAP]

    @property
    def csvs(self) -> list[FileAnalysis]:
        return [f for f in self.files if f.kind == KIND_CSV]

    @property
    def single_channel_profiles(self) -> list[CaptureProfile]:
        return [f.profile for f in self.pcaps if f.profile and f.profile.is_single_channel]

    def ap(self, bssid: str) -> ApRecord | None:
        return self.inventory.get(bssid.lower())

    def targets(self, limit: int | None = None) -> list[Target]:
        """Inventory ranked by how much an engagement can do with each AP."""
        ranked = sorted(
            self.inventory.values(),
            key=lambda a: (-a.risk_score, -len(a.findings), a.bssid),
        )
        out = [_to_target(a) for a in ranked]
        return out[:limit] if limit else out

    def select_target(self, ssid: str | None = None, bssid: str | None = None) -> Target | None:
        if bssid:
            rec = self.ap(bssid)
            return _to_target(rec) if rec else None
        if ssid:
            needle = ssid.lower()
            for rec in self.inventory.values():
                if rec.ssid.lower() == needle:
                    return _to_target(rec)
            for rec in self.inventory.values():
                if needle in rec.ssid.lower():
                    return _to_target(rec)
            return None
        targets = self.targets(limit=1)
        return targets[0] if targets else None

    def playbook(self, target: Target | None = None) -> list[PlannedCommand]:
        chosen = target or self.select_target()
        if chosen is None:
            return []
        pcap = self.pcaps[0].path if self.pcaps else None
        csv_path = self.csvs[0].path if self.csvs else None
        locked = any(p.is_single_channel for p in self.single_channel_profiles)
        return build_commands(
            chosen,
            iface=self.iface,
            pcap=pcap,
            csv_path=csv_path,
            wordlist=self.wordlist,
            capture_locked=locked,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "files": [
                {
                    "path": f.path,
                    "name": f.name,
                    "kind": f.kind,
                    "frames": f.facts.frames,
                    "aps": f.facts.ap_count,
                    "channels": sorted(f.facts.channels),
                    "error": f.error,
                    "profile": f.profile.to_dict() if f.profile else None,
                }
                for f in self.files
            ],
            "relations": [r.to_dict() for r in self.relations],
            "duplicates": [asdict(d) for d in self.duplicates],
            "inventory": {b: rec.to_dict() for b, rec in self.inventory.items()},
            "warnings": self.warnings,
        }


def _to_target(rec: ApRecord) -> Target:
    return Target(
        bssid=rec.bssid,
        ssid="" if rec.hidden else rec.ssid,
        channel=min(rec.channels) if rec.channels else None,
        encryption=rec.encryption,
        clients=sorted(rec.clients),
        handshake=rec.handshake,
        pmkid=rec.pmkid,
        wps=rec.wps,
        pmf=rec.pmf,
        transition=rec.transition,
        hidden=rec.hidden,
        sources=sorted(rec.sources),
    )


def _risk(rec: ApRecord) -> float:
    score = 0.0
    if rec.has_material:
        score += 100
    if rec.wps:
        score += 40
    if rec.transition:
        score += 30
    if rec.encryption in ("open", "wep"):
        score += 25
    if rec.encryption == "enterprise":
        score += 20
    if rec.clients:
        score += 10
    if "HANDSHAKE_CAPTURED" in rec.findings or "PMKID_CAPTURED" in rec.findings:
        score += 5
    return score


def _analyse_pcap(path: str) -> FileAnalysis:
    frames = rdpcap(path)
    facts = facts_from_frames(frames, path)
    assessments, _meta = analyze_frames(frames)
    return FileAnalysis(
        path=path,
        facts=facts,
        profile=profile_frames(frames),
        assessments=assessments,
        handshakes=detect_frames(frames),
        artifacts=extract_scapy_frames(frames),
    )


def build_case(
    paths: list[str],
    *,
    iface: str = "wlan0mon",
    wordlist: str = "/usr/share/wordlists/rockyou.txt",
) -> Case:
    """Read each file once, then merge inventory and correlate files."""
    case = Case(iface=iface, wordlist=wordlist)
    for path in paths:
        try:
            kind = detect_kind(path)
            if kind == KIND_PCAP:
                case.files.append(_analyse_pcap(path))
            elif kind == KIND_CSV:
                case.files.append(FileAnalysis(path=path, facts=facts_from_csv(path)))
            else:
                case.files.append(FileAnalysis(path=path, facts=facts_from_path(path)))
        except Exception as exc:  # a truncated/half-written pcap must not kill the run
            case.files.append(
                FileAnalysis(
                    path=path,
                    facts=FileFacts(path=path),
                    error=f"{type(exc).__name__}: {exc}",
                )
            )
            case.warnings.append(
                f"{Path(path).name}: could not be parsed ({type(exc).__name__}); "
                "if it is still being written, wait and re-run."
            )

    facts = [f.facts for f in case.files if f.error is None]
    case.relations = compare_all(facts)
    case.duplicates = cross_file_duplicates(facts)
    case.inventory = _merge_inventory(case)
    for relation in case.relations:
        if relation.verdict == "unrelated":
            case.warnings.append(
                f"{Path(relation.a).name} and {Path(relation.b).name} look unrelated "
                f"({relation.confidence} confidence): {relation.explanation}"
            )
    return case


def _merge_inventory(case: Case) -> dict[str, ApRecord]:
    inventory: dict[str, ApRecord] = {}

    def rec(bssid: str) -> ApRecord:
        return inventory.setdefault(bssid.lower(), ApRecord(bssid=bssid.lower()))

    for fa in case.files:
        if fa.error is not None:
            continue
        for bssid, enc in fa.facts.encryption.items():
            r = rec(bssid)
            r.sources.add(fa.name)
            if enc and enc != "unknown":
                r.encryption = enc
        for bssid, ssid in fa.facts.ap_ssid.items():
            r = rec(bssid)
            r.sources.add(fa.name)
            if ssid and ssid != "<hidden>" and not r.ssid:
                r.ssid = ssid
        for bssid, channel in fa.facts.ap_channel.items():
            r = rec(bssid)
            r.sources.add(fa.name)
            r.channels.add(channel)
        for bssid, clients in fa.facts.associations.items():
            r = rec(bssid)
            r.clients.update(clients)
            r.sources.add(fa.name)
        for assessment in fa.assessments:
            ap = assessment.ap
            r = rec(ap.bssid)
            r.sources.add(fa.name)
            if ap.ssid and ap.ssid != "<hidden>" and r.hidden:
                r.ssid = ap.ssid
            if ap.channel:
                r.channels.add(ap.channel)
            r.encryption = ap.encryption.value
            r.wps = r.wps or ap.wps_enabled
            r.pmf = r.pmf or ap.pmf_enabled
            r.clients.update(ap.clients)
            r.handshake = r.handshake or assessment.handshake_captured
            r.pmkid = r.pmkid or assessment.pmkid_captured
            r.risk_score = max(r.risk_score, assessment.risk_score)
            r.findings.update(f.code for f in assessment.findings)
            if "WPA3_DOWNGRADE_POSSIBLE" in r.findings:
                r.transition = True
        for evidence in fa.handshakes:
            r = rec(evidence.bssid)
            r.clients.add(evidence.client)
            r.handshake = r.handshake or evidence.complete_handshake
            r.pmkid = r.pmkid or evidence.pmkid

    for r in inventory.values():
        r.risk_score = _risk(r)
    return inventory


def material_map(case: Case) -> dict[str, dict[str, Any]]:
    """Handshake/PMKID material per BSSID across every file in the case."""
    merged: dict[str, dict[str, Any]] = {}
    for fa in case.files:
        for bssid, entry in material_by_bssid(fa.handshakes).items():
            cur = merged.setdefault(
                bssid, {"handshake": False, "pmkid": False, "clients": [], "partial": False}
            )
            cur["handshake"] = cur["handshake"] or entry["handshake"]
            cur["pmkid"] = cur["pmkid"] or entry["pmkid"]
            cur["partial"] = cur["partial"] or entry["partial"]
            cur["clients"] = sorted(set(cur["clients"]) | set(entry["clients"]))
    return merged


# ---------------------------------------------------------------------------
# watch mode
# ---------------------------------------------------------------------------


@dataclass
class WatchEvent:
    """One thing that changed since the previous poll."""

    kind: str  # finding | relation | profile | warning | file
    source: str
    message: str

    def __str__(self) -> str:
        return f"[{self.source}] {self.message}"


class CaseWatcher:
    """Re-analyse files as they grow and report only what is new."""

    def __init__(self, paths: list[str], *, iface: str = "wlan0mon",
                 wordlist: str = "/usr/share/wordlists/rockyou.txt") -> None:
        self.paths = [str(p) for p in paths]
        self.iface = iface
        self.wordlist = wordlist
        self.case: Case | None = None
        self._sigs: dict[str, tuple[int, int]] = {}
        self._findings: set[tuple[str, str, str]] = set()
        self._relations: set[tuple[str, str, str]] = set()
        self._profiles: dict[str, str] = {}
        self._errors: set[str] = set()

    def _signature(self, path: str) -> tuple[int, int]:
        try:
            st = Path(path).stat()
        except OSError:
            return (-1, 0)
        return (st.st_size, int(st.st_mtime))

    def _changed(self) -> list[str]:
        return [p for p in self.paths if self._signature(p) != self._sigs.get(p)]

    def poll(self) -> tuple[Case | None, list[WatchEvent]]:
        """Rebuild the case if any file changed; return only new observations."""
        changed = self._changed()
        if not changed and self.case is not None:
            return self.case, []

        case = build_case(self.paths, iface=self.iface, wordlist=self.wordlist)
        events: list[WatchEvent] = []
        # Do not report a half-written file twice in a row.
        for fa in case.files:
            if fa.error and fa.path not in self._errors:
                events.append(WatchEvent("warning", fa.name, f"parse error: {fa.error}"))
                self._errors.add(fa.path)

        for fa in case.files:
            if fa.profile is not None:
                previous = self._profiles.get(fa.path)
                if previous != fa.profile.mode:
                    events.append(
                        WatchEvent(
                            "profile",
                            fa.name,
                            f"channel scope: {previous or 'new'} -> {fa.profile.mode}",
                        )
                    )
                    self._profiles[fa.path] = fa.profile.mode
            for assessment in fa.assessments:
                for finding in assessment.findings:
                    key = (fa.name, assessment.ap.bssid, finding.code)
                    if key in self._findings:
                        continue
                    self._findings.add(key)
                    events.append(
                        WatchEvent(
                            "finding",
                            fa.name,
                            f"{finding.severity.upper():8s} {finding.code} {assessment.ap.bssid}"
                            f" :: {finding.evidence}",
                        )
                    )

        for rel in case.relations:
            key = (rel.a, rel.b, rel.verdict)
            if key in self._relations:
                continue
            self._relations.add(key)
            events.append(
                WatchEvent(
                    "relation",
                    f"{Path(rel.a).name} <-> {Path(rel.b).name}",
                    f"{rel.verdict} ({rel.confidence}): {rel.explanation}",
                )
            )

        for path in self.paths:
            self._sigs[path] = self._signature(path)
        self.case = case
        return case, sorted(events, key=lambda e: (_SEVERITY_ORDER.get(e.kind, 9), e.source))
