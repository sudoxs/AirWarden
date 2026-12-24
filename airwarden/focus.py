"""Turn a broad airodump-ng scan CSV into a channel-and-target focus plan.

The first scan is cheap and wide (``airodump-ng --band abg``): it tells you what
is around. The next capture is expensive because it must be locked to one
channel. This module decides where to spend it: every channel is ranked by how
much an engagement can actually do with the APs on it, and inside the channel
every AP is ranked with the reason written out.

Scoring is deliberately simple and explainable (open > WEP > WPS > WPA2 with
clients > ...): each point carries the sentence that justifies it, so the plan
can be checked by hand instead of trusted.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from airwarden.scan_ingestor import ScanAP, ingest

# Branch names shared with airwarden.guide.
BR_OPEN = "OPN"
BR_WEP = "WEP"
BR_WPA2 = "WPA2-PSK"
BR_WPA3_TRANSITION = "WPA3-TRANSITION"
BR_WPA3 = "WPA3-SAE"
BR_ENTERPRISE = "ENTERPRISE"
BR_OWE = "OWE"
BR_UNKNOWN = "UNKNOWN"


@dataclass
class FocusTarget:
    """One AP with the reason it is (or is not) worth a locked capture."""

    bssid: str
    ssid: str
    channel: int | None
    band: str
    encryption: str  # open | wep | wpa | wpa2 | wpa3 | enterprise | owe | unknown
    branch: str
    wps: bool
    wps_locked: bool | None
    pmf: bool
    pmf_required: bool
    hidden: bool
    clients: list[str]
    probes: list[str]
    score: float
    why: list[str]

    @property
    def label(self) -> str:
        name = self.ssid or "<hidden>"
        return f"{name} ({self.bssid})"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChannelFocus:
    """One channel and everything worth doing on it."""

    channel: int
    band: str
    score: float
    ap_count: int
    client_count: int
    targets: list[FocusTarget]
    why: list[str]
    capture_command: str

    @property
    def best(self) -> FocusTarget | None:
        return self.targets[0] if self.targets else None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["targets"] = [t.to_dict() for t in self.targets]
        return data


@dataclass
class FocusPlan:
    """The whole answer: ranked channels, their targets, and what to run next."""

    path: str
    iface: str
    workdir: str
    total_aps: int
    total_clients: int
    channels: list[ChannelFocus] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def first(self) -> ChannelFocus | None:
        return self.channels[0] if self.channels else None

    def channel(self, number: int) -> ChannelFocus | None:
        return next((c for c in self.channels if c.channel == number), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "iface": self.iface,
            "workdir": self.workdir,
            "total_aps": self.total_aps,
            "total_clients": self.total_clients,
            "channels": [c.to_dict() for c in self.channels],
            "notes": self.notes,
        }


# ---------------------------------------------------------------------------


def encryption_of(ap: ScanAP | str, *, auth: str = "", cipher: str = "") -> str:
    """Normalise an airodump ``enc``/``auth``/``cipher`` triple to the guide's vocabulary.

    Accepts a :class:`ScanAP` or the raw ``enc`` string (with optional ``auth`` and
    ``cipher`` keywords), so the mapping can also be tested and reused on its own.
    """
    if isinstance(ap, str):
        enc_raw, auth_raw, cipher_raw = ap, auth, cipher
    else:
        enc_raw, auth_raw, cipher_raw = ap.enc or "", ap.auth or "", ap.cipher or ""
    enc = enc_raw.upper()
    auth = auth_raw.upper()
    if "OWE" in auth or "OWE" in enc:
        return "owe"
    if "MGT" in auth or "802.1X" in auth or "EAP" in auth:
        return "enterprise"
    if "SAE" in auth:
        return "wpa3"
    if enc in ("", "OPN", "OPEN"):
        return "open"
    if enc == "WEP" or cipher_raw.upper() == "WEP":
        return "wep"
    if "WPA3" in enc:
        return "wpa3"
    if "WPA2" in enc:
        return "wpa2"
    if "WPA" in enc:
        return "wpa"
    return "unknown"


def branch_for(encryption: str, *, transition: bool = False) -> str:
    """Map an encryption label to the guide's branch name."""
    enc = (encryption or "").lower()
    if enc == "open":
        return BR_OPEN
    if enc == "wep":
        return BR_WEP
    if enc == "owe":
        return BR_OWE
    if enc == "enterprise":
        return BR_ENTERPRISE
    if enc == "wpa3":
        return BR_WPA3_TRANSITION if transition else BR_WPA3
    if enc in ("wpa", "wpa2"):
        return BR_WPA3_TRANSITION if transition else BR_WPA2
    return BR_UNKNOWN


_BRANCH_SCORE = {
    BR_OPEN: (5.0, "open network — no password at all (fastest path)"),
    BR_WEP: (4.0, "WEP — the key is recoverable from a few thousand IVs"),
    BR_WPA3_TRANSITION: (3.0, "WPA3 transition — a WPA2 downgrade works"),
    BR_ENTERPRISE: (2.0, "802.1X enterprise — rogue AP / credential capture"),
    BR_WPA2: (2.0, "WPA2-PSK — handshake or PMKID then offline crack"),
    BR_OWE: (1.0, "OWE — encrypted but no password; nothing to crack offline"),
    BR_WPA3: (0.5, "WPA3-only — online guessing only (slow)"),
    BR_UNKNOWN: (0.0, "encryption unknown — verify the beacon first"),
}


def _score_target(ap: ScanAP, branch: str) -> tuple[float, list[str]]:
    score, why = _BRANCH_SCORE.get(branch, (0.0, "unknown network type"))
    reasons = [why]

    if ap.wps_version:
        if ap.wps_locked:
            score += 1.5
            reasons.append("WPS enabled but locked — PIN brute may still work")
        else:
            score += 3.0
            reasons.append("WPS enabled and unlocked — Pixie Dust often returns the PSK in seconds")
    if ap.clients:
        score += min(len(ap.clients), 3) * 0.5
        reasons.append(
            f"{len(ap.clients)} client(s) seen — a handshake is obtainable by deauth"
        )
    elif branch in (BR_WPA2, BR_WPA3_TRANSITION):
        score += 0.5
        reasons.append("no client seen — PMKID may still work client-less")
    if ap.hidden:
        score += 0.5
        reasons.append("hidden SSID — recoverable from a probe response")
    if ap.pmf_required:
        score -= 0.5
        reasons.append("PMF required — deauth will not work")
    if ap.probe_ssids:
        reasons.append(f"clients probe {len(ap.probe_ssids)} SSID(s) nearby")
    return score, reasons


def _band_flag(channel: int | None) -> str:
    if channel and channel <= 14:
        return "bg"
    return "a"


def _capture_command(channel: int, stem: str, iface: str, workdir: str) -> str:
    return (
        f"sudo airodump-ng --band {_band_flag(channel)} -c {channel} "
        f"-w {workdir}/{stem}-c{channel} {iface}"
    )


def _target_of(ap: ScanAP) -> FocusTarget:
    enc = encryption_of(ap)
    transition = bool(ap.wpa3_transition) or (
        enc == "wpa3" and "PSK" in (ap.auth or "").upper()
    )
    branch = branch_for(enc, transition=transition)
    score, why = _score_target(ap, branch)
    return FocusTarget(
        bssid=ap.bssid.lower(),
        ssid=ap.essid or "",
        channel=ap.channel,
        band=ap.band,
        encryption=enc,
        branch=branch,
        wps=bool(ap.wps_version),
        wps_locked=ap.wps_locked,
        pmf=bool(ap.pmf_capable or ap.pmf_required),
        pmf_required=bool(ap.pmf_required),
        hidden=bool(ap.hidden) or not ap.essid,
        clients=sorted({c.lower() for c in ap.clients}),
        probes=sorted(set(ap.probe_ssids)),
        score=round(score, 2),
        why=why,
    )


def build_focus(
    csv_path: str | Path,
    *,
    iface: str = "wlan0mon",
    workdir: str = "~/wifi",
    top: int | None = None,
) -> FocusPlan:
    """Read the broad scan and rank channels + targets."""
    path = Path(csv_path)
    notes: list[str] = []

    # airodump writes several CSV flavours next to each other. `<run>-01.log.csv`
    # is the sighting log (no channel column) and `<run>-01.kismet.csv` is Kismet's;
    # only `<run>-01.csv` can answer "which channel first". Redirect when we can.
    lower = path.name.lower()
    from_logcsv = lower.endswith(".log.csv")
    if from_logcsv:
        sibling = path.with_name(path.name[: -len(".log.csv")] + ".csv")
        if sibling.exists():
            notes.append(
                f"{path.name} is airodump-ng's sighting log (it has no channel column); "
                f"read {sibling.name} instead"
            )
            path = sibling
        else:
            notes.append(
                f"{path.name} is airodump-ng's sighting log: it carries no channel, so no "
                "channel can be ranked. Pass the scan CSV written beside it "
                f"({path.name.replace('.log.csv', '.csv')}) or re-scan with `airodump-ng -w <run>`"
            )
    elif lower.endswith(".kismet.csv"):
        notes.append(
            f"{path.name} is airodump-ng's Kismet CSV, not the scan CSV — pass the "
            f"{path.name.replace('.kismet.csv', '.csv')} file (or use `airwarden inspect` for it)"
        )

    result = ingest(csv_path=path)
    stem = path.stem

    plan = FocusPlan(
        path=str(path),
        iface=iface,
        workdir=workdir,
        total_aps=len(result.aps),
        total_clients=len(result.clients),
    )
    plan.notes.extend(notes)

    by_channel: dict[int, list[FocusTarget]] = {}
    for ap in result.aps.values():
        target = _target_of(ap)
        ch = target.channel
        if ch is None:
            if from_logcsv:
                continue
            plan.notes.append(
                f"{target.label}: no channel in the CSV (hidden or 6 GHz) — "
                "re-scan it with --band abg before choosing it"
            )
            continue
        by_channel.setdefault(ch, []).append(target)

    for channel, targets in by_channel.items():
        targets.sort(key=lambda t: (-t.score, t.bssid))
        ap_count = len(targets)
        client_count = sum(len(t.clients) for t in targets)
        channel_score = sum(t.score for t in targets[:4]) + 0.25 * ap_count
        why = [
            f"{ap_count} AP(s), {client_count} client(s)",
            f"best target: {targets[0].label} — {targets[0].branch}",
        ]
        if ap_count > 10:
            why.append("crowded channel — narrow to one BSSID once you pick the target")
        plan.channels.append(
            ChannelFocus(
                channel=channel,
                band=targets[0].band,
                score=round(channel_score, 2),
                ap_count=ap_count,
                client_count=client_count,
                targets=targets,
                why=why,
                capture_command=_capture_command(channel, stem, iface, workdir),
            )
        )

    served = {ap.essid.lower() for ap in result.aps.values() if ap.essid}
    probed = {p for ap in result.aps.values() for p in ap.probe_ssids}
    probed |= {p for client in result.clients for p in client.probes}
    absent = sorted(p for p in probed if p and p.lower() not in served)
    if absent:
        plan.notes.append(
            "clients probe SSID(s) no AP serves: " + ", ".join(absent)
            + " — serve one with a fake AP for the hostile-portal / captive-portal phishing path "
            "(airwarden guide ... --probed-ssid '<name>')"
        )

    plan.channels.sort(key=lambda c: (-c.score, c.channel))
    if top:
        plan.channels = plan.channels[:top]
    if not plan.channels:
        plan.notes.append("no AP with a channel was found in this CSV")
    elif len(plan.channels) > 1:
        first = plan.channels[0]
        plan.notes.append(
            f"start with channel {first.channel} ({first.ap_count} APs, "
            f"score {first.score}); capture it, then move to the next channel"
        )
    return plan


def render_focus(plan: FocusPlan) -> str:
    """Plain-text rendering used by tests and ``--out``; the CLI prints rich tables."""
    lines = [f"Focus plan for {plan.path}", ""]
    for rank, ch in enumerate(plan.channels, start=1):
        lines.append(f"#{rank}  channel {ch.channel} ({ch.band})  score {ch.score}")
        lines.append(f"    {ch.capture_command}")
        for t in ch.targets:
            lines.append(f"    - {t.label}  [{t.branch}]")
        lines.append("")
    return "\n".join(lines)
