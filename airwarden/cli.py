"""Command-line interface (Typer + Rich)."""

from __future__ import annotations

import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console, Group
from rich.live import Live
from rich.table import Table
from rich.text import Text
from scapy.all import AsyncSniffer

from airwarden import __version__
from airwarden.advisor import has_active_suggestion, recommend_active_step
from airwarden.audit_report import assemble as assemble_survey
from airwarden.audit_report import render as render_survey
from airwarden.audit_report import to_json_file
from airwarden.auth_gate import AuthorizationError, AuthorizationGate
from airwarden.bettercap_client import BettercapClient
from airwarden.capture_profile import describe
from airwarden.case import Case, CaseWatcher, build_case
from airwarden.config import load_settings, redact_mac
from airwarden.exposure import classify_exposures, is_leak
from airwarden.file_facts import facts_from_path
from airwarden.file_facts import relate as relate_facts
from airwarden.focus import build_focus
from airwarden.follow import (
    CsvTailer,
    DedupStore,
    FollowError,
    attach_ssids,
    findings_from_ap,
    findings_from_client,
    findings_from_pcap,
    findings_report,
    format_cli_line,
    session_summary,
)
from airwarden.guide import build_guide, guide_to_text
from airwarden.handshake_detector import detect as detect_handshakes_file
from airwarden.live_analyzer import LiveAnalyzer
from airwarden.models import TargetAssessment
from airwarden.pcap_analyzer import analyze_pcap
from airwarden.pcap_extractor import extract as extract_artifacts
from airwarden.playbook import Target, build_values, fill_template
from airwarden.report import to_html, to_json, top_finding
from airwarden.risk_scorer import score_target
from airwarden.scan_ingestor import IncrementalScan, ScanResult, ingest
from airwarden.state import is_potential

EXIT_CAPTURE = 1
EXIT_NOT_AUTHORIZED = 2
EXIT_STUB = 3

# How often the live view refreshes its snapshot (seconds). Patched low in tests.
_LIVE_POLL_SECONDS = 1.0
# 2.4 GHz channels swept when --hop is set.
_HOP_CHANNELS = tuple(range(1, 14))

app = typer.Typer(
    help="AirWarden — defensive WiFi audit tool for AUTHORIZED engagements only.",
    no_args_is_help=True,
    add_completion=False,
)


def _console() -> Console:
    return Console(highlight=False)


def _dash(v: Any) -> str:
    return "—" if v is None or v == "" else str(v)


def _yn(flag: bool) -> str:
    return "yes" if flag else "no"


def _stub_exit(console: Console, module: str) -> typer.Exit:
    console.print(
        f"[bold yellow]{module} is not available yet[/]: this build ships a stub that is "
        "replaced at integration time. Nothing was analyzed or sent."
    )
    return typer.Exit(EXIT_STUB)


def _version_callback(value: bool) -> None:
    if value:
        _console().print(f"AirWarden {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Show the AirWarden version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """AirWarden — defensive WiFi audit tool for AUTHORIZED engagements only."""


def _assessment_table(assessments: list[TargetAssessment], redact: bool) -> Table:
    table = Table(title="Access points (sorted by risk)")
    for col in ("BSSID", "SSID", "CH", "ENC", "WPS", "PMF", "Risk", "HS", "PMKID", "Top finding"):
        table.add_column(col, justify="right" if col in ("CH", "Risk") else "left")
    for t in assessments:
        ap = t.ap
        top = top_finding(t)
        table.add_row(
            _dash(redact_mac(ap.bssid) if redact else ap.bssid),
            _dash(ap.ssid),
            _dash(ap.channel),
            _dash(getattr(ap.encryption, "value", ap.encryption)),
            _yn(ap.wps_enabled),
            _yn(ap.pmf_enabled),
            f"{t.risk_score:.1f}",
            _yn(t.handshake_captured),
            _yn(t.pmkid_captured),
            _dash(top.code if top else None),
        )
    return table


def _active_followup_table(assessments: list[TargetAssessment], redact: bool) -> Table | None:
    """Render described active follow-up steps; ``None`` if nothing is suggested."""
    table = Table(title="Active follow-up (authorized engagements only)")
    for col in ("BSSID", "CH", "Action", "Pri", "Why / what it reveals"):
        table.add_column(col, justify="right" if col == "CH" else "left")
    any_row = False
    for t in assessments:
        rec = recommend_active_step(t)
        if not has_active_suggestion(rec):
            continue
        any_row = True
        ap = t.ap
        table.add_row(
            _dash(redact_mac(ap.bssid) if redact else ap.bssid),
            _dash(rec.channel),
            rec.action,
            rec.priority,
            f"{rec.rationale} {rec.yields}",
        )
    return table if any_row else None


def _set_channel(interface: str, channel: int) -> bool:
    """Best-effort channel set via ``iw`` (Linux). Returns False if it did not work."""
    try:
        subprocess.run(
            ["iw", "dev", interface, "set", "channel", str(channel)],
            check=True,
            capture_output=True,
            timeout=5,
        )
        return True
    except Exception:
        return False


class _ChannelHopper(threading.Thread):
    """Daemon thread that sweeps channels so a single radio can see the whole band."""

    def __init__(self, interface: str, channels: tuple[int, ...]) -> None:
        super().__init__(daemon=True)
        self._interface = interface
        self._channels = channels
        self._stop = threading.Event()

    def run(self) -> None:
        i = 0
        while not self._stop.is_set():
            _set_channel(self._interface, self._channels[i % len(self._channels)])
            i += 1
            self._stop.wait(0.4)

    def stop(self) -> None:
        self._stop.set()


def _scored_snapshot(analyzer: LiveAnalyzer) -> tuple[list[TargetAssessment], dict]:
    assessments, meta = analyzer.snapshot()
    for t in assessments:
        t.risk_score = score_target(t)
    assessments.sort(key=lambda t: t.risk_score, reverse=True)
    return assessments, meta


def _live_renderable(assessments: list[TargetAssessment], meta: dict, redact: bool) -> Group:
    scan_type = _dash(getattr(meta.get("scan_type"), "value", meta.get("scan_type")))
    header = Text(
        f"Live — scan type: {scan_type}   "
        f"APs: {meta.get('aps_total', 0)}   frames: {meta.get('frames_total', 0)}",
        style="bold",
    )
    items: list[Any] = [header, _assessment_table(assessments, redact)]
    active = _active_followup_table(assessments, redact)
    if active is not None:
        items.append(active)
    return Group(*items)


@app.command()
def analyze(
    pcap: Annotated[str, typer.Argument(help="Path to a pcap/pcapng capture.")],
    output_prefix: Annotated[
        str | None,
        typer.Option("--output-prefix", "-o", help="Prefix for <prefix>.json / <prefix>.html."),
    ] = None,
    redact_macs: Annotated[
        bool,
        typer.Option(
            "--redact-macs/--no-redact-macs",
            envvar="AIRWARDEN_REDACT_MACS",
            help="Zero the last 3 octets of every MAC in output.",
        ),
    ] = True,
) -> None:
    """Passively analyze a capture, score each AP, and write JSON + HTML reports."""
    console = _console()
    settings = load_settings(pcap_path=pcap, output_prefix=output_prefix, redact_macs=redact_macs)

    try:
        # TODO(integration): pcap_analyzer is a stub — replaced at integration time.
        assessments, meta = analyze_pcap(settings.pcap_path)
    except NotImplementedError:
        raise _stub_exit(console, "pcap_analyzer") from None
    except OSError as exc:
        console.print(f"[bold red]Cannot read capture[/] {settings.pcap_path!r}: {exc}")
        raise typer.Exit(1) from None

    try:
        for t in assessments:
            # TODO(integration): risk_scorer is a stub — replaced at integration time.
            t.risk_score = score_target(t)
    except NotImplementedError:
        raise _stub_exit(console, "risk_scorer") from None

    assessments.sort(key=lambda t: t.risk_score, reverse=True)

    json_path = f"{settings.output_prefix}.json"
    html_path = f"{settings.output_prefix}.html"
    to_json(assessments, meta, json_path, redact_macs=settings.redact_macs)
    to_html(assessments, meta, html_path, redact_macs=settings.redact_macs)

    scan_type = meta.get("scan_type")
    console.print(f"Scan type: [bold]{_dash(getattr(scan_type, 'value', scan_type))}[/]")
    console.print(_assessment_table(assessments, settings.redact_macs))

    active_table = _active_followup_table(assessments, settings.redact_macs)
    if active_table is not None:
        console.print(active_table)
    else:
        console.print("Active follow-up: none suggested.")

    evil = meta.get("evil_twin_ssids") or []
    if evil:
        console.print(f"Evil-twin bait (probed, not in range): [bold]{', '.join(evil)}[/]")

    all_findings = [f for t in assessments for f in t.findings]
    potential = sum(1 for f in all_findings if is_potential(f))
    confirmed = len(all_findings) - potential
    console.print(f"Issues — [bold]confirmed:[/] {confirmed}  [bold]potential:[/] {potential}")

    exposures = [e for t in assessments for e in classify_exposures(t.findings)]
    leaks = sorted({e.what for e in exposures if is_leak(e)})
    if exposures:
        tail = f" — data leaks: {', '.join(leaks)}" if leaks else ""
        console.print(f"Exposures classified: {len(exposures)}{tail}")

    console.print(f"Wrote {json_path} and {html_path}")


def _ap_list_table(aps: dict, redact: bool) -> Table | None:
    """Render a Bettercap-style ``{"aps": [...]}`` payload; ``None`` if shape is unknown."""
    entries = aps.get("aps")
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return None
    table = Table(title="Discovered access points")
    for col in ("BSSID", "SSID", "CH", "ENC", "Clients"):
        table.add_column(col)
    for e in entries:
        bssid = e.get("bssid") or e.get("mac") or ""
        clients = e.get("clients")
        table.add_row(
            _dash(redact_mac(bssid) if redact and bssid else bssid),
            _dash(e.get("ssid") or e.get("hostname")),
            _dash(e.get("channel")),
            _dash(e.get("encryption")),
            _dash(len(clients) if isinstance(clients, list) else clients),
        )
    return table


@app.command()
def active(
    interface: Annotated[
        str | None,
        typer.Option("--interface", "-i", help="Monitor-mode interface (informational)."),
    ] = None,
    pmkid: Annotated[
        str | None,
        typer.Option("--pmkid", help="Capture a PMKID from this single in-scope BSSID."),
    ] = None,
    redact_macs: Annotated[
        bool,
        typer.Option("--redact-macs/--no-redact-macs", envvar="AIRWARDEN_REDACT_MACS"),
    ] = True,
) -> None:
    """Gated recon via Bettercap. Requires AIRWARDEN_AUTHORIZED=1 and a scope file."""
    console = _console()
    if os.environ.get("AIRWARDEN_AUTHORIZED") != "1":
        console.print(
            "[bold red]Active mode refused.[/] Set AIRWARDEN_AUTHORIZED=1 only if you hold "
            "written authorization for this engagement and a valid scope file."
        )
        raise typer.Exit(EXIT_NOT_AUTHORIZED)

    settings = load_settings(interface=interface, redact_macs=redact_macs)
    console.print(f"Interface: {settings.interface}  Scope: {settings.scope_path}")

    try:
        # TODO(integration): auth_gate is a stub — replaced at integration time.
        gate = AuthorizationGate(settings.scope_path)
        # TODO(integration): bettercap_client is a stub — replaced at integration time.
        client = BettercapClient(
            settings.bettercap_url,
            settings.bettercap_user,
            settings.bettercap_pass,
            gate=gate,
        )
        # TODO(integration): bettercap_client is a stub — replaced at integration time.
        client.start_recon()
        # TODO(integration): bettercap_client is a stub — replaced at integration time.
        aps = client.list_aps()

        table = _ap_list_table(aps, settings.redact_macs)
        console.print(table if table is not None else json.dumps(aps, indent=2, default=str))

        if pmkid:
            # TODO(integration): bettercap_client is a stub — replaced at integration time.
            result = client.capture_pmkid(pmkid)
            console.print(
                f"PMKID capture for {redact_mac(pmkid) if settings.redact_macs else pmkid}:"
            )
            console.print(json.dumps(result, indent=2, default=str))
    except NotImplementedError:
        raise _stub_exit(console, "auth_gate / bettercap_client") from None
    except AuthorizationError as exc:
        console.print(f"[bold red]Not authorized:[/] {exc}")
        raise typer.Exit(EXIT_NOT_AUTHORIZED) from None


@app.command()
def live(
    interface: Annotated[
        str,
        typer.Option("--interface", "-i", help="Monitor-mode interface to sniff."),
    ],
    channel: Annotated[
        int | None,
        typer.Option("--channel", "-c", help="Lock to this channel (Linux; needs 'iw')."),
    ] = None,
    hop: Annotated[
        bool,
        typer.Option("--hop/--no-hop", help="Sweep 2.4 GHz channels 1-13 (Linux; needs 'iw')."),
    ] = False,
    duration: Annotated[
        float | None,
        typer.Option("--duration", "-t", help="Stop after N seconds (default: until Ctrl-C)."),
    ] = None,
    output_prefix: Annotated[
        str | None,
        typer.Option("--output-prefix", "-o", help="Write <prefix>.json/.html on exit."),
    ] = None,
    write_pcap: Annotated[
        str | None,
        typer.Option("--write-pcap", help="Also save the captured frames to this pcap."),
    ] = None,
    redact_macs: Annotated[
        bool,
        typer.Option("--redact-macs/--no-redact-macs", envvar="AIRWARDEN_REDACT_MACS"),
    ] = True,
) -> None:
    """Sniff a monitor-mode interface and detect in real time (passive; nothing is sent)."""
    console = _console()
    settings = load_settings(interface=interface, redact_macs=redact_macs)
    console.print(
        "[bold]airwarden live[/] — passive monitoring, authorized engagement only. "
        "Frames are received only; nothing is transmitted."
    )

    analyzer = LiveAnalyzer()
    try:
        sniffer = AsyncSniffer(
            iface=settings.interface,
            prn=analyzer.process,
            store=bool(write_pcap),
            monitor=True,
        )
        sniffer.start()
    except Exception as exc:
        console.print(
            f"[bold red]Cannot start live capture on {settings.interface!r}:[/] {exc}\n"
            "Live capture needs a monitor-mode interface and root (Linux)."
        )
        raise typer.Exit(EXIT_CAPTURE) from None

    hopper: _ChannelHopper | None = None
    if channel is not None:
        if not _set_channel(settings.interface, channel):
            console.print(f"[yellow]Could not set channel {channel} (needs Linux + 'iw').[/]")
    elif hop:
        hopper = _ChannelHopper(settings.interface, _HOP_CHANNELS)
        hopper.start()

    start = time.monotonic()
    try:
        with Live(console=console, refresh_per_second=4, screen=False) as view:
            while True:
                assessments, meta = _scored_snapshot(analyzer)
                view.update(_live_renderable(assessments, meta, settings.redact_macs))
                if duration is not None and time.monotonic() - start >= duration:
                    break
                time.sleep(_LIVE_POLL_SECONDS)
    except KeyboardInterrupt:
        pass
    finally:
        sniffer.stop()
        if hopper is not None:
            hopper.stop()

    assessments, meta = _scored_snapshot(analyzer)
    console.print(
        f"Stopped. Observed {meta['aps_total']} AP(s) in {meta['frames_total']} frame(s)."
    )

    if write_pcap:
        try:
            from scapy.all import wrpcap

            wrpcap(write_pcap, sniffer.results)
            console.print(f"Wrote capture to {write_pcap}")
        except Exception as exc:
            console.print(f"[yellow]Could not write pcap: {exc}[/]")

    if output_prefix:
        json_path = f"{output_prefix}.json"
        html_path = f"{output_prefix}.html"
        to_json(assessments, meta, json_path, redact_macs=settings.redact_macs)
        to_html(assessments, meta, html_path, redact_macs=settings.redact_macs)
        console.print(f"Wrote {json_path} and {html_path}")


# How long survey --follow sleeps between polls when no --interval is given, and
# the floor the loop waits each pass. Patched low in tests.
_FOLLOW_SLEEP = time.sleep


def _emit_findings(
    console: Console,
    store: DedupStore,
    findings: list,
    *,
    show_duplicates: bool,
    threshold: int,
    stamp: bool,
) -> tuple[int, int]:
    """Observe findings; print per the dedup rules. Returns (new_printed, suppressed)."""
    new_printed = 0
    suppressed = 0
    for finding in findings:
        rec, is_new = store.observe(finding)
        ts = store.now() if stamp else None
        if show_duplicates:
            if rec.count >= threshold:
                # markup=False: the [xN] / [ssid] brackets are literal, not Rich tags.
                console.print(format_cli_line(rec, show_count=True, ts=ts), markup=False)
        elif is_new:
            console.print(format_cli_line(rec, show_count=False, ts=ts), markup=False)
            new_printed += 1
        else:
            suppressed += 1
    return new_printed, suppressed


def _poll_pcap(console: Console, pcap: str, backend: str) -> list:
    """Re-extract a (possibly growing) pcap into findings; tolerate partial writes."""
    try:
        artifacts = extract_artifacts(pcap, backend=backend)
        handshakes = detect_handshakes_file(pcap)
    except FileNotFoundError:
        return []
    except Exception as exc:  # a partial/locked pcap is tolerated and retried next poll
        console.print(f"[yellow]pcap not ready ({exc}); retrying next poll.[/]")
        return []
    return findings_from_pcap(artifacts, handshakes)


def _run_follow(
    console: Console,
    *,
    csv: str | None,
    iw: str | None,
    pcap: str | None,
    output: str | None,
    backend: str,
    interval: float,
    show_duplicates: bool,
    threshold: int,
) -> None:
    """Follow growing inputs, reporting newly detected findings until Ctrl-C."""
    store = DedupStore()
    inc = IncrementalScan()
    files = [p for p in (csv, iw, pcap) if p]
    console.print(
        "[bold]airwarden survey --follow[/] — passive watch; nothing is transmitted. "
        "Ctrl-C to stop."
    )

    # An `iw scan` dump is a static snapshot: ingest it once at startup.
    if iw:
        try:
            iw_scan = ingest(None, iw)
        except OSError as exc:
            console.print(f"[yellow]Cannot read iw scan {iw!r}: {exc}[/]")
        else:
            inc.result.aps.update(iw_scan.aps)
            iw_findings = [f for ap in iw_scan.aps.values() for f in findings_from_ap(ap)]
            _emit_findings(console, store, iw_findings, show_duplicates=show_duplicates,
                           threshold=threshold, stamp=True)

    tailer = CsvTailer(csv) if csv else None
    start = time.monotonic()
    try:
        while True:
            new_printed = 0
            suppressed = 0
            if tailer is not None:
                try:
                    rotated, lines = tailer.poll()
                except FollowError as exc:
                    console.print(f"[bold red]{exc}[/]")
                    break
                if rotated:
                    console.print("[i] CSV rotated/truncated; restarting parse", markup=False)
                    inc.reset_section()
                touched_aps, touched_clients = inc.feed(lines)
                findings = [f for ap in touched_aps for f in findings_from_ap(ap)]
                findings += [f for c in touched_clients for f in findings_from_client(c)]
                attach_ssids(findings, inc.result.aps)
                n, s = _emit_findings(console, store, findings, show_duplicates=show_duplicates,
                                      threshold=threshold, stamp=True)
                new_printed += n
                suppressed += s
            if pcap:
                pcap_findings = _poll_pcap(console, pcap, backend)
                attach_ssids(pcap_findings, inc.result.aps)
                n, s = _emit_findings(console, store, pcap_findings,
                                      show_duplicates=show_duplicates, threshold=threshold,
                                      stamp=True)
                new_printed += n
                suppressed += s
            if not show_duplicates and new_printed:
                console.print(
                    f"[i] +{new_printed} new findings, {suppressed} duplicates suppressed",
                    markup=False,
                )
            _FOLLOW_SLEEP(interval)
    except KeyboardInterrupt:
        pass

    duration = time.monotonic() - start
    json_path: str | None = None
    if output:
        report = findings_report(store, follow_mode=True, files_followed=files)
        to_json_file(report, output)
        json_path = output
    console.print(
        "\n" + session_summary(store, duration=duration, json_path=json_path), markup=False
    )


@app.command()
def survey(
    csv: Annotated[
        str | None,
        typer.Option("--csv", help="airodump-ng CSV (scan-01.csv) to ingest."),
    ] = None,
    iw: Annotated[
        str | None,
        typer.Option("--iw", help="`iw dev <iface> scan` text dump to ingest."),
    ] = None,
    pcap: Annotated[
        str | None,
        typer.Option("--pcap", help="pcap to extract artifacts and handshakes from."),
    ] = None,
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Write the combined report to this JSON file."),
    ] = None,
    backend: Annotated[
        str,
        typer.Option("--backend", help="pcap extractor backend: auto | scapy | tshark."),
    ] = "auto",
    follow: Annotated[
        bool,
        typer.Option("--follow", "-f", help="Keep running and poll the inputs for new data."),
    ] = False,
    interval: Annotated[
        float,
        typer.Option("--interval", help="Polling interval in seconds for --follow."),
    ] = 2.0,
    show_duplicates: Annotated[
        bool,
        typer.Option(
            "--show-duplicates/--hide-duplicates",
            help="Show repeated findings with a [xN] marker (default: hide repeats).",
        ),
    ] = False,
    duplicate_threshold: Annotated[
        int,
        typer.Option(
            "--duplicate-threshold",
            help="With --show-duplicates, only surface a repeat once its count reaches N.",
        ),
    ] = 1,
) -> None:
    """Passive enumeration: ingest a scan and/or pcap and print an advisory report.

    With --follow, keep running and report findings as they appear in the growing
    inputs, deduplicated by a stable key. Still passive and advisory only.
    """
    console = _console()
    if csv is None and iw is None and pcap is None:
        console.print("[bold red]Nothing to do:[/] pass --csv, --iw, and/or --pcap.")
        raise typer.Exit(EXIT_CAPTURE)

    if follow:
        _run_follow(console, csv=csv, iw=iw, pcap=pcap, output=output, backend=backend,
                    interval=interval, show_duplicates=show_duplicates,
                    threshold=duplicate_threshold)
        return

    scan = ingest(csv, iw) if (csv or iw) else ScanResult()
    artifacts = []
    handshakes = []
    if pcap:
        try:
            artifacts = extract_artifacts(pcap, backend=backend)
            handshakes = detect_handshakes_file(pcap)
        except OSError as exc:
            console.print(f"[bold red]Cannot read pcap[/] {pcap!r}: {exc}")
            raise typer.Exit(EXIT_CAPTURE) from None

    report = assemble_survey(scan, artifacts, handshakes)
    render_survey(console, report)

    # Enrich the JSON with the deduplicated finding list + session block (one-shot:
    # each finding is observed exactly once, so follow_mode is false).
    store = DedupStore()
    findings = [f for ap in scan.aps.values() for f in findings_from_ap(ap)]
    findings += [f for c in scan.clients for f in findings_from_client(c)]
    findings += findings_from_pcap(artifacts, handshakes)
    attach_ssids(findings, scan.aps)
    for finding in findings:
        store.observe(finding)
    files = [p for p in (csv, iw, pcap) if p]
    report.update(findings_report(store, follow_mode=False, files_followed=files))

    if output:
        to_json_file(report, output)
        console.print(f"\nWrote {output}")


@app.command()
def monitor(
    files: Annotated[
        list[str],
        typer.Argument(help="Capture files to monitor (pcap, pcapng, csv, jsonl, log)."),
    ],
    interval: Annotated[
        float,
        typer.Option("--interval", "-n", help="Polling interval in seconds."),
    ] = 2.0,
    show_duplicates: Annotated[
        bool,
        typer.Option(
            "--show-duplicates/--hide-duplicates",
            help="Show repeated findings with [xN] counts (default: hide).",
        ),
    ] = False,
    duplicate_threshold: Annotated[
        int,
        typer.Option("--duplicate-threshold", help="With --show-duplicates, show after N repeats."),
    ] = 1,
    no_resume: Annotated[
        bool,
        typer.Option("--no-resume", help="Ignore saved checkpoints and start from byte 0."),
    ] = False,
    redact_macs: Annotated[
        bool,
        typer.Option("--redact-macs/--no-redact-macs", envvar="AIRWARDEN_REDACT_MACS"),
    ] = True,
) -> None:
    """Monitor capture files for new data, deduplicate findings, and report live.

    The tool polls each file every --interval seconds, parses incremental data,
    and prints new wireless findings as they appear.  Duplicates are tracked and
    either hidden or shown with a repeat count.
    """
    from airwarden.monitor.events import EventType, MonitorEvent
    from airwarden.monitor.pipeline import MonitorPipeline

    console = _console()
    console.print(
        "[bold]airwarden monitor[/] \u2014 passive file monitoring. "
        "Nothing is transmitted; Ctrl-C to stop."
    )

    pipeline = MonitorPipeline(poll_interval=interval)
    store = DedupStore()

    for path in files:
        try:
            mf = pipeline.add_file(path, resume=not no_resume)
            console.print(f"  Watching [bold]{mf.path}[/] (format: {mf.format})")
        except Exception as exc:
            console.print(f"  [red]Cannot add {path}: {exc}[/]")

    if not pipeline.list_files():
        console.print("[bold red]No files to monitor.[/]")
        raise typer.Exit(EXIT_CAPTURE)

    settings = load_settings(redact_macs=redact_macs)

    def _on_ap(event: MonitorEvent) -> None:
        d = event.data
        bssid = d.get("bssid", "")
        ssid = d.get("ssid", "")
        enc = d.get("encryption", "")
        ch = d.get("channel", "")
        display_bssid = redact_mac(bssid) if settings.redact_macs and bssid else bssid
        line = f"AP {display_bssid}  {ssid or '(hidden)'}  ch={ch}  enc={enc}"
        rec, is_new = store.observe({"type": "ap", "bssid": bssid, "ssid": ssid, "enc": enc})
        if show_duplicates and rec.count >= duplicate_threshold:
            console.print(f"  [x{rec.count}] {line}", markup=False)
        elif is_new:
            console.print(f"  [NEW] {line}", markup=False)

    def _on_handshake(event: MonitorEvent) -> None:
        bssid = event.data.get("bssid", "")
        display = redact_mac(bssid) if settings.redact_macs and bssid else bssid
        line = f"HANDSHAKE {display}"
        rec, is_new = store.observe({"type": "handshake", "bssid": bssid})
        if show_duplicates and rec.count >= duplicate_threshold:
            console.print(f"  [x{rec.count}] {line}", markup=False)
        elif is_new:
            console.print(f"  [NEW] {line}", markup=False)

    def _on_pmkid(event: MonitorEvent) -> None:
        bssid = event.data.get("bssid", "")
        display = redact_mac(bssid) if settings.redact_macs and bssid else bssid
        line = f"PMKID {display}"
        rec, is_new = store.observe({"type": "pmkid", "bssid": bssid})
        if show_duplicates and rec.count >= duplicate_threshold:
            console.print(f"  [x{rec.count}] {line}", markup=False)
        elif is_new:
            console.print(f"  [NEW] {line}", markup=False)

    def _on_open(event: MonitorEvent) -> None:
        bssid = event.data.get("bssid", "")
        ssid = event.data.get("ssid", "")
        display = redact_mac(bssid) if settings.redact_macs and bssid else bssid
        line = f"OPEN NETWORK {display}  {ssid or '(hidden)'}"
        rec, is_new = store.observe({"type": "open", "bssid": bssid})
        if show_duplicates and rec.count >= duplicate_threshold:
            console.print(f"  [x{rec.count}] {line}", markup=False)
        elif is_new:
            console.print(f"  [NEW] {line}", markup=False)

    def _on_wps(event: MonitorEvent) -> None:
        bssid = event.data.get("bssid", "")
        ssid = event.data.get("ssid", "")
        display = redact_mac(bssid) if settings.redact_macs and bssid else bssid
        line = f"WPS ENABLED {display}  {ssid or '(hidden)'}"
        rec, is_new = store.observe({"type": "wps", "bssid": bssid})
        if show_duplicates and rec.count >= duplicate_threshold:
            console.print(f"  [x{rec.count}] {line}", markup=False)
        elif is_new:
            console.print(f"  [NEW] {line}", markup=False)

    def _on_error(event: MonitorEvent) -> None:
        console.print(f"  [yellow]ERROR {event.source_file}: {event.data.get('error', '')}[/]")

    pipeline.event_bus.subscribe(EventType.AP_DISCOVERED, _on_ap)
    pipeline.event_bus.subscribe(EventType.HANDSHAKE_DETECTED, _on_handshake)
    pipeline.event_bus.subscribe(EventType.PMKID_DETECTED, _on_pmkid)
    pipeline.event_bus.subscribe(EventType.OPEN_NETWORK, _on_open)
    pipeline.event_bus.subscribe(EventType.WPS_DETECTED, _on_wps)
    pipeline.event_bus.subscribe(EventType.FILE_ERROR, _on_error)

    start = time.monotonic()
    try:
        while True:
            pipeline.process_pending()
            time.sleep(interval)
    except KeyboardInterrupt:
        pass

    pipeline.stop_monitoring()
    duration = time.monotonic() - start
    stats = pipeline.stats
    console.print(
        f"\nStopped after {duration:.0f}s. "
        f"Parsed {stats.total_records_parsed} records, "
        f"discovered {stats.total_new_aps} AP(s), "
        f"{stats.errors} error(s)."
    )


@app.command()
def knowledge(
    query: Annotated[
        str,
        typer.Argument(help="Search query (or 'list' to show all, 'categories' for categories)."),
    ] = "list",
    category: Annotated[
        str | None,
        typer.Option("--category", "-c", help="Filter by category."),
    ] = None,
    tag: Annotated[
        list[str] | None,
        typer.Option("--tag", "-t", help="Filter by tag (repeatable)."),
    ] = None,
    detail: Annotated[
        str | None,
        typer.Option("--detail", "-d", help="Show full detail for a technique by node_id."),
    ] = None,
    encryption: Annotated[
        str | None,
        typer.Option("--encryption", "-e", help="Techniques relevant to an encryption type."),
    ] = None,
) -> None:
    """Browse and search the Wi-Fi technique knowledge base (22 techniques)."""
    from airwarden.knowledge.engine import KnowledgeEngine

    console = _console()
    engine = KnowledgeEngine()

    if detail:
        node = engine.get(detail)
        if not node:
            console.print(f"[red]Unknown technique: {detail}[/]")
            raise typer.Exit(1)
        console.print(f"\n[bold]{node.title}[/]  [{node.node_id}]")
        console.print(f"Category: {node.category}   Risk: {node.risk_level}")
        console.print(f"\n{node.description}")
        if node.objective:
            console.print(f"\n[bold]Objective:[/] {node.objective}")
        if node.prerequisites:
            console.print(f"[bold]Prerequisites:[/] {', '.join(node.prerequisites)}")
        if node.required_tools:
            console.print(f"[bold]Tools:[/] {', '.join(node.required_tools)}")
        if node.command_templates:
            console.print("\n[bold]Commands:[/]")
            for cmd in node.command_templates:
                root = " (root)" if cmd.requires_root else ""
                mon = " (monitor)" if cmd.requires_monitor_mode else ""
                console.print(f"  {cmd.tool}{root}{mon}: {cmd.template}")
                if cmd.description:
                    console.print(f"    {cmd.description}")
        if node.success_conditions:
            console.print("\n[bold]Success conditions:[/]")
            for sc in node.success_conditions:
                console.print(f"  - {sc}")
        if node.authorization_requirements:
            console.print(f"\n[bold yellow]Authorization:[/] {node.authorization_requirements}")
        if node.related_nodes:
            console.print(f"\n[bold]Related:[/] {', '.join(node.related_nodes)}")
        if node.tags:
            console.print(f"[bold]Tags:[/] {', '.join(node.tags)}")
        return

    if encryption:
        nodes = engine.for_encryption(encryption)
        if not nodes:
            console.print(f"No techniques found for encryption: {encryption}")
            return
        console.print(f"\n[bold]Techniques for {encryption} networks:[/]")
        table = Table()
        for col in ("ID", "Title", "Risk", "Tools"):
            table.add_column(col)
        for n in nodes:
            table.add_row(n.node_id, n.title, n.risk_level, ", ".join(n.required_tools[:3]))
        console.print(table)
        return

    if query == "categories":
        cats = engine.categories()
        console.print("\n[bold]Knowledge base categories:[/]")
        for cat in cats:
            count = len(engine.get_by_category(cat))
            console.print(f"  {cat} ({count} techniques)")
        return

    if query == "list":
        nodes = engine.search(category=category or "", tags=tag)
    else:
        nodes = engine.search(query=query, category=category or "", tags=tag)

    if not nodes:
        console.print("No techniques found.")
        return

    table = Table(title=f"Knowledge base ({len(nodes)} techniques)")
    for col in ("ID", "Title", "Category", "Risk", "Tags"):
        table.add_column(col)
    for n in nodes:
        table.add_row(
            n.node_id,
            n.title,
            n.category,
            n.risk_level,
            ", ".join(n.tags[:3]),
        )
    console.print(table)
    console.print("\nUse --detail <node_id> for full technique details.")

def _risk_style(risk: str) -> str:
    return {"passive": "green", "active": "yellow", "intrusive": "red"}.get(risk, "white")


def _render_case(
    console: Console,
    case: Case,
    *,
    target: Target | None,
    show_commands: bool,
) -> None:
    """Print the per-file inventory, correlations and the chosen target."""
    files = Table(title="Evidence files", show_lines=False)
    for col in ("File", "Kind", "Frames", "APs", "Channels", "Channel scope"):
        files.add_column(col, overflow="fold")
    for fa in case.files:
        if fa.error:
            files.add_row(Text(fa.name), fa.kind, Text("—"), Text("—"), Text("—"),
                          Text(f"unreadable: {fa.error}", style="red"))
            continue
        scope = describe(fa.profile) if fa.profile else "—"
        files.add_row(
            Text(fa.name),
            fa.kind,
            str(fa.facts.frames) if fa.facts.frames is not None else "—",
            str(fa.facts.ap_count),
            ", ".join(str(c) for c in sorted(fa.facts.channels)) or "—",
            Text(scope),
        )
    console.print(files)

    for fa in case.files:
        prof = fa.profile
        if prof is None:
            continue
        console.print(f"\n[bold]Channel scope — {fa.name}[/]: {describe(prof)}")
        for line in prof.evidence:
            console.print(f"  • {line}")
        for warning in prof.warnings:
            console.print(Text(f"  ! {warning}", style="yellow"))
        for rec in prof.recommendations:
            console.print(Text(f"  → {rec}", style="dim"))

    if len(case.files) > 1:
        rel = Table(title="File relations")
        for col in ("A", "B", "Verdict", "Confidence", "Why"):
            rel.add_column(col, overflow="fold")
        style = {
            "related": "green",
            "likely_related": "cyan",
            "uncertain": "yellow",
            "unrelated": "red",
        }
        for r in case.relations:
            rel.add_row(
                Text(Path(r.a).name),
                Text(Path(r.b).name),
                Text(r.verdict, style=style.get(r.verdict, "white")),
                r.confidence,
                Text(r.explanation),
            )
        console.print(rel)

    if case.duplicates:
        dup = Table(title="Cross-file duplicates")
        for col in ("Kind", "Value", "Seen in"):
            dup.add_column(col, overflow="fold")
        for d in case.duplicates[:15]:
            dup.add_row(d.kind, Text(d.value), Text(", ".join(d.files)))
        console.print(dup)
        if len(case.duplicates) > 15:
            console.print(f"  … {len(case.duplicates) - 15} more")

    for warning in case.warnings:
        console.print(Text(f"[warning] {warning}", style="yellow"))

    if target is None:
        console.print("\n[yellow]No target selected:[/] no APs were found in these files.")
        return

    console.print(f"\n[bold]Target:[/] {target.label}")
    detail = (
        f"channel {target.channel or '?'}  ·  {target.encryption}"
        f"  ·  clients {len(target.clients)}"
        f"  ·  handshake {'yes' if target.handshake else 'no'}"
        f"  ·  pmkid {'yes' if target.pmkid else 'no'}"
    )
    console.print(Text(f"  {detail}"))
    if target.clients:
        console.print(Text(f"  first client: {target.clients[0]}"))
    console.print(Text(f"  evidence from: {', '.join(target.sources)}", style="dim"))

    if not show_commands:
        return
    planned = case.playbook(target)
    if not planned:
        return
    console.print("\n[bold]Command plan[/] (advisory text only — nothing is executed):")
    table = Table(show_header=True, box=None, pad_edge=False)
    table.add_column("Risk", width=10)
    table.add_column("Tool", width=12)
    table.add_column("Purpose", overflow="fold")
    for cmd in planned:
        table.add_row(
            Text(cmd.risk, style=_risk_style(cmd.risk)),
            Text(cmd.tool),
            Text(cmd.purpose),
        )
    console.print(table)
    for cmd in planned:
        console.print(Text(f"  $ {cmd.command}", style="bold"))
        if cmd.note:
            console.print(Text(f"    {cmd.note}", style="dim"))


def _write_case_json(case: Case, target: Target | None, path: str) -> None:
    payload = case.to_dict()
    if target is not None:
        payload["target"] = target.to_dict()
        payload["commands"] = [c.to_dict() for c in case.playbook(target)]
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _fill_cheatsheet(
    console: Console,
    case: Case,
    target: Target | None,
    *,
    template: str,
    filled_out: str | None,
    iface: str,
    my_mac: str | None,
) -> str | None:
    """Fill a cheat-sheet template with what the capture proves."""
    tmpl = Path(template)
    if not tmpl.exists():
        console.print(Text(f"Cannot read template {template!r}", style="red"))
        return None
    text = tmpl.read_text(encoding="utf-8", errors="ignore")
    out_path = (
        Path(filled_out) if filled_out else tmpl.with_name(f"{tmpl.stem}.filled{tmpl.suffix}")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)

    bssid_file = None
    if "<BSSID_FILE>" in text or "<bssid_file>" in text:
        bssid_file = str(out_path.parent / "bssids.txt")
        bssids = sorted({f"{b} {r.ssid}".strip() for b, r in case.inventory.items()})
        Path(bssid_file).write_text("\n".join(bssids) + "\n", encoding="utf-8")

    pcap = case.pcaps[0].path if case.pcaps else None
    csv_path = case.csvs[0].path if case.csvs else None
    values = build_values(
        target,
        iface=iface,
        pcap=pcap,
        csv_path=csv_path,
        bssid_file=bssid_file,
        extra={"my_mac": my_mac or ""},
    )
    result = fill_template(text, values)
    out_path.write_text(result.text, encoding="utf-8")

    total = sum(result.counts.values())
    console.print(
        f"\n[bold]Cheat-sheet:[/] {total} placeholder(s) filled, "
        f"{len(result.missing)} left for you → {out_path}"
    )
    if result.missing:
        console.print(Text("  still manual: " + ", ".join(result.missing), style="yellow"))
    if bssid_file:
        console.print(Text(f"  wrote BSSID list → {bssid_file}", style="dim"))
    return str(out_path)


@app.command()
def inspect(
    files: Annotated[
        list[str],
        typer.Argument(help="Evidence files: pcap/pcapng/cap, airodump CSV, `iw` scan dump."),
    ],
    iface: Annotated[
        str, typer.Option("--iface", "-i", help="Monitor interface used in generated commands.")
    ] = "wlan0mon",
    ssid: Annotated[str | None, typer.Option("--ssid", help="Force the target SSID.")] = None,
    bssid: Annotated[
        str | None, typer.Option("--bssid", help="Force the target BSSID.")
    ] = None,
    template: Annotated[
        str | None, typer.Option("--template", "-t", help="Cheat-sheet file to fill in.")
    ] = None,
    filled_out: Annotated[
        str | None,
        typer.Option("--filled-out", help="Where to write the filled cheat-sheet."),
    ] = None,
    out: Annotated[
        str | None, typer.Option("--out", "-o", help="Write the whole case as JSON.")
    ] = None,
    show_commands: Annotated[
        bool,
        typer.Option("--commands/--no-commands", help="Print the generated command plan."),
    ] = True,
    watch: Annotated[
        bool,
        typer.Option("--watch", "-w", help="Keep polling the files while they are written."),
    ] = False,
    interval: Annotated[
        float, typer.Option("--interval", help="Poll interval in seconds for --watch.")
    ] = 2.0,
    wordlist: Annotated[
        str, typer.Option("--wordlist", help="Wordlist argument used in hashcat commands.")
    ] = "/usr/share/wordlists/rockyou.txt",
    my_mac: Annotated[
        str | None, typer.Option("--my-mac", help="Your adapter MAC, fills <YOUR_MAC>.")
    ] = None,
) -> None:
    """Channel scope + correlations + target + ready commands for any evidence files.

    Reads each file once, keeps per-file attribution, and answers the questions a
    handed-over capture raises: was this radio parked on one channel, do these files
    belong together, what is duplicated, which AP is worth attacking, and which
    command comes next with the real BSSID/channel already substituted.

    With --watch it keeps polling files that airodump-ng is still writing and prints
    only observations it has not printed before.
    """
    console = _console()
    missing = [f for f in files if not Path(f).exists()]
    if missing:
        console.print(Text(f"Cannot read: {', '.join(missing)}", style="red"))
        raise typer.Exit(EXIT_CAPTURE)

    if watch:
        _run_inspect_watch(
            console,
            files,
            iface=iface,
            interval=interval,
            wordlist=wordlist,
            ssid=ssid,
            bssid=bssid,
            template=template,
            filled_out=filled_out,
            my_mac=my_mac,
            show_commands=show_commands,
        )
        return

    case = build_case(files, iface=iface, wordlist=wordlist)
    target = case.select_target(ssid=ssid, bssid=bssid)
    _render_case(console, case, target=target, show_commands=show_commands)

    if template:
        _fill_cheatsheet(
            console,
            case,
            target,
            template=template,
            filled_out=filled_out,
            iface=iface,
            my_mac=my_mac,
        )
    if out:
        _write_case_json(case, target, out)
        console.print(f"\nWrote {out}")


def _run_inspect_watch(
    console: Console,
    files: list[str],
    *,
    iface: str,
    interval: float,
    wordlist: str,
    ssid: str | None,
    bssid: str | None,
    template: str | None,
    filled_out: str | None,
    my_mac: str | None,
    show_commands: bool,
) -> None:
    watcher = CaseWatcher(files, iface=iface, wordlist=wordlist)
    console.print(
        f"[bold]Watching[/] {len(files)} file(s) every {interval:g}s — Ctrl-C to stop."
    )
    try:
        while True:
            case, events = watcher.poll()
            if case is None:
                time.sleep(interval)
                continue
            if not events:
                time.sleep(interval)
                continue
            # A file appeared or grew: print the *new* observations with attribution.
            for event in events:
                style = "green" if event.kind == "finding" else "cyan"
                if event.kind == "warning":
                    style = "red"
                console.print(Text(f"{event}", style=style))
            if template:
                _fill_cheatsheet(
                    console, case, case.select_target(ssid=ssid, bssid=bssid),
                    template=template, filled_out=filled_out, iface=iface, my_mac=my_mac,
                )
            time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\nStopped.")


@app.command()
def relate(
    first: Annotated[str, typer.Argument(help="First evidence file (pcap, CSV or iw dump).")],
    second: Annotated[str, typer.Argument(help="Second evidence file.")],
) -> None:
    """Decide whether two evidence files describe the same engagement."""
    console = _console()
    for path in (first, second):
        if not Path(path).exists():
            console.print(Text(f"Cannot read {path!r}", style="red"))
            raise typer.Exit(EXIT_CAPTURE)

    a = facts_from_path(first)
    b = facts_from_path(second)
    relation = relate_facts(a, b)

    style = {
        "related": "bold green",
        "likely_related": "bold cyan",
        "uncertain": "bold yellow",
        "unrelated": "bold red",
    }.get(relation.verdict, "bold")
    console.print(Text(f"{relation.verdict}  ({relation.confidence} confidence)", style=style))
    console.print(Text(relation.explanation))
    console.print(
        f"\n{Path(a.path).name}: {a.ap_count} AP(s), {len(a.ssids)} SSID(s), "
        f"channels {sorted(a.channels) or '—'}"
    )
    console.print(
        f"{Path(b.path).name}: {b.ap_count} AP(s), {len(b.ssids)} SSID(s), "
        f"channels {sorted(b.channels) or '—'}"
    )
    if relation.signals:
        table = Table(title="Signals")
        table.add_column("Signal")
        table.add_column("Score", justify="right")
        table.add_column("Detail", overflow="fold")
        for signal in relation.signals:
            colour = "green" if signal.score > 0 else "red"
            table.add_row(signal.name, Text(f"{signal.score:+.1f}", style=colour),
                          Text(signal.detail))
        console.print(table)
    for warning in relation.warnings:
        console.print(Text(f"[warning] {warning}", style="yellow"))


@app.command()
def focus(
    csv_path: Annotated[str, typer.Argument(help="Broad airodump-ng CSV (the wide first scan).")],
    iface: Annotated[
        str, typer.Option("--iface", "-i", help="Monitor interface the capture will use.")
    ] = "wlan0mon",
    workdir: Annotated[
        str, typer.Option("--workdir", help="Directory for captures.")
    ] = "~/wifi",
    top: Annotated[
        int | None, typer.Option("--top", help="Show only the first N channels.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the plan as JSON.")] = False,
) -> None:
    """Decide which channels and targets to focus on after a wide scan.

    Reads the airodump-ng CSV of a broad scan, scores every channel by what an
    engagement can actually do on it (open > WEP > WPS > WPA2+clients > ...),
    ranks the APs inside each channel with the reason, and prints the exact
    airodump-ng command that locks onto the best channel.
    """
    console = _console()
    if not Path(csv_path).exists():
        console.print(Text(f"Cannot read {csv_path!r}", style="red"))
        raise typer.Exit(EXIT_CAPTURE)

    try:
        plan = build_focus(csv_path, iface=iface, workdir=workdir, top=top)
    except (ValueError, OSError) as exc:
        console.print(Text(f"Cannot read the scan CSV: {exc}", style="red"))
        console.print(
            Text(
                "Pass the airodump-ng scan CSV (<run>-01.csv), not .log.csv/.kismet.csv.",
                style="dim",
            )
        )
        raise typer.Exit(EXIT_CAPTURE) from None
    if as_json:
        console.print_json(json.dumps(plan.to_dict()))
        return

    console.print(
        Text(f"Focus plan — {plan.path}", style="bold")
        + Text(f"   {plan.total_aps} AP(s), {plan.total_clients} client(s)", style="dim")
    )
    if not plan.channels:
        for note in plan.notes:
            console.print(Text(note, style="yellow"))
        return

    table = Table(title="Channels to capture, best first")
    table.add_column("#", justify="right")
    table.add_column("Channel", justify="right")
    table.add_column("Score", justify="right")
    table.add_column("APs", justify="right")
    table.add_column("Clients", justify="right")
    table.add_column("Best target", overflow="fold")
    table.add_column("Capture command", overflow="fold")
    for rank, ch in enumerate(plan.channels, start=1):
        best = ch.best
        table.add_row(
            str(rank),
            f"{ch.channel} ({ch.band})",
            f"{ch.score:g}",
            str(ch.ap_count),
            str(ch.client_count),
            f"{best.label}  [{best.branch}]" if best else "—",
            ch.capture_command,
        )
    console.print(table)

    for ch in plan.channels[:3]:
        console.print()
        console.print(Text(f"Channel {ch.channel} — targets", style="bold"))
        t = Table(show_header=True, header_style="bold")
        t.add_column("BSSID")
        t.add_column("SSID")
        t.add_column("Branch")
        t.add_column("Why this one", overflow="fold")
        for target in ch.targets:
            t.add_row(
                target.bssid,
                target.ssid or "<hidden>",
                target.branch,
                "; ".join(target.why),
            )
        console.print(t)
        console.print(Text(f"  next: {ch.capture_command}", style="cyan"))

    if plan.notes:
        console.print()
        for note in plan.notes:
            console.print(Text(f"• {note}", style="yellow"))


_EAP_TYPE_NAMES = {
    4: "md5",
    6: "gtc",
    13: "tls",
    18: "sim",
    21: "ttls",
    23: "sim",
    25: "peap",
    50: "sim",
}


def _eap_from_case(case: Case) -> list[str]:
    """EAP methods the captures already prove (EAP_TYPE artifacts)."""
    found: set[str] = set()
    for fa in case.pcaps:
        for art in fa.artifacts:
            if getattr(art, "kind", "") != "EAP_TYPE":
                continue
            eap_type = (getattr(art, "extra", None) or {}).get("eap_type")
            name = _EAP_TYPE_NAMES.get(eap_type)
            if name:
                found.add(name)
    return sorted(found)


def _probed_absent(case: Case, target: Target) -> str | None:
    """An SSID clients probe but no AP serves — the hostile-portal opening."""
    known = {rec.ssid.lower() for rec in case.inventory.values() if rec.ssid}
    for fa in case.files:
        for probe in fa.facts.probes:
            low = probe.lower()
            if not probe or low in known or low == (target.ssid or "").lower():
                continue
            return probe
    return None


def _pcap_for(case: Case, target: Target) -> str | None:
    """Prefer the capture whose inventory contains the target, else the first pcap."""
    for fa in case.pcaps:
        if target.bssid.lower() in {b.lower() for b in fa.facts.bssids}:
            return fa.path
    return case.pcaps[0].path if case.pcaps else None



def _print_cmd(console: Console, cmd: str, indent: str) -> None:
    """Print one command block: ``$`` on the first line, plain indent on the rest."""
    lines = cmd.splitlines() or [""]
    console.print(Text(f"{indent}$ {lines[0]}", style="bold"))
    for line in lines[1:]:
        console.print(Text(f"{indent}  {line}", style="bold"))

def _render_guide(console: Console, guide: Any) -> None:
    console.print(Text(guide.heading, style="bold"))
    console.print()

    console.print(Text("WHAT WE KNOW", style="bold"))
    for fact in guide.facts:
        console.print(Text(f"  • {fact}"))
    if guide.warnings:
        console.print()
        console.print(Text("WARNINGS", style="bold"))
        for warning in guide.warnings:
            console.print(Text(f"  ! {warning}", style="yellow"))

    console.print()
    console.print(Text("TERMINALS", style="bold"))
    terminals = Table(show_header=False, box=None, padding=(0, 2))
    terminals.add_column(style="bold cyan")
    terminals.add_column()
    for tid, role in guide.terminals:
        terminals.add_row(Text(tid), Text(role))
    console.print(terminals)

    for phase in guide.phases:
        console.print()
        console.rule(Text(f"PHASE {phase.id} — {phase.name}", style="bold"))
        console.print(Text(f"  goal: {phase.goal}", style="dim"))
        for step in phase.steps:
            console.print()
            title = Text()
            title.append(f"  [{step.id}] ", style="bold")
            title.append(f"{step.terminal} ", style="bold cyan")
            title.append(step.title, style="bold")
            title.append(f"   [{step.risk}]", style="dim")
            if step.keep_running:
                title.append("   (leave running)", style="dim")
            console.print(title)
            console.print(Text(f"      {step.explain}", style="dim"))
            for cmd in step.commands:
                _print_cmd(console, cmd, "      ")
            if step.expect:
                console.print(Text(f"      expect: {step.expect}", style="green"))
            if step.if_fail:
                console.print(Text(f"      if not: {step.if_fail}", style="yellow"))

    if guide.alternatives:
        console.print()
        console.rule(Text("ALTERNATIVES — use these when the main path fails", style="bold"))
        for alt in guide.alternatives:
            console.print()
            console.print(
                Text(f"  {alt.technique} · {alt.name}", style="bold")
                + Text(f"   (when: {alt.when})", style="dim")
            )
            for step in alt.steps:
                console.print(Text(f"    [{step.id}] {step.terminal} · {step.title}", style="bold"))
                for cmd in step.commands:
                    _print_cmd(console, cmd, "        ")
                if step.expect:
                    console.print(Text(f"        expect: {step.expect}", style="green"))
                if step.if_fail:
                    console.print(Text(f"        if not: {step.if_fail}", style="yellow"))

    console.print()
    console.rule(Text("TECHNIQUE COVERAGE", style="bold"))
    used = [c for c in guide.coverage if c.status == "used"]
    alt = [c for c in guide.coverage if c.status == "alternative"]
    na = [c for c in guide.coverage if c.status == "n/a"]
    console.print(
        Text(
            f"{len(guide.coverage)} techniques: {len(used)} in the main path, "
            f"{len(alt)} alternatives, {len(na)} not applicable here"
        )
    )
    cov = Table(show_header=True, header_style="bold")
    cov.add_column("ID")
    cov.add_column("Technique")
    cov.add_column("Status")
    cov.add_column("Why", overflow="fold")
    styles = {"used": "green", "alternative": "cyan", "n/a": "dim"}
    for row in guide.coverage:
        cov.add_row(
            row.id, row.name, Text(row.status, style=styles.get(row.status, "")), row.reason
        )
    console.print(cov)


@app.command()
def guide(
    files: Annotated[
        list[str],
        typer.Argument(help="Per-channel .cap/.pcap and/or .csv for the same target."),
    ],
    bssid: Annotated[str | None, typer.Option("--bssid", help="Force this target BSSID.")] = None,
    ssid: Annotated[str | None, typer.Option("--ssid", help="Force this target SSID.")] = None,
    iface: Annotated[
        str, typer.Option("--iface", "-i", help="Monitor interface (T1/T2).")
    ] = "wlan0mon",
    iface2: Annotated[
        str, typer.Option("--iface2", help="Second adapter in managed mode (T3).")
    ] = "wlan1",
    wordlist: Annotated[
        str, typer.Option("--wordlist", "-w", help="Wordlist for the crack steps.")
    ] = "/usr/share/wordlists/rockyou.txt",
    workdir: Annotated[
        str, typer.Option("--workdir", help="Directory for captures/output.")
    ] = "~/wifi",
    eap: Annotated[
        list[str] | None,
        typer.Option(
            "--eap",
            help="EAP methods seen (md5, peap, ttls, tls, gtc, sim). Auto from the capture.",
        ),
    ] = None,
    probed_ssid: Annotated[
        str | None,
        typer.Option(
            "--probed-ssid",
            help="SSID clients probe that no AP serves (hostile portal / phishing).",
        ),
    ] = None,
    out: Annotated[
        str | None, typer.Option("--out", "-o", help="Write the plain-text guide to this file.")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print the guide as JSON.")] = False,
) -> None:
    """Step-by-step, terminal-by-terminal plan to break into one Wi-Fi target.

    Point it at the capture and/or CSV of a focused (single-channel) scan. The
    target is chosen from the evidence (or forced with --bssid/--ssid); the plan
    is built for its encryption type (open / WEP / WPA2 / WPA3 / 802.1X / OWE),
    fills every command with the real BSSID, channel, client and file names,
    names the terminal (T1-T4) each step runs in, explains what each command
    does and what success looks like, and lists every technique of the catalogue
    as used / alternative / not applicable.
    """
    console = _console()
    missing = [f for f in files if not Path(f).exists()]
    if missing:
        console.print(Text(f"Cannot read: {', '.join(missing)}", style="red"))
        raise typer.Exit(EXIT_CAPTURE)

    case = build_case(files, iface=iface, wordlist=wordlist)
    target = case.select_target(ssid=ssid, bssid=bssid)
    if target is None:
        console.print(Text("No target matches the evidence and --bssid/--ssid.", style="red"))
        for candidate in case.targets(limit=10):
            console.print(
                Text(f"  {candidate.label}  ch {candidate.channel}  {candidate.encryption}")
            )
        raise typer.Exit(EXIT_CAPTURE)

    eap_methods = sorted(set(_eap_from_case(case)) | {e.lower() for e in (eap or [])})
    if probed_ssid is None:
        probed_ssid = _probed_absent(case, target)

    built = build_guide(
        target,
        iface=iface,
        iface2=iface2,
        wordlist=wordlist,
        workdir=workdir,
        pcap=_pcap_for(case, target),
        eap=eap_methods,
        probed_ssid=probed_ssid,
    )

    if out:
        Path(out).write_text(guide_to_text(built), encoding="utf-8")
    if as_json:
        console.print_json(json.dumps(built.to_dict()))
        return
    _render_guide(console, built)
    if out:
        console.print(Text(f"\nGuide written to {out}", style="green"))


if __name__ == "__main__":
    app()
