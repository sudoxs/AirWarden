"""Processing pipeline: watcher -> parser -> wireless analyzer.

``MonitorPipeline`` is the central orchestrator that connects file monitoring
to incremental parsing and wireless analysis.  It maintains independent
lifecycle controls for monitoring and parsing.
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from scapy.all import Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, EAPOL, Ether

from airwarden.live_analyzer import LiveAnalyzer
from airwarden.monitor.checkpoint import CheckpointStore
from airwarden.monitor.events import EventBus, EventType, MonitorEvent
from airwarden.monitor.parsers import (
    IncrementalParser,
    ParsedRecord,
    create_parser,
    detect_format,
)
from airwarden.monitor.watcher import FileChange, FileWatcher, WatcherState

log = logging.getLogger(__name__)


class ComponentState(str, Enum):
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"


@dataclass
class MonitoredFile:
    """State for one file being processed through the pipeline."""

    path: str
    format: str
    parser: IncrementalParser
    analyzer: LiveAnalyzer | None = None
    records_queued: int = 0
    records_processed: int = 0
    last_process_time: float = 0.0
    errors: list[str] = field(default_factory=list)
    new_aps: list[str] = field(default_factory=list)


@dataclass
class PipelineStats:
    """Live statistics for the monitoring pipeline."""

    monitored_files: int = 0
    total_records_parsed: int = 0
    total_records_processed: int = 0
    total_new_aps: int = 0
    total_events_emitted: int = 0
    errors: int = 0


class MonitorPipeline:
    """Main processing pipeline connecting file monitoring to analysis.

    Independent controls:
      - monitoring: detecting new data in files
      - parsing: converting raw bytes to records
    """

    def __init__(
        self,
        checkpoint_dir: str = "",
        poll_interval: float = 1.0,
    ) -> None:
        self._checkpoints = CheckpointStore(checkpoint_dir)
        self._watcher = FileWatcher(poll_interval=poll_interval)
        self._event_bus = EventBus()
        self._files: dict[str, MonitoredFile] = {}
        self._stats = PipelineStats()

        self._monitoring_state = ComponentState.STOPPED
        self._parsing_state = ComponentState.RUNNING

        self._watcher.on_change(self._on_file_change)

    @property
    def event_bus(self) -> EventBus:
        return self._event_bus

    @property
    def watcher(self) -> FileWatcher:
        return self._watcher

    @property
    def stats(self) -> PipelineStats:
        self._stats.monitored_files = len(self._files)
        return self._stats

    # --- File management ---

    def add_file(
        self,
        path: str,
        format_name: str = "",
        resume: bool = True,
    ) -> MonitoredFile:
        """Add a file to the monitoring pipeline."""
        resolved = str(Path(path).resolve())
        if resolved in self._files:
            return self._files[resolved]

        fmt = format_name or detect_format(resolved)
        parser = create_parser(fmt)

        if resume:
            cp = self._checkpoints.get(resolved)
            if cp.byte_offset > 0:
                parser.resume(cp.byte_offset, cp.records_processed, cp.format_state)
                log.info("Resuming %s from offset %d (%d records)", resolved, cp.byte_offset, cp.records_processed)

        analyzer = None
        if fmt in ("pcap", "pcapng"):
            analyzer = LiveAnalyzer()

        mf = MonitoredFile(
            path=resolved,
            format=fmt,
            parser=parser,
            analyzer=analyzer,
        )
        self._files[resolved] = mf
        self._watcher.add_file(resolved)
        return mf

    def remove_file(self, path: str) -> None:
        resolved = str(Path(path).resolve())
        self._files.pop(resolved, None)
        self._watcher.remove_file(resolved)

    def get_file(self, path: str) -> MonitoredFile | None:
        resolved = str(Path(path).resolve())
        return self._files.get(resolved)

    def list_files(self) -> list[MonitoredFile]:
        return list(self._files.values())

    # --- Lifecycle controls ---

    def start_monitoring(self) -> None:
        self._monitoring_state = ComponentState.RUNNING
        self._watcher.start()
        self._event_bus.emit(MonitorEvent(EventType.MONITORING_STARTED))

    def pause_monitoring(self) -> None:
        self._monitoring_state = ComponentState.PAUSED
        self._watcher.pause()
        self._event_bus.emit(MonitorEvent(EventType.MONITORING_PAUSED))

    def resume_monitoring(self) -> None:
        self._monitoring_state = ComponentState.RUNNING
        self._watcher.resume()
        self._event_bus.emit(MonitorEvent(EventType.MONITORING_RESUMED))

    def stop_monitoring(self) -> None:
        self._monitoring_state = ComponentState.STOPPED
        self._watcher.stop()
        self._save_all_checkpoints()
        self._event_bus.emit(MonitorEvent(EventType.MONITORING_STOPPED))

    def pause_parsing(self) -> None:
        self._parsing_state = ComponentState.PAUSED

    def resume_parsing(self) -> None:
        self._parsing_state = ComponentState.RUNNING

    @property
    def monitoring_state(self) -> ComponentState:
        return self._monitoring_state

    @property
    def parsing_state(self) -> ComponentState:
        return self._parsing_state

    # --- Processing ---

    def _on_file_change(self, change: FileChange) -> None:
        if self._parsing_state == ComponentState.PAUSED:
            return

        mf = self._files.get(change.path)
        if not mf:
            return

        if change.error:
            mf.errors.append(change.error)
            self._stats.errors += 1
            self._event_bus.emit(MonitorEvent(
                EventType.FILE_ERROR,
                source_file=change.path,
                data={"error": change.error},
            ))
            return

        if change.was_truncated:
            mf.parser = create_parser(mf.format)
            if mf.analyzer:
                mf.analyzer = LiveAnalyzer()
            self._event_bus.emit(MonitorEvent(EventType.FILE_TRUNCATED, source_file=change.path))

        if change.was_replaced:
            mf.parser = create_parser(mf.format)
            if mf.analyzer:
                mf.analyzer = LiveAnalyzer()
            self._event_bus.emit(MonitorEvent(EventType.FILE_REPLACED, source_file=change.path))

        self._process_file(mf)

    def _process_file(self, mf: MonitoredFile) -> None:
        try:
            with open(mf.path, "rb") as fh:
                records = mf.parser.feed_file(fh)
        except FileNotFoundError:
            return
        except OSError as exc:
            mf.errors.append(str(exc))
            self._stats.errors += 1
            return

        if not records:
            return

        self._watcher.mark_read(mf.path, mf.parser.offset)
        self._event_bus.emit(MonitorEvent(
            EventType.FILE_NEW_DATA,
            source_file=mf.path,
            data={"new_records": len(records), "total_offset": mf.parser.offset},
        ))

        for rec in records:
            self._stats.total_records_parsed += 1
            if rec.metadata.get("type") in ("header", "section_header", "interface"):
                continue

            if mf.analyzer and rec.data:
                self._analyze_packet(mf, rec)

            mf.records_processed += 1
            self._stats.total_records_processed += 1

        mf.last_process_time = time.time()
        self._save_checkpoint(mf)

    def _analyze_packet(self, mf: MonitoredFile, rec: ParsedRecord) -> None:
        try:
            from scapy.all import RadioTap
            frame = RadioTap(rec.data)
        except Exception:
            try:
                frame = Dot11(rec.data)
            except Exception:
                return

        old_aps = set(mf.analyzer.aps.keys())
        old_handshakes = mf.analyzer._complete_handshakes()
        old_pmkids = set(mf.analyzer._pmkids)

        mf.analyzer.process(frame)

        new_aps = set(mf.analyzer.aps.keys()) - old_aps
        new_handshakes = mf.analyzer._complete_handshakes() - old_handshakes
        new_pmkids = set(mf.analyzer._pmkids) - old_pmkids

        for bssid in new_aps:
            ap = mf.analyzer.aps[bssid]
            self._stats.total_new_aps += 1
            mf.new_aps.append(bssid)
            self._event_bus.emit(MonitorEvent(
                EventType.AP_DISCOVERED,
                source_file=mf.path,
                data={
                    "bssid": bssid,
                    "ssid": ap.ssid,
                    "channel": ap.channel,
                    "encryption": getattr(ap.encryption, "value", str(ap.encryption)),
                    "frame_number": rec.frame_number,
                },
            ))
            enc_val = getattr(ap.encryption, "value", str(ap.encryption)).lower()
            if enc_val == "open":
                self._event_bus.emit(MonitorEvent(
                    EventType.OPEN_NETWORK,
                    source_file=mf.path,
                    data={"bssid": bssid, "ssid": ap.ssid},
                ))
            if ap.wps_enabled:
                self._event_bus.emit(MonitorEvent(
                    EventType.WPS_DETECTED,
                    source_file=mf.path,
                    data={"bssid": bssid, "ssid": ap.ssid},
                ))

        for bssid in new_handshakes:
            self._event_bus.emit(MonitorEvent(
                EventType.HANDSHAKE_DETECTED,
                source_file=mf.path,
                data={"bssid": bssid, "frame_number": rec.frame_number},
            ))

        for bssid in new_pmkids:
            self._event_bus.emit(MonitorEvent(
                EventType.PMKID_DETECTED,
                source_file=mf.path,
                data={"bssid": bssid, "frame_number": rec.frame_number},
            ))

    def process_pending(self) -> int:
        """Manually process all files for new data.  Returns records processed."""
        count = 0
        for mf in self._files.values():
            before = mf.records_processed
            self._process_file(mf)
            count += mf.records_processed - before
        return count

    def snapshot(self, path: str) -> tuple[list[Any], dict[str, Any]] | None:
        """Get the current wireless analysis snapshot for a monitored file."""
        resolved = str(Path(path).resolve())
        mf = self._files.get(resolved)
        if not mf or not mf.analyzer:
            return None
        return mf.analyzer.snapshot()

    # --- Checkpoints ---

    def _save_checkpoint(self, mf: MonitoredFile) -> None:
        try:
            st = os.stat(mf.path)
            self._checkpoints.update(
                mf.path,
                byte_offset=mf.parser.offset,
                records_processed=mf.parser.records_parsed,
                file_size=st.st_size,
                file_mtime=st.st_mtime,
                format_state=mf.parser.snapshot_state(),
            )
        except OSError:
            pass

    def _save_all_checkpoints(self) -> None:
        for mf in self._files.values():
            self._save_checkpoint(mf)

    # --- Status ---

    def status(self) -> dict[str, Any]:
        files_status = []
        for mf in self._files.values():
            snap = None
            if mf.analyzer:
                _assessments, meta = mf.analyzer.snapshot()
                snap = {
                    "aps_total": meta.get("aps_total", 0),
                    "frames_total": meta.get("frames_total", 0),
                    "handshake_bssids": meta.get("handshake_bssids", []),
                    "pmkid_bssids": meta.get("pmkid_bssids", []),
                }
            try:
                size = os.path.getsize(mf.path)
                mtime = os.path.getmtime(mf.path)
            except OSError:
                size = 0
                mtime = 0

            files_status.append({
                "path": mf.path,
                "format": mf.format,
                "file_size": size,
                "last_modified": mtime,
                "parser_offset": mf.parser.offset,
                "records_processed": mf.records_processed,
                "last_process_time": mf.last_process_time,
                "errors": mf.errors[-5:],
                "new_aps": mf.new_aps[-20:],
                "wireless_snapshot": snap,
            })

        stats = self.stats
        return {
            "monitoring_state": self._monitoring_state.value,
            "parsing_state": self._parsing_state.value,
            "files": files_status,
            "stats": {
                "total_records_parsed": stats.total_records_parsed,
                "total_records_processed": stats.total_records_processed,
                "total_new_aps": stats.total_new_aps,
                "errors": stats.errors,
            },
        }
