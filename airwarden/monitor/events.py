"""Event bus for the monitoring pipeline.

Events flow from the file watcher through the parsers to subscribers.
The bus supports synchronous and async subscribers.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

log = logging.getLogger(__name__)


class EventType(str, Enum):
    # File-level
    FILE_NEW_DATA = "file_new_data"
    FILE_TRUNCATED = "file_truncated"
    FILE_REPLACED = "file_replaced"
    FILE_ERROR = "file_error"
    # Wireless observations
    AP_DISCOVERED = "ap_discovered"
    CLIENT_OBSERVED = "client_observed"
    HANDSHAKE_DETECTED = "handshake_detected"
    PMKID_DETECTED = "pmkid_detected"
    DEAUTH_OBSERVED = "deauth_observed"
    EAP_ACTIVITY = "eap_activity"
    ENCRYPTION_CHANGE = "encryption_change"
    OPEN_NETWORK = "open_network"
    WPS_DETECTED = "wps_detected"
    WPA3_TRANSITION = "wpa3_transition"
    PROBE_OBSERVED = "probe_observed"
    HTTP_EXPOSURE = "http_exposure"
    # Pipeline status
    MONITORING_STARTED = "monitoring_started"
    MONITORING_PAUSED = "monitoring_paused"
    MONITORING_RESUMED = "monitoring_resumed"
    MONITORING_STOPPED = "monitoring_stopped"
    RECORD_PARSED = "record_parsed"
    PARSE_ERROR = "parse_error"


@dataclass
class MonitorEvent:
    """One event in the monitoring pipeline."""

    event_type: EventType
    source_file: str = ""
    timestamp: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.timestamp:
            self.timestamp = time.time()


class EventBus:
    """Publish-subscribe event bus for monitoring events."""

    def __init__(self) -> None:
        self._subscribers: dict[EventType | None, list[Callable[[MonitorEvent], Any]]] = {}
        self._async_subscribers: dict[EventType | None, list[Callable[[MonitorEvent], Any]]] = {}
        self._total_emitted: int = 0

    def subscribe(
        self,
        event_type: EventType | None,
        callback: Callable[[MonitorEvent], Any],
    ) -> None:
        """Subscribe to events.  ``None`` subscribes to all event types."""
        self._subscribers.setdefault(event_type, []).append(callback)

    def subscribe_async(
        self,
        event_type: EventType | None,
        callback: Callable[[MonitorEvent], Any],
    ) -> None:
        self._async_subscribers.setdefault(event_type, []).append(callback)

    def emit(self, event: MonitorEvent) -> None:
        """Publish an event to all matching subscribers."""
        self._total_emitted += 1
        for cb in self._subscribers.get(event.event_type, []):
            try:
                cb(event)
            except Exception:
                log.exception("Error in event subscriber for %s", event.event_type)
        for cb in self._subscribers.get(None, []):
            try:
                cb(event)
            except Exception:
                log.exception("Error in wildcard event subscriber")

    async def aemit(self, event: MonitorEvent) -> None:
        """Async publish - calls both sync and async subscribers."""
        self.emit(event)
        for cb in self._async_subscribers.get(event.event_type, []):
            try:
                await cb(event)
            except Exception:
                log.exception("Async subscriber error for %s", event.event_type)
        for cb in self._async_subscribers.get(None, []):
            try:
                await cb(event)
            except Exception:
                log.exception("Async wildcard subscriber error")

    def stats(self) -> dict[str, Any]:
        return {"total_emitted": self._total_emitted}
