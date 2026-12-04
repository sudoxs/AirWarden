"""File monitoring service — detects new data in growing files.

Uses filesystem notifications (``watchdog``) when available, with periodic
polling as a fallback.  Multiple writes can coalesce into a single notification,
so the polling loop runs regardless to catch anything the event handler missed.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger(__name__)


class WatcherState(str, Enum):
    IDLE = "idle"
    MONITORING = "monitoring"
    PAUSED = "paused"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class FileState:
    """Tracked state for a monitored file."""

    path: str
    size: int = 0
    mtime: float = 0.0
    inode: int = 0
    last_read_offset: int = 0
    error_count: int = 0
    last_error: str = ""
    replaced: bool = False
    truncated: bool = False


@dataclass
class FileChange:
    """Describes a detected change in a monitored file."""

    path: str
    new_bytes: int = 0
    new_size: int = 0
    was_truncated: bool = False
    was_replaced: bool = False
    was_created: bool = False
    error: str = ""


class FileWatcher:
    """Monitor one or more files for new data.

    Thread-safe: ``poll()`` can be called from any thread.  For the async
    API (``apoll``), call from an asyncio event loop.
    """

    def __init__(self, poll_interval: float = 1.0) -> None:
        self._poll_interval = poll_interval
        self._files: dict[str, FileState] = {}
        self._state = WatcherState.IDLE
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._callbacks: list[Callable[[FileChange], Any]] = []
        self._watchdog_observer: Any = None

    @property
    def state(self) -> WatcherState:
        return self._state

    @property
    def watched_files(self) -> list[FileState]:
        with self._lock:
            return list(self._files.values())

    def add_file(self, path: str) -> FileState:
        """Start watching a file.  Returns initial state."""
        resolved = str(Path(path).resolve())
        with self._lock:
            if resolved in self._files:
                return self._files[resolved]
            fs = FileState(path=resolved)
            self._refresh_stat(fs)
            self._files[resolved] = fs
            return fs

    def remove_file(self, path: str) -> None:
        resolved = str(Path(path).resolve())
        with self._lock:
            self._files.pop(resolved, None)

    def on_change(self, callback: Callable[[FileChange], Any]) -> None:
        self._callbacks.append(callback)

    def _refresh_stat(self, fs: FileState) -> bool:
        """Update stat info.  Returns True if the file exists."""
        try:
            st = os.stat(fs.path)
            fs.size = st.st_size
            fs.mtime = st.st_mtime
            new_inode = getattr(st, "st_ino", 0)
            if fs.inode and new_inode and new_inode != fs.inode:
                fs.replaced = True
            fs.inode = new_inode
            fs.error_count = 0
            fs.last_error = ""
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            fs.error_count += 1
            fs.last_error = str(exc)
            return False

    def poll(self) -> list[FileChange]:
        """Check all watched files for changes.  Thread-safe."""
        changes: list[FileChange] = []
        with self._lock:
            for fs in self._files.values():
                change = self._check_file(fs)
                if change:
                    changes.append(change)
        for change in changes:
            for cb in self._callbacks:
                try:
                    cb(change)
                except Exception:
                    log.exception("Error in file change callback")
        return changes

    async def apoll(self) -> list[FileChange]:
        """Async wrapper around poll — runs stat in a thread executor."""
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self.poll)

    def _check_file(self, fs: FileState) -> FileChange | None:
        old_size = fs.size
        old_mtime = fs.mtime
        old_offset = fs.last_read_offset

        if not self._refresh_stat(fs):
            if fs.error_count == 1:
                return FileChange(path=fs.path, error=fs.last_error)
            return None

        # Detect truncation (file shrank below our read position)
        if fs.size < old_offset:
            fs.truncated = True
            fs.last_read_offset = 0
            return FileChange(
                path=fs.path,
                new_size=fs.size,
                was_truncated=True,
                new_bytes=fs.size,
            )

        # Detect replacement (inode changed)
        if fs.replaced:
            fs.replaced = False
            fs.last_read_offset = 0
            return FileChange(
                path=fs.path,
                new_size=fs.size,
                was_replaced=True,
                new_bytes=fs.size,
            )

        # Detect new data
        if fs.size > old_offset:
            new_bytes = fs.size - old_offset
            return FileChange(
                path=fs.path,
                new_bytes=new_bytes,
                new_size=fs.size,
            )

        return None

    def mark_read(self, path: str, offset: int) -> None:
        """Update the last-read offset after the caller has consumed data."""
        resolved = str(Path(path).resolve())
        with self._lock:
            fs = self._files.get(resolved)
            if fs:
                fs.last_read_offset = offset

    def start(self) -> None:
        """Start the background polling thread."""
        if self._state == WatcherState.MONITORING:
            return
        self._stop_event.clear()
        self._state = WatcherState.MONITORING
        self._thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._thread.start()
        self._try_start_watchdog()

    def pause(self) -> None:
        self._state = WatcherState.PAUSED

    def resume(self) -> None:
        if self._state == WatcherState.PAUSED:
            self._state = WatcherState.MONITORING

    def stop(self) -> None:
        self._state = WatcherState.STOPPED
        self._stop_event.set()
        self._try_stop_watchdog()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            if self._state == WatcherState.MONITORING:
                try:
                    self.poll()
                except Exception:
                    log.exception("Error in poll loop")
            self._stop_event.wait(self._poll_interval)

    def _try_start_watchdog(self) -> None:
        """Best-effort: start watchdog filesystem monitoring if installed."""
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler

            dirs: set[str] = set()
            with self._lock:
                for fs in self._files.values():
                    dirs.add(str(Path(fs.path).parent))

            class _Handler(FileSystemEventHandler):
                def __init__(self, watcher: FileWatcher) -> None:
                    self._watcher = watcher

                def on_modified(self, event: Any) -> None:
                    if not event.is_directory:
                        self._watcher.poll()

            observer = Observer()
            handler = _Handler(self)
            for d in dirs:
                observer.schedule(handler, d, recursive=False)
            observer.start()
            self._watchdog_observer = observer
            log.info("watchdog filesystem monitoring active")
        except ImportError:
            log.debug("watchdog not installed; using polling only")
        except Exception:
            log.debug("watchdog setup failed; using polling only", exc_info=True)

    def _try_stop_watchdog(self) -> None:
        obs = self._watchdog_observer
        if obs is not None:
            try:
                obs.stop()
                obs.join(timeout=3)
            except Exception:
                pass
            self._watchdog_observer = None
