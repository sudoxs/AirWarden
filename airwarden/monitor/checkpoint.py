"""Persistent checkpoint management for file monitoring.

Tracks the byte offset and record count for each monitored file so processing
can resume exactly where it left off after an application restart.  Checkpoints
are stored as a single JSON file in the storage directory.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

_DEFAULT_DIR = os.path.join(os.path.expanduser("~"), ".airwarden", "monitor")


@dataclass
class FileCheckpoint:
    """State for one monitored file."""

    file_path: str
    byte_offset: int = 0
    records_processed: int = 0
    file_size_at_checkpoint: int = 0
    file_mtime_at_checkpoint: float = 0.0
    format_state: dict[str, Any] = field(default_factory=dict)

    def reset(self) -> None:
        self.byte_offset = 0
        self.records_processed = 0
        self.file_size_at_checkpoint = 0
        self.file_mtime_at_checkpoint = 0.0
        self.format_state.clear()


class CheckpointStore:
    """Persist and load per-file processing checkpoints."""

    def __init__(self, storage_dir: str = "") -> None:
        self._dir = Path(storage_dir) if storage_dir else Path(_DEFAULT_DIR)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._path = self._dir / "checkpoints.json"
        self._data: dict[str, FileCheckpoint] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            for key, val in raw.items():
                self._data[key] = FileCheckpoint(**val)
        except Exception as exc:
            log.warning("Cannot load checkpoints from %s: %s", self._path, exc)

    def save(self) -> None:
        try:
            self._path.write_text(
                json.dumps({k: asdict(v) for k, v in self._data.items()}, indent=2),
                encoding="utf-8",
            )
        except Exception as exc:
            log.warning("Cannot save checkpoints to %s: %s", self._path, exc)

    def get(self, file_path: str) -> FileCheckpoint:
        key = str(Path(file_path).resolve())
        if key not in self._data:
            self._data[key] = FileCheckpoint(file_path=key)
        return self._data[key]

    def update(
        self,
        file_path: str,
        byte_offset: int,
        records_processed: int,
        file_size: int = 0,
        file_mtime: float = 0.0,
        format_state: dict[str, Any] | None = None,
    ) -> None:
        cp = self.get(file_path)
        cp.byte_offset = byte_offset
        cp.records_processed = records_processed
        cp.file_size_at_checkpoint = file_size
        cp.file_mtime_at_checkpoint = file_mtime
        if format_state is not None:
            cp.format_state = format_state
        self.save()

    def remove(self, file_path: str) -> None:
        key = str(Path(file_path).resolve())
        self._data.pop(key, None)
        self.save()

    def list_checkpoints(self) -> list[FileCheckpoint]:
        return list(self._data.values())
