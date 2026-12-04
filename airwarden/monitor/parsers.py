"""Incremental file parsers for growing capture and log files.

Each parser reads only the bytes that are new since the last call, keeps any
incomplete trailing record in a buffer, and yields complete records one at a
time.  None of them modify the source file.

Supported formats:
  - PCAP (libpcap, both byte orders, both timestamp resolutions)
  - PCAPNG (Section Header + Interface Description + Enhanced Packet Blocks)
  - CSV  (airodump-ng and generic)
  - JSONL (one JSON object per line)
  - Log  (generic newline-delimited text)
"""

from __future__ import annotations

import json
import logging
import struct
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Base class
# ---------------------------------------------------------------------------


@dataclass
class ParsedRecord:
    """One complete record extracted from a growing file."""

    offset: int
    length: int
    timestamp: float | None = None
    frame_number: int | None = None
    data: bytes = b""
    metadata: dict[str, Any] = field(default_factory=dict)


class IncrementalParser(ABC):
    """Base for format-specific incremental parsers."""

    def __init__(self) -> None:
        self._offset: int = 0
        self._file_pos: int = 0
        self._buf: bytes = b""
        self._records_parsed: int = 0
        self._header_parsed: bool = False

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def records_parsed(self) -> int:
        return self._records_parsed

    def resume(self, offset: int, records_parsed: int, state: dict[str, Any]) -> None:
        """Restore parser state from a checkpoint."""
        self._offset = offset
        self._file_pos = offset
        self._records_parsed = records_parsed
        self._buf = b""
        self._restore_state(state)

    def _restore_state(self, state: dict[str, Any]) -> None:
        """Override in subclasses to restore format-specific state."""
        pass

    def snapshot_state(self) -> dict[str, Any]:
        """Return format-specific state for checkpointing."""
        return {}

    def feed_file(self, fh: BinaryIO) -> list[ParsedRecord]:
        """Read new data from an open file handle and return complete records."""
        fh.seek(self._file_pos)
        chunk = fh.read()
        if not chunk:
            return []
        self._file_pos += len(chunk)
        return self._feed(chunk)

    def feed_bytes(self, data: bytes) -> list[ParsedRecord]:
        """Process a chunk of bytes and return complete records."""
        return self._feed(data)

    def _feed(self, chunk: bytes) -> list[ParsedRecord]:
        self._buf += chunk
        records: list[ParsedRecord] = []
        while True:
            rec = self._try_parse()
            if rec is None:
                break
            records.append(rec)
            self._records_parsed += 1
        return records

    @abstractmethod
    def _try_parse(self) -> ParsedRecord | None:
        """Try to parse one complete record from _buf.

        Must consume the parsed bytes from _buf and advance _offset.
        Return None if the buffer does not contain a complete record.
        """
        ...

    @property
    @abstractmethod
    def format_name(self) -> str: ...


# ---------------------------------------------------------------------------
# PCAP parser (libpcap format)
# ---------------------------------------------------------------------------

_PCAP_MAGIC_LE = 0xA1B2C3D4
_PCAP_MAGIC_BE = 0xD4C3B2A1
_PCAP_MAGIC_NS_LE = 0xA1B23C4D
_PCAP_MAGIC_NS_BE = 0x4D3CB2A1

_PCAP_GLOBAL_HDR_LEN = 24
_PCAP_PKT_HDR_LEN = 16


class PcapParser(IncrementalParser):
    """Incremental parser for libpcap format (.pcap)."""

    format_name = "pcap"

    def __init__(self) -> None:
        super().__init__()
        self._byte_order: str = "<"
        self._ts_resolution: float = 1e-6  # microseconds default
        self._link_type: int = 0
        self._snaplen: int = 0

    def _restore_state(self, state: dict[str, Any]) -> None:
        self._byte_order = state.get("byte_order", "<")
        self._ts_resolution = state.get("ts_resolution", 1e-6)
        self._link_type = state.get("link_type", 0)
        self._snaplen = state.get("snaplen", 0)
        self._header_parsed = state.get("header_parsed", False)

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "byte_order": self._byte_order,
            "ts_resolution": self._ts_resolution,
            "link_type": self._link_type,
            "snaplen": self._snaplen,
            "header_parsed": self._header_parsed,
        }

    def _try_parse(self) -> ParsedRecord | None:
        if not self._header_parsed:
            return self._try_parse_header()
        return self._try_parse_packet()

    def _try_parse_header(self) -> ParsedRecord | None:
        if len(self._buf) < _PCAP_GLOBAL_HDR_LEN:
            return None
        magic = struct.unpack_from("<I", self._buf, 0)[0]
        if magic == _PCAP_MAGIC_LE:
            self._byte_order = "<"
            self._ts_resolution = 1e-6
        elif magic == _PCAP_MAGIC_BE:
            self._byte_order = ">"
            self._ts_resolution = 1e-6
        elif magic == _PCAP_MAGIC_NS_LE:
            self._byte_order = "<"
            self._ts_resolution = 1e-9
        elif magic == _PCAP_MAGIC_NS_BE:
            self._byte_order = ">"
            self._ts_resolution = 1e-9
        else:
            raise ValueError(f"Not a valid pcap file (magic: {magic:#010x})")

        fmt = f"{self._byte_order}IHHiIII"
        _magic, _vmaj, _vmin, _tz, _sigfigs, snaplen, link_type = struct.unpack_from(
            fmt, self._buf, 0
        )
        self._snaplen = snaplen
        self._link_type = link_type
        self._header_parsed = True
        self._buf = self._buf[_PCAP_GLOBAL_HDR_LEN:]
        self._offset += _PCAP_GLOBAL_HDR_LEN
        return ParsedRecord(
            offset=0,
            length=_PCAP_GLOBAL_HDR_LEN,
            metadata={"type": "header", "link_type": link_type, "snaplen": snaplen},
        )

    def _try_parse_packet(self) -> ParsedRecord | None:
        if len(self._buf) < _PCAP_PKT_HDR_LEN:
            return None
        fmt = f"{self._byte_order}IIII"
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack_from(fmt, self._buf, 0)
        total = _PCAP_PKT_HDR_LEN + incl_len
        if len(self._buf) < total:
            return None
        timestamp = ts_sec + ts_frac * self._ts_resolution
        pkt_data = self._buf[_PCAP_PKT_HDR_LEN:total]
        rec_offset = self._offset
        self._buf = self._buf[total:]
        self._offset += total
        return ParsedRecord(
            offset=rec_offset,
            length=total,
            timestamp=timestamp,
            frame_number=self._records_parsed + 1,
            data=pkt_data,
            metadata={"orig_len": orig_len, "incl_len": incl_len},
        )


# ---------------------------------------------------------------------------
# PCAPNG parser
# ---------------------------------------------------------------------------

_PCAPNG_SHB_TYPE = 0x0A0D0D0A
_PCAPNG_IDB_TYPE = 0x00000001
_PCAPNG_EPB_TYPE = 0x00000006
_PCAPNG_SPB_TYPE = 0x00000003
_PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D

_PCAPNG_BLOCK_HDR_LEN = 8  # type(4) + total_length(4)


class PcapngParser(IncrementalParser):
    """Incremental parser for PCAPNG format (.pcapng)."""

    format_name = "pcapng"

    def __init__(self) -> None:
        super().__init__()
        self._byte_order: str = "<"
        self._interfaces: list[dict[str, Any]] = []
        self._ts_resolutions: list[float] = []

    def _restore_state(self, state: dict[str, Any]) -> None:
        self._byte_order = state.get("byte_order", "<")
        self._interfaces = state.get("interfaces", [])
        self._ts_resolutions = state.get("ts_resolutions", [])
        self._header_parsed = state.get("header_parsed", False)

    def snapshot_state(self) -> dict[str, Any]:
        return {
            "byte_order": self._byte_order,
            "interfaces": self._interfaces,
            "ts_resolutions": self._ts_resolutions,
            "header_parsed": self._header_parsed,
        }

    def _try_parse(self) -> ParsedRecord | None:
        if len(self._buf) < _PCAPNG_BLOCK_HDR_LEN:
            return None
        block_type = struct.unpack_from("<I", self._buf, 0)[0]
        if block_type == _PCAPNG_SHB_TYPE and not self._header_parsed:
            return self._try_parse_shb()
        if not self._header_parsed:
            return None
        total_len = struct.unpack_from(f"{self._byte_order}I", self._buf, 4)[0]
        if total_len < 12:
            raise ValueError(f"Invalid PCAPNG block length: {total_len}")
        # Align to 4-byte boundary
        aligned = (total_len + 3) & ~3
        if len(self._buf) < aligned:
            return None
        return self._parse_block(block_type, aligned, total_len)

    def _try_parse_shb(self) -> ParsedRecord | None:
        if len(self._buf) < 28:
            return None
        total_len = struct.unpack_from("<I", self._buf, 4)[0]
        if len(self._buf) < total_len:
            return None
        bom = struct.unpack_from("<I", self._buf, 8)[0]
        if bom == _PCAPNG_BYTE_ORDER_MAGIC:
            self._byte_order = "<"
        elif bom == struct.unpack(">I", struct.pack("<I", _PCAPNG_BYTE_ORDER_MAGIC))[0]:
            self._byte_order = ">"
        else:
            raise ValueError(f"Invalid PCAPNG byte order magic: {bom:#010x}")
        total_len = struct.unpack_from(f"{self._byte_order}I", self._buf, 4)[0]
        self._header_parsed = True
        self._interfaces.clear()
        self._ts_resolutions.clear()
        rec_offset = self._offset
        self._buf = self._buf[total_len:]
        self._offset += total_len
        return ParsedRecord(
            offset=rec_offset,
            length=total_len,
            metadata={"type": "section_header"},
        )

    def _parse_block(self, block_type: int, aligned: int, total_len: int) -> ParsedRecord:
        block_data = self._buf[:aligned]
        rec_offset = self._offset
        self._buf = self._buf[aligned:]
        self._offset += aligned

        if block_type == _PCAPNG_IDB_TYPE:
            return self._parse_idb(block_data, rec_offset, total_len)
        if block_type == _PCAPNG_EPB_TYPE:
            return self._parse_epb(block_data, rec_offset, total_len)
        return ParsedRecord(
            offset=rec_offset,
            length=total_len,
            metadata={"type": "unknown_block", "block_type": block_type},
        )

    def _parse_idb(self, block: bytes, rec_offset: int, total_len: int) -> ParsedRecord:
        bo = self._byte_order
        link_type = struct.unpack_from(f"{bo}H", block, 8)[0]
        snaplen = struct.unpack_from(f"{bo}I", block, 12)[0]
        ts_resolution = 1e-6  # default
        # Parse options for ts_resol
        opts_start = 16
        opts_end = total_len - 4
        pos = opts_start
        while pos + 4 <= opts_end:
            opt_code = struct.unpack_from(f"{bo}H", block, pos)[0]
            opt_len = struct.unpack_from(f"{bo}H", block, pos + 2)[0]
            if opt_code == 0:
                break
            if opt_code == 9 and opt_len >= 1:  # if_tsresol
                tsresol = block[pos + 4]
                if tsresol & 0x80:
                    ts_resolution = 2.0 ** -(tsresol & 0x7F)
                else:
                    ts_resolution = 10.0 ** -tsresol
            pos += 4 + ((opt_len + 3) & ~3)

        iface = {"link_type": link_type, "snaplen": snaplen}
        self._interfaces.append(iface)
        self._ts_resolutions.append(ts_resolution)
        return ParsedRecord(
            offset=rec_offset,
            length=total_len,
            metadata={"type": "interface", "link_type": link_type, "snaplen": snaplen},
        )

    def _parse_epb(self, block: bytes, rec_offset: int, total_len: int) -> ParsedRecord:
        bo = self._byte_order
        iface_id = struct.unpack_from(f"{bo}I", block, 8)[0]
        ts_hi = struct.unpack_from(f"{bo}I", block, 12)[0]
        ts_lo = struct.unpack_from(f"{bo}I", block, 16)[0]
        cap_len = struct.unpack_from(f"{bo}I", block, 20)[0]
        orig_len = struct.unpack_from(f"{bo}I", block, 24)[0]
        pkt_data = block[28 : 28 + cap_len]
        ts_raw = (ts_hi << 32) | ts_lo
        resolution = self._ts_resolutions[iface_id] if iface_id < len(self._ts_resolutions) else 1e-6
        timestamp = ts_raw * resolution
        return ParsedRecord(
            offset=rec_offset,
            length=total_len,
            timestamp=timestamp,
            frame_number=self._records_parsed + 1,
            data=pkt_data,
            metadata={"orig_len": orig_len, "cap_len": cap_len, "interface_id": iface_id},
        )


# ---------------------------------------------------------------------------
# CSV parser
# ---------------------------------------------------------------------------


class CsvIncrementalParser(IncrementalParser):
    """Incremental line-based parser for CSV files."""

    format_name = "csv"

    def __init__(self) -> None:
        super().__init__()
        self._line_buf: str = ""

    def _restore_state(self, state: dict[str, Any]) -> None:
        self._header_parsed = state.get("header_parsed", False)

    def snapshot_state(self) -> dict[str, Any]:
        return {"header_parsed": self._header_parsed}

    def _feed(self, chunk: bytes) -> list[ParsedRecord]:
        text = chunk.decode("utf-8", errors="ignore")
        self._line_buf += text
        records: list[ParsedRecord] = []
        while "\n" in self._line_buf:
            line, self._line_buf = self._line_buf.split("\n", 1)
            line = line.rstrip("\r")
            byte_len = len(line.encode("utf-8")) + 1
            rec = ParsedRecord(
                offset=self._offset,
                length=byte_len,
                data=line.encode("utf-8"),
                frame_number=self._records_parsed + 1,
                metadata={"line": line},
            )
            self._offset += byte_len
            self._records_parsed += 1
            records.append(rec)
        return records

    def _try_parse(self) -> ParsedRecord | None:
        return None  # _feed handles everything


# ---------------------------------------------------------------------------
# JSONL parser
# ---------------------------------------------------------------------------


class JsonlParser(IncrementalParser):
    """Incremental parser for newline-delimited JSON."""

    format_name = "jsonl"

    def __init__(self) -> None:
        super().__init__()
        self._line_buf: str = ""

    def _feed(self, chunk: bytes) -> list[ParsedRecord]:
        text = chunk.decode("utf-8", errors="ignore")
        self._line_buf += text
        records: list[ParsedRecord] = []
        while "\n" in self._line_buf:
            line, self._line_buf = self._line_buf.split("\n", 1)
            line = line.strip()
            byte_len = len(line.encode("utf-8")) + 1
            if not line:
                self._offset += byte_len
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                self._offset += byte_len
                continue
            rec = ParsedRecord(
                offset=self._offset,
                length=byte_len,
                data=line.encode("utf-8"),
                frame_number=self._records_parsed + 1,
                metadata={"json": obj},
            )
            self._offset += byte_len
            self._records_parsed += 1
            records.append(rec)
        return records

    def _try_parse(self) -> ParsedRecord | None:
        return None


# ---------------------------------------------------------------------------
# Generic log parser
# ---------------------------------------------------------------------------


class LogParser(IncrementalParser):
    """Incremental line-based parser for plain log files."""

    format_name = "log"

    def __init__(self) -> None:
        super().__init__()
        self._line_buf: str = ""

    def _feed(self, chunk: bytes) -> list[ParsedRecord]:
        text = chunk.decode("utf-8", errors="ignore")
        self._line_buf += text
        records: list[ParsedRecord] = []
        while "\n" in self._line_buf:
            line, self._line_buf = self._line_buf.split("\n", 1)
            line = line.rstrip("\r")
            byte_len = len(line.encode("utf-8")) + 1
            if not line:
                self._offset += byte_len
                continue
            rec = ParsedRecord(
                offset=self._offset,
                length=byte_len,
                data=line.encode("utf-8"),
                frame_number=self._records_parsed + 1,
                metadata={"line": line},
            )
            self._offset += byte_len
            self._records_parsed += 1
            records.append(rec)
        return records

    def _try_parse(self) -> ParsedRecord | None:
        return None


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

_FORMAT_MAP: dict[str, type[IncrementalParser]] = {
    "pcap": PcapParser,
    "pcapng": PcapngParser,
    "csv": CsvIncrementalParser,
    "jsonl": JsonlParser,
    "log": LogParser,
}

_EXT_MAP: dict[str, str] = {
    ".pcap": "pcap",
    ".cap": "pcap",
    ".pcapng": "pcapng",
    ".csv": "csv",
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".log": "log",
    ".txt": "log",
    ".json": "jsonl",
}


def detect_format(file_path: str) -> str:
    """Detect file format from extension, with magic-number fallback for pcap files."""
    ext = Path(file_path).suffix.lower()
    if ext in _EXT_MAP:
        fmt = _EXT_MAP[ext]
        if fmt == "pcap":
            try:
                with open(file_path, "rb") as fh:
                    magic = fh.read(4)
                if len(magic) >= 4:
                    m = struct.unpack("<I", magic)[0]
                    if m == _PCAPNG_SHB_TYPE:
                        return "pcapng"
            except OSError:
                pass
        return fmt
    # Try magic number for capture files
    try:
        with open(file_path, "rb") as fh:
            magic = fh.read(4)
        if len(magic) >= 4:
            m = struct.unpack("<I", magic)[0]
            if m in (_PCAP_MAGIC_LE, _PCAP_MAGIC_BE, _PCAP_MAGIC_NS_LE, _PCAP_MAGIC_NS_BE):
                return "pcap"
            if m == _PCAPNG_SHB_TYPE:
                return "pcapng"
    except OSError:
        pass
    return "log"


def create_parser(format_name: str) -> IncrementalParser:
    """Create a parser for the given format."""
    cls = _FORMAT_MAP.get(format_name)
    if cls is None:
        raise ValueError(f"Unknown format: {format_name!r}. Known: {sorted(_FORMAT_MAP)}")
    return cls()
