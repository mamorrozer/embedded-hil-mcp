"""ASCII ENV sensor telemetry protocol parser, LineAssembler, and SequenceTracker."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional, Sequence, Tuple, Union

from .crc import crc16_ccitt_false, crc16_ccitt_hex

PREFIX = "ENV"
VERSION = 1
FIELD_COUNT = 10
UINT32_MAX = 0xFFFFFFFF
UINT32_MOD = 1 << 32
UINT32_HALF = 1 << 31

TEMP_X100_MIN, TEMP_X100_MAX = -4000, 12500
HUMI_X100_MIN, HUMI_X100_MAX = 0, 10000
PRESSURE_PA_MIN, PRESSURE_PA_MAX = 30000, 110000

_ALLOWED_NEWLINES = (b"\n", b"\r\n")
_INT_RE = re.compile(r"-?[0-9]+")
_CRC_RE = re.compile(r"[0-9A-Fa-f]{4}")

GAP_NOTE = (
    "Sequence discontinuity observed on host side; may be caused by CRC rejection, "
    "UART/USB buffer drop, host scheduling delay, MCU reboot, or sampling jitter — "
    "not proof of sensor packet loss alone."
)
WRAP_NOTE = "Sequence wrapped across uint32 boundary; normal counter rollover, not counted as a gap."
RESYNC_NOTE = "Large backward jump in sequence (likely MCU reboot); baseline resynchronized."

STREAM_OK = "ok"
STREAM_NO_DATA = "no_data"
STREAM_STALE = "stale"
STREAM_DISCONNECTED = "disconnected"


class FrameError(ValueError):
    """Rejected telemetry frame with diagnostic category: crc | format | range | state."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


@dataclass(frozen=True)
class EnvFrame:
    seq: int
    aht_temp_c_x100: int
    aht_humi_pct_x100: int
    bmp_temp_c_x100: int
    bmp_pressure_pa: int
    aht_valid: bool
    bmp_valid: bool

    @property
    def aht_temperature_c(self) -> Optional[float]:
        return self.aht_temp_c_x100 / 100.0 if self.aht_valid else None

    @property
    def aht_relative_humidity(self) -> Optional[float]:
        return self.aht_humi_pct_x100 / 10000.0 if self.aht_valid else None

    @property
    def bmp_temperature_c(self) -> Optional[float]:
        return self.bmp_temp_c_x100 / 100.0 if self.bmp_valid else None

    @property
    def bmp_pressure(self) -> Optional[float]:
        return float(self.bmp_pressure_pa) if self.bmp_valid else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "aht_valid": self.aht_valid,
            "aht_temperature_c": self.aht_temperature_c,
            "aht_relative_humidity": self.aht_relative_humidity,
            "bmp_valid": self.bmp_valid,
            "bmp_temperature_c": self.bmp_temperature_c,
            "bmp_pressure_pa": self.bmp_pressure_pa if self.bmp_valid else None,
        }


@dataclass(frozen=True)
class SeqResult:
    kind: str
    missing: int = 0
    note: str = ""


def _parse_int(token: str, name: str) -> int:
    if not _INT_RE.fullmatch(token):
        raise FrameError("format", f"{name} is not a decimal integer: {token!r}")
    return int(token, 10)


def _parse_flag(token: str, name: str) -> bool:
    if token not in ("0", "1"):
        raise FrameError("state", f"{name} must be '0' or '1', got {token!r}")
    return token == "1"


def _validate_semantics(
    seq: int,
    aht_temp_c_x100: int,
    aht_humi_pct_x100: int,
    bmp_temp_c_x100: int,
    bmp_pressure_pa: int,
    aht_valid: int,
    bmp_valid: int,
) -> Optional[Tuple[str, str]]:
    if not 0 <= seq <= UINT32_MAX:
        return ("range", f"seq out of uint32 range: {seq}")
    if aht_valid not in (0, 1):
        return ("state", f"aht_valid must be 0 or 1: {aht_valid}")
    if bmp_valid not in (0, 1):
        return ("state", f"bmp_valid must be 0 or 1: {bmp_valid}")
    if aht_valid:
        if not TEMP_X100_MIN <= aht_temp_c_x100 <= TEMP_X100_MAX:
            return ("range", f"aht_temp_c_x100 out of range: {aht_temp_c_x100}")
        if not HUMI_X100_MIN <= aht_humi_pct_x100 <= HUMI_X100_MAX:
            return ("range", f"aht_humi_pct_x100 out of range: {aht_humi_pct_x100}")
    if bmp_valid:
        if not TEMP_X100_MIN <= bmp_temp_c_x100 <= TEMP_X100_MAX:
            return ("range", f"bmp_temp_c_x100 out of range: {bmp_temp_c_x100}")
        if not PRESSURE_PA_MIN <= bmp_pressure_pa <= PRESSURE_PA_MAX:
            return ("range", f"bmp_pressure_pa out of range: {bmp_pressure_pa}")
    return None


def parse_frame(line: Union[bytes, bytearray, str]) -> EnvFrame:
    if isinstance(line, (bytes, bytearray)):
        try:
            text = bytes(line).decode("ascii")
        except UnicodeDecodeError as exc:
            raise FrameError("format", "Non-ASCII bytes in frame") from exc
    else:
        text = line

    if not text.isascii():
        raise FrameError("format", "Non-ASCII characters in frame")
    if text.endswith("\r"):
        text = text[:-1]
    if "\n" in text or "\r" in text:
        raise FrameError("format", "Unexpected newline inside frame")

    fields = text.split(",")
    if len(fields) != FIELD_COUNT:
        raise FrameError("format", f"Expected {FIELD_COUNT} fields, got {len(fields)}")

    crc_field = fields[9]
    crc_input = ",".join(fields[:9])
    if not _CRC_RE.fullmatch(crc_field):
        raise FrameError("crc", f"CRC16 field is not 4 hex chars: {crc_field!r}")
    expected = crc16_ccitt_false(crc_input.encode("ascii"))
    if int(crc_field, 16) != expected:
        raise FrameError("crc", f"CRC mismatch: got {crc_field}, expected {expected:04X}")

    if fields[0] != PREFIX:
        raise FrameError("format", f"Expected prefix {PREFIX}, got {fields[0]!r}")
    version = _parse_int(fields[1], "version")
    if version != VERSION:
        raise FrameError("format", f"Unsupported version: {version}")

    seq = _parse_int(fields[2], "seq")
    aht_temp = _parse_int(fields[3], "aht_temp_c_x100")
    aht_humi = _parse_int(fields[4], "aht_humi_pct_x100")
    bmp_temp = _parse_int(fields[5], "bmp_temp_c_x100")
    pressure = _parse_int(fields[6], "bmp_pressure_pa")
    aht_valid = _parse_flag(fields[7], "aht_valid")
    bmp_valid = _parse_flag(fields[8], "bmp_valid")

    violation = _validate_semantics(
        seq, aht_temp, aht_humi, bmp_temp, pressure, int(aht_valid), int(bmp_valid)
    )
    if violation is not None:
        raise FrameError(*violation)

    return EnvFrame(
        seq=seq,
        aht_temp_c_x100=aht_temp,
        aht_humi_pct_x100=aht_humi,
        bmp_temp_c_x100=bmp_temp,
        bmp_pressure_pa=pressure,
        aht_valid=aht_valid,
        bmp_valid=bmp_valid,
    )


def build_frame(
    seq: int,
    aht_temp_c_x100: int,
    aht_humi_pct_x100: int,
    bmp_temp_c_x100: int,
    bmp_pressure_pa: int,
    aht_valid: int = 1,
    bmp_valid: int = 1,
    version: int = VERSION,
    newline: Union[bytes, bytearray] = b"\n",
) -> bytes:
    if isinstance(newline, bytearray):
        newline = bytes(newline)
    if newline not in _ALLOWED_NEWLINES:
        raise ValueError(f"Unsupported newline: {newline!r}")
    if type(version) is not int or version != VERSION:
        raise ValueError(f"Unsupported version: {version!r}")
    violation = _validate_semantics(
        seq, aht_temp_c_x100, aht_humi_pct_x100, bmp_temp_c_x100, bmp_pressure_pa, int(aht_valid), int(bmp_valid)
    )
    if violation is not None:
        raise ValueError(f"[{violation[0]}] {violation[1]}")
    prefix = (
        f"ENV,{version},{seq},{aht_temp_c_x100},{aht_humi_pct_x100},"
        f"{bmp_temp_c_x100},{bmp_pressure_pa},{int(aht_valid)},{int(bmp_valid)}"
    )
    return (prefix + "," + crc16_ccitt_hex(prefix.encode("ascii"))).encode("ascii") + newline


class LineAssembler:
    def __init__(self, max_line_bytes: int = 256) -> None:
        self._buf = bytearray()
        self.max_line_bytes = max_line_bytes

    def feed(self, chunk: bytes) -> Tuple[list[bytes], int]:
        self._buf.extend(chunk)
        lines: list[bytes] = []
        errors = 0
        while True:
            idx = self._buf.find(b"\n")
            if idx < 0:
                break
            if idx > self.max_line_bytes:
                del self._buf[: idx + 1]
                errors += 1
                continue
            raw = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            if raw.endswith(b"\r"):
                raw = raw[:-1]
            lines.append(raw)
        if len(self._buf) > self.max_line_bytes:
            self._buf.clear()
            errors += 1
        return lines, errors

    def reset(self) -> None:
        self._buf.clear()

    @property
    def pending_bytes(self) -> int:
        return len(self._buf)


class SequenceTracker:
    def __init__(self) -> None:
        self._last: Optional[int] = None
        self.accepted = 0
        self.duplicates = 0
        self.gap_events = 0
        self.missing_frames = 0
        self.wraps = 0
        self.resyncs = 0

    def update(self, seq: int) -> SeqResult:
        self.accepted += 1
        if self._last is None:
            self._last = seq
            return SeqResult("first", 0, "Initial sequence baseline")

        prev = self._last
        delta = (seq - prev) & UINT32_MAX
        crossed = (prev + delta) >= UINT32_MOD

        if delta == 0:
            self.duplicates += 1
            return SeqResult("duplicate", 0, "Duplicate sequence")
        if delta == 1:
            self._last = seq
            if crossed:
                self.wraps += 1
                return SeqResult("ok", 0, WRAP_NOTE)
            return SeqResult("ok")
        if delta < UINT32_HALF:
            missing = delta - 1
            self.gap_events += 1
            self.missing_frames += missing
            self._last = seq
            if crossed:
                self.wraps += 1
                return SeqResult("wrap_gap", missing, WRAP_NOTE + " " + GAP_NOTE)
            return SeqResult("gap", missing, GAP_NOTE)

        self.resyncs += 1
        self._last = seq
        return SeqResult("resync", 0, RESYNC_NOTE)


def compute_stream_state(
    *,
    link_ok: bool,
    last_data_monotonic: Optional[float],
    now_monotonic: float,
    stale_timeout_s: float,
) -> Tuple[str, bool, Optional[float]]:
    age = None if last_data_monotonic is None else max(0.0, now_monotonic - last_data_monotonic)
    if not link_ok:
        return STREAM_DISCONNECTED, False, age
    if age is None:
        return STREAM_NO_DATA, False, None
    if age > stale_timeout_s:
        return STREAM_STALE, False, age
    return STREAM_OK, True, age


class FrameFreshness:
    def __init__(self) -> None:
        self._conn_monotonic: Optional[float] = None
        self._conn_epoch: Optional[float] = None

    def reset(self) -> None:
        self._conn_monotonic = None
        self._conn_epoch = None

    def on_connect(self) -> None:
        self.reset()

    def on_disconnect(self) -> None:
        self.reset()

    def on_frame(self, now_monotonic: float, now_epoch: float) -> None:
        self._conn_monotonic = now_monotonic
        self._conn_epoch = now_epoch

    def evaluate(
        self, *, now_monotonic: float, stale_timeout_s: float, link_ok: bool
    ) -> Tuple[str, bool, Optional[float]]:
        return compute_stream_state(
            link_ok=link_ok,
            last_data_monotonic=self._conn_monotonic,
            now_monotonic=now_monotonic,
            stale_timeout_s=stale_timeout_s,
        )


def analyze_env_stream(chunks: Sequence[Union[str, bytes]]) -> dict[str, Any]:
    """Assemble and decode a sequence of UART byte/text chunks into diagnostics."""
    assembler = LineAssembler()
    tracker = SequenceTracker()
    error_counts = {"crc": 0, "format": 0, "range": 0, "state": 0}
    valid_frames: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    seq_events: list[dict[str, Any]] = []

    for chunk in chunks:
        raw_bytes = chunk.encode("utf-8", errors="replace") if isinstance(chunk, str) else bytes(chunk)
        lines, overflow_errs = assembler.feed(raw_bytes)
        error_counts["format"] += overflow_errs
        for line in lines:
            try:
                frame = parse_frame(line)
                seq_res = tracker.update(frame.seq)
                valid_frames.append(frame.to_dict())
                if seq_res.kind not in ("ok", "first"):
                    seq_events.append(
                        {"seq": frame.seq, "kind": seq_res.kind, "missing": seq_res.missing, "note": seq_res.note}
                    )
            except FrameError as exc:
                error_counts[exc.category] = error_counts.get(exc.category, 0) + 1
                rejected.append(
                    {
                        "category": exc.category,
                        "message": str(exc),
                        "raw": line.decode("ascii", errors="replace"),
                    }
                )

    return {
        "valid_count": len(valid_frames),
        "rejected_count": len(rejected),
        "pending_bytes": assembler.pending_bytes,
        "error_counts": error_counts,
        "sequence_summary": {
            "accepted": tracker.accepted,
            "duplicates": tracker.duplicates,
            "gap_events": tracker.gap_events,
            "missing_frames": tracker.missing_frames,
            "wraps": tracker.wraps,
            "resyncs": tracker.resyncs,
            "events": seq_events,
        },
        "frames": valid_frames,
        "rejected": rejected,
    }
