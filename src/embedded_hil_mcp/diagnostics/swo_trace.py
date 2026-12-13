"""Pure-Python ARM CoreSight ITM/DWT SWO binary trace decoder and PC hotspot profiler."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, SecurityError
from .elf_resolver import resolve_elf_address

_PAYLOAD_SIZES = {1: 1, 2: 2, 3: 4}

_EXC_NAMES = {
    1: "Reset",
    2: "NMI",
    3: "HardFault",
    4: "MemManage",
    5: "BusFault",
    6: "UsageFault",
    11: "SVCall",
    12: "DebugMonitor",
    14: "PendSV",
    15: "SysTick",
}

_EXC_ACTIONS = {
    1: "ENTER",
    2: "EXIT",
    3: "RESUME",
}

_DWT_WRAP_BITS = (
    (0, "CPI"),
    (1, "EXC"),
    (2, "SLEEP"),
    (3, "LSU"),
    (4, "FOLD"),
    (5, "CYC"),
)


def _exception_name(exc_num: int) -> str:
    if exc_num in _EXC_NAMES:
        return _EXC_NAMES[exc_num]
    if exc_num >= 16:
        return f"IRQ{exc_num - 16}"
    return f"EXC{exc_num}"


def build_swo_sync() -> bytes:
    return b"\x00\x00\x00\x00\x00\x80"


def build_swo_overflow() -> bytes:
    return b"\x70"


def build_swo_local_timestamp(cycles: int) -> bytes:
    if 1 <= cycles <= 7:
        return bytes([(cycles << 4) & 0x70])
    out = bytearray([0xC0])
    val = max(0, cycles)
    while True:
        chunk = val & 0x7F
        val >>= 7
        if val:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def build_swo_itm_text(port: int, text: str) -> bytes:
    raw = text.encode("utf-8")
    header = ((port & 0x1F) << 3) | 0x01
    out = bytearray()
    for b in raw:
        out.append(header)
        out.append(b)
    return bytes(out)


def build_swo_dwt_exception(exc_num: int, action: str = "ENTER") -> bytes:
    action_map = {"ENTER": 1, "EXIT": 2, "RESUME": 3}
    fn = action_map[action.upper()]
    header = (1 << 3) | 0x04 | 0x02  # disc=1, hardware=1, 2-byte payload
    payload = (fn << 12) | (exc_num & 0x1FF)
    return bytes([header]) + payload.to_bytes(2, "little")


def build_swo_dwt_pc_sample(pc: int | None) -> bytes:
    if pc is None:
        header = (2 << 3) | 0x04 | 0x01  # disc=2, hardware=1, 1-byte sleep
        return bytes([header, 0x00])
    header = (2 << 3) | 0x04 | 0x03  # disc=2, hardware=1, 4-byte PC
    return bytes([header]) + (pc & 0xFFFFFFFF).to_bytes(4, "little")


def decode_swo_trace(
    *,
    trace_path: Path | None = None,
    raw_hex: str | None = None,
    elf_path: Path | None = None,
    console_port: int = 0,
    max_events: int = 200,
) -> dict[str, Any]:
    """Decode an ARM CoreSight ITM/DWT SWO binary stream."""
    if trace_path is None and raw_hex is None:
        raise SecurityError(E_ARGUMENT, "Provide either trace_path or raw_hex.")
    if console_port < 0 or console_port > 31:
        raise SecurityError(E_ARGUMENT, "console_port must be between 0 and 31.")
    if max_events < 1 or max_events > 2000:
        raise SecurityError(E_ARGUMENT, "max_events must be between 1 and 2000.")

    if trace_path is not None:
        try:
            data = trace_path.read_bytes()
        except OSError as exc:
            raise SecurityError(E_ARGUMENT, f"Unable to read SWO trace {trace_path.name}: {exc}") from exc
    else:
        cleaned = str(raw_hex).replace(" ", "").strip()
        if not cleaned or len(cleaned) % 2 != 0:
            raise SecurityError(E_ARGUMENT, "raw_hex must be a non-empty even-length hex string.")
        try:
            data = bytes.fromhex(cleaned)
        except ValueError as exc:
            raise SecurityError(E_ARGUMENT, f"Invalid SWO raw_hex: {exc}") from exc

    if not data:
        raise SecurityError(E_ARGUMENT, "SWO trace stream is empty.")

    n = len(data)
    idx = 0
    sync_count = 0
    overflow_count = 0
    timestamp_packets = 0
    cumulative_cycles = 0
    truncated_tail_bytes = 0
    unknown_headers = 0

    itm_buffers: dict[int, bytearray] = {}
    itm_packet_counts: Counter[int] = Counter()
    exception_events: list[dict[str, Any]] = []
    event_wraps: list[str] = []
    pc_samples: Counter[int] = Counter()
    sleep_samples = 0
    anomalies: list[str] = []

    while idx < n:
        # 1. Detect Sync packet (5+ zero bytes followed by 0x80)
        if data[idx] == 0x00:
            zero_run = 0
            j = idx
            while j < n and data[j] == 0x00:
                zero_run += 1
                j += 1
            if zero_run >= 5 and j < n and data[j] == 0x80:
                sync_count += 1
                idx = j + 1
                continue
            idx += 1
            continue

        header = data[idx]
        idx += 1

        # 2. Overflow packet
        if header == 0x70:
            overflow_count += 1
            anomalies.append(f"itm_overflow_at_offset_{idx - 1}")
            continue

        # 3. Local Timestamp packets (low nibble == 0)
        if (header & 0x0F) == 0x00:
            if (header & 0x80) == 0x00:
                # LTS2: 3-bit immediate delta
                delta = (header >> 4) & 0x07
                timestamp_packets += 1
                cumulative_cycles += delta
                continue
            # LTS1: variable continuation bytes (1..4)
            ts_val = 0
            shift = 0
            cont_count = 0
            terminated = False
            while idx < n and cont_count < 4:
                b = data[idx]
                idx += 1
                cont_count += 1
                ts_val |= (b & 0x7F) << shift
                shift += 7
                if not (b & 0x80):
                    terminated = True
                    break
            if not terminated:
                truncated_tail_bytes = n - (idx - cont_count - 1)
                anomalies.append("truncated_timestamp_packet")
                break
            timestamp_packets += 1
            cumulative_cycles += ts_val
            continue

        ss = header & 0x03
        if ss == 0:
            unknown_headers += 1
            continue

        payload_len = _PAYLOAD_SIZES[ss]
        if idx + payload_len > n:
            truncated_tail_bytes = n - (idx - 1)
            anomalies.append(f"truncated_packet_tail:{truncated_tail_bytes}_bytes")
            break

        payload = data[idx : idx + payload_len]
        idx += payload_len
        is_hw = bool(header & 0x04)
        channel = (header >> 3) & 0x1F

        if not is_hw:
            # 4. ITM Software Stimulus Port
            itm_packet_counts[channel] += 1
            buf = itm_buffers.setdefault(channel, bytearray())
            buf.extend(payload)
        else:
            # 5. DWT Hardware Source
            if channel == 0 and payload_len == 1:
                flags_val = payload[0]
                for bit, flag_name in _DWT_WRAP_BITS:
                    if flags_val & (1 << bit):
                        event_wraps.append(flag_name)
            elif channel == 1 and payload_len == 2:
                raw_exc = int.from_bytes(payload, "little")
                exc_num = raw_exc & 0x1FF
                fn = (raw_exc >> 12) & 0x03
                action = _EXC_ACTIONS.get(fn, f"FN_{fn}")
                if len(exception_events) < max_events:
                    exception_events.append(
                        {
                            "exception_number": exc_num,
                            "name": _exception_name(exc_num),
                            "action": action,
                            "cycles": cumulative_cycles,
                        }
                    )
            elif channel == 2:
                if payload_len == 1 and payload[0] == 0x00:
                    sleep_samples += 1
                elif payload_len == 4:
                    pc_val = int.from_bytes(payload, "little")
                    pc_samples[pc_val] += 1

    itm_ports = {
        str(port): {
            "packets": itm_packet_counts[port],
            "bytes": len(buf),
            "text": buf.decode("utf-8", errors="replace"),
        }
        for port, buf in sorted(itm_buffers.items())
    }
    console_text = itm_buffers.get(console_port, bytearray()).decode("utf-8", errors="replace")

    total_pc_samples = sum(pc_samples.values()) + sleep_samples
    pc_hotspots: list[dict[str, Any]] = []
    for pc_addr, count in pc_samples.most_common(20):
        pct = round((count / total_pc_samples) * 100.0, 2) if total_pc_samples > 0 else 0.0
        entry: dict[str, Any] = {
            "address": f"0x{pc_addr:08X}",
            "samples": count,
            "pct": pct,
        }
        if elf_path is not None:
            resolved = resolve_elf_address(elf_path, pc_addr)
            if resolved.get("symbol"):
                entry["function"] = resolved["symbol"]["name"]
            if resolved.get("source_location"):
                entry["source_location"] = resolved["source_location"]
        pc_hotspots.append(entry)

    return {
        "stream_bytes": n,
        "sync_count": sync_count,
        "overflow_count": overflow_count,
        "timestamp_packets": timestamp_packets,
        "cumulative_timestamp_cycles": cumulative_cycles,
        "truncated_tail_bytes": truncated_tail_bytes,
        "unknown_headers": unknown_headers,
        "console_port": console_port,
        "console_text": console_text,
        "itm_ports": itm_ports,
        "dwt": {
            "exception_event_count": len(exception_events),
            "exception_events": exception_events,
            "event_counter_wraps": event_wraps,
            "total_pc_samples": total_pc_samples,
            "sleep_samples": sleep_samples,
            "pc_hotspots": pc_hotspots,
        },
        "anomalies": anomalies,
    }
