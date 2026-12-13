"""Tests for ARM CoreSight ITM/DWT SWO binary trace decoding and ELF PC hotspot profiling."""

from __future__ import annotations

from pathlib import Path

import pytest

from embedded_hil_mcp.diagnostics import decode_swo_trace
from embedded_hil_mcp.security import E_ARGUMENT, SecurityError

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
SWO_BIN = FIXTURES_DIR / "traces" / "cortexm_swo_sample.bin"
ELF_PATH = FIXTURES_DIR / "elf" / "fault_demo.elf"


def test_decode_swo_binary_fixture_with_elf_hotspots() -> None:
    res = decode_swo_trace(trace_path=SWO_BIN, elf_path=ELF_PATH)
    assert res["sync_count"] == 1
    assert res["overflow_count"] == 1
    assert res["timestamp_packets"] == 2
    assert res["cumulative_timestamp_cycles"] == 1205
    assert res["console_text"] == "BOOT OK\nDIV0_TEST\n"

    dwt = res["dwt"]
    assert dwt["exception_event_count"] == 5
    exc_names = [(e["name"], e["action"]) for e in dwt["exception_events"]]
    assert ("SysTick", "ENTER") in exc_names
    assert ("IRQ16", "ENTER") in exc_names
    assert ("HardFault", "ENTER") in exc_names

    assert dwt["total_pc_samples"] == 4
    assert dwt["sleep_samples"] == 1
    hotspots = dwt["pc_hotspots"]
    assert hotspots[0]["function"] == "trigger_div_by_zero"
    assert hotspots[0]["samples"] == 2
    assert hotspots[0]["source_location"]["file"] == "fault_demo.c"


def test_decode_swo_raw_hex_and_truncated_tail() -> None:
    # ITM port 1 "Hi" + trailing truncated 4-byte PC sample header
    raw_hex = "0948096917AABB"
    res = decode_swo_trace(raw_hex=raw_hex, console_port=1)
    assert res["console_text"] == "Hi"
    assert res["truncated_tail_bytes"] == 3
    assert any("truncated_packet_tail" in a for a in res["anomalies"])


def test_decode_swo_invalid_inputs() -> None:
    with pytest.raises(SecurityError) as exc_empty:
        decode_swo_trace()
    assert exc_empty.value.code == E_ARGUMENT

    with pytest.raises(SecurityError) as exc_hex:
        decode_swo_trace(raw_hex="ABC")
    assert exc_hex.value.code == E_ARGUMENT
