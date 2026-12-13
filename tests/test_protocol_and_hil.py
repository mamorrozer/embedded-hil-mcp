"""CRC-16, ENV frame, virtual Modbus fault DUT, and capture replay tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from embedded_hil_mcp.protocol import (
    FaultPlan,
    FrameFreshness,
    analyze_env_stream,
    build_frame,
    crc16_ccitt_false,
    crc16_modbus,
    inspect_capture,
    parse_frame,
    replay_capture_verify,
    run_modbus_fault_simulation,
)
from embedded_hil_mcp.protocol.capture import CaptureSession
from embedded_hil_mcp.security import E_ARGUMENT, SecurityError

CAPTURE_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "captures" / "modbus_fault_session.jsonl"


def test_crc16_standard_vectors() -> None:
    assert crc16_modbus(b"123456789") == 0x4B37
    assert crc16_ccitt_false(b"123456789") == 0x29B1


def test_env_frame_assembler_and_sequence_tracker() -> None:
    f1 = build_frame(0xFFFFFFFE, 2534, 6012, 2500, 100325)
    f2 = build_frame(0xFFFFFFFF, 2535, 6013, 2501, 100326)
    f3 = build_frame(0, 2536, 6014, 2502, 100327)
    f4 = build_frame(3, 2537, 6015, 2503, 100328)

    # Fragmented chunks + a bad CRC frame
    stream = f1[:12] + f1[12:] + f2 + f3 + b"ENV,1,1,2500,5000,2500,100000,1,1,DEAD\n" + f4
    res = analyze_env_stream([stream[:20].decode("ascii"), stream[20:].decode("ascii")])
    assert res["valid_count"] == 4
    assert res["rejected_count"] == 1
    assert res["error_counts"]["crc"] == 1
    assert res["sequence_summary"]["wraps"] == 1
    assert res["sequence_summary"]["gap_events"] == 1
    assert res["sequence_summary"]["missing_frames"] == 2

    # Freshness resets across disconnect/connect
    fresh = FrameFreshness()
    fresh.on_frame(100.0, 1000.0)
    fresh.on_disconnect()
    fresh.on_connect()
    state, is_fresh, _ = fresh.evaluate(now_monotonic=100.5, stale_timeout_s=5.0, link_ok=True)
    assert state == "no_data"
    assert is_fresh is False

    # Parsed frame roundtrip
    parsed = parse_frame(f1.strip())
    assert parsed.aht_temperature_c == 25.34


def test_modbus_fault_sim_all_seven_modes_and_loopback() -> None:
    reqs = [{"function": "read_holding", "address": 0, "count": 1} for _ in range(8)]
    plan = FaultPlan(
        exception_at={2: 0x02},
        half_at={3},
        bad_crc_at={4},
        overlong_at={5},
        silent_at={6},
        tear_at={7},
        delay_at={8: 0.05},
    )
    sim = run_modbus_fault_simulation(reqs, fault_plan=plan, transport="in_memory")
    ex = sim["exchanges"]
    assert ex[0]["response"]["registers"] == [1000]
    assert ex[1]["response"]["is_exception"] is True
    assert ex[1]["response"]["exception_name"] == "ILLEGAL_DATA_ADDRESS"
    assert ex[2]["response"]["anomaly"] == "short_or_half_frame"
    assert ex[3]["response"]["anomaly"] == "bad_crc"
    assert ex[4]["response"]["anomaly"] == "overlong_frame"
    assert ex[5]["response"]["silent"] is True
    assert ex[6]["injected_fault"] == "tear"
    assert ex[6]["response"]["registers"] == [1000]
    assert ex[7]["injected_delay_ms"] == 50.0
    assert ex[7]["response"]["registers"] == [1000]

    # Also verify real loopback_tcp transport
    tcp_sim = run_modbus_fault_simulation(reqs[:3], fault_plan=FaultPlan(exception_at={2: 0x06}), transport="loopback_tcp")
    assert tcp_sim["exchanges"][0]["response"]["registers"] == [1000]
    assert tcp_sim["exchanges"][1]["response"]["exception_name"] == "SLAVE_OR_SERVER_BUSY"
    assert tcp_sim["exchanges"][2]["response"]["registers"] == [1000]


def test_capture_inspect_and_loopback_replay() -> None:
    session = CaptureSession.load(CAPTURE_PATH)
    inspected = inspect_capture(session)
    assert inspected["c2s_count"] == 5
    assert inspected["s2c_count"] == 4
    assert inspected["anomaly_count"] >= 2  # exception 0x83/0x02 + silent gap

    replayed = replay_capture_verify(session, speedup=100.0)
    assert replayed["transport"] == "loopback_tcp"
    assert replayed["byte_exact_match"] is True
    assert replayed["received_bytes"] == replayed["expected_bytes"] > 0


def test_modbus_write_multiple_and_invalid_inputs() -> None:
    sim = run_modbus_fault_simulation(
        [
            {"function": "write_multiple", "address": 0, "values": [123, 456]},
            {"function": "read_holding", "address": 0, "count": 2},
        ],
        transport="in_memory",
    )
    assert sim["exchanges"][1]["response"]["registers"] == [123, 456]

    with pytest.raises(SecurityError) as exc_hex:
        run_modbus_fault_simulation([{"raw_hex": "ZZZZ"}])
    assert exc_hex.value.code == E_ARGUMENT

    with pytest.raises(SecurityError) as exc_delay:
        run_modbus_fault_simulation(
            [{"function": "read_holding", "address": 0, "count": 1}],
            fault_plan=FaultPlan(delay_at={1: -0.5}),
        )
    assert exc_delay.value.code == E_ARGUMENT
