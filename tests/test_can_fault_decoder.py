"""Tests for CAN 2.0 / CAN-FD / CANopen / SocketCAN fault frame decoding."""

from __future__ import annotations

from pathlib import Path

import pytest

from embedded_hil_mcp.protocol import decode_can_fault_frames, load_can_capture
from embedded_hil_mcp.security import E_ARGUMENT, SecurityError

CAN_CAPTURE = Path(__file__).resolve().parent.parent / "fixtures" / "captures" / "can_fault_session.jsonl"


def test_decode_can_fault_session_jsonl() -> None:
    frames = load_can_capture(CAN_CAPTURE)
    res = decode_can_fault_frames(frames)
    assert res["frame_count"] == 7
    summary = res["summary"]
    assert summary["classic_frames"] == 6
    assert summary["fd_frames"] == 1
    assert summary["error_frames"] == 1
    assert summary["emcy_frames"] == 1
    assert summary["sdo_aborts"] == 1
    assert summary["esi_passive_frames"] == 1
    assert summary["dlc_mismatches"] == 1
    assert summary["bus_off_detected"] is True
    assert len(res["recommendations"]) >= 4

    decoded = res["decoded_frames"]
    assert decoded[0]["decoded"]["protocol"] == "canopen_heartbeat"
    assert decoded[0]["decoded"]["state"] == "OPERATIONAL"
    assert decoded[2]["decoded"]["protocol"] == "canopen_sdo_abort"
    assert decoded[2]["decoded"]["abort_code"] == "0x06020000"
    assert decoded[3]["decoded"]["protocol"] == "canopen_emcy"
    assert decoded[3]["decoded"]["error_code"] == "0x4210"
    assert "TEMPERATURE" in decoded[3]["decoded"]["error_register_flags"]
    assert decoded[6]["decoded"]["protocol"] == "socketcan_error"
    assert "ERR_BUSOFF" in decoded[6]["decoded"]["error_classes"]
    assert "ERR_ACK" in decoded[6]["decoded"]["error_classes"]


def test_decode_candump_text_format(tmp_path: Path) -> None:
    candump = tmp_path / "bus.log"
    candump.write_text(
        "\n".join(
            [
                "(1700000000.100) can0 000#8100",
                "(1700000000.200) can0 281##30102030405060708090A0B0C",
                "(1700000000.300) can0 20000004#0010000000000000",
            ]
        ),
        encoding="utf-8",
    )
    frames = load_can_capture(candump)
    res = decode_can_fault_frames(frames)
    assert res["frame_count"] == 3
    assert res["decoded_frames"][0]["decoded"]["command"] == "RESET_NODE"
    assert res["decoded_frames"][1]["is_fd"] is True
    assert res["decoded_frames"][1]["brs"] is True
    assert res["decoded_frames"][1]["esi"] is True
    assert "RX_PASSIVE" in res["decoded_frames"][2]["decoded"]["controller_status"]


def test_can_invalid_inputs_rejected() -> None:
    with pytest.raises(SecurityError) as exc:
        decode_can_fault_frames([])
    assert exc.value.code == E_ARGUMENT

    with pytest.raises(SecurityError) as exc_bad_hex:
        decode_can_fault_frames([{"id": "0x123", "data_hex": "ZZ"}])
    assert exc_bad_hex.value.code == E_ARGUMENT
