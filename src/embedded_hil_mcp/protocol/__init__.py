"""Protocol parsers, CRC-16, virtual Modbus DUT, and capture replay exports."""

from .can_fault import decode_can_fault_frames, load_can_capture
from .capture import CaptureFrame, CaptureSession, inspect_capture, replay_capture_verify
from .crc import crc16_ccitt_false, crc16_ccitt_hex, crc16_modbus
from .env_frame import (
    EnvFrame,
    FrameError,
    FrameFreshness,
    LineAssembler,
    SeqResult,
    SequenceTracker,
    analyze_env_stream,
    build_frame,
    compute_stream_state,
    parse_frame,
)
from .modbus_dut import (
    EXCEPTION_NAMES,
    FaultInjector,
    FaultPlan,
    ModbusRTUDevice,
    build_read_holding_request,
    build_write_single_request,
    parse_modbus_rtu_frame,
    run_modbus_fault_simulation,
    with_crc,
)

__all__ = [
    "CaptureFrame",
    "CaptureSession",
    "EXCEPTION_NAMES",
    "EnvFrame",
    "FaultInjector",
    "FaultPlan",
    "FrameError",
    "FrameFreshness",
    "LineAssembler",
    "ModbusRTUDevice",
    "SeqResult",
    "SequenceTracker",
    "analyze_env_stream",
    "build_frame",
    "build_read_holding_request",
    "build_write_single_request",
    "compute_stream_state",
    "crc16_ccitt_false",
    "crc16_ccitt_hex",
    "crc16_modbus",
    "decode_can_fault_frames",
    "inspect_capture",
    "load_can_capture",
    "parse_frame",
    "parse_modbus_rtu_frame",
    "replay_capture_verify",
    "run_modbus_fault_simulation",
    "with_crc",
]
