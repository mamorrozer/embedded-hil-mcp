"""Pure-Python CAN 2.0, CAN-FD, CANopen (EMCY/SDO/NMT/Heartbeat), and SocketCAN error frame decoder."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Sequence

from ..security.errors import E_ARGUMENT, SecurityError

CANFD_VALID_LENGTHS = {0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64}

_CANDUMP_RE = re.compile(
    r"^\s*(?:\((?P<ts>[0-9]+(?:\.[0-9]+)?)\)\s+)?(?P<iface>\S+)\s+"
    r"(?P<can_id>[0-9A-Fa-f]{3,8})#(?P<fd>#(?P<flags>[0-9A-Fa-f]))?(?P<data>[0-9A-Fa-f]*)\s*$"
)

# SocketCAN CAN_ERR_FLAG (bit 29) & error classes
CAN_EFF_FLAG = 0x80000000
CAN_RTR_FLAG = 0x40000000
CAN_ERR_FLAG = 0x20000000
CAN_SFF_MASK = 0x000007FF
CAN_EFF_MASK = 0x1FFFFFFF

SOCKETCAN_ERR_CLASSES = {
    0x00000001: "ERR_TX_TIMEOUT",
    0x00000002: "ERR_LOSTARB",
    0x00000004: "ERR_CRTL",
    0x00000008: "ERR_PROT",
    0x00000010: "ERR_TRX",
    0x00000020: "ERR_ACK",
    0x00000040: "ERR_BUSOFF",
    0x00000080: "ERR_BUSERROR",
    0x00000100: "ERR_RESTARTED",
}

SOCKETCAN_CRTL_BITS = {
    0x01: "RX_OVERFLOW",
    0x02: "TX_OVERFLOW",
    0x04: "RX_WARNING",
    0x08: "TX_WARNING",
    0x10: "RX_PASSIVE",
    0x20: "TX_PASSIVE",
    0x40: "ACTIVE",
}

SOCKETCAN_PROT_BITS = {
    0x01: "BIT",
    0x02: "FORM",
    0x04: "STUFF",
    0x08: "BIT0",
    0x10: "BIT1",
    0x20: "OVERLOAD",
    0x40: "ACTIVE",
    0x80: "TX",
}

EMCY_ERROR_CODES = {
    0x0000: "Error Reset / No Error",
    0x1000: "Generic Error",
    0x2000: "Current",
    0x2310: "Continuous Over-Current",
    0x3110: "Mains Over-Voltage",
    0x3210: "DC-Link Over-Voltage",
    0x3220: "DC-Link Under-Voltage",
    0x4210: "Excess Temperature (Device)",
    0x5000: "Device Hardware",
    0x6100: "Internal Software",
    0x7120: "Motor Fault",
    0x8110: "CAN Overrun (Objects Lost)",
    0x8120: "CAN in Error Passive Mode",
    0x8130: "Life Guard / Heartbeat Error",
    0x8140: "Recovered from Bus Off",
    0x8210: "PDO Not Processed Due to Length Error",
    0x8220: "PDO Length Exceeded",
    0xFF00: "Manufacturer-Specific Error",
}

ERROR_REG_BITS = {
    0x01: "GENERIC",
    0x02: "CURRENT",
    0x04: "VOLTAGE",
    0x08: "TEMPERATURE",
    0x10: "COMMUNICATION",
    0x20: "DEVICE_PROFILE",
    0x80: "MANUFACTURER",
}

SDO_ABORT_CODES = {
    0x05030000: "Toggle bit not alternated",
    0x05040000: "SDO protocol timed out",
    0x05040001: "Client/server command specifier not valid or unknown",
    0x05040005: "Out of memory",
    0x06010000: "Unsupported access to an object",
    0x06010001: "Attempt to read a write-only object",
    0x06010002: "Attempt to write a read-only object",
    0x06020000: "Object does not exist in the object dictionary",
    0x06040041: "Object cannot be mapped to the PDO",
    0x06040042: "Number and length of objects exceed PDO length",
    0x06070010: "Data type does not match, length of service parameter does not match",
    0x06090011: "Sub-index does not exist",
    0x06090030: "Invalid value for parameter",
    0x06090031: "Value of parameter written too high",
    0x06090032: "Value of parameter written too low",
    0x08000000: "General error",
    0x08000020: "Data cannot be transferred or stored to the application",
    0x08000022: "Data cannot be transferred or stored due to present device state",
}

NMT_COMMANDS = {
    0x01: "START_REMOTE_NODE",
    0x02: "STOP_REMOTE_NODE",
    0x80: "ENTER_PRE_OPERATIONAL",
    0x81: "RESET_NODE",
    0x82: "RESET_COMMUNICATION",
}

HEARTBEAT_STATES = {
    0x00: "BOOTUP",
    0x04: "STOPPED",
    0x05: "OPERATIONAL",
    0x7F: "PRE_OPERATIONAL",
}


def _parse_can_id(raw_id: Any) -> int:
    if isinstance(raw_id, bool):
        raise SecurityError(E_ARGUMENT, "CAN id cannot be boolean.")
    if isinstance(raw_id, int):
        return raw_id
    if isinstance(raw_id, str):
        s = raw_id.strip()
        try:
            return int(s, 16) if all(c in "0123456789abcdefABCDEF" for c in s) and not s.startswith("0x") else int(s, 0)
        except ValueError as exc:
            raise SecurityError(E_ARGUMENT, f"Invalid CAN id: {raw_id!r}") from exc
    raise SecurityError(E_ARGUMENT, f"Invalid CAN id type: {type(raw_id).__name__}")


def _parse_payload_bytes(raw: dict[str, Any]) -> bytes:
    if "data_hex" in raw and raw["data_hex"] is not None:
        hex_str = str(raw["data_hex"]).replace(" ", "").strip()
        if len(hex_str) % 2 != 0:
            raise SecurityError(E_ARGUMENT, f"Odd-length CAN data_hex: {hex_str!r}")
        try:
            return bytes.fromhex(hex_str)
        except ValueError as exc:
            raise SecurityError(E_ARGUMENT, f"Invalid CAN data_hex {hex_str!r}: {exc}") from exc
    if "data" in raw and raw["data"] is not None:
        if isinstance(raw["data"], list):
            try:
                return bytes(int(b) & 0xFF for b in raw["data"])
            except (TypeError, ValueError) as exc:
                raise SecurityError(E_ARGUMENT, f"Invalid CAN data byte list: {exc}") from exc
        if isinstance(raw["data"], str):
            hex_str = raw["data"].replace(" ", "").strip()
            try:
                return bytes.fromhex(hex_str)
            except ValueError as exc:
                raise SecurityError(E_ARGUMENT, f"Invalid CAN data string {hex_str!r}: {exc}") from exc
    return b""


def load_can_capture(path: Path) -> list[dict[str, Any]]:
    """Load CAN/CAN-FD frames from a JSONL or candump text file."""
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise SecurityError(E_ARGUMENT, f"Malformed or unreadable CAN capture {path.name}: {exc}") from exc

    frames: list[dict[str, Any]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SecurityError(E_ARGUMENT, f"Malformed JSONL at line {lineno}: {exc}") from exc
            if not isinstance(obj, dict):
                raise SecurityError(E_ARGUMENT, f"CAN capture line {lineno} must be a JSON object.")
            frames.append(obj)
            continue

        m = _CANDUMP_RE.match(line)
        if not m:
            raise SecurityError(E_ARGUMENT, f"Unrecognized CAN capture line {lineno}: {line[:80]!r}")
        can_id_str = m.group("can_id")
        can_id = int(can_id_str, 16)
        is_fd = m.group("fd") is not None
        flags_val = int(m.group("flags"), 16) if m.group("flags") else 0
        data_hex = m.group("data") or ""
        if len(data_hex) % 2 != 0:
            raise SecurityError(E_ARGUMENT, f"Odd-length candump hex at line {lineno}.")
        frame_dict: dict[str, Any] = {
            "id": f"0x{can_id:X}",
            "is_extended": len(can_id_str) > 3 and not bool(can_id & CAN_ERR_FLAG),
            "is_fd": is_fd,
            "is_error_frame": bool(can_id & CAN_ERR_FLAG),
            "brs": bool(flags_val & 0x01),
            "esi": bool(flags_val & 0x02),
            "data_hex": data_hex,
        }
        if m.group("ts"):
            frame_dict["t"] = float(m.group("ts"))
        frames.append(frame_dict)

    if not frames:
        raise SecurityError(E_ARGUMENT, f"CAN capture {path.name} contains no frames.")
    return frames


def _decode_socketcan_error(arb_id: int, data: bytes) -> dict[str, Any]:
    err_mask = arb_id & ~CAN_EFF_FLAG & ~CAN_ERR_FLAG
    classes = [name for bit, name in SOCKETCAN_ERR_CLASSES.items() if err_mask & bit]
    crtl_flags = [name for bit, name in SOCKETCAN_CRTL_BITS.items() if len(data) > 1 and (data[1] & bit)]
    prot_flags = [name for bit, name in SOCKETCAN_PROT_BITS.items() if len(data) > 2 and (data[2] & bit)]
    return {
        "protocol": "socketcan_error",
        "error_classes": classes,
        "controller_status": crtl_flags,
        "protocol_violations": prot_flags,
        "tx_err_counter": data[6] if len(data) > 6 else None,
        "rx_err_counter": data[7] if len(data) > 7 else None,
        "bus_off": bool(err_mask & 0x00000040),
    }


def _decode_canopen(cob_id: int, data: bytes) -> dict[str, Any]:
    func_code = (cob_id >> 7) & 0xF
    node_id = cob_id & 0x7F

    if cob_id == 0x000 and len(data) >= 2:
        cmd = data[0]
        return {
            "protocol": "canopen_nmt",
            "command": NMT_COMMANDS.get(cmd, f"UNKNOWN_0x{cmd:02X}"),
            "target_node": data[1],
        }
    if cob_id == 0x080 and len(data) == 0:
        return {"protocol": "canopen_sync"}
    if func_code == 0x1 and node_id != 0 and len(data) >= 3:
        err_code = int.from_bytes(data[0:2], "little")
        err_reg = data[2]
        reg_flags = [name for bit, name in ERROR_REG_BITS.items() if err_reg & bit]
        return {
            "protocol": "canopen_emcy",
            "node_id": node_id,
            "error_code": f"0x{err_code:04X}",
            "error_meaning": EMCY_ERROR_CODES.get(err_code, "Unknown / Manufacturer-specific"),
            "error_register": f"0x{err_reg:02X}",
            "error_register_flags": reg_flags,
            "manufacturer_bytes": data[3:8].hex(),
        }
    if func_code in (0x3, 0x5, 0x7, 0x9):
        pdo_num = {0x3: "TPDO1", 0x5: "TPDO2", 0x7: "TPDO3", 0x9: "TPDO4"}[func_code]
        return {"protocol": "canopen_pdo", "pdo": pdo_num, "node_id": node_id, "payload_len": len(data)}
    if func_code in (0x4, 0x6, 0x8, 0xA):
        pdo_num = {0x4: "RPDO1", 0x6: "RPDO2", 0x8: "RPDO3", 0xA: "RPDO4"}[func_code]
        return {"protocol": "canopen_pdo", "pdo": pdo_num, "node_id": node_id, "payload_len": len(data)}
    if func_code in (0xB, 0xC) and len(data) >= 4:
        direction = "SDO_TX" if func_code == 0xB else "SDO_RX"
        cs = data[0]
        index = int.from_bytes(data[1:3], "little")
        subindex = data[3]
        if cs == 0x80 and len(data) >= 8:
            abort_code = int.from_bytes(data[4:8], "little")
            return {
                "protocol": "canopen_sdo_abort",
                "direction": direction,
                "node_id": node_id,
                "index": f"0x{index:04X}",
                "subindex": subindex,
                "abort_code": f"0x{abort_code:08X}",
                "abort_meaning": SDO_ABORT_CODES.get(abort_code, "Unknown SDO abort code"),
            }
        return {
            "protocol": "canopen_sdo",
            "direction": direction,
            "node_id": node_id,
            "command_specifier": f"0x{cs:02X}",
            "index": f"0x{index:04X}",
            "subindex": subindex,
        }
    if func_code == 0xE and len(data) >= 1:
        state_byte = data[0] & 0x7F
        return {
            "protocol": "canopen_heartbeat",
            "node_id": node_id,
            "state": HEARTBEAT_STATES.get(state_byte, f"UNKNOWN_0x{state_byte:02X}"),
        }
    return {"protocol": "raw_can"}


def decode_can_fault_frames(frames: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Decode CAN 2.0 / CAN-FD / CANopen / SocketCAN error frames and flag bus anomalies."""
    if not frames:
        raise SecurityError(E_ARGUMENT, "frames must be a non-empty list.")

    decoded_frames: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []

    classic_frames = 0
    fd_frames = 0
    error_frames = 0
    emcy_frames = 0
    sdo_aborts = 0
    esi_passive_frames = 0
    dlc_mismatches = 0
    bus_off_detected = False

    for idx, raw in enumerate(frames):
        if not isinstance(raw, dict):
            raise SecurityError(E_ARGUMENT, f"Frame {idx} must be an object.")
        if "id" not in raw:
            raise SecurityError(E_ARGUMENT, f"Frame {idx} is missing 'id'.")

        raw_id = _parse_can_id(raw["id"])
        is_extended = bool(raw.get("is_extended", False)) or bool(raw_id & CAN_EFF_FLAG)
        is_error_frame = bool(raw.get("is_error_frame", False)) or bool(raw_id & CAN_ERR_FLAG)
        is_fd = bool(raw.get("is_fd", False))
        brs = bool(raw.get("brs", False))
        esi = bool(raw.get("esi", False))
        data = _parse_payload_bytes(raw)
        declared_dlc = raw.get("dlc")

        if not is_error_frame:
            arb_id = raw_id & (CAN_EFF_MASK if is_extended else CAN_SFF_MASK)
            if not is_extended and (raw_id & ~CAN_EFF_FLAG & ~CAN_RTR_FLAG) > CAN_SFF_MASK and not raw.get("is_extended"):
                arb_id = raw_id & CAN_EFF_MASK
                is_extended = True
        else:
            arb_id = raw_id

        if is_fd:
            fd_frames += 1
        else:
            classic_frames += 1

        frame_anomalies: list[str] = []
        if is_fd:
            if len(data) not in CANFD_VALID_LENGTHS:
                frame_anomalies.append(f"invalid_canfd_length:{len(data)}")
        else:
            if len(data) > 8:
                frame_anomalies.append(f"classic_can_length_exceeds_8:{len(data)}")
            if brs or esi:
                frame_anomalies.append("fd_flags_set_on_classic_frame")

        if declared_dlc is not None:
            dlc_int = int(declared_dlc)
            if not is_fd and dlc_int != len(data):
                dlc_mismatches += 1
                frame_anomalies.append(f"dlc_mismatch:dlc={dlc_int},len={len(data)}")

        if is_fd and esi:
            esi_passive_frames += 1
            frame_anomalies.append("canfd_esi_error_passive")

        if is_error_frame:
            error_frames += 1
            decoded = _decode_socketcan_error(arb_id, data)
            if decoded["bus_off"]:
                bus_off_detected = True
            frame_anomalies.append("socketcan_error_frame")
        elif not is_extended:
            decoded = _decode_canopen(arb_id, data)
            if decoded.get("protocol") == "canopen_emcy":
                emcy_frames += 1
                frame_anomalies.append(f"canopen_emcy:{decoded['error_code']}")
            elif decoded.get("protocol") == "canopen_sdo_abort":
                sdo_aborts += 1
                frame_anomalies.append(f"canopen_sdo_abort:{decoded['abort_code']}")
        else:
            decoded = {"protocol": "raw_extended_can"}

        for fa in frame_anomalies:
            anomalies.append({"frame_index": idx, "id": f"0x{arb_id:X}", "type": fa})

        decoded_frames.append(
            {
                "index": idx,
                "t": raw.get("t"),
                "id": f"0x{arb_id:08X}" if is_extended or is_error_frame else f"0x{arb_id:03X}",
                "is_extended": is_extended,
                "is_fd": is_fd,
                "brs": brs,
                "esi": esi,
                "length": len(data),
                "data_hex": data.hex(),
                "decoded": decoded,
                "anomalies": frame_anomalies,
            }
        )

    recommendations: list[str] = []
    if bus_off_detected:
        recommendations.append(
            "Bus-Off detected: inspect CAN transceiver termination (120 ohm), bit-timing/SJW, and bus short circuits."
        )
    if esi_passive_frames:
        recommendations.append(
            "CAN-FD ESI=1 observed: transmitting node is in Error Passive state; check BRS data-phase timing/transceiver delay."
        )
    if emcy_frames:
        recommendations.append(
            "CANopen EMCY frames present: inspect error_code and manufacturer_bytes on the reporting node_id."
        )
    if sdo_aborts:
        recommendations.append(
            "CANopen SDO aborts observed: verify OD index/subindex, access rights, and node NMT state."
        )
    if dlc_mismatches:
        recommendations.append(
            "Classic CAN DLC mismatch detected: verify frame parser or gateway DLC-to-length clamping."
        )

    return {
        "frame_count": len(decoded_frames),
        "summary": {
            "classic_frames": classic_frames,
            "fd_frames": fd_frames,
            "error_frames": error_frames,
            "emcy_frames": emcy_frames,
            "sdo_aborts": sdo_aborts,
            "esi_passive_frames": esi_passive_frames,
            "dlc_mismatches": dlc_mismatches,
            "bus_off_detected": bus_off_detected,
        },
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "recommendations": recommendations,
        "decoded_frames": decoded_frames,
    }
