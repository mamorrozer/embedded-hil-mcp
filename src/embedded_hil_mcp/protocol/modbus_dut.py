"""Virtual Modbus RTU DUT with programmable fault injection (in-memory & loopback TCP)."""

from __future__ import annotations

import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from ..security.errors import E_ARGUMENT, SecurityError
from .crc import crc16_modbus

EXCEPTION_ILLEGAL_FUNCTION = 0x01
EXCEPTION_ILLEGAL_DATA_ADDRESS = 0x02
EXCEPTION_ILLEGAL_DATA_VALUE = 0x03
EXCEPTION_SLAVE_FAILURE = 0x04
EXCEPTION_ACKNOWLEDGE = 0x05
EXCEPTION_SLAVE_BUSY = 0x06

FUNC_READ_HOLDING = 0x03
FUNC_READ_INPUT = 0x04
FUNC_WRITE_SINGLE = 0x06
FUNC_WRITE_MULTIPLE = 0x10

EXCEPTION_NAMES = {
    EXCEPTION_ILLEGAL_FUNCTION: "ILLEGAL_FUNCTION",
    EXCEPTION_ILLEGAL_DATA_ADDRESS: "ILLEGAL_DATA_ADDRESS",
    EXCEPTION_ILLEGAL_DATA_VALUE: "ILLEGAL_DATA_VALUE",
    EXCEPTION_SLAVE_FAILURE: "SLAVE_OR_SERVER_FAILURE",
    EXCEPTION_ACKNOWLEDGE: "ACKNOWLEDGE",
    EXCEPTION_SLAVE_BUSY: "SLAVE_OR_SERVER_BUSY",
}


def with_crc(body: bytes) -> bytes:
    return body + struct.pack("<H", crc16_modbus(body))


def build_read_holding_request(unit: int, addr: int, count: int) -> bytes:
    return with_crc(bytes([unit, FUNC_READ_HOLDING]) + struct.pack(">HH", addr, count))


def build_write_single_request(unit: int, addr: int, value: int) -> bytes:
    return with_crc(bytes([unit, FUNC_WRITE_SINGLE]) + struct.pack(">HH", addr, value))


@dataclass
class FaultPlan:
    """1-indexed request fault injection plan."""

    exception_at: dict[int, int] = field(default_factory=dict)
    half_at: set[int] = field(default_factory=set)
    bad_crc_at: set[int] = field(default_factory=set)
    overlong_at: set[int] = field(default_factory=set)
    silent_at: set[int] = field(default_factory=set)
    tear_at: set[int] = field(default_factory=set)
    delay_at: dict[int, float] = field(default_factory=dict)
    simulate_realtime_delays: bool = False


class ModbusRTUDevice:
    """Virtual Modbus RTU slave holding/input register table."""

    def __init__(self, unit: int = 1, holding_size: int = 64, input_size: int = 64) -> None:
        self.unit = unit
        self.holding = [1000 + i if i < 8 else 0 for i in range(holding_size)]
        self.input = [2000 + i if i < 8 else 0 for i in range(input_size)]

    def handle(self, request: bytes) -> Optional[bytes]:
        if len(request) < 4:
            return None
        body, crc_bytes = request[:-2], request[-2:]
        if crc16_modbus(body) != struct.unpack("<H", crc_bytes)[0]:
            return None
        unit = request[0]
        if unit != self.unit and unit != 0:
            return None
        func = request[1]
        if func == FUNC_READ_HOLDING:
            return self._read(request, self.holding)
        if func == FUNC_READ_INPUT:
            return self._read(request, self.input)
        if func == FUNC_WRITE_SINGLE:
            return self._write_single(request)
        if func == FUNC_WRITE_MULTIPLE:
            return self._write_multiple(request)
        return self._exception(func, EXCEPTION_ILLEGAL_FUNCTION)

    def _read(self, request: bytes, table: list[int]) -> Optional[bytes]:
        if len(request) < 8:
            return None
        addr, count = struct.unpack(">HH", request[2:6])
        if count < 1 or count > 125:
            return self._exception(request[1], EXCEPTION_ILLEGAL_DATA_VALUE)
        if addr + count > len(table):
            return self._exception(request[1], EXCEPTION_ILLEGAL_DATA_ADDRESS)
        payload = b"".join(struct.pack(">H", table[addr + i]) for i in range(count))
        return with_crc(bytes([self.unit, request[1], len(payload)]) + payload)

    def _write_single(self, request: bytes) -> Optional[bytes]:
        if len(request) < 8:
            return None
        addr, value = struct.unpack(">HH", request[2:6])
        if addr >= len(self.holding):
            return self._exception(request[1], EXCEPTION_ILLEGAL_DATA_ADDRESS)
        self.holding[addr] = value
        return with_crc(request[:6])

    def _write_multiple(self, request: bytes) -> Optional[bytes]:
        if len(request) < 9:
            return None
        addr, count, byte_count = struct.unpack(">HHB", request[2:7])
        if addr + count > len(self.holding):
            return self._exception(request[1], EXCEPTION_ILLEGAL_DATA_ADDRESS)
        if byte_count != count * 2:
            return self._exception(request[1], EXCEPTION_ILLEGAL_DATA_VALUE)
        for i in range(count):
            off = 7 + i * 2
            self.holding[addr + i] = struct.unpack(">H", request[off : off + 2])[0]
        return with_crc(bytes([self.unit, request[1]]) + struct.pack(">HH", addr, count))

    def _exception(self, func: int, code: int) -> bytes:
        return with_crc(bytes([self.unit, func | 0x80, code]))


class FaultInjector:
    """Transforms normal Modbus RTU responses according to FaultPlan."""

    def __init__(self, plan: FaultPlan) -> None:
        self.plan = plan
        self.seq = 0
        self.log: list[dict[str, Any]] = []

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def transform(self, seq: int, normal: Optional[bytes], unit: int, func: int) -> list[tuple[bytes, float]]:
        p = self.plan
        delay_s = float(p.delay_at.get(seq, 0.0))
        if delay_s < 0:
            raise SecurityError(E_ARGUMENT, f"Negative delay_at for seq {seq} is invalid: {delay_s}.")
        if delay_s > 0 and p.simulate_realtime_delays:
            time.sleep(min(delay_s, 2.0))

        if seq in p.silent_at:
            self.log.append({"seq": seq, "fault": "silent", "bytes": 0, "delay_ms": round(delay_s * 1000, 2)})
            return []

        if seq in p.exception_at:
            code = p.exception_at[seq]
            frame = with_crc(bytes([unit, func | 0x80, code]))
            self.log.append(
                {"seq": seq, "fault": f"exception:0x{code:02X}", "bytes": len(frame), "delay_ms": round(delay_s * 1000, 2)}
            )
            return [(frame, 0.0)]

        if normal is None:
            self.log.append({"seq": seq, "fault": "drop:bad_request", "bytes": 0, "delay_ms": round(delay_s * 1000, 2)})
            return []

        if seq in p.half_at:
            half = normal[: max(1, len(normal) // 2)]
            self.log.append({"seq": seq, "fault": "half_frame", "bytes": len(half), "delay_ms": round(delay_s * 1000, 2)})
            return [(half, 0.0)]

        if seq in p.bad_crc_at:
            bad = normal[:-2] + bytes([(~normal[-2]) & 0xFF]) + normal[-1:]
            self.log.append({"seq": seq, "fault": "bad_crc", "bytes": len(bad), "delay_ms": round(delay_s * 1000, 2)})
            return [(bad, 0.0)]

        if seq in p.overlong_at:
            over = normal + b"\x00" * max(0, 300 - len(normal))
            self.log.append({"seq": seq, "fault": "overlong", "bytes": len(over), "delay_ms": round(delay_s * 1000, 2)})
            return [(over, 0.0)]

        if seq in p.tear_at:
            self.log.append({"seq": seq, "fault": "tear", "bytes": len(normal), "delay_ms": round(delay_s * 1000, 2)})
            gap = 0.005 if p.simulate_realtime_delays else 0.0
            return [(bytes([b]), gap) for b in normal]

        self.log.append({"seq": seq, "fault": "normal", "bytes": len(normal), "delay_ms": round(delay_s * 1000, 2)})
        return [(normal, 0.0)]


def parse_modbus_rtu_frame(raw: bytes, *, direction: str = "S2C") -> dict[str, Any]:
    """Decode and validate a Modbus RTU frame, flagging CRC/length/exception anomalies."""
    if len(raw) < 4:
        return {
            "valid_crc": False,
            "anomaly": "short_or_half_frame",
            "len": len(raw),
            "hex": raw.hex(),
        }
    if len(raw) > 256:
        return {
            "valid_crc": False,
            "anomaly": "overlong_frame",
            "len": len(raw),
            "hex": raw[:32].hex() + "...",
        }
    body, crc_bytes = raw[:-2], raw[-2:]
    calc_crc = crc16_modbus(body)
    actual_crc = struct.unpack("<H", crc_bytes)[0]
    crc_ok = calc_crc == actual_crc

    unit = raw[0]
    func = raw[1]
    is_exception = bool(func & 0x80)
    base_func = func & 0x7F

    info: dict[str, Any] = {
        "unit": unit,
        "function": f"0x{base_func:02X}",
        "is_exception": is_exception,
        "valid_crc": crc_ok,
        "len": len(raw),
        "hex": raw.hex(),
    }
    if not crc_ok:
        info["anomaly"] = "bad_crc"
        info["expected_crc"] = f"0x{calc_crc:04X}"
        info["actual_crc"] = f"0x{actual_crc:04X}"
        return info

    if is_exception and len(raw) >= 5:
        exc_code = raw[2]
        info["exception_code"] = f"0x{exc_code:02X}"
        info["exception_name"] = EXCEPTION_NAMES.get(exc_code, "UNKNOWN")
    elif direction == "C2S" and base_func in (FUNC_READ_HOLDING, FUNC_READ_INPUT, FUNC_WRITE_SINGLE) and len(raw) == 8:
        addr, val = struct.unpack(">HH", raw[2:6])
        info["address"] = addr
        info["count_or_value"] = val
    elif direction == "S2C" and base_func in (FUNC_READ_HOLDING, FUNC_READ_INPUT) and len(raw) >= 5:
        byte_count = raw[2]
        regs = [
            struct.unpack(">H", raw[3 + i : 5 + i])[0]
            for i in range(0, min(byte_count, len(raw) - 5), 2)
        ]
        info["registers"] = regs
    return info


class LoopbackTcpModbusServer:
    """Ephemeral 127.0.0.1:0 TCP server hosting a virtual ModbusRTUDevice."""

    def __init__(self, device: ModbusRTUDevice, injector: FaultInjector) -> None:
        self.device = device
        self.injector = injector
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(2)
        self._srv.settimeout(0.2)
        self.port: int = self._srv.getsockname()[1]
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)

    def start(self) -> int:
        self._thread.start()
        return self.port

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(0.2)
            self._handle_conn(conn)
            try:
                conn.close()
            except OSError:
                pass

    def _handle_conn(self, conn: socket.socket) -> None:
        buf = b""
        while not self._stop.is_set():
            try:
                chunk = conn.recv(512)
            except socket.timeout:
                continue
            except OSError:
                return
            if not chunk:
                return
            buf += chunk
            while len(buf) >= 8:
                func = buf[1]
                if func == FUNC_WRITE_MULTIPLE and len(buf) >= 7:
                    need = 9 + buf[6]
                else:
                    need = 8
                if len(buf) < need:
                    break
                req, buf = buf[:need], buf[need:]
                seq = self.injector.next_seq()
                normal = self.device.handle(req)
                blocks = self.injector.transform(seq, normal, req[0], req[1])
                for payload, delay in blocks:
                    if delay > 0:
                        time.sleep(delay)
                    try:
                        conn.sendall(payload)
                    except OSError:
                        return


def run_modbus_fault_simulation(
    requests: list[dict[str, Any]],
    *,
    unit: int = 1,
    fault_plan: FaultPlan | None = None,
    transport: str = "in_memory",
) -> dict[str, Any]:
    """Execute a sequence of Modbus RTU requests against a virtual fault-injecting DUT."""
    plan = fault_plan or FaultPlan()
    device = ModbusRTUDevice(unit=unit)
    injector = FaultInjector(plan)
    results: list[dict[str, Any]] = []

    if transport == "loopback_tcp":
        srv = LoopbackTcpModbusServer(device, injector)
        port = srv.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                sock.settimeout(0.25)
                for idx, req_spec in enumerate(requests, start=1):
                    raw_req = _build_request_from_spec(unit, req_spec)
                    sock.sendall(raw_req)
                    resp = _recv_frame_tcp(sock)
                    results.append(_summarize_exchange(idx, raw_req, resp, injector.log[-1] if injector.log else {}))
        finally:
            srv.close()
    else:
        for idx, req_spec in enumerate(requests, start=1):
            raw_req = _build_request_from_spec(unit, req_spec)
            seq = injector.next_seq()
            normal = device.handle(raw_req)
            blocks = injector.transform(seq, normal, raw_req[0], raw_req[1])
            resp = b"".join(payload for payload, _ in blocks)
            results.append(_summarize_exchange(idx, raw_req, resp, injector.log[-1]))

    return {
        "transport": transport,
        "unit": unit,
        "total_requests": len(requests),
        "exchanges": results,
    }


def _build_request_from_spec(unit: int, spec: dict[str, Any]) -> bytes:
    if "raw_hex" in spec:
        try:
            return bytes.fromhex(str(spec["raw_hex"]).strip())
        except ValueError as exc:
            raise SecurityError(E_ARGUMENT, f"Invalid Modbus raw_hex: {exc}") from exc
    func = str(spec.get("function", "read_holding")).lower()
    addr = int(spec.get("address", 0))
    if func in ("read_holding", "0x03", "3"):
        count = int(spec.get("count", 1))
        return build_read_holding_request(unit, addr, count)
    if func in ("read_input", "0x04", "4"):
        count = int(spec.get("count", 1))
        return with_crc(bytes([unit, FUNC_READ_INPUT]) + struct.pack(">HH", addr, count))
    if func in ("write_single", "0x06", "6"):
        val = int(spec.get("value", 0))
        return build_write_single_request(unit, addr, val)
    if func in ("write_multiple", "0x10", "16"):
        values_raw = spec.get("values")
        if not isinstance(values_raw, list) or not values_raw or len(values_raw) > 123:
            raise SecurityError(E_ARGUMENT, "write_multiple requires a non-empty 'values' list (1..123).")
        vals = [int(v) for v in values_raw]
        if any(v < 0 or v > 0xFFFF for v in vals):
            raise SecurityError(E_ARGUMENT, "write_multiple values must be in 0..65535.")
        payload = b"".join(struct.pack(">H", v) for v in vals)
        return with_crc(bytes([unit, FUNC_WRITE_MULTIPLE]) + struct.pack(">HHB", addr, len(vals), len(payload)) + payload)
    return with_crc(bytes([unit, 0x08]) + struct.pack(">HH", 0, 0))


def _recv_frame_tcp(sock: socket.socket) -> bytes:
    buf = b""
    while True:
        try:
            chunk = sock.recv(1024)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        if len(buf) >= 5 and buf[1] & 0x80:
            break
        if len(buf) >= 7 and buf[1] in (FUNC_READ_HOLDING, FUNC_READ_INPUT):
            expected = 5 + buf[2]
            if len(buf) >= expected:
                break
        if len(buf) >= 8 and buf[1] in (FUNC_WRITE_SINGLE, FUNC_WRITE_MULTIPLE):
            break
    return buf


def _summarize_exchange(seq: int, req: bytes, resp: bytes, log_entry: dict[str, Any]) -> dict[str, Any]:
    parsed_resp = parse_modbus_rtu_frame(resp, direction="S2C") if resp else {"silent": True, "len": 0}
    return {
        "seq": seq,
        "request_hex": req.hex(),
        "injected_fault": log_entry.get("fault", "unknown"),
        "injected_delay_ms": log_entry.get("delay_ms", 0.0),
        "response": parsed_resp,
    }
