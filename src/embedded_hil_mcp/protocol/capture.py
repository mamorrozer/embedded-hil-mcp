"""Modbus JSONL packet capture inspection and loopback-TCP replay verification."""

from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, SecurityError
from .modbus_dut import parse_modbus_rtu_frame


@dataclass(frozen=True)
class CaptureFrame:
    t: float
    direction: str
    payload: bytes
    peer: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "t": round(self.t, 6),
            "dir": self.direction,
            "peer": self.peer,
            "hex": self.payload.hex(),
            "len": len(self.payload),
        }

    @staticmethod
    def from_json(d: dict[str, Any]) -> CaptureFrame:
        if not isinstance(d, dict):
            raise SecurityError(E_ARGUMENT, "Capture frame entry must be a JSON object.")
        try:
            t_val = float(d["t"])
            dir_val = str(d["dir"])
            hex_str = str(d["hex"])
            if not hex_str:
                raise ValueError("empty hex payload")
            payload = bytes.fromhex(hex_str)
        except (KeyError, TypeError, ValueError) as exc:
            raise SecurityError(E_ARGUMENT, f"Malformed capture frame: {exc}") from exc
        return CaptureFrame(
            t=t_val,
            direction=dir_val,
            payload=payload,
            peer=str(d.get("peer", "")),
        )


class CaptureSession:
    def __init__(self, frames: list[CaptureFrame] | None = None) -> None:
        self.frames: list[CaptureFrame] = frames or []

    def add(self, t: float, direction: str, payload: bytes, peer: str = "") -> None:
        self.frames.append(CaptureFrame(t=t, direction=direction, payload=payload, peer=peer))

    def save(self, path: Path) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            for fr in self.frames:
                fh.write(json.dumps(fr.to_json(), ensure_ascii=False) + "\n")

    @staticmethod
    def load(path: Path) -> CaptureSession:
        frames: list[CaptureFrame] = []
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for lineno, raw_line in enumerate(fh, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise SecurityError(
                            E_ARGUMENT,
                            f"Malformed JSONL in capture {path.name} at line {lineno}: {exc}",
                        ) from exc
                    frames.append(CaptureFrame.from_json(obj))
        except (OSError, UnicodeDecodeError) as exc:
            raise SecurityError(E_ARGUMENT, f"Malformed or unreadable capture {path.name}: {exc}") from exc
        return CaptureSession(frames)


def inspect_capture(session: CaptureSession) -> dict[str, Any]:
    """Decode every frame in a capture and detect exceptions, CRC errors, and silent gaps."""
    annotated: list[dict[str, Any]] = []
    c2s_count = 0
    s2c_count = 0
    anomalies: list[dict[str, Any]] = []
    awaiting_response_since: float | None = None

    for idx, fr in enumerate(session.frames):
        if fr.direction == "C2S":
            c2s_count += 1
            if awaiting_response_since is not None:
                anomalies.append(
                    {
                        "frame_index": idx,
                        "type": "silent_gap",
                        "detail": f"Previous C2S at t={awaiting_response_since:.3f}s received no S2C before t={fr.t:.3f}s.",
                    }
                )
            awaiting_response_since = fr.t
        elif fr.direction == "S2C":
            s2c_count += 1
            awaiting_response_since = None

        decoded = parse_modbus_rtu_frame(fr.payload, direction=fr.direction)
        if not decoded.get("valid_crc", True) or decoded.get("is_exception"):
            anomalies.append(
                {
                    "frame_index": idx,
                    "t": fr.t,
                    "direction": fr.direction,
                    "type": decoded.get("anomaly") or f"modbus_exception:{decoded.get('exception_name')}",
                }
            )
        annotated.append({"index": idx, "t": fr.t, "dir": fr.direction, "decoded": decoded})

    if awaiting_response_since is not None:
        anomalies.append(
            {
                "frame_index": len(session.frames) - 1,
                "type": "trailing_silent_gap",
                "detail": f"Final C2S at t={awaiting_response_since:.3f}s had no S2C response.",
            }
        )

    duration_s = (session.frames[-1].t - session.frames[0].t) if len(session.frames) >= 2 else 0.0
    return {
        "frame_count": len(session.frames),
        "c2s_count": c2s_count,
        "s2c_count": s2c_count,
        "duration_s": round(duration_s, 4),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "frames": annotated,
    }


def replay_capture_verify(
    session: CaptureSession,
    *,
    speedup: float = 50.0,
) -> dict[str, Any]:
    """Replay recorded S2C frames over an ephemeral 127.0.0.1:0 TCP socket and verify byte-for-byte."""
    s2c_frames = [fr for fr in session.frames if fr.direction == "S2C"]
    expected = b"".join(fr.payload for fr in s2c_frames)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(2.0)
    port = srv.getsockname()[1]

    server_err: list[str] = []

    def _replay_worker() -> None:
        try:
            conn, _ = srv.accept()
            with conn:
                base = time.monotonic()
                t0 = s2c_frames[0].t if s2c_frames else 0.0
                for fr in s2c_frames:
                    target_dt = max(0.0, (fr.t - t0) / max(1.0, speedup))
                    wait = target_dt - (time.monotonic() - base)
                    if wait > 0:
                        time.sleep(min(wait, 0.05))
                    conn.sendall(fr.payload)
        except OSError as exc:
            server_err.append(str(exc))
        finally:
            try:
                srv.close()
            except OSError:
                pass

    t = threading.Thread(target=_replay_worker, daemon=True)
    t.start()

    received = bytearray()
    with socket.create_connection(("127.0.0.1", port), timeout=2.0) as client:
        client.settimeout(1.0)
        while True:
            try:
                chunk = client.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            received.extend(chunk)

    t.join(timeout=2.0)
    got = bytes(received)
    byte_exact = got == expected

    return {
        "transport": "loopback_tcp",
        "s2c_frames_replayed": len(s2c_frames),
        "expected_bytes": len(expected),
        "received_bytes": len(got),
        "byte_exact_match": byte_exact,
        "server_errors": server_err,
    }
