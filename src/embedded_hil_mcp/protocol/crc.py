"""CRC-16 implementations for Modbus RTU (0xA001) and ENV sensor frames (0x1021)."""

from __future__ import annotations


def crc16_modbus(data: bytes) -> int:
    """Modbus RTU CRC-16 (poly=0xA001 reflected, init=0xFFFF, check='123456789' -> 0x4B37)."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def crc16_ccitt_false(data: bytes) -> int:
    """CRC-16/CCITT-FALSE (poly=0x1021, init=0xFFFF, check='123456789' -> 0x29B1)."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc & 0xFFFF


def crc16_ccitt_hex(data: bytes) -> str:
    return f"{crc16_ccitt_false(data):04X}"
