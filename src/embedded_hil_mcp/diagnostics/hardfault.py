"""ARM Cortex-M HardFault decoder with ELF and CMSIS-SVD cross-referencing."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, SecurityError
from ..svd.parser import lookup_address, parse_svd_file
from .elf_resolver import resolve_elf_address

MMFSR_BITS = (
    (0, "IACCVIOL", "Instruction access violation (executed non-executable memory; check function pointer)."),
    (1, "DACCVIOL", "Data access violation (MPU rejected data load/store)."),
    (3, "MUNSTKERR", "MemManage fault on exception unstacking."),
    (4, "MSTKERR", "MemManage fault on exception stacking (stack pointer may be corrupted)."),
    (5, "MLSPERR", "MemManage fault during floating-point lazy state preservation."),
    (7, "MMARVALID", "MMFAR holds a valid fault address."),
)

BFSR_BITS = (
    (0, "IBUSERR", "Instruction bus error on prefetch."),
    (1, "PRECISERR", "Precise data bus error (BFAR holds the exact faulting address)."),
    (2, "IMPRECISERR", "Imprecise data bus error (write buffer deferred; BFAR is invalid)."),
    (3, "UNSTKERR", "Bus fault on exception unstacking."),
    (4, "STKERR", "Bus fault on exception stacking (SP likely overflowed or invalid)."),
    (5, "LSPERR", "Bus fault during floating-point lazy state preservation."),
    (7, "BFARVALID", "BFAR holds a valid fault address."),
)

UFSR_BITS = (
    (0, "UNDEFINSTR", "Undefined instruction (jumped to data/zeroed flash or corrupted return address)."),
    (1, "INVSTATE", "Invalid state (EPSR.T=0; Thumb bit cleared in function pointer or stacked xPSR)."),
    (2, "INVPC", "Invalid PC load on exception return (corrupted EXC_RETURN or stacked LR/PC)."),
    (3, "NOCP", "No coprocessor (FPU instruction executed while CPACR FPU access disabled)."),
    (4, "STKOF", "Stack overflow detected by hardware stack limit (Armv8-M / Cortex-M33)."),
    (8, "UNALIGNED", "Unaligned memory access (CCR.UNALIGN_TRP=1 or LDM/STM unaligned)."),
    (9, "DIVBYZERO", "Integer divide by zero (SDIV/UDIV with CCR.DIV_0_TRP=1)."),
)

HFSR_BITS = (
    (1, "VECTTBL", "Bus error on vector table read during exception processing."),
    (30, "FORCED", "Forced HardFault escalated from a configurable fault (inspect CFSR)."),
    (31, "DEBUGEVT", "HardFault triggered by debug event."),
)

_REG_PATTERNS = {
    "pc": re.compile(r"\bPC\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "lr": re.compile(r"\bLR\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "sp": re.compile(r"\bSP\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "cfsr": re.compile(r"\bCFSR\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "hfsr": re.compile(r"\bHFSR\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "mmfar": re.compile(r"\bMMFAR\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "bfar": re.compile(r"\bBFAR\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "xpsr": re.compile(r"\bx?PSR\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "exc_return": re.compile(r"\bEXC_RETURN\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "r0": re.compile(r"\bR0\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "r1": re.compile(r"\bR1\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "r2": re.compile(r"\bR2\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "r3": re.compile(r"\bR3\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
    "r12": re.compile(r"\bR12\s*[:=]\s*(0x[0-9A-Fa-f]+|\d+)", re.IGNORECASE),
}


def parse_int_auto(val: int | str | None, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, bool):
        raise SecurityError(E_ARGUMENT, "Boolean is not a valid integer register/address.")
    if isinstance(val, int):
        if val < 0:
            raise SecurityError(E_ARGUMENT, f"Negative register/address value is invalid: {val}.")
        return val
    s = str(val).strip()
    if not s:
        return default
    try:
        if s.lower().startswith("0x"):
            parsed = int(s, 16)
        elif re.fullmatch(r"[0-9a-fA-F]{8}", s):
            parsed = int(s, 16)
        else:
            parsed = int(s, 0)
    except ValueError as exc:
        raise SecurityError(E_ARGUMENT, f"Invalid integer/hex register value: {val!r}.") from exc
    if parsed < 0:
        raise SecurityError(E_ARGUMENT, f"Negative register/address value is invalid: {val!r}.")
    return parsed


@dataclass(frozen=True)
class HardFaultSnapshot:
    pc: int = 0
    lr: int = 0
    sp: int = 0
    cfsr: int = 0
    hfsr: int = 0
    mmfar: int = 0
    bfar: int = 0
    xpsr: int = 0
    exc_return: int = 0
    r0: int | None = None
    r1: int | None = None
    r2: int | None = None
    r3: int | None = None
    r12: int | None = None


def parse_hardfault_log(raw_log: str) -> HardFaultSnapshot:
    """Extract Cortex-M fault registers from serial/GDB text logs."""
    parsed: dict[str, int] = {}
    for field_name, pat in _REG_PATTERNS.items():
        m = pat.search(raw_log)
        if m:
            parsed[field_name] = parse_int_auto(m.group(1), 0)
    return HardFaultSnapshot(**parsed)


def _decode_group(val: int, table: tuple[tuple[int, str, str], ...], width: int) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    for bit, name, desc in table:
        if bit < width and (val & (1 << bit)):
            hits.append({"bit": str(bit), "flag": name, "description": desc})
    return hits


def _decode_exc_return(exc_return: int) -> dict[str, Any] | None:
    if not exc_return:
        return None
    uses_psp = bool(exc_return & (1 << 2))
    thread_mode = bool(exc_return & (1 << 3))
    fpu_frame = not bool(exc_return & (1 << 4))
    return {
        "raw": f"0x{exc_return:08X}",
        "stack_used": "PSP" if uses_psp else "MSP",
        "return_mode": "Thread" if thread_mode else "Handler",
        "extended_fpu_frame": fpu_frame,
    }


def decode_hardfault(
    snapshot: HardFaultSnapshot,
    *,
    elf_path: Path | None = None,
    svd_path: Path | None = None,
) -> dict[str, Any]:
    mmfsr = snapshot.cfsr & 0xFF
    bfsr = (snapshot.cfsr >> 8) & 0xFF
    ufsr = (snapshot.cfsr >> 16) & 0xFFFF

    mmfsr_hits = _decode_group(mmfsr, MMFSR_BITS, 8)
    bfsr_hits = _decode_group(bfsr, BFSR_BITS, 8)
    ufsr_hits = _decode_group(ufsr, UFSR_BITS, 16)
    hfsr_hits = _decode_group(snapshot.hfsr, HFSR_BITS, 32)

    diagnoses: list[str] = []
    if ufsr & (1 << 9):
        diagnoses.append("DIVBYZERO: Integer divide by zero. Inspect divisor values and division guards.")
    if ufsr & (1 << 4):
        diagnoses.append("STKOF: Hardware stack overflow. Increase task stack size or check recursion.")
    if ufsr & (1 << 1):
        diagnoses.append(
            "INVSTATE: Attempted execution with Thumb bit cleared (LSB=0). Check function pointer casts or struct offsets."
        )
    if ufsr & (1 << 0):
        diagnoses.append(
            "UNDEFINSTR: Executed invalid/data opcode. Check uninitialized callback pointers or stack corruption."
        )
    if ufsr & (1 << 8):
        diagnoses.append("UNALIGNED: Unaligned memory access (LDM/STM or CCR.UNALIGN_TRP=1).")
    if ufsr & (1 << 2):
        diagnoses.append("INVPC: Invalid PC load on exception return (corrupted EXC_RETURN or stacked frame).")
    if ufsr & (1 << 3):
        diagnoses.append("NOCP: FPU instruction executed before enabling CP10/CP11 in SCB->CPACR.")
    if bfsr & (1 << 0):
        diagnoses.append("IBUSERR: Instruction bus error on prefetch (invalid branch target or flash wait states).")
    if bfsr & (1 << 3):
        diagnoses.append("UNSTKERR: Bus fault on exception unstacking (MSP/PSP corrupted while in ISR).")
    if bfsr & (1 << 4):
        diagnoses.append("STKERR: Bus fault on exception stacking (SP overflowed past valid SRAM).")
    if bfsr & (1 << 1):
        diagnoses.append(
            f"PRECISERR: Precise bus fault at address 0x{snapshot.bfar:08X}. "
            "Common causes: unclocked peripheral (RCC), null/dangling pointer, or out-of-bounds DMA/array write."
        )
    if bfsr & (1 << 2):
        diagnoses.append(
            "IMPRECISERR: Imprecise bus fault (BFAR invalid). Set SCB->ACTLR |= DISDEFWBUF during debug to make it precise."
        )
    if mmfsr & (1 << 1):
        diagnoses.append(f"DACCVIOL: MPU rejected data access (MMARVALID={bool(mmfsr & (1 << 7))}, MMFAR=0x{snapshot.mmfar:08X}).")
    if snapshot.hfsr & (1 << 1):
        diagnoses.append("VECTTBL: Vector table fetch failed during exception entry. Check VTOR and MSP.")
    if not diagnoses:
        diagnoses.append(
            "No single CFSR/HFSR signature matched. Verify PC is in executable Flash (.text) and SP is in valid SRAM."
        )

    regs_out: dict[str, str] = {
        "pc": f"0x{snapshot.pc:08X}",
        "lr": f"0x{snapshot.lr:08X}",
        "sp": f"0x{snapshot.sp:08X}",
        "cfsr": f"0x{snapshot.cfsr:08X}",
        "hfsr": f"0x{snapshot.hfsr:08X}",
        "mmfar": f"0x{snapshot.mmfar:08X}",
        "bfar": f"0x{snapshot.bfar:08X}",
    }
    for name, val in (
        ("r0", snapshot.r0),
        ("r1", snapshot.r1),
        ("r2", snapshot.r2),
        ("r3", snapshot.r3),
        ("r12", snapshot.r12),
    ):
        if val is not None:
            regs_out[name] = f"0x{val:08X}"

    out: dict[str, Any] = {
        "registers": regs_out,
        "exc_return": _decode_exc_return(snapshot.exc_return),
        "fault_bits": {
            "mmfsr": mmfsr_hits,
            "bfsr": bfsr_hits,
            "ufsr": ufsr_hits,
            "hfsr": hfsr_hits,
        },
        "diagnoses": diagnoses,
    }

    if elf_path is not None:
        elf_info: dict[str, Any] = {}
        if snapshot.pc:
            elf_info["pc_resolution"] = resolve_elf_address(
                elf_path,
                snapshot.pc,
                sp=snapshot.sp or None,
            )
        if snapshot.lr:
            elf_info["lr_resolution"] = resolve_elf_address(elf_path, snapshot.lr)
        out["elf_resolution"] = elf_info

    if svd_path is not None:
        device = parse_svd_file(svd_path)
        svd_hits: dict[str, Any] = {}
        if (bfsr & (1 << 7)) and snapshot.bfar:
            svd_hits["bfar_lookup"] = lookup_address(device, snapshot.bfar)
        if (mmfsr & (1 << 7)) and snapshot.mmfar:
            svd_hits["mmfar_lookup"] = lookup_address(device, snapshot.mmfar)
        if svd_hits:
            out["svd_cross_reference"] = svd_hits

    return out
