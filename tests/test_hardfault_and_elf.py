"""HardFault decoding and ELF/DWARF symbol resolution tests."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from embedded_hil_mcp.diagnostics import (
    HardFaultSnapshot,
    decode_hardfault,
    inspect_elf_summary,
    parse_hardfault_log,
    parse_int_auto,
    resolve_elf_address,
)
from embedded_hil_mcp.security import E_ARGUMENT, SecurityError

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"
ELF_PATH = FIXTURES_DIR / "elf" / "fault_demo.elf"
SVD_PATH = FIXTURES_DIR / "svd" / "stm32f407_mini.svd"


def test_elf_summary_and_dwarf_line_resolution() -> None:
    summary = inspect_elf_summary(ELF_PATH)
    assert "ARM" in summary["machine"].upper()
    assert summary["flash_alloc_bytes"] > 0

    res = resolve_elf_address(ELF_PATH, 0x08000026, sp=0x2001FFE0)
    assert res["in_executable_section"] is True
    assert res["symbol"]["name"] == "trigger_div_by_zero"
    assert res["source_location"] is not None
    assert res["source_location"]["file"] == "fault_demo.c"
    assert res["source_location"]["line"] >= 20
    assert res["sp_check"]["in_writable_ram"] is True

    bad = resolve_elf_address(ELF_PATH, 0x00000000, sp=0x00000000)
    assert bad["in_executable_section"] is False
    assert bad["sp_check"]["in_writable_ram"] is False


def test_decode_hardfault_divbyzero_log_with_elf() -> None:
    raw = (FIXTURES_DIR / "dumps" / "hardfault_divbyzero.txt").read_text(encoding="utf-8")
    snap = parse_hardfault_log(raw)
    res = decode_hardfault(snap, elf_path=ELF_PATH)

    ufsr_flags = {f["flag"] for f in res["fault_bits"]["ufsr"]}
    assert "DIVBYZERO" in ufsr_flags
    assert res["exc_return"]["stack_used"] == "PSP"
    assert res["elf_resolution"]["pc_resolution"]["symbol"]["name"] == "trigger_div_by_zero"
    assert res["elf_resolution"]["lr_resolution"]["symbol"]["name"] == "main"


def test_decode_hardfault_preciserr_with_elf_and_svd() -> None:
    data = json.loads((FIXTURES_DIR / "dumps" / "hardfault_preciserr.json").read_text(encoding="utf-8"))
    snap = HardFaultSnapshot(
        pc=int(data["pc"], 16),
        lr=int(data["lr"], 16),
        sp=int(data["sp"], 16),
        cfsr=int(data["cfsr"], 16),
        hfsr=int(data["hfsr"], 16),
        bfar=int(data["bfar"], 16),
        exc_return=int(data["exc_return"], 16),
    )
    res = decode_hardfault(snap, elf_path=ELF_PATH, svd_path=SVD_PATH)
    bfsr_flags = {f["flag"] for f in res["fault_bits"]["bfsr"]}
    assert {"PRECISERR", "BFARVALID"} <= bfsr_flags
    assert res["elf_resolution"]["pc_resolution"]["symbol"]["name"] == "read_unclocked_usart"
    bfar_match = res["svd_cross_reference"]["bfar_lookup"]["matches"][0]
    assert bfar_match["peripheral"] == "USART1"
    assert bfar_match["register"]["name"] == "DR"


def test_decode_hardfault_invstate_and_impreciserr() -> None:
    inv = decode_hardfault(HardFaultSnapshot(pc=0x08000100, cfsr=0x00020000, hfsr=0x40000000))
    assert any("INVSTATE" in d for d in inv["diagnoses"])

    imp = decode_hardfault(HardFaultSnapshot(pc=0x08000100, cfsr=0x00000400, hfsr=0x40000000))
    assert any("IMPRECISERR" in d for d in imp["diagnoses"])

    unaligned = decode_hardfault(HardFaultSnapshot(pc=0x08000100, cfsr=0x01001000, hfsr=0x40000000))
    assert any("UNALIGNED" in d for d in unaligned["diagnoses"])
    assert any("STKERR" in d for d in unaligned["diagnoses"])


def test_parse_int_auto_hardening_and_cached_elf_speed() -> None:
    with pytest.raises(SecurityError) as exc_bool:
        parse_int_auto(True)
    assert exc_bool.value.code == E_ARGUMENT

    with pytest.raises(SecurityError) as exc_bad:
        parse_int_auto("not_a_hex")
    assert exc_bad.value.code == E_ARGUMENT

    assert parse_int_auto("00000064") == 0x64

    # Warm ELF index cache and verify 100 lookups complete rapidly
    first = resolve_elf_address(ELF_PATH, 0x08000026, sp=0x2001FFE0)
    t0 = time.perf_counter()
    for _ in range(100):
        again = resolve_elf_address(ELF_PATH, 0x08000026, sp=0x2001FFE0)
        assert again["symbol"] == first["symbol"]
        assert again["source_location"] == first["source_location"]
    assert (time.perf_counter() - t0) < 0.15
