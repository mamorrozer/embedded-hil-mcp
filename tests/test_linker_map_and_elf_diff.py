"""Tests for GNU .map linker budget analysis and two-revision ELF symbol diffing."""

from __future__ import annotations

from pathlib import Path

import pytest

from embedded_hil_mcp.diagnostics import analyze_linker_map, diff_elf_symbols
from embedded_hil_mcp.security import E_ARGUMENT, SecurityError

ELF_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "elf"
MAP_V1 = ELF_DIR / "fault_demo_v1.map"
MAP_V2 = ELF_DIR / "fault_demo_v2.map"
ELF_V1 = ELF_DIR / "fault_demo.elf"
ELF_V2 = ELF_DIR / "fault_demo_v2.elf"


def test_single_linker_map_analysis() -> None:
    res = analyze_linker_map(MAP_V2, top_n=10)
    assert res["mode"] == "single"
    regions = {r["name"]: r for r in res["regions"]}
    assert "FLASH" in regions
    assert "SRAM" in regions
    assert regions["FLASH"]["length_bytes"] == 65536
    assert regions["SRAM"]["length_bytes"] == 131072
    assert regions["FLASH"]["used_bytes"] > 512
    assert regions["SRAM"]["used_bytes"] >= 260
    assert regions["FLASH"]["status"] == "ok"

    sym_names = {s["name"] for s in res["top_symbols"]}
    assert "g_cal_lut" in sym_names
    assert "g_ring_buf" in sym_names


def test_linker_map_diff_v1_vs_v2() -> None:
    diff = analyze_linker_map(MAP_V1, compare_map_path=MAP_V2, top_n=15)
    assert diff["mode"] == "diff"
    reg_deltas = {r["region"]: r["delta_bytes"] for r in diff["region_deltas"]}
    assert reg_deltas["FLASH"] > 0
    assert reg_deltas["SRAM"] >= 256

    added_names = {s["name"] for s in diff["symbol_diff"]["added"]}
    removed_names = {s["name"] for s in diff["symbol_diff"]["removed"]}
    assert {"filter_sensor_samples", "g_cal_lut", "g_ring_buf"} <= added_names
    assert "invoke_bad_callback" in removed_names


def test_linker_map_lma_vma_data_charging_and_overflow(tmp_path: Path) -> None:
    synthetic_map = tmp_path / "overflow.map"
    synthetic_map.write_text(
        """
Memory Configuration

Name             Origin             Length             Attributes
FLASH            0x08000000         0x00000400         xr
SRAM             0x20000000         0x00000200         xrw
*default*        0x00000000         0xffffffff

Linker script and memory map

.text           0x08000000      0x380
 .text.app      0x08000000      0x380 app.o
                0x08000000                app_main

.data           0x20000000      0x100 load address 0x08000380
 .data.cfg      0x20000000      0x100 cfg.o
                0x20000000                g_cfg

.bss            0x20000100      0x120 load address 0x08000480
 .bss.buf       0x20000100      0x120 buf.o
                0x20000100                g_buf
""".strip(),
        encoding="utf-8",
    )
    res = analyze_linker_map(synthetic_map, warn_pct=80.0, critical_pct=95.0)
    regions = {r["name"]: r for r in res["regions"]}
    # FLASH = .text (0x380=896) + .data LMA (0x100=256) = 1152 > 1024 (overflow), .bss NOT charged to FLASH
    assert regions["FLASH"]["used_bytes"] == 1152
    assert regions["FLASH"]["status"] == "overflow"
    # SRAM = .data (256) + .bss (288) = 544 > 512 (overflow)
    assert regions["SRAM"]["used_bytes"] == 544
    assert regions["SRAM"]["status"] == "overflow"
    assert len(res["warnings"]) == 2


def test_malformed_linker_map_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.map"
    bad.write_text("not a gnu ld map file", encoding="utf-8")
    with pytest.raises(SecurityError) as exc:
        analyze_linker_map(bad)
    assert exc.value.code == E_ARGUMENT


def test_elf_symbol_diff_v1_vs_v2() -> None:
    diff = diff_elf_symbols(ELF_V1, ELF_V2, top_n=25, symbol_type="all")
    assert diff["summary"]["flash_delta_bytes"] > 0
    assert diff["summary"]["ram_delta_bytes"] >= 256

    added_names = {s["name"] for s in diff["added"]}
    removed_names = {s["name"] for s in diff["removed"]}
    assert {"filter_sensor_samples", "g_cal_lut", "g_ring_buf"} <= added_names
    assert "invoke_bad_callback" in removed_names

    resized_names = {s["name"] for s in diff["resized"]}
    assert "read_unclocked_usart" in resized_names

    func_only = diff_elf_symbols(ELF_V1, ELF_V2, symbol_type="func")
    assert all(s["type"] == "STT_FUNC" for s in func_only["added"])
    assert "g_cal_lut" not in {s["name"] for s in func_only["added"]}
