"""Offline firmware & RTOS diagnostics exports."""

from .elf_resolver import diff_elf_symbols, inspect_elf_summary, resolve_elf_address
from .freertos import FreeRTOSSnapshot, FreeRTOSTaskSample, analyze_freertos_snapshot, parse_monitor_log
from .hardfault import HardFaultSnapshot, decode_hardfault, parse_hardfault_log, parse_int_auto
from .linker_map import LinkerMapReport, MapSection, MemoryRegion, analyze_linker_map, parse_linker_map
from .swo_trace import (
    build_swo_dwt_exception,
    build_swo_dwt_pc_sample,
    build_swo_itm_text,
    build_swo_local_timestamp,
    build_swo_overflow,
    build_swo_sync,
    decode_swo_trace,
)

__all__ = [
    "FreeRTOSSnapshot",
    "FreeRTOSTaskSample",
    "HardFaultSnapshot",
    "LinkerMapReport",
    "MapSection",
    "MemoryRegion",
    "analyze_freertos_snapshot",
    "analyze_linker_map",
    "build_swo_dwt_exception",
    "build_swo_dwt_pc_sample",
    "build_swo_itm_text",
    "build_swo_local_timestamp",
    "build_swo_overflow",
    "build_swo_sync",
    "decode_hardfault",
    "decode_swo_trace",
    "diff_elf_symbols",
    "inspect_elf_summary",
    "parse_hardfault_log",
    "parse_int_auto",
    "parse_linker_map",
    "parse_monitor_log",
    "resolve_elf_address",
]
