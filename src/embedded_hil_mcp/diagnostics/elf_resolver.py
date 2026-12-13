"""Pure-Python ELF symbol, DWARF source line, and memory-range resolver."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import threading
from bisect import bisect_right
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from elftools.common.exceptions import ELFError
from elftools.elf.constants import P_FLAGS, SH_FLAGS
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from ..security.errors import E_ARGUMENT, SecurityError


@dataclass(frozen=True)
class ElfSymbol:
    name: str
    addr: int
    size: int
    sym_type: str


@dataclass(frozen=True)
class _DwarfRange:
    start: int
    end: int
    location: dict[str, Any]


@dataclass(frozen=True)
class _ElfIndex:
    machine: str
    little_endian: bool
    entry: int
    is_arm: bool
    alloc_sections: tuple[dict[str, Any], ...]
    writable_ram_ranges: tuple[tuple[int, int], ...]
    symbols: tuple[ElfSymbol, ...]
    sym_starts: tuple[int, ...]
    dwarf_ranges: tuple[_DwarfRange, ...]
    dwarf_starts: tuple[int, ...]


_ELF_CACHE: OrderedDict[tuple[str, int, int], _ElfIndex] = OrderedDict()
_ELF_CACHE_LOCK = threading.Lock()
_MAX_ELF_CACHE = 16


def _normalize_arm_addr(addr: int, is_arm: bool) -> int:
    # ARM Thumb function symbols often have LSB=1; clear it for instruction/PC matching.
    return (addr & ~1) if is_arm else addr


def _collect_dwarf_ranges(elffile: ELFFile) -> tuple[_DwarfRange, ...]:
    if not elffile.has_dwarf_info():
        return ()
    dwarf = elffile.get_dwarf_info()
    ranges: list[_DwarfRange] = []
    for cu in dwarf.iter_CUs():
        lineprog = dwarf.line_program_for_CU(cu)
        if lineprog is None:
            continue
        prev_state = None
        for entry in lineprog.get_entries():
            if entry.state is None:
                continue
            if entry.state.end_sequence:
                if prev_state and entry.state.address > prev_state.address:
                    ranges.append(
                        _DwarfRange(
                            start=int(prev_state.address),
                            end=int(entry.state.address),
                            location=_format_dwarf_state(lineprog, prev_state),
                        )
                    )
                prev_state = None
                continue
            if prev_state and entry.state.address > prev_state.address:
                ranges.append(
                    _DwarfRange(
                        start=int(prev_state.address),
                        end=int(entry.state.address),
                        location=_format_dwarf_state(lineprog, prev_state),
                    )
                )
            elif prev_state is None or entry.state.address == prev_state.address:
                ranges.append(
                    _DwarfRange(
                        start=int(entry.state.address),
                        end=int(entry.state.address) + 1,
                        location=_format_dwarf_state(lineprog, entry.state),
                    )
                )
            prev_state = entry.state
    ranges.sort(key=lambda r: (r.start, r.end))
    return tuple(ranges)


def _lookup_dwarf_line_cached(index: _ElfIndex, target_addr: int) -> dict[str, Any] | None:
    if not index.dwarf_starts:
        return None
    pos = bisect_right(index.dwarf_starts, target_addr)
    i = pos - 1
    while i >= 0:
        dr = index.dwarf_ranges[i]
        if dr.start <= target_addr < dr.end:
            return dict(dr.location)
        if target_addr - dr.start > 4096:
            break
        i -= 1
    return None


def _get_elf_index(elf_path: Path) -> _ElfIndex:
    real = os.path.realpath(elf_path)
    try:
        st = os.stat(real)
    except OSError as exc:
        raise SecurityError(E_ARGUMENT, f"Invalid or malformed ELF file {elf_path.name}: {exc}") from exc

    key = (real, st.st_mtime_ns, st.st_size)
    with _ELF_CACHE_LOCK:
        if key in _ELF_CACHE:
            _ELF_CACHE.move_to_end(key)
            return _ELF_CACHE[key]

    with _open_elf(elf_path) as elffile:
        machine = str(elffile["e_machine"])
        is_arm = "ARM" in machine.upper()
        alloc_sections: list[dict[str, Any]] = []
        for sec in elffile.iter_sections():
            flags = int(sec["sh_flags"])
            if not (flags & SH_FLAGS.SHF_ALLOC):
                continue
            addr = int(sec["sh_addr"])
            size = int(sec["sh_size"])
            alloc_sections.append(
                {
                    "name": sec.name,
                    "start_int": addr,
                    "size": size,
                    "address": f"0x{addr:08X}",
                    "executable": bool(flags & SH_FLAGS.SHF_EXECINSTR),
                    "writable": bool(flags & SH_FLAGS.SHF_WRITE),
                }
            )

        ram_ranges: list[tuple[int, int]] = []
        for seg in elffile.iter_segments():
            if seg["p_type"] == "PT_LOAD" and (int(seg["p_flags"]) & P_FLAGS.PF_W):
                vaddr = int(seg["p_vaddr"])
                memsz = int(seg["p_memsz"])
                ram_ranges.append((vaddr, vaddr + memsz))

        symbols = tuple(_collect_symbols(elffile, is_arm))
        sym_starts = tuple(s.addr for s in symbols)
        dwarf_ranges = _collect_dwarf_ranges(elffile)
        dwarf_starts = tuple(dr.start for dr in dwarf_ranges)

        index = _ElfIndex(
            machine=machine,
            little_endian=bool(elffile.little_endian),
            entry=int(elffile["e_entry"]),
            is_arm=is_arm,
            alloc_sections=tuple(alloc_sections),
            writable_ram_ranges=tuple(ram_ranges),
            symbols=symbols,
            sym_starts=sym_starts,
            dwarf_ranges=dwarf_ranges,
            dwarf_starts=dwarf_starts,
        )

    with _ELF_CACHE_LOCK:
        _ELF_CACHE[key] = index
        if len(_ELF_CACHE) > _MAX_ELF_CACHE:
            _ELF_CACHE.popitem(last=False)
    return index


def _format_dwarf_state(lineprog: Any, state: Any) -> dict[str, Any]:
    file_entry = lineprog["file_entry"][state.file - 1]
    fname = file_entry.name.decode("utf-8", errors="replace")
    dir_idx = file_entry.dir_index
    if dir_idx > 0 and dir_idx <= len(lineprog["include_directory"]):
        dname = lineprog["include_directory"][dir_idx - 1].decode("utf-8", errors="replace")
        full_file = f"{dname}/{fname}"
    else:
        full_file = fname
    return {
        "file": fname,
        "full_path": full_file,
        "line": int(state.line),
        "column": int(state.column),
    }


def _optional_addr2line(elf_path: Path, addr: int) -> str | None:
    tool = shutil.which("arm-none-eabi-addr2line") or shutil.which("addr2line")
    if not tool:
        return None
    try:
        res = subprocess.run(
            [tool, "-e", str(elf_path), "-f", "-C", "-i", f"0x{addr:08X}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _collect_symbols(elffile: ELFFile, is_arm: bool) -> list[ElfSymbol]:
    syms: list[ElfSymbol] = []
    for section in elffile.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        for sym in section.iter_symbols():
            name = sym.name
            if not name:
                continue
            st_type = sym["st_info"]["type"]
            val = int(sym["st_value"])
            size = int(sym["st_size"])
            if st_type in ("STT_FUNC", "STT_OBJECT", "STT_NOTYPE") and val != 0:
                norm_val = _normalize_arm_addr(val, is_arm) if st_type == "STT_FUNC" else val
                syms.append(ElfSymbol(name=name, addr=norm_val, size=size, sym_type=st_type))
    syms.sort(key=lambda s: s.addr)
    return syms


def _find_symbol_indexed(index: _ElfIndex, addr: int) -> dict[str, Any] | None:
    if not index.sym_starts:
        return None
    pos = bisect_right(index.sym_starts, addr)
    if pos == 0:
        return None
    # Check exact sized symbols scanning backwards from pos - 1
    i = pos - 1
    while i >= 0:
        sym = index.symbols[i]
        if sym.size > 0 and sym.addr <= addr < sym.addr + sym.size:
            return {
                "name": sym.name,
                "symbol_address": f"0x{sym.addr:08X}",
                "offset": f"0x{addr - sym.addr:X}",
                "size": sym.size,
                "type": sym.sym_type,
            }
        if addr - sym.addr >= 0x10000:
            break
        i -= 1
    best = index.symbols[pos - 1]
    if (addr - best.addr) < 0x10000:
        return {
            "name": best.name,
            "symbol_address": f"0x{best.addr:08X}",
            "offset": f"0x{addr - best.addr:X}",
            "size": best.size,
            "type": best.sym_type,
        }
    return None


@contextmanager
def _open_elf(elf_path: Path) -> Iterator[ELFFile]:
    try:
        with open(elf_path, "rb") as fh:
            magic = fh.read(4)
            if magic != b"\x7fELF":
                raise SecurityError(E_ARGUMENT, f"Invalid or malformed ELF file {elf_path.name}: missing ELF magic.")
            fh.seek(0)
            yield ELFFile(fh)
    except SecurityError:
        raise
    except (ELFError, OSError, EOFError, ValueError, KeyError, OverflowError, struct.error) as exc:
        raise SecurityError(E_ARGUMENT, f"Invalid or malformed ELF file {elf_path.name}: {exc}") from exc


def inspect_elf_summary(elf_path: Path) -> dict[str, Any]:
    index = _get_elf_index(elf_path)
    sections: list[dict[str, Any]] = []
    flash_bytes = 0
    ram_bytes = 0
    for sec in index.alloc_sections:
        size = int(sec["size"])
        sections.append(
            {
                "name": sec["name"],
                "address": sec["address"],
                "size": size,
                "executable": sec["executable"],
                "writable": sec["writable"],
            }
        )
        if sec["writable"]:
            ram_bytes += size
        else:
            flash_bytes += size
    return {
        "machine": index.machine,
        "endianness": "little" if index.little_endian else "big",
        "entry_point": f"0x{index.entry:08X}",
        "flash_alloc_bytes": flash_bytes,
        "ram_alloc_bytes": ram_bytes,
        "sections": sections,
    }


def resolve_elf_address(
    elf_path: Path,
    address: int,
    *,
    sp: int | None = None,
    use_addr2line_fallback: bool = False,
) -> dict[str, Any]:
    """Resolve an address against cached ELF sections, symtab, and DWARF line info."""
    index = _get_elf_index(elf_path)
    norm_addr = _normalize_arm_addr(address, index.is_arm)

    section_hit: dict[str, Any] | None = None
    pc_in_exec = False
    sp_in_ram: bool | None = None

    for sec in index.alloc_sections:
        s_addr = int(sec["start_int"])
        s_size = int(sec["size"])
        if s_addr <= norm_addr < s_addr + s_size:
            is_exec = bool(sec["executable"])
            pc_in_exec = is_exec
            section_hit = {
                "name": sec["name"],
                "start": f"0x{s_addr:08X}",
                "end": f"0x{s_addr + s_size:08X}",
                "executable": is_exec,
            }

    if sp is not None:
        sp_in_ram = any(start <= sp < end for start, end in index.writable_ram_ranges)
        # Also allow typical Cortex-M SRAM region if linker only emitted small .data/.bss
        if not sp_in_ram and 0x20000000 <= sp <= 0x20030000:
            sp_in_ram = True

    sym_hit = _find_symbol_indexed(index, norm_addr)
    dwarf_hit = _lookup_dwarf_line_cached(index, norm_addr)

    result: dict[str, Any] = {
        "elf": os.path.basename(elf_path),
        "query_address": f"0x{address:08X}",
        "normalized_address": f"0x{norm_addr:08X}",
        "section": section_hit,
        "in_executable_section": pc_in_exec,
        "symbol": sym_hit,
        "source_location": dwarf_hit,
    }
    if sp is not None:
        result["sp_check"] = {"sp": f"0x{sp:08X}", "in_writable_ram": sp_in_ram}

    if dwarf_hit is None and use_addr2line_fallback:
        a2l = _optional_addr2line(elf_path, norm_addr)
        if a2l:
            result["addr2line_fallback"] = a2l

    return result


def _collect_symbol_map(elf_path: Path, symbol_type: str) -> dict[tuple[str, str], dict[str, Any]]:
    allowed = {
        "all": {"STT_FUNC", "STT_OBJECT"},
        "func": {"STT_FUNC"},
        "object": {"STT_OBJECT"},
    }[symbol_type]

    with _open_elf(elf_path) as elffile:
        is_arm = "ARM" in str(elffile["e_machine"]).upper()
        sym_map: dict[tuple[str, str], dict[str, Any]] = {}
        for section in elffile.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            for sym in section.iter_symbols():
                name = sym.name
                if not name or name.startswith("$"):
                    continue
                st_type = sym["st_info"]["type"]
                if st_type not in allowed:
                    continue
                val = int(sym["st_value"])
                size = int(sym["st_size"])
                if val == 0 and size == 0:
                    continue
                norm_val = _normalize_arm_addr(val, is_arm) if st_type == "STT_FUNC" else val
                key = (name, st_type)
                if key not in sym_map:
                    sym_map[key] = {"name": name, "type": st_type, "address": norm_val, "size": size}
                else:
                    # Aggregate duplicate local symbols if any, keeping largest/first
                    sym_map[key]["size"] += size
        return sym_map


def diff_elf_symbols(
    base_elf_path: Path,
    target_elf_path: Path,
    *,
    top_n: int = 25,
    symbol_type: str = "all",
) -> dict[str, Any]:
    """Compare two ELF binaries for section deltas and symbol additions/removals/resizes."""
    if symbol_type not in ("all", "func", "object"):
        raise SecurityError(E_ARGUMENT, "symbol_type must be 'all', 'func', or 'object'.")
    if top_n < 1 or top_n > 200:
        raise SecurityError(E_ARGUMENT, "top_n must be between 1 and 200.")

    base_summary = inspect_elf_summary(base_elf_path)
    target_summary = inspect_elf_summary(target_elf_path)

    base_secs = {s["name"]: s for s in base_summary["sections"]}
    target_secs = {s["name"]: s for s in target_summary["sections"]}
    section_deltas: list[dict[str, Any]] = []
    for sname in sorted(set(base_secs) | set(target_secs)):
        bs = base_secs.get(sname)
        ts = target_secs.get(sname)
        b_size = bs["size"] if bs else 0
        t_size = ts["size"] if ts else 0
        section_deltas.append(
            {
                "section": sname,
                "base_size": b_size,
                "target_size": t_size,
                "delta_bytes": t_size - b_size,
                "base_addr": bs["address"] if bs else None,
                "target_addr": ts["address"] if ts else None,
            }
        )
    section_deltas.sort(key=lambda d: (-abs(d["delta_bytes"]), d["section"]))

    base_syms = _collect_symbol_map(base_elf_path, symbol_type)
    target_syms = _collect_symbol_map(target_elf_path, symbol_type)

    added_keys = sorted(set(target_syms) - set(base_syms), key=lambda k: (-target_syms[k]["size"], k[0]))
    removed_keys = sorted(set(base_syms) - set(target_syms), key=lambda k: (-base_syms[k]["size"], k[0]))

    added = [
        {
            "name": target_syms[k]["name"],
            "type": target_syms[k]["type"],
            "address": f"0x{target_syms[k]['address']:08X}",
            "size": target_syms[k]["size"],
        }
        for k in added_keys
    ]
    removed = [
        {
            "name": base_syms[k]["name"],
            "type": base_syms[k]["type"],
            "address": f"0x{base_syms[k]['address']:08X}",
            "size": base_syms[k]["size"],
        }
        for k in removed_keys
    ]

    resized: list[dict[str, Any]] = []
    moved_count = 0
    unchanged_count = 0
    for k in sorted(set(base_syms) & set(target_syms)):
        b = base_syms[k]
        t = target_syms[k]
        delta = t["size"] - b["size"]
        if delta != 0:
            resized.append(
                {
                    "name": b["name"],
                    "type": b["type"],
                    "base_size": b["size"],
                    "target_size": t["size"],
                    "delta_bytes": delta,
                    "base_address": f"0x{b['address']:08X}",
                    "target_address": f"0x{t['address']:08X}",
                }
            )
        elif b["address"] != t["address"]:
            moved_count += 1
        else:
            unchanged_count += 1

    resized.sort(key=lambda d: (-abs(d["delta_bytes"]), d["name"]))

    return {
        "base_elf": os.path.basename(base_elf_path),
        "target_elf": os.path.basename(target_elf_path),
        "symbol_type_filter": symbol_type,
        "summary": {
            "added_count": len(added),
            "removed_count": len(removed),
            "resized_count": len(resized),
            "moved_count": moved_count,
            "unchanged_count": unchanged_count,
            "flash_delta_bytes": target_summary["flash_alloc_bytes"] - base_summary["flash_alloc_bytes"],
            "ram_delta_bytes": target_summary["ram_alloc_bytes"] - base_summary["ram_alloc_bytes"],
        },
        "section_deltas": section_deltas[:top_n],
        "added": added[:top_n],
        "removed": removed[:top_n],
        "resized": resized[:top_n],
    }
