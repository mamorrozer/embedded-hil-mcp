"""Pure-Python GNU ld .map linker memory budget analyzer and revision differ."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, SecurityError

_MEM_LINE_RE = re.compile(
    r"^(\S+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)(?:\s+(\S+))?\s*$"
)
_OUT_SEC_FULL_RE = re.compile(
    r"^(\.[A-Za-z0-9_.$+-]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)"
    r"(?:\s+load address\s+(0x[0-9a-fA-F]+))?\s*$"
)
_OUT_SEC_NAME_RE = re.compile(r"^(\.[A-Za-z0-9_.$+-]+)\s*$")
_OUT_SEC_CONT_RE = re.compile(
    r"^\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)"
    r"(?:\s+load address\s+(0x[0-9a-fA-F]+))?\s*$"
)
_IN_SEC_FULL_RE = re.compile(
    r"^\s+(\.[A-Za-z0-9_.$+-]+|\*fill\*)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)(?:\s+(.*))?$"
)
_IN_SEC_NAME_RE = re.compile(r"^\s+(\.[A-Za-z0-9_.$+-]+)\s*$")
_IN_SEC_CONT_RE = re.compile(r"^\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(.+)$")
_SYM_LINE_RE = re.compile(r"^\s+(0x[0-9a-fA-F]+)\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s*$")


@dataclass(frozen=True)
class MemoryRegion:
    name: str
    origin: int
    length: int
    attributes: str = ""

    def contains(self, addr: int) -> bool:
        return self.origin <= addr < (self.origin + self.length)


@dataclass
class MapSymbolEntry:
    name: str
    address: int
    size: int
    section: str
    object_name: str


@dataclass
class MapSection:
    name: str
    vma: int
    size: int
    lma: int | None = None
    vma_region: str | None = None
    lma_region: str | None = None


@dataclass
class LinkerMapReport:
    file: str
    regions: list[MemoryRegion] = field(default_factory=list)
    sections: list[MapSection] = field(default_factory=list)
    object_sizes: dict[str, int] = field(default_factory=dict)
    symbols: list[MapSymbolEntry] = field(default_factory=list)


def _basename_obj(raw_obj: str) -> str:
    cleaned = raw_obj.strip()
    if not cleaned:
        return "unknown"
    if "(" in cleaned and cleaned.endswith(")"):
        lib, member = cleaned[:-1].split("(", 1)
        return f"{os.path.basename(lib)}({os.path.basename(member)})"
    return os.path.basename(cleaned.replace("\\", "/"))


def _find_region(regions: list[MemoryRegion], addr: int) -> str | None:
    for r in regions:
        if r.contains(addr):
            return r.name
    return None


def _is_nobits_section(sec_name: str) -> bool:
    low = sec_name.lower()
    return (
        low.startswith(".bss")
        or low.startswith(".sbss")
        or low.startswith(".tbss")
        or low.startswith(".noinit")
        or low in (".heap", ".stack", "._user_heap_stack")
    )


def parse_linker_map(path: Path) -> LinkerMapReport:
    """Parse a GNU ld .map file into regions, sections, object budgets, and symbols."""
    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as exc:
        raise SecurityError(E_ARGUMENT, f"Malformed or unreadable linker map {path.name}: {exc}") from exc

    if "Memory Configuration" not in text and "Linker script and memory map" not in text:
        raise SecurityError(
            E_ARGUMENT,
            f"File {path.name} does not appear to be a GNU ld .map file.",
        )

    lines = text.splitlines()
    regions: list[MemoryRegion] = []
    sections: list[MapSection] = []
    object_sizes: dict[str, int] = {}
    symbols: list[MapSymbolEntry] = []

    in_mem_cfg = False
    in_map = False
    pending_out_sec: str | None = None
    pending_in_sec: str | None = None
    current_out_sec: str | None = None
    last_in_entry: tuple[str, int, int, str] | None = None  # (in_sec, addr, size, obj)

    for line in lines:
        stripped = line.strip()

        if stripped == "Memory Configuration":
            in_mem_cfg = True
            in_map = False
            continue
        if stripped == "Linker script and memory map":
            in_mem_cfg = False
            in_map = True
            continue

        if in_mem_cfg:
            if not stripped or stripped.startswith("Name "):
                continue
            m = _MEM_LINE_RE.match(stripped)
            if m:
                rname = m.group(1)
                if rname == "*default*":
                    continue
                regions.append(
                    MemoryRegion(
                        name=rname,
                        origin=int(m.group(2), 16),
                        length=int(m.group(3), 16),
                        attributes=m.group(4) or "",
                    )
                )
            continue

        if not in_map:
            continue

        if stripped.startswith("OUTPUT(") or stripped.startswith("Cross Reference Table"):
            pending_out_sec = None
            pending_in_sec = None
            last_in_entry = None
            if stripped.startswith("Cross Reference Table"):
                break
            continue

        # 1. Output section (starts at column 0 with '.')
        if line.startswith("."):
            pending_in_sec = None
            last_in_entry = None
            m_full = _OUT_SEC_FULL_RE.match(line)
            if m_full:
                sec_name = m_full.group(1)
                vma = int(m_full.group(2), 16)
                size = int(m_full.group(3), 16)
                lma = int(m_full.group(4), 16) if m_full.group(4) else None
                sections.append(
                    MapSection(
                        name=sec_name,
                        vma=vma,
                        size=size,
                        lma=lma,
                        vma_region=_find_region(regions, vma),
                        lma_region=_find_region(regions, lma) if lma is not None else None,
                    )
                )
                current_out_sec = sec_name
                pending_out_sec = None
                continue
            m_name = _OUT_SEC_NAME_RE.match(line)
            if m_name:
                pending_out_sec = m_name.group(1)
                continue

        if pending_out_sec is not None:
            m_cont = _OUT_SEC_CONT_RE.match(line)
            if m_cont:
                vma = int(m_cont.group(1), 16)
                size = int(m_cont.group(2), 16)
                lma = int(m_cont.group(3), 16) if m_cont.group(3) else None
                sections.append(
                    MapSection(
                        name=pending_out_sec,
                        vma=vma,
                        size=size,
                        lma=lma,
                        vma_region=_find_region(regions, vma),
                        lma_region=_find_region(regions, lma) if lma is not None else None,
                    )
                )
                current_out_sec = pending_out_sec
                pending_out_sec = None
                continue
            pending_out_sec = None

        if current_out_sec is None:
            continue

        # Skip non-allocated debug/attribute sections for object/symbol budgets
        is_debug_or_meta = current_out_sec.startswith(".debug_") or current_out_sec in (
            ".comment",
            ".ARM.attributes",
        )

        # 2. Wrapped input section continuation
        if pending_in_sec is not None:
            m_in_cont = _IN_SEC_CONT_RE.match(line)
            if m_in_cont:
                addr = int(m_in_cont.group(1), 16)
                size = int(m_in_cont.group(2), 16)
                obj_name = _basename_obj(m_in_cont.group(3))
                if not is_debug_or_meta and size > 0:
                    object_sizes[obj_name] = object_sizes.get(obj_name, 0) + size
                last_in_entry = (pending_in_sec, addr, size, obj_name)
                pending_in_sec = None
                continue
            pending_in_sec = None

        # 3. Single-line input section
        m_in = _IN_SEC_FULL_RE.match(line)
        if m_in:
            in_sec = m_in.group(1)
            addr = int(m_in.group(2), 16)
            size = int(m_in.group(3), 16)
            obj_raw = m_in.group(4) or "linker"
            obj_name = "linker_fill" if in_sec == "*fill*" else _basename_obj(obj_raw)
            if not is_debug_or_meta and size > 0:
                object_sizes[obj_name] = object_sizes.get(obj_name, 0) + size
            last_in_entry = (in_sec, addr, size, obj_name)
            continue

        # 4. Input section name alone on line (wrapped onto next line)
        m_in_name = _IN_SEC_NAME_RE.match(line)
        if m_in_name:
            pending_in_sec = m_in_name.group(1)
            last_in_entry = None
            continue

        # 5. Symbol line inside an input section
        m_sym = _SYM_LINE_RE.match(line)
        if m_sym and not is_debug_or_meta:
            sym_addr = int(m_sym.group(1), 16)
            sym_name = m_sym.group(2)
            if not sym_name.startswith(".") and "=" not in line:
                in_sz = last_in_entry[2] if last_in_entry and last_in_entry[1] == sym_addr else 0
                obj_name = last_in_entry[3] if last_in_entry else "linker"
                if in_sz > 0:
                    symbols.append(
                        MapSymbolEntry(
                            name=sym_name,
                            address=sym_addr,
                            size=in_sz,
                            section=current_out_sec,
                            object_name=obj_name,
                        )
                    )

    return LinkerMapReport(
        file=path.name,
        regions=regions,
        sections=sections,
        object_sizes=object_sizes,
        symbols=symbols,
    )


def _compute_region_usage(
    report: LinkerMapReport,
    *,
    warn_pct: float,
    critical_pct: float,
) -> tuple[list[dict[str, Any]], list[str]]:
    used_by_region: dict[str, int] = {r.name: 0 for r in report.regions}
    for sec in report.sections:
        if sec.size <= 0:
            continue
        if sec.vma_region and sec.vma_region in used_by_region:
            used_by_region[sec.vma_region] += sec.size
        # Charge LMA region (e.g. .data load image in FLASH) when LMA != VMA and section has initialized contents
        if (
            sec.lma_region
            and sec.lma_region in used_by_region
            and sec.lma_region != sec.vma_region
            and not _is_nobits_section(sec.name)
        ):
            used_by_region[sec.lma_region] += sec.size

    rows: list[dict[str, Any]] = []
    warnings: list[str] = []
    for r in report.regions:
        used = used_by_region.get(r.name, 0)
        free = r.length - used
        pct = round((used / r.length) * 100.0, 2) if r.length > 0 else 0.0
        if used > r.length:
            status = "overflow"
            warnings.append(f"Region {r.name} overflowed by {used - r.length} bytes ({pct}%).")
        elif pct >= critical_pct:
            status = "critical"
            warnings.append(f"Region {r.name} at critical utilization ({pct}% >= {critical_pct}%).")
        elif pct >= warn_pct:
            status = "warning"
            warnings.append(f"Region {r.name} above warning threshold ({pct}% >= {warn_pct}%).")
        else:
            status = "ok"
        rows.append(
            {
                "name": r.name,
                "origin": f"0x{r.origin:08X}",
                "length_bytes": r.length,
                "used_bytes": used,
                "free_bytes": free,
                "used_pct": pct,
                "status": status,
                "attributes": r.attributes,
            }
        )
    return rows, warnings


def _format_sections(report: LinkerMapReport) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for sec in report.sections:
        if sec.vma_region is None and sec.lma_region is None and sec.size == 0:
            continue
        if sec.name.startswith(".debug_") or sec.name in (".comment", ".ARM.attributes"):
            continue
        out.append(
            {
                "name": sec.name,
                "vma": f"0x{sec.vma:08X}",
                "lma": f"0x{sec.lma:08X}" if sec.lma is not None else None,
                "size_bytes": sec.size,
                "vma_region": sec.vma_region,
                "lma_region": sec.lma_region,
            }
        )
    return out


def analyze_linker_map(
    map_path: Path,
    *,
    compare_map_path: Path | None = None,
    top_n: int = 15,
    warn_pct: float = 80.0,
    critical_pct: float = 95.0,
) -> dict[str, Any]:
    """Analyze a single GNU .map file or diff two .map revisions."""
    if top_n < 1 or top_n > 200:
        raise SecurityError(E_ARGUMENT, "top_n must be between 1 and 200.")

    base = parse_linker_map(map_path)
    base_regions, base_warnings = _compute_region_usage(base, warn_pct=warn_pct, critical_pct=critical_pct)

    if compare_map_path is None:
        top_objects = [
            {"object": obj, "size_bytes": sz}
            for obj, sz in sorted(base.object_sizes.items(), key=lambda kv: (-kv[1], kv[0]))[:top_n]
        ]
        top_symbols = [
            {
                "name": s.name,
                "address": f"0x{s.address:08X}",
                "size_bytes": s.size,
                "section": s.section,
                "object": s.object_name,
            }
            for s in sorted(base.symbols, key=lambda x: (-x.size, x.name))[:top_n]
        ]
        return {
            "mode": "single",
            "file": base.file,
            "regions": base_regions,
            "sections": _format_sections(base),
            "top_objects": top_objects,
            "top_symbols": top_symbols,
            "warnings": base_warnings,
        }

    target = parse_linker_map(compare_map_path)
    target_regions, target_warnings = _compute_region_usage(
        target, warn_pct=warn_pct, critical_pct=critical_pct
    )

    base_reg_map = {r["name"]: r for r in base_regions}
    target_reg_map = {r["name"]: r for r in target_regions}
    all_reg_names = list(dict.fromkeys([*base_reg_map.keys(), *target_reg_map.keys()]))
    region_deltas: list[dict[str, Any]] = []
    for rname in all_reg_names:
        b_used = base_reg_map.get(rname, {}).get("used_bytes", 0)
        t_used = target_reg_map.get(rname, {}).get("used_bytes", 0)
        region_deltas.append(
            {
                "region": rname,
                "base_used_bytes": b_used,
                "target_used_bytes": t_used,
                "delta_bytes": t_used - b_used,
                "target_used_pct": target_reg_map.get(rname, {}).get("used_pct"),
                "target_status": target_reg_map.get(rname, {}).get("status"),
            }
        )

    base_sec_map = {s["name"]: s["size_bytes"] for s in _format_sections(base)}
    target_sec_map = {s["name"]: s["size_bytes"] for s in _format_sections(target)}
    section_deltas: list[dict[str, Any]] = []
    for sname in sorted(set(base_sec_map) | set(target_sec_map)):
        bs = base_sec_map.get(sname, 0)
        ts = target_sec_map.get(sname, 0)
        if bs != ts or ts > 0:
            section_deltas.append(
                {
                    "section": sname,
                    "base_bytes": bs,
                    "target_bytes": ts,
                    "delta_bytes": ts - bs,
                }
            )
    section_deltas.sort(key=lambda d: (-abs(d["delta_bytes"]), d["section"]))

    object_deltas: list[dict[str, Any]] = []
    for obj in sorted(set(base.object_sizes) | set(target.object_sizes)):
        bo = base.object_sizes.get(obj, 0)
        to = target.object_sizes.get(obj, 0)
        if bo != to:
            object_deltas.append(
                {"object": obj, "base_bytes": bo, "target_bytes": to, "delta_bytes": to - bo}
            )
    object_deltas.sort(key=lambda d: (-abs(d["delta_bytes"]), d["object"]))

    base_syms: dict[str, int] = {}
    for s in base.symbols:
        base_syms[s.name] = base_syms.get(s.name, 0) + s.size
    target_syms: dict[str, int] = {}
    for s in target.symbols:
        target_syms[s.name] = target_syms.get(s.name, 0) + s.size

    added = [
        {"name": k, "size_bytes": target_syms[k]}
        for k in sorted(set(target_syms) - set(base_syms), key=lambda n: (-target_syms[n], n))
    ][:top_n]
    removed = [
        {"name": k, "size_bytes": base_syms[k]}
        for k in sorted(set(base_syms) - set(target_syms), key=lambda n: (-base_syms[n], n))
    ][:top_n]
    grown: list[dict[str, Any]] = []
    shrunk: list[dict[str, Any]] = []
    for k in sorted(set(base_syms) & set(target_syms)):
        delta = target_syms[k] - base_syms[k]
        if delta > 0:
            grown.append({"name": k, "base_bytes": base_syms[k], "target_bytes": target_syms[k], "delta_bytes": delta})
        elif delta < 0:
            shrunk.append({"name": k, "base_bytes": base_syms[k], "target_bytes": target_syms[k], "delta_bytes": delta})
    grown.sort(key=lambda d: (-d["delta_bytes"], d["name"]))
    shrunk.sort(key=lambda d: (d["delta_bytes"], d["name"]))

    return {
        "mode": "diff",
        "base_file": base.file,
        "target_file": target.file,
        "region_deltas": region_deltas,
        "section_deltas": section_deltas[:top_n],
        "object_deltas": object_deltas[:top_n],
        "symbol_diff": {
            "added": added,
            "removed": removed,
            "grown": grown[:top_n],
            "shrunk": shrunk[:top_n],
        },
        "base_regions": base_regions,
        "target_regions": target_regions,
        "warnings": [*base_warnings, *target_warnings],
    }
