"""Pure-Python CMSIS-SVD parser, address lookup, and register bitfield codec."""

from __future__ import annotations

import os
import re
import threading
import xml.etree.ElementTree as ET
from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, E_NOT_FOUND, E_TOO_LARGE, SecurityError

_BITRANGE_RE = re.compile(r"^\[\s*(\d+)\s*:\s*(\d+)\s*\]$")
_DOCTYPE_OR_ENTITY_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)

MAX_DIM_EXPANSION = 4096
MAX_CLUSTER_DEPTH = 8
MAX_TOTAL_REGISTERS = 25000
MAX_DERIVED_DEPTH = 16

_SVD_CACHE: OrderedDict[tuple[str, int, int], SvdDevice] = OrderedDict()
_SVD_CACHE_LOCK = threading.Lock()
_MAX_CACHE = 16


def _parse_int(text: str | None, default: int = 0) -> int:
    if text is None:
        return default
    s = text.strip()
    if not s:
        return default
    if s.startswith("#"):
        # SVD binary literal e.g. #1010 or #xx
        bits = s[1:].replace("x", "0").replace("X", "0")
        return int(bits, 2)
    return int(s, 0)


def _child_text(elem: ET.Element, tag: str, default: str = "") -> str:
    child = elem.find(tag)
    if child is None or child.text is None:
        return default
    return child.text.strip()


@dataclass(frozen=True)
class SvdField:
    name: str
    description: str
    bit_offset: int
    bit_width: int
    access: str
    enumerated_values: dict[int, str] = field(default_factory=dict)

    @property
    def mask(self) -> int:
        return ((1 << self.bit_width) - 1) << self.bit_offset

    @property
    def max_value(self) -> int:
        return (1 << self.bit_width) - 1

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "bit_offset": self.bit_offset,
            "bit_width": self.bit_width,
            "bit_range": f"[{self.bit_offset + self.bit_width - 1}:{self.bit_offset}]",
            "access": self.access,
        }
        if self.enumerated_values:
            out["enumerated_values"] = {str(k): v for k, v in sorted(self.enumerated_values.items())}
        return out


@dataclass(frozen=True)
class SvdRegister:
    name: str
    description: str
    address_offset: int
    size: int
    access: str
    reset_value: int
    fields: tuple[SvdField, ...] = ()

    def to_dict(self, base_address: int, *, include_fields: bool = True) -> dict[str, Any]:
        abs_addr = base_address + self.address_offset
        out: dict[str, Any] = {
            "name": self.name,
            "description": self.description,
            "address_offset": f"0x{self.address_offset:04X}",
            "absolute_address": f"0x{abs_addr:08X}",
            "size_bits": self.size,
            "access": self.access,
            "reset_value": f"0x{self.reset_value:08X}",
        }
        if include_fields:
            out["fields"] = [f.to_dict() for f in self.fields]
        return out


@dataclass(frozen=True)
class SvdPeripheral:
    name: str
    description: str
    group_name: str
    base_address: int
    size: int
    access: str
    registers: tuple[SvdRegister, ...] = ()
    derived_from: str | None = None
    address_block_end: int | None = None
    reset_value: int = 0

    @property
    def end_address(self) -> int:
        if self.address_block_end is not None:
            return self.base_address + self.address_block_end
        if not self.registers:
            return self.base_address + 0x400
        max_off = max(r.address_offset + max(1, r.size // 8) for r in self.registers)
        return self.base_address + max(max_off, 0x100)

    def to_summary(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "group": self.group_name,
            "base_address": f"0x{self.base_address:08X}",
            "register_count": len(self.registers),
            "derived_from": self.derived_from,
            "description": self.description,
        }


@dataclass(frozen=True)
class SvdDevice:
    name: str
    vendor: str
    version: str
    description: str
    cpu_name: str
    endian: str
    width: int
    peripherals: dict[str, SvdPeripheral]
    _addr_starts: tuple[int, ...] = field(default_factory=tuple, repr=False, compare=False)
    _addr_entries: tuple[tuple[int, int, SvdPeripheral, SvdRegister], ...] = field(
        default_factory=tuple, repr=False, compare=False
    )


def _substitute_dim(template: str, idx_str: str) -> str:
    if "%s" in template:
        return template.replace("%s", idx_str)
    return f"{template}{idx_str}"


def _extract_dim_indices(elem: ET.Element, dim: int) -> list[str]:
    if dim < 0 or dim > MAX_DIM_EXPANSION:
        raise SecurityError(
            E_TOO_LARGE,
            f"SVD dim={dim} exceeds MAX_DIM_EXPANSION={MAX_DIM_EXPANSION}.",
        )
    dim_array = elem.find("dimArrayIndex")
    if dim_array is not None:
        names: list[str] = []
        for ev in dim_array.findall("enumeratedValue"):
            ev_name = _child_text(ev, "name", "")
            if ev_name:
                names.append(ev_name)
        if names:
            return names

    dim_index_text = _child_text(elem, "dimIndex", "")
    if not dim_index_text:
        return [str(i) for i in range(dim)]
    if "-" in dim_index_text and "," not in dim_index_text:
        start_s, end_s = [p.strip() for p in dim_index_text.split("-", 1)]
        if start_s.isdigit() and end_s.isdigit():
            start_n, end_n = int(start_s), int(end_s)
            if end_n >= start_n and (end_n - start_n + 1) <= MAX_DIM_EXPANSION:
                return [str(i) for i in range(start_n, end_n + 1)]
        elif len(start_s) == 1 and len(end_s) == 1 and start_s.isalpha() and end_s.isalpha():
            if ord(end_s) >= ord(start_s):
                return [chr(c) for c in range(ord(start_s), ord(end_s) + 1)]
    return [x.strip() for x in dim_index_text.split(",") if x.strip()]


def _parse_field(
    felem: ET.Element,
    default_access: str,
    named_enums: dict[str, dict[int, str]],
) -> SvdField:
    name = _child_text(felem, "name", "UNKNOWN")
    desc = _child_text(felem, "description", "")
    access = _child_text(felem, "access", default_access)

    bit_range = _child_text(felem, "bitRange", "")
    if bit_range:
        m = _BITRANGE_RE.match(bit_range)
        if m:
            msb, lsb = int(m.group(1)), int(m.group(2))
            bit_offset = min(lsb, msb)
            bit_width = abs(msb - lsb) + 1
        else:
            bit_offset, bit_width = 0, 1
    elif felem.find("lsb") is not None and felem.find("msb") is not None:
        lsb = _parse_int(_child_text(felem, "lsb"), 0)
        msb = _parse_int(_child_text(felem, "msb"), lsb)
        bit_offset = min(lsb, msb)
        bit_width = abs(msb - lsb) + 1
    else:
        bit_offset = _parse_int(_child_text(felem, "bitOffset"), 0)
        bit_width = _parse_int(_child_text(felem, "bitWidth"), 1)

    enums: dict[int, str] = {}
    for ev_container in felem.findall("enumeratedValues"):
        ev_derived = ev_container.attrib.get("derivedFrom")
        if ev_derived and ev_derived in named_enums:
            enums.update(named_enums[ev_derived])

        local_enums: dict[int, str] = {}
        for ev in ev_container.findall("enumeratedValue"):
            ev_name = _child_text(ev, "name", "")
            ev_val_raw = _child_text(ev, "value", "")
            if ev_name and ev_val_raw and "x" not in ev_val_raw.lower():
                try:
                    local_enums[_parse_int(ev_val_raw)] = ev_name
                except ValueError:
                    pass
        enums.update(local_enums)

        ev_group_name = _child_text(ev_container, "name", "")
        if ev_group_name and enums:
            named_enums[ev_group_name] = dict(enums)

    return SvdField(
        name=name,
        description=desc,
        bit_offset=bit_offset,
        bit_width=bit_width,
        access=access,
        enumerated_values=enums,
    )


def _parse_register(
    relem: ET.Element,
    default_size: int,
    default_access: str,
    default_reset: int,
    *,
    prefix: str = "",
    base_offset: int = 0,
    local_regs: dict[str, SvdRegister] | None = None,
    global_regs: dict[str, SvdRegister] | None = None,
    named_enums: dict[str, dict[int, str]] | None = None,
) -> list[SvdRegister]:
    enums_ctx = named_enums if named_enums is not None else {}
    raw_name = _child_text(relem, "name", "REG")
    reg_derived = relem.attrib.get("derivedFrom")

    base_reg: SvdRegister | None = None
    if reg_derived:
        if local_regs and reg_derived in local_regs:
            base_reg = local_regs[reg_derived]
        elif global_regs and reg_derived in global_regs:
            base_reg = global_regs[reg_derived]

    desc = _child_text(relem, "description", base_reg.description if base_reg else "")
    offset = base_offset + _parse_int(_child_text(relem, "addressOffset"), 0)
    size = _parse_int(
        _child_text(relem, "size") or None,
        base_reg.size if base_reg else default_size,
    )
    access = _child_text(relem, "access", base_reg.access if base_reg else default_access)
    reset_text = _child_text(relem, "resetValue", "")
    reset_val = _parse_int(reset_text, base_reg.reset_value if base_reg else default_reset) if reset_text else (
        base_reg.reset_value if base_reg else default_reset
    )

    fields: list[SvdField] = []
    fields_node = relem.find("fields")
    if fields_node is not None:
        for fe in fields_node.findall("field"):
            fields.append(_parse_field(fe, access, enums_ctx))
        fields.sort(key=lambda f: f.bit_offset)
    elif base_reg is not None:
        fields = list(base_reg.fields)

    dim_text = _child_text(relem, "dim", "")
    if not dim_text:
        full_name = f"{prefix}.{raw_name}" if prefix else raw_name
        reg_obj = SvdRegister(
            name=full_name,
            description=desc,
            address_offset=offset,
            size=size,
            access=access,
            reset_value=reset_val,
            fields=tuple(fields),
        )
        if local_regs is not None:
            local_regs[raw_name] = reg_obj
        return [reg_obj]

    dim = _parse_int(dim_text, 1)
    dim_inc = _parse_int(_child_text(relem, "dimIncrement"), max(1, size // 8))
    indices = _extract_dim_indices(relem, dim)
    out: list[SvdRegister] = []
    for i in range(min(dim, len(indices))):
        idx_str = indices[i]
        inst_name = _substitute_dim(raw_name, idx_str)
        full_name = f"{prefix}.{inst_name}" if prefix else inst_name
        reg_obj = SvdRegister(
            name=full_name,
            description=desc,
            address_offset=offset + i * dim_inc,
            size=size,
            access=access,
            reset_value=reset_val,
            fields=tuple(fields),
        )
        out.append(reg_obj)
    if local_regs is not None and out:
        local_regs[raw_name] = out[0]
    return out


def _parse_cluster(
    celem: ET.Element,
    default_size: int,
    default_access: str,
    default_reset: int,
    *,
    prefix: str = "",
    base_offset: int = 0,
    depth: int = 1,
    local_regs: dict[str, SvdRegister] | None = None,
    global_regs: dict[str, SvdRegister] | None = None,
    named_enums: dict[str, dict[int, str]] | None = None,
) -> list[SvdRegister]:
    if depth > MAX_CLUSTER_DEPTH:
        raise SecurityError(
            E_TOO_LARGE,
            f"SVD cluster nesting depth {depth} exceeds MAX_CLUSTER_DEPTH={MAX_CLUSTER_DEPTH}.",
        )

    raw_name = _child_text(celem, "name", "CLUSTER")
    offset = base_offset + _parse_int(_child_text(celem, "addressOffset"), 0)
    size = _parse_int(_child_text(celem, "size") or None, default_size)
    access = _child_text(celem, "access", default_access)
    reset_text = _child_text(celem, "resetValue", "")
    reset_val = _parse_int(reset_text, default_reset) if reset_text else default_reset

    dim_text = _child_text(celem, "dim", "")
    if dim_text:
        dim = _parse_int(dim_text, 1)
        dim_inc = _parse_int(_child_text(celem, "dimIncrement"), 4)
        indices = _extract_dim_indices(celem, dim)
        instances = [
            (_substitute_dim(raw_name, indices[i]), offset + i * dim_inc)
            for i in range(min(dim, len(indices)))
        ]
    else:
        instances = [(raw_name, offset)]

    out: list[SvdRegister] = []
    for inst_name, inst_offset in instances:
        inst_prefix = f"{prefix}.{inst_name}" if prefix else inst_name
        for child in celem:
            if child.tag == "register":
                out.extend(
                    _parse_register(
                        child,
                        size,
                        access,
                        reset_val,
                        prefix=inst_prefix,
                        base_offset=inst_offset,
                        local_regs=local_regs,
                        global_regs=global_regs,
                        named_enums=named_enums,
                    )
                )
            elif child.tag == "cluster":
                out.extend(
                    _parse_cluster(
                        child,
                        size,
                        access,
                        reset_val,
                        prefix=inst_prefix,
                        base_offset=inst_offset,
                        depth=depth + 1,
                        local_regs=local_regs,
                        global_regs=global_regs,
                        named_enums=named_enums,
                    )
                )
    return out


def _parse_address_block_end(pe: ET.Element) -> int | None:
    max_end: int | None = None
    for ab in pe.findall("addressBlock"):
        off = _parse_int(_child_text(ab, "offset"), 0)
        sz = _parse_int(_child_text(ab, "size"), 0)
        if sz > 0:
            end = off + sz
            max_end = end if max_end is None else max(max_end, end)
    return max_end


def _build_address_index(
    peripherals: dict[str, SvdPeripheral],
) -> tuple[tuple[int, ...], tuple[tuple[int, int, SvdPeripheral, SvdRegister], ...]]:
    entries: list[tuple[int, int, SvdPeripheral, SvdRegister]] = []
    for p in peripherals.values():
        for r in p.registers:
            reg_start = p.base_address + r.address_offset
            reg_end = reg_start + max(1, r.size // 8)
            entries.append((reg_start, reg_end, p, r))
    entries.sort(key=lambda item: (item[0], item[2].name, item[3].name))
    starts = tuple(item[0] for item in entries)
    return starts, tuple(entries)


def parse_svd_file(path: Path) -> SvdDevice:
    """Parse a CMSIS-SVD XML file with thread-safe LRU caching."""
    real = os.path.realpath(path)
    try:
        st = os.stat(real)
    except OSError as exc:
        raise SecurityError(E_ARGUMENT, f"Malformed or unreadable SVD file: {exc}") from exc

    key = (real, st.st_mtime_ns, st.st_size)
    with _SVD_CACHE_LOCK:
        if key in _SVD_CACHE:
            _SVD_CACHE.move_to_end(key)
            return _SVD_CACHE[key]

    try:
        raw_text = Path(real).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SecurityError(E_ARGUMENT, f"Malformed SVD XML: {exc}") from exc

    if _DOCTYPE_OR_ENTITY_RE.search(raw_text):
        raise SecurityError(
            E_ARGUMENT,
            "XML DOCTYPE/ENTITY declarations are forbidden in SVD files.",
        )

    try:
        root = ET.fromstring(raw_text)
    except ET.ParseError as exc:
        raise SecurityError(E_ARGUMENT, f"Malformed SVD XML: {exc}") from exc

    dev_name = _child_text(root, "name", Path(real).stem)
    vendor = _child_text(root, "vendor", "")
    version = _child_text(root, "version", "")
    description = _child_text(root, "description", "")
    width = _parse_int(_child_text(root, "width"), 32)
    default_size = _parse_int(_child_text(root, "size"), width)
    default_access = _child_text(root, "access", "read-write")
    default_reset = _parse_int(_child_text(root, "resetValue"), 0)

    cpu_elem = root.find("cpu")
    cpu_name = _child_text(cpu_elem, "name", "CM4") if cpu_elem is not None else "unknown"
    endian = _child_text(cpu_elem, "endian", "little") if cpu_elem is not None else "little"

    raw_peripherals: dict[str, ET.Element] = {}
    ordered_names: list[str] = []
    periph_node = root.find("peripherals")
    if periph_node is not None:
        for pe in periph_node.findall("peripheral"):
            pname = _child_text(pe, "name", "PERIPH")
            raw_peripherals[pname] = pe
            ordered_names.append(pname)

    peripherals: dict[str, SvdPeripheral] = {}
    global_regs: dict[str, SvdRegister] = {}
    named_enums: dict[str, dict[int, str]] = {}
    total_reg_count = 0

    def _resolve_peripheral(pname: str, visiting: set[str], depth: int) -> SvdPeripheral:
        if pname in peripherals:
            return peripherals[pname]
        if depth > MAX_DERIVED_DEPTH:
            raise SecurityError(
                E_ARGUMENT,
                f"SVD derivedFrom chain for {pname!r} exceeds MAX_DERIVED_DEPTH={MAX_DERIVED_DEPTH}.",
            )
        if pname in visiting:
            raise SecurityError(
                E_ARGUMENT,
                f"Cyclic SVD derivedFrom reference detected at peripheral {pname!r}.",
            )

        pe = raw_peripherals.get(pname)
        if pe is None:
            raise SecurityError(E_ARGUMENT, f"Unknown SVD derivedFrom peripheral {pname!r}.")

        visiting.add(pname)
        try:
            derived = pe.attrib.get("derivedFrom")
            parent: SvdPeripheral | None = None
            if derived:
                if derived not in raw_peripherals:
                    raise SecurityError(
                        E_ARGUMENT,
                        f"Peripheral {pname!r} derivedFrom unknown peripheral {derived!r}.",
                    )
                parent = _resolve_peripheral(derived, visiting, depth + 1)

            base_addr = _parse_int(_child_text(pe, "baseAddress"), 0)
            p_desc = _child_text(pe, "description", parent.description if parent else "")
            group = _child_text(pe, "groupName", parent.group_name if parent else "")
            size_text = _child_text(pe, "size", "")
            p_size = _parse_int(size_text, default_size) if size_text else (
                parent.size if parent else default_size
            )
            p_access = _child_text(pe, "access", parent.access if parent else default_access)
            reset_text = _child_text(pe, "resetValue", "")
            p_reset = _parse_int(reset_text, default_reset) if reset_text else (
                parent.reset_value if parent else default_reset
            )
            ab_end = _parse_address_block_end(pe)
            if ab_end is None and parent is not None:
                ab_end = parent.address_block_end

            reg_map: dict[str, SvdRegister] = {}
            local_regs: dict[str, SvdRegister] = {}
            if parent is not None:
                for pr in parent.registers:
                    reg_map[pr.name] = pr
                    local_regs[pr.name] = pr

            regs_node = pe.find("registers")
            if regs_node is not None:
                for child in regs_node:
                    if child.tag == "register":
                        parsed = _parse_register(
                            child,
                            p_size,
                            p_access,
                            p_reset,
                            local_regs=local_regs,
                            global_regs=global_regs,
                            named_enums=named_enums,
                        )
                    elif child.tag == "cluster":
                        parsed = _parse_cluster(
                            child,
                            p_size,
                            p_access,
                            p_reset,
                            local_regs=local_regs,
                            global_regs=global_regs,
                            named_enums=named_enums,
                        )
                    else:
                        continue
                    for r in parsed:
                        reg_map[r.name] = r
                        global_regs[f"{pname}.{r.name}"] = r

            regs = sorted(reg_map.values(), key=lambda r: (r.address_offset, r.name))
            nonlocal total_reg_count
            total_reg_count += len(regs)
            if total_reg_count > MAX_TOTAL_REGISTERS:
                raise SecurityError(
                    E_TOO_LARGE,
                    f"Expanded SVD register count ({total_reg_count}) exceeds MAX_TOTAL_REGISTERS={MAX_TOTAL_REGISTERS}.",
                )

            p_obj = SvdPeripheral(
                name=pname,
                description=p_desc,
                group_name=group,
                base_address=base_addr,
                size=p_size,
                access=p_access,
                registers=tuple(regs),
                derived_from=derived,
                address_block_end=ab_end,
                reset_value=p_reset,
            )
            peripherals[pname] = p_obj
            return p_obj
        finally:
            visiting.discard(pname)

    for pname in ordered_names:
        _resolve_peripheral(pname, set(), 0)

    addr_starts, addr_entries = _build_address_index(peripherals)
    device = SvdDevice(
        name=dev_name,
        vendor=vendor,
        version=version,
        description=description,
        cpu_name=cpu_name,
        endian=endian,
        width=width,
        peripherals=peripherals,
        _addr_starts=addr_starts,
        _addr_entries=addr_entries,
    )
    with _SVD_CACHE_LOCK:
        _SVD_CACHE[key] = device
        if len(_SVD_CACHE) > _MAX_CACHE:
            _SVD_CACHE.popitem(last=False)
    return device


def list_peripherals(
    device: SvdDevice,
    *,
    query: str | None = None,
    group: str | None = None,
) -> dict[str, Any]:
    q = query.strip().lower() if query else None
    g = group.strip().lower() if group else None
    rows: list[dict[str, Any]] = []
    for p in sorted(device.peripherals.values(), key=lambda x: x.base_address):
        if g and p.group_name.lower() != g:
            continue
        if q and q not in p.name.lower() and q not in p.description.lower():
            continue
        rows.append(p.to_summary())
    return {
        "device": device.name,
        "cpu": device.cpu_name,
        "total_peripherals": len(device.peripherals),
        "matched": len(rows),
        "peripherals": rows,
    }


def _find_peripheral(device: SvdDevice, name: str) -> SvdPeripheral:
    for p in device.peripherals.values():
        if p.name.lower() == name.strip().lower():
            return p
    raise SecurityError(E_NOT_FOUND, f"Peripheral {name!r} not found in SVD {device.name}.")


def _find_register(periph: SvdPeripheral, reg_name: str) -> SvdRegister:
    for r in periph.registers:
        if r.name.lower() == reg_name.strip().lower():
            return r
    raise SecurityError(E_NOT_FOUND, f"Register {periph.name}.{reg_name} not found in SVD.")


def query_register(
    device: SvdDevice,
    peripheral: str,
    *,
    register: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    periph = _find_peripheral(device, peripheral)
    if register:
        reg = _find_register(periph, register)
        return {
            "device": device.name,
            "peripheral": periph.name,
            "base_address": f"0x{periph.base_address:08X}",
            "register": reg.to_dict(periph.base_address, include_fields=True),
        }

    q = query.strip().lower() if query else None
    regs = [
        r.to_dict(periph.base_address, include_fields=False)
        for r in periph.registers
        if not q or q in r.name.lower() or q in r.description.lower()
    ]
    return {
        "device": device.name,
        "peripheral": periph.name,
        "base_address": f"0x{periph.base_address:08X}",
        "matched_registers": len(regs),
        "registers": regs,
    }


def lookup_address(device: SvdDevice, address: int) -> dict[str, Any]:
    hits: list[dict[str, Any]] = []
    if device._addr_starts:
        idx = bisect_right(device._addr_starts, address)
        # Scan backwards from idx while registers could still span `address` (max register width <= 16 bytes)
        i = idx - 1
        while i >= 0:
            reg_start, reg_end, p, r = device._addr_entries[i]
            if address - reg_start > 64:
                break
            if reg_start <= address < reg_end:
                hits.append(
                    {
                        "peripheral": p.name,
                        "group": p.group_name,
                        "register": r.to_dict(p.base_address, include_fields=True),
                        "byte_offset_in_register": address - reg_start,
                    }
                )
            i -= 1
        hits.reverse()
    else:
        for p in device.peripherals.values():
            for r in p.registers:
                reg_start = p.base_address + r.address_offset
                reg_end = reg_start + max(1, r.size // 8)
                if reg_start <= address < reg_end:
                    hits.append(
                        {
                            "peripheral": p.name,
                            "group": p.group_name,
                            "register": r.to_dict(p.base_address, include_fields=True),
                            "byte_offset_in_register": address - reg_start,
                        }
                    )

    if hits:
        return {"device": device.name, "address": f"0x{address:08X}", "exact_match": True, "matches": hits}

    # Fallback: peripheral address range match
    range_hits = [
        p.to_summary()
        for p in device.peripherals.values()
        if p.base_address <= address < p.end_address
    ]
    return {
        "device": device.name,
        "address": f"0x{address:08X}",
        "exact_match": False,
        "peripheral_range_matches": range_hits,
    }


def decode_register_value(
    device: SvdDevice,
    peripheral: str,
    register: str,
    value: int,
) -> dict[str, Any]:
    periph = _find_peripheral(device, peripheral)
    reg = _find_register(periph, register)
    decoded_fields: list[dict[str, Any]] = []
    differs_from_reset: list[str] = []

    for f in reg.fields:
        field_val = (value >> f.bit_offset) & ((1 << f.bit_width) - 1)
        reset_field_val = (reg.reset_value >> f.bit_offset) & ((1 << f.bit_width) - 1)
        differs = field_val != reset_field_val
        if differs:
            differs_from_reset.append(f.name)
        entry: dict[str, Any] = {
            "name": f.name,
            "bit_range": f"[{f.bit_offset + f.bit_width - 1}:{f.bit_offset}]",
            "value": field_val,
            "hex": f"0x{field_val:X}",
            "binary": f"0b{field_val:0{f.bit_width}b}",
            "reset_value": reset_field_val,
            "differs_from_reset": differs,
            "access": f.access,
        }
        if field_val in f.enumerated_values:
            entry["enum_name"] = f.enumerated_values[field_val]
        decoded_fields.append(entry)

    return {
        "device": device.name,
        "peripheral": periph.name,
        "register": reg.name,
        "absolute_address": f"0x{periph.base_address + reg.address_offset:08X}",
        "raw_value": f"0x{value:08X}",
        "reset_value": f"0x{reg.reset_value:08X}",
        "differs_from_reset": differs_from_reset,
        "fields": decoded_fields,
    }


def encode_register_value(
    device: SvdDevice,
    peripheral: str,
    register: str,
    field_values: dict[str, int | str],
    *,
    base_value: int | None = None,
) -> dict[str, Any]:
    periph = _find_peripheral(device, peripheral)
    reg = _find_register(periph, register)
    field_map = {f.name.lower(): f for f in reg.fields}

    current = reg.reset_value if base_value is None else base_value
    clear_mask = 0
    set_mask = 0
    warnings: list[str] = []

    for fname, raw_val in field_values.items():
        f = field_map.get(fname.strip().lower())
        if f is None:
            raise SecurityError(E_NOT_FOUND, f"Field {fname!r} not found in {periph.name}.{reg.name}.")
        if f.access == "read-only":
            warnings.append(f"Field {f.name} is read-only according to SVD.")

        if isinstance(raw_val, str):
            matched_enum = [k for k, v in f.enumerated_values.items() if v.lower() == raw_val.strip().lower()]
            if matched_enum:
                val = matched_enum[0]
            else:
                try:
                    val = int(raw_val, 0)
                except ValueError as exc:
                    raise SecurityError(E_ARGUMENT, f"Invalid value {raw_val!r} for field {f.name}.") from exc
        else:
            val = int(raw_val)

        if val < 0 or val > f.max_value:
            raise SecurityError(
                E_ARGUMENT,
                f"Value {val} out of range [0..{f.max_value}] for {f.bit_width}-bit field {f.name}.",
            )

        clear_mask |= f.mask
        set_mask |= (val << f.bit_offset) & f.mask

    encoded = (current & ~clear_mask) | set_mask
    return {
        "device": device.name,
        "peripheral": periph.name,
        "register": reg.name,
        "base_value": f"0x{current:08X}",
        "clear_mask": f"0x{clear_mask:08X}",
        "set_mask": f"0x{set_mask:08X}",
        "encoded_value": f"0x{encoded:08X}",
        "warnings": warnings,
    }
