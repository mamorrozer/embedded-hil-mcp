"""Pure-Python CMSIS-SVD parser, address lookup, and register bitfield codec."""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, E_NOT_FOUND, SecurityError

_BITRANGE_RE = re.compile(r"^\[\s*(\d+)\s*:\s*(\d+)\s*\]$")
_SVD_CACHE: OrderedDict[tuple[str, int, int], SvdDevice] = OrderedDict()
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

    @property
    def end_address(self) -> int:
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


def _parse_field(felem: ET.Element, default_access: str) -> SvdField:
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
        for ev in ev_container.findall("enumeratedValue"):
            ev_name = _child_text(ev, "name", "")
            ev_val_raw = _child_text(ev, "value", "")
            if ev_name and ev_val_raw and "x" not in ev_val_raw.lower():
                try:
                    enums[_parse_int(ev_val_raw)] = ev_name
                except ValueError:
                    pass

    return SvdField(
        name=name,
        description=desc,
        bit_offset=bit_offset,
        bit_width=bit_width,
        access=access,
        enumerated_values=enums,
    )


def _expand_dim_indices(dim: int, dim_index_text: str) -> list[str]:
    if not dim_index_text:
        return [str(i) for i in range(dim)]
    if "-" in dim_index_text and "," not in dim_index_text:
        start_s, end_s = dim_index_text.split("-", 1)
        if start_s.isdigit() and end_s.isdigit():
            return [str(i) for i in range(int(start_s), int(end_s) + 1)]
    return [x.strip() for x in dim_index_text.split(",") if x.strip()]


def _parse_register(relem: ET.Element, default_size: int, default_access: str, default_reset: int) -> list[SvdRegister]:
    raw_name = _child_text(relem, "name", "REG")
    desc = _child_text(relem, "description", "")
    offset = _parse_int(_child_text(relem, "addressOffset"), 0)
    size = _parse_int(_child_text(relem, "size"), default_size)
    access = _child_text(relem, "access", default_access)
    reset_val = _parse_int(_child_text(relem, "resetValue"), default_reset)

    fields: list[SvdField] = []
    fields_node = relem.find("fields")
    if fields_node is not None:
        for fe in fields_node.findall("field"):
            fields.append(_parse_field(fe, access))
    fields.sort(key=lambda f: f.bit_offset)

    dim_text = _child_text(relem, "dim", "")
    if not dim_text:
        return [
            SvdRegister(
                name=raw_name,
                description=desc,
                address_offset=offset,
                size=size,
                access=access,
                reset_value=reset_val,
                fields=tuple(fields),
            )
        ]

    dim = _parse_int(dim_text, 1)
    dim_inc = _parse_int(_child_text(relem, "dimIncrement"), max(1, size // 8))
    indices = _expand_dim_indices(dim, _child_text(relem, "dimIndex", ""))
    out: list[SvdRegister] = []
    for i in range(min(dim, len(indices))):
        idx_str = indices[i]
        reg_name = raw_name.replace("%s", idx_str) if "%s" in raw_name else f"{raw_name}{idx_str}"
        out.append(
            SvdRegister(
                name=reg_name,
                description=desc,
                address_offset=offset + i * dim_inc,
                size=size,
                access=access,
                reset_value=reset_val,
                fields=tuple(fields),
            )
        )
    return out


def parse_svd_file(path: Path) -> SvdDevice:
    """Parse a CMSIS-SVD XML file with LRU caching."""
    real = os.path.realpath(path)
    st = os.stat(real)
    key = (real, st.st_mtime_ns, st.st_size)
    if key in _SVD_CACHE:
        _SVD_CACHE.move_to_end(key)
        return _SVD_CACHE[key]

    tree = ET.parse(real)
    root = tree.getroot()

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

    peripherals: dict[str, SvdPeripheral] = {}
    periph_node = root.find("peripherals")
    if periph_node is not None:
        for pe in periph_node.findall("peripheral"):
            pname = _child_text(pe, "name", "PERIPH")
            derived = pe.attrib.get("derivedFrom")
            base_addr = _parse_int(_child_text(pe, "baseAddress"), 0)
            p_desc = _child_text(pe, "description", "")
            group = _child_text(pe, "groupName", "")
            p_size = _parse_int(_child_text(pe, "size"), default_size)
            p_access = _child_text(pe, "access", default_access)
            p_reset = _parse_int(_child_text(pe, "resetValue"), default_reset)

            regs: list[SvdRegister] = []
            if derived and derived in peripherals:
                parent = peripherals[derived]
                regs.extend(parent.registers)
                if not p_desc:
                    p_desc = parent.description
                if not group:
                    group = parent.group_name
                p_size = parent.size
                p_access = parent.access

            regs_node = pe.find("registers")
            if regs_node is not None:
                for relem in regs_node.findall("register"):
                    regs.extend(_parse_register(relem, p_size, p_access, p_reset))

            regs.sort(key=lambda r: r.address_offset)
            peripherals[pname] = SvdPeripheral(
                name=pname,
                description=p_desc,
                group_name=group,
                base_address=base_addr,
                size=p_size,
                access=p_access,
                registers=tuple(regs),
                derived_from=derived,
            )

    device = SvdDevice(
        name=dev_name,
        vendor=vendor,
        version=version,
        description=description,
        cpu_name=cpu_name,
        endian=endian,
        width=width,
        peripherals=peripherals,
    )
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
