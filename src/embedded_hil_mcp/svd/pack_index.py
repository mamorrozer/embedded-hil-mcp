"""Multi-vendor CMSIS-SVD workspace pack indexer."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..security.errors import E_ARGUMENT, SecurityError
from ..security.path_guard import AuthorizedRoot, resolve_safe_path
from .parser import parse_svd_file


def index_svd_workspace(
    root: AuthorizedRoot,
    *,
    subdir: str | None = None,
    vendor: str | None = None,
    cpu: str | None = None,
    peripheral: str | None = None,
    max_file_bytes: int = 16 * 1024 * 1024,
    max_files: int = 64,
) -> dict[str, Any]:
    """Safely scan an authorized root for .svd files and index devices/peripherals."""
    if max_files < 1 or max_files > 256:
        raise SecurityError(E_ARGUMENT, "max_files must be between 1 and 256.")

    if subdir:
        resolved_dir = resolve_safe_path([root], subdir, root_alias=root.alias, want="dir")
        scan_root = resolved_dir.path
    else:
        scan_root = root.path

    vendor_q = vendor.strip().lower() if vendor else None
    cpu_q = cpu.strip().lower() if cpu else None
    periph_q = peripheral.strip().lower() if peripheral else None

    svd_paths: list[tuple[str, Path]] = []
    skipped: list[dict[str, str]] = []

    for dirpath, dirnames, filenames in os.walk(scan_root, followlinks=False):
        # Prune symlinked directories
        dirnames[:] = sorted(
            d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))
        )
        for fname in sorted(filenames):
            if not fname.lower().endswith(".svd"):
                continue
            full = Path(dirpath) / fname
            rel = os.path.relpath(full, root.path).replace("\\", "/")
            if os.path.islink(full):
                skipped.append({"rel_path": rel, "reason": "symlink_denied"})
                continue
            try:
                sz = full.stat().st_size
            except OSError:
                skipped.append({"rel_path": rel, "reason": "stat_failed"})
                continue
            if sz > max_file_bytes:
                skipped.append({"rel_path": rel, "reason": f"exceeds_max_file_bytes ({sz} > {max_file_bytes})"})
                continue
            svd_paths.append((rel, full))
            if len(svd_paths) >= max_files:
                break
        if len(svd_paths) >= max_files:
            break

    devices: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    for rel, full in svd_paths:
        try:
            dev = parse_svd_file(full)
        except SecurityError as exc:
            errors.append({"rel_path": rel, "code": exc.code, "message": exc.message})
            continue

        if vendor_q and vendor_q not in dev.vendor.lower():
            continue
        if cpu_q and cpu_q not in dev.cpu_name.lower():
            continue

        matched_periphs: list[str] = []
        if periph_q:
            matched_periphs = sorted(
                p.name for p in dev.peripherals.values() if periph_q in p.name.lower()
            )
            if not matched_periphs:
                continue

        groups = sorted({p.group_name for p in dev.peripherals.values() if p.group_name})
        reg_count = sum(len(p.registers) for p in dev.peripherals.values())
        entry: dict[str, Any] = {
            "rel_path": rel,
            "name": dev.name,
            "vendor": dev.vendor,
            "version": dev.version,
            "cpu": dev.cpu_name,
            "peripheral_count": len(dev.peripherals),
            "register_count": reg_count,
            "groups": groups,
        }
        if periph_q:
            entry["matched_peripherals"] = matched_periphs
        devices.append(entry)

    return {
        "root_alias": root.alias,
        "scanned_files": len(svd_paths),
        "matched_devices": len(devices),
        "devices": devices,
        "skipped": skipped,
        "errors": errors,
    }
