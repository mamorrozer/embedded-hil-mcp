"""Tests for SVD workspace pack indexing and svd_encode_register_value MCP tool."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from embedded_hil_mcp.security import AuditLog, PolicyStore, validate_root
from embedded_hil_mcp.server import ServerContext, dispatch_tool_call
from embedded_hil_mcp.svd import index_svd_workspace

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_svd_index_workspace_filters_and_symlink_skip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = validate_root(str(FIXTURES_DIR), alias="fixtures")
    all_devs = index_svd_workspace(root)
    assert all_devs["scanned_files"] >= 2
    assert all_devs["matched_devices"] >= 2
    names = {d["name"] for d in all_devs["devices"]}
    assert {"STM32F407_MINI", "STM32H743_COMPLEX"} <= names

    # Filter by peripheral & CPU
    fdcan_devs = index_svd_workspace(root, cpu="CM7", peripheral="FDCAN")
    assert fdcan_devs["matched_devices"] == 1
    assert fdcan_devs["devices"][0]["name"] == "STM32H743_COMPLEX"
    assert {"FDCAN1", "FDCAN2"} <= set(fdcan_devs["devices"][0]["matched_peripherals"])

    # Symlinked .svd file inside a temp workspace is skipped
    ws = tmp_path / "svd_ws"
    ws.mkdir()
    real_svd = ws / "ok.svd"
    real_svd.write_text((FIXTURES_DIR / "svd" / "stm32f407_mini.svd").read_text(encoding="utf-8"), encoding="utf-8")
    link_svd = ws / "link.svd"
    link_svd.write_text("<device/>", encoding="utf-8")
    orig_islink = os.path.islink
    monkeypatch.setattr(
        os.path,
        "islink",
        lambda p: True if os.path.normcase(str(p)) == os.path.normcase(str(link_svd)) else orig_islink(p),
    )

    ws_root = validate_root(str(ws), alias="ws")
    res = index_svd_workspace(ws_root)
    assert res["matched_devices"] == 1
    assert any(s["rel_path"] == "link.svd" and s["reason"] == "symlink_denied" for s in res["skipped"])


def test_svd_encode_register_value_tool() -> None:
    ctx = ServerContext(policy_store=PolicyStore(workspaces=[FIXTURES_DIR]), audit_log=AuditLog())
    payload, is_err = dispatch_tool_call(
        "svd_encode_register_value",
        {
            "svd_path": "svd/stm32f407_mini.svd",
            "peripheral": "USART1",
            "register": "CR1",
            "field_values": {"UE": 1, "TE": 1, "RE": 1, "M": "9bit"},
        },
        ctx,
    )
    assert is_err is False
    assert payload["encoded_value"] == "0x0000300C"
    assert payload["hardware_touched"] is False
