"""Tests for the zero-modification AgentHub read-only adapter and CLI mounting."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from embedded_hil_mcp.adapters import (
    AGENTHUB_PROJECTS_SCHEMA,
    build_policy_from_agenthub,
    generate_agenthub_mcp_config,
)
from embedded_hil_mcp.security import E_POLICY_CONFIG, E_POLICY_STATE, PolicyStore, SecurityError

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"


def test_agenthub_mapping_sanitization_and_escalation_rejection(tmp_path: Path) -> None:
    ws1 = tmp_path / "proj_one"
    ws2 = tmp_path / "proj_two"
    ws1.mkdir()
    ws2.mkdir()

    data = {
        "schema": AGENTHUB_PROJECTS_SCHEMA,
        "projects": [
            {"id": "STM32 Motor!", "path": str(ws1), "enabled": True},
            {"id": "STM32 Motor?", "path": str(ws2), "enabled": True},
            {"id": "Disabled Proj", "path": str(FIXTURES_DIR), "enabled": False},
        ],
    }
    res = build_policy_from_agenthub(data)
    assert res["policy"]["mode"] == "read_only"
    assert res["policy"]["real_hardware_allowed"] is False
    assert len(res["policy"]["roots"]) == 2
    assert res["policy"]["roots"][0]["alias"] == "stm32-motor"
    assert res["policy"]["roots"][1]["alias"] == "stm32-motor-2"
    assert len(res["skipped_projects"]) == 1

    # Escalation attempt must fail
    bad = {
        "schema": AGENTHUB_PROJECTS_SCHEMA,
        "projects": [{"id": "evil", "path": str(ws1), "allow_hardware_write": True}],
    }
    with pytest.raises(SecurityError) as exc:
        build_policy_from_agenthub(bad)
    assert exc.value.code == E_POLICY_CONFIG

    cfg = generate_agenthub_mcp_config(tmp_path / "projects.json", repo_dir=REPO_ROOT)
    assert cfg["mcpServers"]["embedded-hil-mcp"]["readOnly"] is True


def test_agenthub_live_revocation_and_state_conflict(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    reg = tmp_path / "projects.json"
    reg.write_text(
        json.dumps(
            {
                "schema": AGENTHUB_PROJECTS_SCHEMA,
                "projects": [{"id": "fw", "path": str(ws), "enabled": True}],
            }
        ),
        encoding="utf-8",
    )
    store = PolicyStore(agenthub_projects_path=reg)
    snap1 = store.snapshot()
    assert snap1.fail_closed is False
    assert len(snap1.roots) == 1

    # Live disable
    reg.write_text(
        json.dumps(
            {
                "schema": AGENTHUB_PROJECTS_SCHEMA,
                "projects": [{"id": "fw", "path": str(ws), "enabled": False}],
            }
        ),
        encoding="utf-8",
    )
    snap2 = store.snapshot()
    assert snap2.roots == ()

    # State path conflict (projects.json placed inside authorized root) -> E_POLICY_STATE
    inside_reg = ws / "projects.json"
    inside_reg.write_text(
        json.dumps(
            {
                "schema": AGENTHUB_PROJECTS_SCHEMA,
                "projects": [{"id": "fw", "path": str(ws), "enabled": True}],
            }
        ),
        encoding="utf-8",
    )
    snap_conflict = PolicyStore(agenthub_projects_path=inside_reg).snapshot()
    assert snap_conflict.fail_closed is True
    assert snap_conflict.error is not None
    assert snap_conflict.error["code"] == E_POLICY_STATE


async def test_agenthub_cli_stdio_e2e(tmp_path: Path) -> None:
    reg = tmp_path / "agenthub_projects.json"
    reg.write_text(
        json.dumps(
            {
                "schema": AGENTHUB_PROJECTS_SCHEMA,
                "projects": [{"id": "fixtures", "path": str(FIXTURES_DIR), "enabled": True}],
            }
        ),
        encoding="utf-8",
    )
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "embedded_hil_mcp", "--agenthub-projects", str(reg)],
        cwd=str(REPO_ROOT),
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            res = await session.call_tool("svd_list_peripherals", {"svd_path": "svd/stm32f407_mini.svd"})
            assert res.isError is False
            # Mutating hardware action still denied
            deny = await session.call_tool("hil_hardware_action", {"action": "flash", "target": "virtual://mcu-0"})
            assert deny.isError is True
            assert json.loads(deny.content[0].text)["error"]["decision"] == "deny"
