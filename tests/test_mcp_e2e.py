"""Real MCP Client-Server end-to-end tests over stdio JSON-RPC."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent


async def test_mcp_stdio_end_to_end() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "embedded_hil_mcp", "--workspace", str(REPO_ROOT / "fixtures")],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init_res = await session.initialize()
            assert init_res.serverInfo.name == "embedded-hil-mcp"

            tools_res = await session.list_tools()
            names = {t.name for t in tools_res.tools}
            assert len(names) == 14
            assert {
                "hil_get_server_info",
                "hil_get_audit_summary",
                "hil_hardware_action",
                "diag_decode_hardfault",
                "diag_resolve_elf_address",
                "diag_analyze_freertos_stack",
                "diag_parse_sensor_stream",
                "svd_list_peripherals",
                "svd_query_register",
                "svd_lookup_address",
                "svd_decode_register_value",
                "hil_modbus_fault_sim",
                "hil_capture_inspect",
                "hil_capture_replay_verify",
            } == names

            # 1. Server info
            info_res = await session.call_tool("hil_get_server_info", {})
            assert info_res.isError is False
            info = json.loads(info_res.content[0].text)
            assert info["policy"]["mode"] == "read_only"
            assert info["policy"]["real_hardware_allowed"] is False

            # 2. SVD query & decode
            svd_res = await session.call_tool(
                "svd_decode_register_value",
                {
                    "svd_path": "svd/stm32f407_mini.svd",
                    "peripheral": "USART1",
                    "register": "CR1",
                    "value": "0x0000200C",
                },
            )
            assert svd_res.isError is False
            svd_data = json.loads(svd_res.content[0].text)
            assert set(svd_data["differs_from_reset"]) == {"RE", "TE", "UE"}

            # 3. HardFault + ELF + SVD cross-reference
            hf_res = await session.call_tool(
                "diag_decode_hardfault",
                {
                    "pc": "0x08000040",
                    "lr": "0x08000083",
                    "sp": "0x2001FFE8",
                    "cfsr": "0x00008200",
                    "hfsr": "0x40000000",
                    "bfar": "0x40011004",
                    "elf_path": "elf/fault_demo.elf",
                    "svd_path": "svd/stm32f407_mini.svd",
                },
            )
            assert hf_res.isError is False
            hf_data = json.loads(hf_res.content[0].text)
            assert hf_data["hardware_touched"] is False
            assert hf_data["elf_resolution"]["pc_resolution"]["symbol"]["name"] == "read_unclocked_usart"
            assert hf_data["svd_cross_reference"]["bfar_lookup"]["matches"][0]["peripheral"] == "USART1"

            # 4. Capture replay verify over loopback TCP
            rep_res = await session.call_tool(
                "hil_capture_replay_verify",
                {"capture_path": "captures/modbus_fault_session.jsonl", "speedup": 100.0},
            )
            assert rep_res.isError is False
            assert json.loads(rep_res.content[0].text)["byte_exact_match"] is True

            # 5. Default-deny hardware action
            deny_hw = await session.call_tool(
                "hil_hardware_action",
                {"action": "erase_flash", "target": "COM3"},
            )
            assert deny_hw.isError is True
            deny_hw_data = json.loads(deny_hw.content[0].text)
            assert deny_hw_data["error"]["decision"] == "deny"

            # 6. Path traversal rejection
            deny_path = await session.call_tool(
                "svd_list_peripherals",
                {"svd_path": "../../Windows/win.ini"},
            )
            assert deny_path.isError is True
            deny_path_data = json.loads(deny_path.content[0].text)
            assert deny_path_data["error"]["code"] == "E_PATH"

            # 7. Audit summary reflects both allow and deny
            audit_res = await session.call_tool("hil_get_audit_summary", {})
            audit_data = json.loads(audit_res.content[0].text)
            assert audit_data["by_decision"]["allow"] >= 4
            assert audit_data["by_decision"]["deny"] >= 2
