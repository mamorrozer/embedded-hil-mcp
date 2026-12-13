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
            assert len(names) == 20
            assert {
                "hil_get_server_info",
                "hil_get_audit_summary",
                "hil_hardware_action",
                "diag_decode_hardfault",
                "diag_resolve_elf_address",
                "diag_analyze_freertos_stack",
                "diag_parse_sensor_stream",
                "diag_analyze_linker_map",
                "diag_diff_elf_symbols",
                "diag_decode_swo_trace",
                "svd_list_peripherals",
                "svd_query_register",
                "svd_lookup_address",
                "svd_decode_register_value",
                "svd_encode_register_value",
                "svd_index_workspace",
                "hil_modbus_fault_sim",
                "hil_capture_inspect",
                "hil_capture_replay_verify",
                "hil_can_fault_decode",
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

            # 7. Complex SVD, Linker Map Diff, ELF Symbol Diff, CAN Fault Decode
            c_svd_res = await session.call_tool(
                "svd_query_register",
                {
                    "svd_path": "svd/stm32h7_complex.svd",
                    "peripheral": "FDCAN2",
                    "register": "BANK2.FILTER3.MASK",
                },
            )
            assert c_svd_res.isError is False
            assert json.loads(c_svd_res.content[0].text)["register"]["absolute_address"] == "0x4000A55C"

            map_res = await session.call_tool(
                "diag_analyze_linker_map",
                {"map_path": "elf/fault_demo_v1.map", "compare_map_path": "elf/fault_demo_v2.map"},
            )
            assert map_res.isError is False
            map_data = json.loads(map_res.content[0].text)
            assert map_data["mode"] == "diff"

            elf_diff_res = await session.call_tool(
                "diag_diff_elf_symbols",
                {"base_elf_path": "elf/fault_demo.elf", "target_elf_path": "elf/fault_demo_v2.elf"},
            )
            assert elf_diff_res.isError is False
            elf_diff_data = json.loads(elf_diff_res.content[0].text)
            assert elf_diff_data["summary"]["flash_delta_bytes"] > 0

            can_res = await session.call_tool(
                "hil_can_fault_decode",
                {"capture_path": "captures/can_fault_session.jsonl"},
            )
            assert can_res.isError is False
            can_data = json.loads(can_res.content[0].text)
            assert can_data["summary"]["bus_off_detected"] is True

            # 8. SVD pack index, SVD encode, SWO trace decode, and MCP Prompts
            idx_res = await session.call_tool("svd_index_workspace", {"peripheral": "FDCAN"})
            assert idx_res.isError is False
            assert json.loads(idx_res.content[0].text)["matched_devices"] == 1

            enc_res = await session.call_tool(
                "svd_encode_register_value",
                {
                    "svd_path": "svd/stm32f407_mini.svd",
                    "peripheral": "USART1",
                    "register": "CR1",
                    "field_values": {"UE": 1, "TE": 1, "RE": 1, "M": "9bit"},
                },
            )
            assert enc_res.isError is False
            assert json.loads(enc_res.content[0].text)["encoded_value"] == "0x0000300C"

            swo_res = await session.call_tool(
                "diag_decode_swo_trace",
                {"trace_path": "traces/cortexm_swo_sample.bin", "elf_path": "elf/fault_demo.elf"},
            )
            assert swo_res.isError is False
            swo_data = json.loads(swo_res.content[0].text)
            assert swo_data["console_text"] == "BOOT OK\nDIV0_TEST\n"
            assert swo_data["dwt"]["pc_hotspots"][0]["function"] == "trigger_div_by_zero"

            prompts_res = await session.list_prompts()
            prompt_names = {p.name for p in prompts_res.prompts}
            assert {"triage_hardfault", "audit_memory_regression", "diagnose_field_trace"} == prompt_names
            prompt_res = await session.get_prompt("triage_hardfault", {"elf_path": "elf/fault_demo.elf"})
            assert "diag_decode_hardfault" in prompt_res.messages[0].content.text

            # 9. Audit summary reflects both allow and deny
            audit_res = await session.call_tool("hil_get_audit_summary", {})
            audit_data = json.loads(audit_res.content[0].text)
            assert audit_data["by_decision"]["allow"] >= 11
            assert audit_data["by_decision"]["deny"] >= 2
