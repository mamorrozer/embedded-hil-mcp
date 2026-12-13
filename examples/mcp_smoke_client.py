"""End-to-end MCP Client-Server smoke test over real stdio JSON-RPC."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

REPO_ROOT = Path(__file__).resolve().parent.parent


async def run_smoke() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "embedded_hil_mcp", "--workspace", str(REPO_ROOT / "fixtures")],
        cwd=str(REPO_ROOT),
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            init_res = await session.initialize()
            print(f"[1] Connected: {init_res.serverInfo.name} v{init_res.serverInfo.version}")

            tools_res = await session.list_tools()
            print(f"[2] Registered tools ({len(tools_res.tools)}): {[t.name for t in tools_res.tools]}")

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
            hf_data = json.loads(hf_res.content[0].text)
            print(
                "[3] HardFault+ELF+SVD:",
                hf_data["elf_resolution"]["pc_resolution"]["symbol"]["name"],
                "->",
                hf_data["svd_cross_reference"]["bfar_lookup"]["matches"][0]["peripheral"],
                hf_data["svd_cross_reference"]["bfar_lookup"]["matches"][0]["register"]["name"],
            )

            sim_res = await session.call_tool(
                "hil_modbus_fault_sim",
                {
                    "unit": 1,
                    "transport": "in_memory",
                    "requests": [
                        {"function": "read_holding", "address": 0, "count": 1},
                        {"function": "read_holding", "address": 0, "count": 1},
                    ],
                    "fault_plan": {"exception_at": {"2": 2}},
                },
            )
            sim_data = json.loads(sim_res.content[0].text)
            print("[4] Modbus Fault Sim exchanges:", len(sim_data["exchanges"]))

            deny_res = await session.call_tool(
                "hil_hardware_action",
                {"action": "erase_flash", "target": "COM3"},
            )
            print(f"[5] Hardware action denied as expected: isError={deny_res.isError}")
            assert deny_res.isError is True

            audit_res = await session.call_tool("hil_get_audit_summary", {})
            audit_data = json.loads(audit_res.content[0].text)
            print("[6] Audit summary:", audit_data["by_decision"])

            c_svd = await session.call_tool(
                "svd_query_register",
                {"svd_path": "svd/stm32h7_complex.svd", "peripheral": "DMA2", "register": "STREAM7.CR"},
            )
            print("[7] Complex SVD DMA2.STREAM7.CR:", json.loads(c_svd.content[0].text)["register"]["absolute_address"])

            map_diff = await session.call_tool(
                "diag_analyze_linker_map",
                {"map_path": "elf/fault_demo_v1.map", "compare_map_path": "elf/fault_demo_v2.map"},
            )
            print("[8] Linker Map Diff regions:", json.loads(map_diff.content[0].text)["region_deltas"])

            elf_diff = await session.call_tool(
                "diag_diff_elf_symbols",
                {"base_elf_path": "elf/fault_demo.elf", "target_elf_path": "elf/fault_demo_v2.elf"},
            )
            print("[9] ELF Diff summary:", json.loads(elf_diff.content[0].text)["summary"])

            can_dec = await session.call_tool(
                "hil_can_fault_decode",
                {"capture_path": "captures/can_fault_session.jsonl"},
            )
            print("[10] CAN Fault summary:", json.loads(can_dec.content[0].text)["summary"])

            svd_idx = await session.call_tool("svd_index_workspace", {})
            print("[11] SVD Index devices:", json.loads(svd_idx.content[0].text)["matched_devices"])

            swo_dec = await session.call_tool(
                "diag_decode_swo_trace",
                {"trace_path": "traces/cortexm_swo_sample.bin", "elf_path": "elf/fault_demo.elf"},
            )
            swo_data = json.loads(swo_dec.content[0].text)
            print(
                "[12] SWO Trace console & top hotspot:",
                repr(swo_data["console_text"]),
                swo_data["dwt"]["pc_hotspots"][0]["function"],
            )

            prompts_res = await session.list_prompts()
            print(f"[13] MCP Prompts ({len(prompts_res.prompts)}): {[p.name for p in prompts_res.prompts]}")


if __name__ == "__main__":
    asyncio.run(run_smoke())
