# embedded-hil-mcp

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-stdio-green.svg)](https://modelcontextprotocol.io)

**Safe-by-default, offline-first MCP server for embedded firmware diagnostics, CMSIS-SVD register inspection, linker/ELF diffing, CAN/Modbus fault analysis, and virtual HIL testing.**

`embedded-hil-mcp` eliminates three major failure modes when connecting AI Agents to embedded development workflows:
1. **Register & Address Hallucination** — Queries standard CMSIS-SVD 1.3 XML files (multi-hop & forward-ref `derivedFrom`, nested `<cluster>`, `<dimArrayIndex>`, bitfields, enums, reset diffs, $O(\log N)$ reverse MMIO lookup).
2. **Opaque Crash, Memory & Bus Triage** — Decodes ARM Cortex-M HardFault registers (`PC`/`LR`/`SP`/`CFSR`/`HFSR`/`MMFAR`/`BFAR`/`EXC_RETURN`), resolves ELF/DWARF source lines, diffs `.map` Flash/RAM budgets & ELF symbols across revisions, analyzes FreeRTOS stack watermarks, and decodes CAN 2.0/CAN-FD/CANopen/SocketCAN fault frames.
3. **Unsafe Hardware Mutation** — Runs Modbus RTU fault injection and JSONL capture replay strictly over in-memory or `127.0.0.1` loopback TCP mocks, while keeping any hardware/mutating action **default-denied** (`read_only` by default), rate-limited, and blocking physical serial/SWD/CAN targets.

---

## 3-Minute Quickstart

Requires **Python 3.10+** and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Clone and sync dependencies
git clone https://github.com/mamorrozer/embedded-hil-mcp.git embedded-hil-mcp
cd embedded-hil-mcp
uv sync --all-groups

# 2. Run the full test suite (54+ tests)
uv run pytest -v

# 3. Run the live MCP stdio client-server smoke test
uv run python examples/mcp_smoke_client.py
```

### Start the MCP Server

```bash
# Read-only workspace mode (recommended)
uv run embedded-hil-mcp --workspace ./fixtures

# Zero-modification AgentHub projects registry mode
uv run embedded-hil-mcp --agenthub-projects /path/to/projects.json --audit /path/to/audit.jsonl

# Explicit policy file mode
uv run embedded-hil-mcp --policy ./config/policy.example.json
```

Ready-to-use client configurations are in [`clients/`](clients/):
- [`clients/claude-desktop.json`](clients/claude-desktop.json)
- [`clients/cursor.json`](clients/cursor.json)
- [`clients/generic-stdio.json`](clients/generic-stdio.json)

---

## MCP Tools (20) & Prompts (3)

| Tool | Risk Tier | Purpose |
|---|---|---|
| `hil_get_server_info` | `read_only` | Active policy revision, authorized roots, rate/size limits, and safety boundaries |
| `hil_get_audit_summary` | `read_only` | Aggregate allow/deny audit counts (no raw paths or tokens) |
| `hil_hardware_action` | `hardware_mutating` | **Default-denied** gate; blocks real hardware, requires `virtual_gated` + out-of-band token (or `dry_run=true`) |
| `diag_decode_hardfault` | `read_only` | Decode Cortex-M `CFSR`/`HFSR`/`EXC_RETURN` with optional ELF + SVD cross-reference |
| `diag_resolve_elf_address` | `read_only` | Pure-Python cached ELF symbol + DWARF `file:line` + Flash/RAM range check |
| `diag_analyze_freertos_stack` | `read_only` | Parse `stack_monitor` logs/JSON for stack watermarks, CPU%, heap, and `PRIO-INH` |
| `diag_parse_sensor_stream` | `read_only` | Assemble fragmented UART `ENV` chunks, verify CRC-16/CCITT-FALSE, track sequence gaps/wraps |
| `diag_analyze_linker_map` | `read_only` | Analyze GNU `ld` `.map` Flash/RAM budgets, top objects/symbols, or diff two `.map` revisions |
| `diag_diff_elf_symbols` | `read_only` | Compare two ELF binaries for section Flash/RAM deltas and added/removed/resized symbols |
| `diag_decode_swo_trace` | `read_only` | Decode CoreSight ITM/DWT SWO binary streams (ITM console, DWT exceptions, ELF-attributed PC hotspots) |
| `svd_list_peripherals` | `read_only` | List peripherals in a CMSIS-SVD file (`derivedFrom` & `<cluster>` aware) |
| `svd_query_register` | `read_only` | Query register offsets, reset values, access modes, and bitfields |
| `svd_lookup_address` | `read_only` | Reverse-lookup a 32-bit MMIO address (e.g., `BFAR`) in SVD using $O(\log N)$ index |
| `svd_decode_register_value` | `read_only` | Decode a 32-bit value into named bitfields, enums, and reset-value diffs |
| `svd_encode_register_value` | `read_only` | Encode SVD bitfields/enums into a 32-bit value with clear/set masks (offline, read-only) |
| `svd_index_workspace` | `read_only` | Scan an authorized workspace for `.svd` files and filter by vendor, CPU, or peripheral |
| `hil_modbus_fault_sim` | `virtual_sim` | Run Modbus RTU requests against a virtual 7-fault-mode DUT (`in_memory` or `loopback_tcp`) |
| `hil_capture_inspect` | `read_only` | Decode JSONL Modbus captures and flag CRC errors, exceptions, and silent gaps |
| `hil_capture_replay_verify` | `virtual_sim` | Replay recorded S2C frames over `127.0.0.1:0` loopback TCP and verify byte-exact delivery |
| `hil_can_fault_decode` | `read_only` | Decode offline CAN 2.0 / CAN-FD / CANopen (EMCY, SDO abort, NMT, Heartbeat) & SocketCAN error frames |

Built-in read-only **MCP Prompts**: `triage_hardfault`, `audit_memory_regression`, `diagnose_field_trace`.

---

## Typical Troubleshooting Scenarios

### 1. HardFault + ELF + SVD Cross-Reference
**Input (`diag_decode_hardfault`):**
```json
{
  "pc": "0x08000040",
  "lr": "0x08000083",
  "sp": "0x2001FFE8",
  "cfsr": "0x00008200",
  "hfsr": "0x40000000",
  "bfar": "0x40011004",
  "elf_path": "elf/fault_demo.elf",
  "svd_path": "svd/stm32f407_mini.svd"
}
```
**Output:** Identifies `PRECISERR + BFARVALID`, resolves `PC` to `read_unclocked_usart` (`fault_demo.c:30`), and maps `BFAR=0x40011004` directly to `USART1.DR` (`0x40011004`).

### 2. Two-Revision Firmware Memory & Symbol Diff
**Input (`diag_analyze_linker_map` & `diag_diff_elf_symbols`):**
```json
{
  "map_path": "elf/fault_demo_v1.map",
  "compare_map_path": "elf/fault_demo_v2.map"
}
```
**Output:** Reports `FLASH: +616 bytes`, `SRAM: +256 bytes`, added symbols (`filter_sensor_samples`, `g_cal_lut`, `g_ring_buf`), and removed symbols (`invoke_bad_callback`).

### 3. CANopen / CAN-FD Bus-Off & EMCY Fault Triage
**Input (`hil_can_fault_decode`):**
```json
{
  "capture_path": "captures/can_fault_session.jsonl"
}
```
**Output:** Flags `canopen_sdo_abort:0x06020000` (Object does not exist), `canopen_emcy:0x4210` (Excess Temperature), `canfd_esi_error_passive`, `dlc_mismatch`, and `ERR_BUSOFF + ERR_ACK` with actionable bus-termination & bit-timing recommendations.

### 4. CoreSight SWO Binary Trace & ELF Hotspot Attribution
**Input (`diag_decode_swo_trace`):**
```json
{
  "trace_path": "traces/cortexm_swo_sample.bin",
  "elf_path": "elf/fault_demo.elf"
}
```
**Output:** Reassembles ITM Port 0 console text (`BOOT OK\nDIV0_TEST\n`), decodes `SysTick` / `IRQ16` / `HardFault` exception timeline, flags ITM overflow, and maps DWT PC samples directly to `trigger_div_by_zero` (`fault_demo.c`).

---

## AgentHub Zero-Modification Integration

Mount an existing `agenthub.panel.projects/1` registry directly in strict read-only mode:
```bash
uv run embedded-hil-mcp --agenthub-projects /path/to/projects.json
```
See [`docs/AGENTHUB_COMPAT.md`](docs/AGENTHUB_COMPAT.md) and [`examples/agenthub_readonly_adapter.py`](examples/agenthub_readonly_adapter.py).

---

## Verification Boundary (Offline/Mock vs. Real Hardware)

| Capability | Verified Scope | Not Verified (Hardware Boundary) |
|---|---|---|
| HardFault + ELF + SVD | Compiled Cortex-M4 ELFs (`fault_demo.elf`, `fault_demo_v2.elf`), `stm32f407_mini.svd`, `stm32h7_complex.svd` | Live SWD/JTAG memory/core-register capture on physical silicon |
| Linker `.map` & ELF Diff | GNU `ld` `.map` files (`fault_demo_v1.map` / `v2.map`) & synthetic LMA+VMA overflow maps | Proprietary IAR/Keil `.map` dialects |
| FreeRTOS Stack Analysis | Text & structured snapshots matching `stack_monitor.c` output | Live UART telemetry from a running RTOS target |
| CAN / Sensor / Modbus HIL | JSONL & `candump` captures, CRC-16 vectors, 7 Modbus fault modes (`in_memory` & `127.0.0.1:0`) | Physical RS-485/UART transceivers, real COM ports, or live CAN hardware |
| Security & Rate Limiting | Default-deny, fail-closed policy, path/symlink guards, concurrent token replay, rate limiter, real stdio E2E | OS-level kernel sandboxing or physical flasher integration |

See [`docs/VERIFICATION_BOUNDARY.md`](docs/VERIFICATION_BOUNDARY.md) and [`SECURITY.md`](SECURITY.md) for full details.
