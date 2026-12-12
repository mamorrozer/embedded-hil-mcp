# embedded-hil-mcp

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-stdio-green.svg)](https://modelcontextprotocol.io)

**Safe-by-default, offline-first MCP server for embedded firmware diagnostics, CMSIS-SVD register inspection, and virtual HIL protocol testing.**

`embedded-hil-mcp` eliminates three major failure modes when connecting AI Agents to embedded development workflows:
1. **Register & Address Hallucination** — Queries standard CMSIS-SVD XML files (`derivedFrom` inheritance, bitfields, enumerated values, reset diffs, reverse MMIO address lookup).
2. **Opaque Crash & RTOS Triage** — Decodes ARM Cortex-M HardFault registers (`PC`/`LR`/`SP`/`CFSR`/`HFSR`/`MMFAR`/`BFAR`/`EXC_RETURN`), resolves ELF symbols & DWARF source lines in pure Python, and analyzes FreeRTOS stack watermarks & lock contention.
3. **Unsafe Hardware Mutation** — Runs Modbus RTU fault injection and JSONL capture replay strictly over in-memory or `127.0.0.1` loopback TCP mocks, while keeping any hardware/mutating action **default-denied** (`read_only` by default) and blocking physical serial/SWD targets.

---

## Architecture

```text
  MCP Client (Claude Desktop / Cursor / AgentHub / Custom)
         │  stdio JSON-RPC 2.0
         ▼
  ┌──────────────────────────────────────────────────────────┐
  │                 embedded-hil-mcp Server                  │
  │  Central Dispatcher -> PolicyStore -> PathGuard -> Audit │
  │  Risk Tiers: READ_ONLY | VIRTUAL_SIM | HARDWARE_MUTATING │
  └──────┬─────────────────────┬─────────────────────┬───────┘
         │                     │                     │
         ▼                     ▼                     ▼
  ┌─────────────┐       ┌─────────────┐       ┌─────────────┐
  │ CMSIS-SVD   │       │ Diagnostics │       │ Virtual HIL │
  │ XML Parser  │       │ ELF + DWARF │       │ Modbus DUT  │
  │ Bitfields   │       │ HardFault   │       │ 7 Faults    │
  │ MMIO Lookup │       │ FreeRTOS    │       │ JSONL Replay│
  └─────────────┘       └─────────────┘       └─────────────┘
```

---

## Quickstart

Requires **Python 3.10+** and [`uv`](https://docs.astral.sh/uv/).

```powershell
# 1. Sync dependencies
uv --directory D:\Projects\embedded-hil-mcp sync --python 3.12 --all-groups

# 2. Run the 28-test verification suite
uv --directory D:\Projects\embedded-hil-mcp run --python 3.12 pytest -v

# 3. Run the live MCP stdio client-server smoke test
uv --directory D:\Projects\embedded-hil-mcp run --python 3.12 python examples/mcp_smoke_client.py
```

### Start the MCP Server

```powershell
# Read-only workspace mode (recommended)
uv --directory D:\Projects\embedded-hil-mcp run --python 3.12 embedded-hil-mcp --workspace D:\Projects\embedded-hil-mcp\fixtures

# Explicit policy file mode
uv --directory D:\Projects\embedded-hil-mcp run --python 3.12 embedded-hil-mcp --policy D:\Projects\embedded-hil-mcp\config\policy.example.json
```

Ready-to-use client configurations are in [`clients/`](clients/):
- [`clients/claude-desktop.json`](clients/claude-desktop.json)
- [`clients/cursor.json`](clients/cursor.json)
- [`clients/generic-stdio.json`](clients/generic-stdio.json)

---

## MCP Tools (14)

| Tool | Risk Tier | Purpose |
|---|---|---|
| `hil_get_server_info` | `read_only` | Active policy revision, authorized roots, limits, and safety boundaries |
| `hil_get_audit_summary` | `read_only` | Aggregate allow/deny audit counts (no raw paths or tokens) |
| `hil_hardware_action` | `hardware_mutating` | **Default-denied** gate; blocks real hardware, requires `virtual_gated` + out-of-band token (or `dry_run=true`) |
| `diag_decode_hardfault` | `read_only` | Decode Cortex-M `CFSR`/`HFSR`/`EXC_RETURN` with optional ELF + SVD cross-reference |
| `diag_resolve_elf_address` | `read_only` | Pure-Python ELF symbol + DWARF `file:line` + Flash/RAM range check |
| `diag_analyze_freertos_stack` | `read_only` | Parse `stack_monitor` logs/JSON for stack watermarks, CPU%, heap, and `PRIO-INH` |
| `diag_parse_sensor_stream` | `read_only` | Assemble fragmented UART `ENV` chunks, verify CRC-16/CCITT-FALSE, track sequence gaps/wraps |
| `svd_list_peripherals` | `read_only` | List peripherals in a CMSIS-SVD file (`derivedFrom` aware) |
| `svd_query_register` | `read_only` | Query register offsets, reset values, access modes, and bitfields |
| `svd_lookup_address` | `read_only` | Reverse-lookup a 32-bit MMIO address (e.g., `BFAR`) in SVD |
| `svd_decode_register_value` | `read_only` | Decode a 32-bit value into named bitfields, enums, and reset-value diffs |
| `hil_modbus_fault_sim` | `virtual_sim` | Run Modbus RTU requests against a virtual 7-fault-mode DUT (`in_memory` or `loopback_tcp`) |
| `hil_capture_inspect` | `read_only` | Decode JSONL Modbus captures and flag CRC errors, exceptions, and silent gaps |
| `hil_capture_replay_verify` | `virtual_sim` | Replay recorded S2C frames over `127.0.0.1:0` loopback TCP and verify byte-exact delivery |

---

## Verification Boundary (Offline/Mock vs. Real Hardware)

| Capability | Verified Scope | Not Verified (Hardware Boundary) |
|---|---|---|
| HardFault + ELF + SVD | Compiled Cortex-M4 ELF (`fault_demo.elf`), DWARF line info, RM0090-derived SVD, synthetic dumps | Live SWD/JTAG memory/core-register capture on physical STM32 silicon |
| FreeRTOS Stack Analysis | Text & structured snapshots matching `stack_monitor.c` output | Live UART telemetry from a running RTOS target |
| Sensor Stream & Modbus HIL | CRC-16 standard vectors, 7 fault modes (`in_memory` & `127.0.0.1:0`), JSONL capture & loopback replay | Physical RS-485/UART transceivers, real COM ports, or hardware bus timing |
| Security & Approval Gate | Default-deny, fail-closed policy, path/symlink guards, HMAC single-use token lifecycle, real stdio E2E | OS-level kernel sandboxing or physical flasher integration |

See [`docs/VERIFICATION_BOUNDARY.md`](docs/VERIFICATION_BOUNDARY.md) and [`SECURITY.md`](SECURITY.md) for full details.
