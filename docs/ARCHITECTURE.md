# Architecture

`embedded-hil-mcp` separates **security enforcement**, **domain engines**, **adapters**, and **MCP transport** into clean layers:

1. **Security Layer (`src/embedded_hil_mcp/security/`)**
   - `policy.py`: Reloads `embedded-hil-mcp.policy/1` (or `agenthub.panel.projects/1` via the AgentHub adapter) on every tool call so revocations take effect immediately.
   - `path_guard.py`: Validates authorized roots and resolves file arguments safely within root boundaries.
   - `gate.py`: Enforces `RiskTier` (`read_only`, `virtual_sim`, `hardware_mutating`), blocks real-hardware targets, and verifies thread-safe out-of-band single-use HMAC-SHA256 approval tokens.
   - `audit.py`: Thread-safe JSONL allow/deny recorder with size-based rotation.

2. **Adapters (`src/embedded_hil_mcp/adapters/`)**
   - `agenthub.py`: Translates `agenthub.panel.projects/1` registries into strict `read_only` policies (`--agenthub-projects`) and generates drop-in MCP stdio configs.

3. **Domain Engines**
   - `svd/parser.py`, `svd/pack_index.py`: Thread-safe cached CMSIS-SVD 1.3 XML parser (nested `<cluster>`, `<dimArrayIndex>`, multi-hop/forward `derivedFrom`, XXE/DOCTYPE blocking, $O(\log N)$ `bisect_right` MMIO lookup) and multi-vendor workspace SVD pack indexer.
   - `diagnostics/elf_resolver.py`: Thread-safe LRU-cached `pyelftools` symbol + DWARF line index (`bisect_right`), Flash/RAM section checker, and two-revision symbol/section differ (`diff_elf_symbols`).
   - `diagnostics/linker_map.py`: GNU `ld` `.map` Flash/RAM region budget analyzer and two-revision diff engine (`analyze_linker_map`).
   - `diagnostics/hardfault.py`: Cortex-M fault bitfield & stacked-register decoder composing `elf_resolver` and `svd`.
   - `diagnostics/freertos.py`: `stack_monitor` table parser and watermark/lock-contention analyzer.
   - `diagnostics/swo_trace.py`: ARM CoreSight ITM/DWT SWO binary stream decoder and ELF-attributed PC hotspot profiler.
   - `protocol/crc.py`, `env_frame.py`, `modbus_dut.py`, `capture.py`, `can_fault.py`: Pure-Python protocol framing, virtual 7-fault Modbus RTU slave, loopback-TCP capture replay, and CAN 2.0/CAN-FD/CANopen/SocketCAN fault decoder.

4. **MCP Transport (`src/embedded_hil_mcp/server.py`, `cli.py`)**
   - Official `mcp.server.Server` over stdio JSON-RPC 2.0 (20 tools, 3 read-only MCP prompts).
   - Central `dispatch_tool_call` enforces policy, sliding-window rate limits (`max_calls_per_minute`), concurrency limits (`max_concurrent_calls`), path/gate checks, response size caps, and audit logging.
