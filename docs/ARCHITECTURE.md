# Architecture

`embedded-hil-mcp` separates **security enforcement**, **domain engines**, and **MCP transport** into clean layers:

1. **Security Layer (`src/embedded_hil_mcp/security/`)**
   - `policy.py`: Reloads `embedded-hil-mcp.policy/1` on every tool call so revocations take effect immediately.
   - `path_guard.py`: Validates authorized roots and resolves file arguments safely within root boundaries.
   - `gate.py`: Enforces `RiskTier` (`read_only`, `virtual_sim`, `hardware_mutating`), blocks real-hardware targets, and verifies out-of-band single-use HMAC-SHA256 approval tokens.
   - `audit.py`: Appends JSONL allow/deny records with size-based rotation.

2. **Domain Engines**
   - `svd/parser.py`: Cached CMSIS-SVD 1.3 XML parser and bitfield encoder/decoder.
   - `diagnostics/elf_resolver.py`: `pyelftools` symbol + DWARF line program + Flash/RAM section checker.
   - `diagnostics/hardfault.py`: Cortex-M fault bitfield decoder that composes `elf_resolver` and `svd`.
   - `diagnostics/freertos.py`: `stack_monitor` table parser and watermark/lock-contention analyzer.
   - `protocol/crc.py`, `env_frame.py`, `modbus_dut.py`, `capture.py`: Pure-Python protocol framing, virtual 7-fault Modbus RTU slave, and loopback-TCP capture replay.

3. **MCP Transport (`src/embedded_hil_mcp/server.py`, `cli.py`)**
   - Official `mcp.server.Server` over stdio JSON-RPC 2.0.
   - Central `dispatch_tool_call` guarantees every call passes through policy, path/gate checks, response size caps, and audit logging.
