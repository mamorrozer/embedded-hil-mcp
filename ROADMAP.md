# Roadmap

## v0.1 (Completed — Offline & Virtual HIL Foundation)
- Pure-Python CMSIS-SVD parser (`derivedFrom`, bitfields, enums, reverse MMIO lookup, reset-diff decoding).
- ARM Cortex-M HardFault decoder + pure-Python ELF/DWARF resolver + SVD `BFAR`/`MMFAR` cross-referencing.
- FreeRTOS stack watermark, CPU%, and priority-inheritance analyzer.
- ASCII `ENV` sensor stream assembler (`CRC-16/CCITT-FALSE`, `SequenceTracker`) and Virtual Modbus RTU 7-mode fault simulator + JSONL capture/loopback-TCP replay.
- Default-deny `PolicyStore`, `PathGuard`, out-of-band `ApprovalAuthority`, and JSONL `AuditLog`.

## v0.2 (Current — Complex Assets, Linker/ELF/CAN Diagnostics, Hardening & AgentHub Read-Only)
- Vendor-grade CMSIS-SVD engine: multi-hop & forward-reference `derivedFrom`, nested `<cluster>`, `<dimArrayIndex>`, `enumeratedValues derivedFrom`, XXE/DOCTYPE blocking, and $O(\log N)$ `bisect_right` MMIO address index (`stm32h7_complex.svd` with 20+ peripherals and 400+ expanded registers).
- GNU `.map` linker memory budget analyzer & two-revision Flash/RAM diffing (`diag_analyze_linker_map`).
- Two-revision ELF symbol & section diffing (`diag_diff_elf_symbols`) with malformed-ELF hardening.
- Offline CAN 2.0 / CAN-FD / CANopen (EMCY, SDO abort, NMT, Heartbeat) & SocketCAN error frame decoder (`hil_can_fault_decode`).
- Security & protocol hardening: sliding-window rate limiter, in-flight concurrency guard, thread-safe single-use approval token consumption, `NaN`/`inf` TTL rejection, and adversarial test suite.
- Zero-modification AgentHub read-only adapter (`--agenthub-projects`, `embedded_hil_mcp.adapters.agenthub`) and GitHub Actions CI (`ruff`, `mypy`, `pytest`, live MCP stdio smoke test).

## v0.3 (Current — SWO Trace Decoding, Multi-Vendor SVD Pack Index & MCP Prompts)
- ARM CoreSight ITM/DWT SWO binary trace decoder (`diag_decode_swo_trace`) with ITM console reassembly, DWT exception timeline, and ELF-attributed PC hotspot profiling.
- Multi-vendor SVD workspace pack indexer (`svd_index_workspace`) and offline bitfield encoder (`svd_encode_register_value`).
- Thread-safe ELF symbol/DWARF LRU index cache (`bisect_right`), HardFault stacked-register & input hardening, and Modbus `write_multiple` (`0x10`) simulation.
- Standard read-only MCP Prompts (`triage_hardfault`, `audit_memory_regression`, `diagnose_field_trace`).

## v0.4 (Planned — Controlled Probe Sidecar)
- Optional isolated probe sidecar (pyOCD/OpenOCD) strictly gated behind out-of-band human approval tokens and OS-level process isolation.
