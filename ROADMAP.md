# Roadmap

## v0.1 (Current — Offline & Virtual HIL Foundation)
- Pure-Python CMSIS-SVD parser (`derivedFrom`, bitfields, enums, reverse MMIO lookup, reset-diff decoding).
- ARM Cortex-M HardFault decoder + pure-Python ELF/DWARF resolver + SVD `BFAR`/`MMFAR` cross-referencing.
- FreeRTOS stack watermark, CPU%, and priority-inheritance analyzer.
- ASCII `ENV` sensor stream assembler (`CRC-16/CCITT-FALSE`, `SequenceTracker`) and Virtual Modbus RTU 7-mode fault simulator + JSONL capture/loopback-TCP replay.
- Default-deny `PolicyStore`, `PathGuard`, out-of-band `ApprovalAuthority`, and JSONL `AuditLog`.

## v0.2 (Richer Offline Artifacts & Protocol Coverage)
- Multi-vendor SVD pack index & register diffing between two firmware revisions.
- Segger RTT / ITM SWO binary trace log decoding and `.map` linker memory budget diffing.
- CANopen / CAN-FD frame decoding and fault-injection virtual bus.

## v0.3 (AgentHub & Controlled Probe Integration)
- Native AgentHub project registry adapter (`agenthub.panel.projects/1` read-only mapping).
- Optional isolated probe sidecar (pyOCD/OpenOCD) strictly gated behind out-of-band human approval tokens and OS-level process isolation.
