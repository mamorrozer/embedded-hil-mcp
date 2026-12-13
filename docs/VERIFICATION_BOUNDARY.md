# Verification Boundary

All automated tests and smoke checks in `embedded-hil-mcp` v0.3 are **offline and virtualized** by design:

- **ELF & DWARF & ELF Diff**: Verified against `fixtures/elf/fault_demo.elf` and `fixtures/elf/fault_demo_v2.elf`, compiled with `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -O0 -g3`.
- **GNU `.map` Linker Budgets**: Verified against `fixtures/elf/fault_demo_v1.map`, `fixtures/elf/fault_demo_v2.map`, and synthetic LMA+VMA overflow maps.
- **CMSIS-SVD & Pack Index**: Verified against `fixtures/svd/stm32f407_mini.svd` and `fixtures/svd/stm32h7_complex.svd` (20+ peripherals, 400+ expanded registers, nested clusters, multi-hop/forward `derivedFrom`, symlink-safe workspace indexing).
- **HardFault, FreeRTOS & SWO Trace**: Verified against synthetic dumps (`fixtures/dumps/`) and binary CoreSight ITM/DWT SWO stream (`fixtures/traces/cortexm_swo_sample.bin`) with ELF hotspot attribution.
- **CAN / CAN-FD / CANopen**: Verified against `fixtures/captures/can_fault_session.jsonl` and `candump` text logs (offline frame decoding; no SocketCAN kernel interface opened).
- **Modbus HIL & Capture Replay**: Verified in-memory and over ephemeral `127.0.0.1:0` loopback TCP sockets (`tests/test_protocol_and_hil.py`).
- **Security, Rate Limiting & AgentHub**: Verified via unit tests, adversarial boundary/concurrency tests, and real stdio E2E (`tests/test_adversarial_security.py`, `tests/test_agenthub_adapter.py`, `tests/test_mcp_e2e.py`).

**Not verified in v0.3**: Physical STM32/ARM development boards, SWD/JTAG debug probes, live SWO wire capture, physical UART/RS-485 serial ports, or live CAN transceivers.
