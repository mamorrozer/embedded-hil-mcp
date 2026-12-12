# Verification Boundary

All automated tests and smoke checks in `embedded-hil-mcp` v0.1 are **offline and virtualized** by design:

- **ELF & DWARF**: Verified against `fixtures/elf/fault_demo.elf`, compiled with `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -O0 -g3`.
- **CMSIS-SVD**: Verified against `fixtures/svd/stm32f407_mini.svd` (derived from STM32F407 RM0090 register layouts).
- **HardFault & FreeRTOS**: Verified against synthetic dumps (`fixtures/dumps/`) matching `hardfault.c` and `stack_monitor.c` formats.
- **Modbus HIL & Capture Replay**: Verified in-memory and over ephemeral `127.0.0.1:0` loopback TCP sockets (`tests/test_protocol_and_hil.py`).
- **MCP E2E**: Verified over real stdio JSON-RPC between `mcp.client.stdio.stdio_client` and `python -m embedded_hil_mcp` (`tests/test_mcp_e2e.py`, `examples/mcp_smoke_client.py`).

**Not verified in v0.1**: Physical STM32/ARM development boards, SWD/JTAG debug probes, or physical UART/RS-485 serial ports.
