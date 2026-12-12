# Safety Model

Every tool in `embedded-hil-mcp` is assigned one of three risk tiers:

- **`read_only`**: Offline parsing and metadata inspection (`svd_*`, `diag_*`, `hil_capture_inspect`, `hil_can_fault_decode`, `hil_get_*`). No workspace files are modified.
- **`virtual_sim`**: In-memory or `127.0.0.1` loopback TCP simulation (`hil_modbus_fault_sim`, `hil_capture_replay_verify`). No physical ports or devices are opened.
- **`hardware_mutating`**: `hil_hardware_action`.
  - In default `read_only` mode (including `--workspace` and `--agenthub-projects`): **always denied** (`E_WRITE_DISABLED`).
  - In `virtual_gated` mode: physical hardware targets (`COM*`, `\\.\COM*`, `/dev/tty*`, `/dev/serial/*`, `/dev/spidev*`, `/dev/i2c-*`, `stlink`, `jlink`, `openocd`, `pyocd`, `daplink`, `swd://`, `usb://`, `socketcan://`, `pcan://`) are **always denied** (`E_REAL_HARDWARE_FORBIDDEN`). Only `virtual://` targets are accepted, and they require a valid, unexpired, unconsumed out-of-band `approval_token` bound to `(action, target, payload_sha256, policy_revision)`.
  - `dry_run=true` returns a non-executing `Proposal` with `status: "pending_out_of_band_approval"`.

## Rate Limiting & Resource Bounds
- `max_file_bytes` (default 16 MiB, hard cap 64 MiB), `max_response_bytes` (default 512 KiB, hard cap 2 MiB), `max_sim_requests` (default 64, hard cap 256).
- `max_calls_per_minute` (default 300, hard cap 1000) and `max_concurrent_calls` (default 16, hard cap 64) enforced in `dispatch_tool_call` (`E_RATE_LIMITED`).
- SVD parser enforces `MAX_DIM_EXPANSION=4096`, `MAX_CLUSTER_DEPTH=8`, `MAX_DERIVED_DEPTH=16`, `MAX_TOTAL_REGISTERS=25000`, and rejects `<!DOCTYPE` / `<!ENTITY`.
