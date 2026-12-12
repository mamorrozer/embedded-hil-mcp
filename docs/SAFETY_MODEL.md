# Safety Model

Every tool in `embedded-hil-mcp` is assigned one of three risk tiers:

- **`read_only`**: Offline parsing and metadata inspection (`svd_*`, `diag_*`, `hil_capture_inspect`, `hil_get_*`). No workspace files are modified.
- **`virtual_sim`**: In-memory or `127.0.0.1` loopback TCP simulation (`hil_modbus_fault_sim`, `hil_capture_replay_verify`). No physical ports or devices are opened.
- **`hardware_mutating`**: `hil_hardware_action`.
  - In default `read_only` mode: **always denied** (`E_WRITE_DISABLED`).
  - In `virtual_gated` mode: physical hardware targets (`COM*`, `/dev/tty*`, `stlink`, `jlink`, `openocd`, `swd://`, `usb://`) are **always denied** (`E_REAL_HARDWARE_FORBIDDEN`). Only `virtual://` targets are accepted, and they require a valid, unexpired, unconsumed out-of-band `approval_token` bound to the exact `(action, target, payload_sha256, policy_revision)`.
  - `dry_run=true` returns a non-executing `Proposal` with `status: "pending_out_of_band_approval"`.
