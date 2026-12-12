# Security Policy

## Default-Safe Posture

`embedded-hil-mcp` is designed as a **read-only, offline-first** MCP server:

1. **Default-Deny Roots**: With no `--workspace`, `--policy`, or `--agenthub-projects`, `roots` is empty and all file-backed tools deny access (`E_DENIED`).
2. **Fail-Closed Policy**: Malformed policy JSON, unsupported schema, `real_hardware_allowed: true`, non-read-only AgentHub project escalation, or state/audit paths placed inside an authorized root cause `fail_closed = True`, clearing all authorized roots (`E_POLICY_STATE` / `E_POLICY_CONFIG`).
3. **Path Containment**: `PathGuard` rejects `..` traversal, UNC/device/extended paths (`\\?\`, `\\.\`), NTFS Alternate Data Streams (`:`), Windows reserved names (`CON`, `COM1..9`, `LPT1..9`), trailing dots/spaces, and symlink/junction escapes (`E_REPARSE`).
4. **Default-Denied Hardware Mutation**: `hil_hardware_action` is blocked in `read_only` mode (`E_WRITE_DISABLED`). Even in `virtual_gated` mode, physical targets (`COMx`, `/dev/tty*`, `/dev/spidev*`, `/dev/i2c-*`, `stlink`, `jlink`, `openocd`, `pyocd`, `swd://`, `usb://`, `socketcan://`, `pcan://`) are unconditionally rejected (`E_REAL_HARDWARE_FORBIDDEN`), and `virtual://` targets require a thread-safe out-of-band HMAC-SHA256 single-use approval token bound to `(action, target, payload_sha256, policy_revision, expires_at)` with finite TTL validation.
5. **No Model Self-Approval**: Token minting (`ApprovalAuthority.approve_out_of_band`) is intentionally not exposed as an MCP tool.
6. **Abuse & DoS Controls**: Sliding-window rate limiting (`max_calls_per_minute`), concurrency limits (`max_concurrent_calls`), file/response byte caps, XML DOCTYPE/ENTITY rejection, and SVD `dim`/cluster/depth bounds.
7. **Minimalist Audit**: Thread-safe JSONL audit logs record hashed target identifiers and decision/status metadata—never raw file contents, queries, or approval tokens.
