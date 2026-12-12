# AgentHub Compatibility & Zero-Modification Adapter

`embedded-hil-mcp` integrates natively with `AgentHubLocalBridge_V2` and `agenthub.panel.projects/1` without modifying AgentHub itself:

## 1. Security & Transport Guarantees
- **Read-Only Default**: No workspace write, delete, or shell execution tools are registered.
- **Policy & Audit Separation**: Policy files, `agenthub.panel.projects/1` registries, and JSONL audit logs must reside outside all authorized workspace roots (`E_POLICY_STATE` fail-closed otherwise).
- **Zero Stdout Pollution**: All MCP traffic uses stdio JSON-RPC 2.0; diagnostics/shutdown messages go strictly to `stderr`.
- **Structured Outputs**: Every tool returns deterministic JSON in `structuredContent` and `TextContent`, including `verification_mode` and `hardware_touched: false` for downstream AgentHub policy auditing.

## 2. Zero-Modification `agenthub.panel.projects/1` Mounting

Start `embedded-hil-mcp` directly against an existing AgentHub projects registry:

```powershell
uv --directory D:\Projects\embedded-hil-mcp run --python 3.12 embedded-hil-mcp --agenthub-projects C:\path\to\projects.json --audit C:\path\to\audit.jsonl
```

Or via environment variable `EMBEDDED_HIL_AGENTHUB_PROJECTS`.

### Expected Registry Format

```json
{
  "schema": "agenthub.panel.projects/1",
  "projects": [
    {
      "id": "stm32-motor-fw",
      "name": "STM32 Motor Firmware",
      "path": "D:\\Firmware\\stm32-motor",
      "enabled": true
    }
  ]
}
```

### Live Revocation & Escalation Rejection
- `PolicyStore` re-reads `projects.json` on every tool call. Disabling or removing a project in AgentHub takes effect immediately on the next MCP call.
- Any entry attempting `mode != "read_only"` or `allow_hardware_write: true` triggers **fail-closed** (`E_POLICY_CONFIG`) and clears all authorized roots.
- See [`examples/agenthub_readonly_adapter.py`](../examples/agenthub_readonly_adapter.py) and `embedded_hil_mcp.adapters.agenthub` for programmatic translation and drop-in MCP config generation.
