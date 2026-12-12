# AgentHub Compatibility

`embedded-hil-mcp` follows the security and integration conventions of `AgentHubLocalBridge_V2`:

- **Read-Only Default**: No workspace write, delete, or shell execution tools are registered.
- **Policy & Audit Separation**: Policy files and JSONL audit logs must reside outside all authorized workspace roots (`E_POLICY_STATE` fail-closed otherwise).
- **Zero Stdout Pollution**: All MCP traffic uses stdio JSON-RPC 2.0; diagnostics/shutdown messages go strictly to `stderr`.
- **Structured Outputs**: Every tool returns deterministic JSON in `structuredContent` and `TextContent`, including `verification_mode` and `hardware_touched: false` for downstream AgentHub policy auditing.
