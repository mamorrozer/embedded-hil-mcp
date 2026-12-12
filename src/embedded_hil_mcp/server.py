"""MCP Server implementation for embedded-hil-mcp (14 tools, default-safe)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .diagnostics import (
    FreeRTOSSnapshot,
    FreeRTOSTaskSample,
    HardFaultSnapshot,
    analyze_freertos_snapshot,
    decode_hardfault,
    parse_hardfault_log,
    parse_int_auto,
    parse_monitor_log,
    resolve_elf_address,
)
from .protocol import (
    FaultPlan,
    analyze_env_stream,
    inspect_capture,
    replay_capture_verify,
    run_modbus_fault_simulation,
)
from .protocol.capture import CaptureSession
from .security import (
    E_ARGUMENT,
    E_POLICY,
    E_TOO_LARGE,
    ApprovalAuthority,
    AuditLog,
    PolicySnapshot,
    PolicyStore,
    RiskTier,
    SecurityError,
    enforce_hardware_gate,
    resolve_safe_path,
)
from .svd import decode_register_value, list_peripherals, lookup_address, parse_svd_file, query_register


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    risk_tier: RiskTier
    verification_mode: str
    input_schema: dict[str, Any]
    annotations: types.ToolAnnotations
    handler: Callable[[dict[str, Any], PolicySnapshot, ServerContext], dict[str, Any]]


class ServerContext:
    def __init__(
        self,
        *,
        policy_store: PolicyStore,
        audit_log: AuditLog,
        authority: ApprovalAuthority | None = None,
    ) -> None:
        self.policy_store = policy_store
        self.audit_log = audit_log
        self.authority = authority or ApprovalAuthority()


def _ro_annotations() -> types.ToolAnnotations:
    return types.ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    )


def _sim_annotations() -> types.ToolAnnotations:
    return types.ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    )


def _mut_annotations() -> types.ToolAnnotations:
    return types.ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=False,
    )


def _resolve_file(policy: PolicySnapshot, raw_path: str, root_alias: str | None = None) -> Path:
    resolved = resolve_safe_path(
        policy.roots,
        raw_path,
        root_alias=root_alias,
        want="file",
        max_bytes=policy.limits.max_file_bytes,
    )
    return resolved.path


# ------------------------------------------------------------------ Tool Handlers


def _handle_get_server_info(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    return {
        "name": "embedded-hil-mcp",
        "version": __version__,
        "policy": {
            "revision": policy.revision,
            "exists": policy.exists,
            "fail_closed": policy.fail_closed,
            "error": policy.error,
            "mode": policy.mode,
            "real_hardware_allowed": policy.real_hardware_allowed,
            "roots": [{"alias": r.alias, "path": str(r.path)} for r in policy.roots],
            "root_errors": list(policy.root_errors),
            "limits": {
                "max_file_bytes": policy.limits.max_file_bytes,
                "max_response_bytes": policy.limits.max_response_bytes,
                "max_sim_requests": policy.limits.max_sim_requests,
            },
        },
        "safety_boundaries": {
            "default_mode": "read_only",
            "real_hardware_access": "strictly_forbidden_in_v0.1",
            "hardware_mutating_gate": "default_denied_requires_out_of_band_approval",
        },
    }


def _handle_get_audit_summary(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    return ctx.audit_log.summary()


def _handle_hardware_action(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    return enforce_hardware_gate(
        policy=policy,
        authority=ctx.authority,
        action=str(args["action"]),
        target=str(args["target"]),
        payload=args.get("payload", {}),
        approval_token=args.get("approval_token"),
        dry_run=bool(args.get("dry_run", False)),
    )


def _handle_decode_hardfault(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    if args.get("raw_log"):
        snap = parse_hardfault_log(str(args["raw_log"]))
    else:
        snap = HardFaultSnapshot(
            pc=parse_int_auto(args.get("pc"), 0),
            lr=parse_int_auto(args.get("lr"), 0),
            sp=parse_int_auto(args.get("sp"), 0),
            cfsr=parse_int_auto(args.get("cfsr"), 0),
            hfsr=parse_int_auto(args.get("hfsr"), 0),
            mmfar=parse_int_auto(args.get("mmfar"), 0),
            bfar=parse_int_auto(args.get("bfar"), 0),
            xpsr=parse_int_auto(args.get("xpsr"), 0),
            exc_return=parse_int_auto(args.get("exc_return"), 0),
        )

    root_alias = args.get("root_alias")
    elf_path = _resolve_file(policy, str(args["elf_path"]), root_alias) if args.get("elf_path") else None
    svd_path = _resolve_file(policy, str(args["svd_path"]), root_alias) if args.get("svd_path") else None
    return decode_hardfault(snap, elf_path=elf_path, svd_path=svd_path)


def _handle_resolve_elf_address(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    elf_path = _resolve_file(policy, str(args["elf_path"]), args.get("root_alias"))
    addr = parse_int_auto(args["address"])
    sp = parse_int_auto(args["sp"]) if args.get("sp") is not None else None
    return resolve_elf_address(elf_path, addr, sp=sp)


def _handle_analyze_freertos_stack(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    if args.get("raw_log"):
        snap = parse_monitor_log(str(args["raw_log"]))
    elif args.get("tasks"):
        tasks = tuple(
            FreeRTOSTaskSample(
                name=str(t["name"]),
                prio_cur=int(t.get("priority", 0)),
                state=str(t.get("state", "RDY")),
                stack_free_words=int(t["stack_free_words"]),
                runtime_pct=int(t.get("cpu_pct", 0)),
                prio_base=t.get("prio_base"),
                flags=tuple(t.get("flags", ())),
                stack_total_words=t.get("stack_total_words"),
            )
            for t in args["tasks"]
        )
        snap = FreeRTOSSnapshot(
            uptime_sec=args.get("uptime_sec"),
            heap_free=args.get("heap_free"),
            heap_min_ever=args.get("heap_min_ever"),
            tasks=tasks,
        )
    else:
        raise SecurityError(E_ARGUMENT, "Provide either raw_log or tasks.")

    return analyze_freertos_snapshot(
        snap,
        word_size_bytes=int(args.get("word_size_bytes", 4)),
        warn_words=int(args.get("warn_words", 64)),
        critical_words=int(args.get("critical_words", 32)),
        stack_totals_words=args.get("stack_totals_words"),
    )


def _handle_parse_sensor_stream(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    chunks = args["chunks"]
    if not isinstance(chunks, list) or not chunks:
        raise SecurityError(E_ARGUMENT, "chunks must be a non-empty list of strings.")
    return analyze_env_stream(chunks)


def _handle_svd_list_peripherals(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    svd_path = _resolve_file(policy, str(args["svd_path"]), args.get("root_alias"))
    device = parse_svd_file(svd_path)
    return list_peripherals(device, query=args.get("query"), group=args.get("group"))


def _handle_svd_query_register(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    svd_path = _resolve_file(policy, str(args["svd_path"]), args.get("root_alias"))
    device = parse_svd_file(svd_path)
    return query_register(
        device,
        str(args["peripheral"]),
        register=args.get("register"),
        query=args.get("query"),
    )


def _handle_svd_lookup_address(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    svd_path = _resolve_file(policy, str(args["svd_path"]), args.get("root_alias"))
    device = parse_svd_file(svd_path)
    return lookup_address(device, parse_int_auto(args["address"]))


def _handle_svd_decode_register_value(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    svd_path = _resolve_file(policy, str(args["svd_path"]), args.get("root_alias"))
    device = parse_svd_file(svd_path)
    return decode_register_value(
        device,
        str(args["peripheral"]),
        str(args["register"]),
        parse_int_auto(args["value"]),
    )


def _handle_modbus_fault_sim(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    requests = args["requests"]
    if not isinstance(requests, list) or not requests:
        raise SecurityError(E_ARGUMENT, "requests must be a non-empty list.")
    if len(requests) > policy.limits.max_sim_requests:
        raise SecurityError(
            E_TOO_LARGE,
            f"requests length {len(requests)} exceeds max_sim_requests={policy.limits.max_sim_requests}.",
        )
    fp_raw = args.get("fault_plan") or {}
    plan = FaultPlan(
        exception_at={int(k): int(v) for k, v in (fp_raw.get("exception_at") or {}).items()},
        half_at={int(x) for x in (fp_raw.get("half_at") or [])},
        bad_crc_at={int(x) for x in (fp_raw.get("bad_crc_at") or [])},
        overlong_at={int(x) for x in (fp_raw.get("overlong_at") or [])},
        silent_at={int(x) for x in (fp_raw.get("silent_at") or [])},
        tear_at={int(x) for x in (fp_raw.get("tear_at") or [])},
        delay_at={int(k): float(v) for k, v in (fp_raw.get("delay_at") or {}).items()},
        simulate_realtime_delays=bool(fp_raw.get("simulate_realtime_delays", False)),
    )
    transport = str(args.get("transport", "in_memory"))
    if transport not in ("in_memory", "loopback_tcp"):
        raise SecurityError(E_ARGUMENT, "transport must be 'in_memory' or 'loopback_tcp'.")
    return run_modbus_fault_simulation(
        requests,
        unit=int(args.get("unit", 1)),
        fault_plan=plan,
        transport=transport,
    )


def _handle_capture_inspect(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    cap_path = _resolve_file(policy, str(args["capture_path"]), args.get("root_alias"))
    session = CaptureSession.load(cap_path)
    return inspect_capture(session)


def _handle_capture_replay_verify(args: dict[str, Any], policy: PolicySnapshot, ctx: ServerContext) -> dict[str, Any]:
    cap_path = _resolve_file(policy, str(args["capture_path"]), args.get("root_alias"))
    session = CaptureSession.load(cap_path)
    return replay_capture_verify(session, speedup=float(args.get("speedup", 50.0)))


# ------------------------------------------------------------------ Registry


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="hil_get_server_info",
        description="Return server version, active policy revision, authorized roots, and safety boundaries.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="metadata",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations=_ro_annotations(),
        handler=_handle_get_server_info,
    ),
    ToolSpec(
        name="hil_get_audit_summary",
        description="Return aggregate allow/deny audit counts (no raw file contents, paths, or tokens).",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="metadata",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations=_ro_annotations(),
        handler=_handle_get_audit_summary,
    ),
    ToolSpec(
        name="hil_hardware_action",
        description=(
            "Default-denied hardware/mutating action gate. Always blocks real hardware and requires "
            "virtual_gated policy + out-of-band approval_token (or dry_run=true to generate a proposal)."
        ),
        risk_tier=RiskTier.HARDWARE_MUTATING,
        verification_mode="gated_virtual",
        input_schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "minLength": 1},
                "target": {"type": "string", "minLength": 1},
                "payload": {"type": "object"},
                "approval_token": {"type": "string"},
                "dry_run": {"type": "boolean"},
            },
            "required": ["action", "target"],
            "additionalProperties": False,
        },
        annotations=_mut_annotations(),
        handler=_handle_hardware_action,
    ),
    ToolSpec(
        name="diag_decode_hardfault",
        description=(
            "Decode ARM Cortex-M HardFault registers (PC/LR/SP/CFSR/HFSR/MMFAR/BFAR/EXC_RETURN) from raw_log "
            "or structured hex fields, with optional ELF symbol/DWARF line resolution and SVD BFAR lookup."
        ),
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "raw_log": {"type": "string"},
                "pc": {"type": ["string", "integer"]},
                "lr": {"type": ["string", "integer"]},
                "sp": {"type": ["string", "integer"]},
                "cfsr": {"type": ["string", "integer"]},
                "hfsr": {"type": ["string", "integer"]},
                "mmfar": {"type": ["string", "integer"]},
                "bfar": {"type": ["string", "integer"]},
                "xpsr": {"type": ["string", "integer"]},
                "exc_return": {"type": ["string", "integer"]},
                "elf_path": {"type": "string"},
                "svd_path": {"type": "string"},
                "root_alias": {"type": "string"},
            },
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_decode_hardfault,
    ),
    ToolSpec(
        name="diag_resolve_elf_address",
        description="Resolve a hex/int address against an authorized ELF binary (section, symbol, DWARF source line, SP check).",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "elf_path": {"type": "string"},
                "address": {"type": ["string", "integer"]},
                "sp": {"type": ["string", "integer"]},
                "root_alias": {"type": "string"},
            },
            "required": ["elf_path", "address"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_resolve_elf_address,
    ),
    ToolSpec(
        name="diag_analyze_freertos_stack",
        description="Analyze FreeRTOS task stack high-water marks, CPU%, heap usage, and priority inheritance from monitor logs or JSON.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "raw_log": {"type": "string"},
                "tasks": {"type": "array", "items": {"type": "object"}},
                "uptime_sec": {"type": "integer"},
                "heap_free": {"type": "integer"},
                "heap_min_ever": {"type": "integer"},
                "word_size_bytes": {"type": "integer", "minimum": 1, "maximum": 8},
                "warn_words": {"type": "integer", "minimum": 1},
                "critical_words": {"type": "integer", "minimum": 1},
                "stack_totals_words": {"type": "object"},
            },
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_analyze_freertos_stack,
    ),
    ToolSpec(
        name="diag_parse_sensor_stream",
        description="Assemble fragmented UART ENV sensor chunks, verify CRC-16/CCITT-FALSE, and diagnose sequence gaps/wraps.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "chunks": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
            "required": ["chunks"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_parse_sensor_stream,
    ),
    ToolSpec(
        name="svd_list_peripherals",
        description="List peripherals in an authorized CMSIS-SVD file with optional name/group filter.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "svd_path": {"type": "string"},
                "query": {"type": "string"},
                "group": {"type": "string"},
                "root_alias": {"type": "string"},
            },
            "required": ["svd_path"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_svd_list_peripherals,
    ),
    ToolSpec(
        name="svd_query_register",
        description="Query a peripheral's registers and bitfields (including derivedFrom inheritance) from a CMSIS-SVD file.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "svd_path": {"type": "string"},
                "peripheral": {"type": "string"},
                "register": {"type": "string"},
                "query": {"type": "string"},
                "root_alias": {"type": "string"},
            },
            "required": ["svd_path", "peripheral"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_svd_query_register,
    ),
    ToolSpec(
        name="svd_lookup_address",
        description="Reverse-lookup a 32-bit MMIO address (e.g. from BFAR/MMFAR) in a CMSIS-SVD file.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "svd_path": {"type": "string"},
                "address": {"type": ["string", "integer"]},
                "root_alias": {"type": "string"},
            },
            "required": ["svd_path", "address"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_svd_lookup_address,
    ),
    ToolSpec(
        name="svd_decode_register_value",
        description="Decode a 32-bit register value into named SVD bitfields, enums, and reset-value diffs.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "svd_path": {"type": "string"},
                "peripheral": {"type": "string"},
                "register": {"type": "string"},
                "value": {"type": ["string", "integer"]},
                "root_alias": {"type": "string"},
            },
            "required": ["svd_path", "peripheral", "register", "value"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_svd_decode_register_value,
    ),
    ToolSpec(
        name="hil_modbus_fault_sim",
        description="Run Modbus RTU requests against a virtual fault-injecting DUT (in_memory or loopback_tcp).",
        risk_tier=RiskTier.VIRTUAL_SIM,
        verification_mode="virtual_simulation",
        input_schema={
            "type": "object",
            "properties": {
                "unit": {"type": "integer", "minimum": 1, "maximum": 247},
                "transport": {"type": "string", "enum": ["in_memory", "loopback_tcp"]},
                "requests": {"type": "array", "items": {"type": "object"}, "minItems": 1},
                "fault_plan": {"type": "object"},
            },
            "required": ["requests"],
            "additionalProperties": False,
        },
        annotations=_sim_annotations(),
        handler=_handle_modbus_fault_sim,
    ),
    ToolSpec(
        name="hil_capture_inspect",
        description="Inspect an authorized JSONL Modbus capture file, decoding frames and flagging CRC/exception/silent anomalies.",
        risk_tier=RiskTier.READ_ONLY,
        verification_mode="offline_analysis",
        input_schema={
            "type": "object",
            "properties": {
                "capture_path": {"type": "string"},
                "root_alias": {"type": "string"},
            },
            "required": ["capture_path"],
            "additionalProperties": False,
        },
        annotations=_ro_annotations(),
        handler=_handle_capture_inspect,
    ),
    ToolSpec(
        name="hil_capture_replay_verify",
        description="Replay an authorized JSONL capture over ephemeral 127.0.0.1 loopback TCP and verify byte-exact S2C delivery.",
        risk_tier=RiskTier.VIRTUAL_SIM,
        verification_mode="virtual_simulation",
        input_schema={
            "type": "object",
            "properties": {
                "capture_path": {"type": "string"},
                "speedup": {"type": "number", "minimum": 1.0},
                "root_alias": {"type": "string"},
            },
            "required": ["capture_path"],
            "additionalProperties": False,
        },
        annotations=_sim_annotations(),
        handler=_handle_capture_replay_verify,
    ),
)

_TOOL_MAP = {spec.name: spec for spec in TOOL_SPECS}


def dispatch_tool_call(
    name: str,
    arguments: dict[str, Any] | None,
    ctx: ServerContext,
) -> tuple[dict[str, Any], bool]:
    """Execute a tool through policy, risk-gate, and audit enforcement.

    Returns ``(payload, is_error)``.
    """
    started = time.perf_counter()
    args = arguments or {}
    spec = _TOOL_MAP.get(name)
    if spec is None:
        return {"error": {"code": "E_NO_TOOL", "message": f"Unknown tool: {name}", "decision": "deny"}}, True

    policy = ctx.policy_store.snapshot()
    target_hint = str(
        args.get("svd_path")
        or args.get("elf_path")
        or args.get("capture_path")
        or args.get("target")
        or ""
    ) or None

    try:
        if policy.fail_closed and name not in ("hil_get_server_info", "hil_get_audit_summary"):
            msg = (policy.error or {}).get("message", "Policy is fail-closed.")
            raise SecurityError(E_POLICY, msg)

        result = spec.handler(args, policy, ctx)
        result["verification_mode"] = spec.verification_mode
        result["hardware_touched"] = False

        encoded = json.dumps(result, ensure_ascii=False).encode("utf-8")
        if len(encoded) > policy.limits.max_response_bytes:
            raise SecurityError(
                E_TOO_LARGE,
                f"Response size {len(encoded)} bytes exceeds max_response_bytes={policy.limits.max_response_bytes}.",
            )

        ctx.audit_log.write(
            policy_rev=policy.revision,
            tool=name,
            risk_tier=spec.risk_tier.value,
            decision="allow",
            status="ok",
            target=target_hint,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            response_bytes=len(encoded),
        )
        return result, False
    except SecurityError as exc:
        ctx.audit_log.write(
            policy_rev=policy.revision,
            tool=name,
            risk_tier=spec.risk_tier.value,
            decision="deny",
            status="error",
            error_code=exc.code,
            target=target_hint,
            duration_ms=(time.perf_counter() - started) * 1000.0,
        )
        return {
            "error": {
                "code": exc.code,
                "message": exc.message,
                "decision": "deny",
            },
            "hardware_touched": False,
        }, True
    except Exception as exc:  # noqa: BLE001
        ctx.audit_log.write(
            policy_rev=policy.revision,
            tool=name,
            risk_tier=spec.risk_tier.value,
            decision="allow",
            status="error",
            error_code="E_INTERNAL",
            target=target_hint,
            duration_ms=(time.perf_counter() - started) * 1000.0,
        )
        return {
            "error": {
                "code": "E_INTERNAL",
                "message": str(exc),
                "decision": "error",
            },
            "hardware_touched": False,
        }, True


def create_mcp_server(ctx: ServerContext) -> Server:
    server = Server(
        "embedded-hil-mcp",
        version=__version__,
        instructions=(
            "Safe-by-default embedded diagnostics, CMSIS-SVD register lookup, and virtual HIL MCP server. "
            "No real hardware is accessed; mutating hardware actions are default-denied."
        ),
    )

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name=spec.name,
                description=spec.description,
                inputSchema=spec.input_schema,
                annotations=spec.annotations,
            )
            for spec in TOOL_SPECS
        ]

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        payload, is_error = dispatch_tool_call(name, arguments, ctx)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(payload, indent=2, ensure_ascii=False))],
            structuredContent=payload,
            isError=is_error,
        )

    return server


async def run_stdio_server(ctx: ServerContext) -> None:
    server = create_mcp_server(ctx)
    init_opts = server.create_initialization_options()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, init_opts)
