"""CLI entrypoint for embedded-hil-mcp."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .security import AuditLog, PolicyStore
from .server import ServerContext, run_stdio_server


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="embedded-hil-mcp",
        description="Safe-by-default MCP server for embedded diagnostics, SVD lookup, and virtual HIL.",
    )
    ap.add_argument(
        "--policy",
        default=os.environ.get("EMBEDDED_HIL_POLICY"),
        help="Path to policy JSON file (or set EMBEDDED_HIL_POLICY).",
    )
    ap.add_argument(
        "--workspace",
        action="append",
        default=[],
        help="Authorized read-only workspace directory (repeatable; or set EMBEDDED_HIL_WORKSPACE).",
    )
    ap.add_argument(
        "--audit",
        default=os.environ.get("EMBEDDED_HIL_AUDIT"),
        help="Path to JSONL audit log (must be outside authorized workspaces).",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    workspaces = list(args.workspace)
    if not workspaces and os.environ.get("EMBEDDED_HIL_WORKSPACE"):
        workspaces = [os.environ["EMBEDDED_HIL_WORKSPACE"]]

    policy_path = Path(args.policy) if args.policy else None
    audit_path = Path(args.audit) if args.audit else None

    ctx = ServerContext(
        policy_store=PolicyStore(
            config_path=policy_path,
            workspaces=workspaces,
            audit_path=audit_path,
        ),
        audit_log=AuditLog(path=audit_path),
    )

    try:
        asyncio.run(run_stdio_server(ctx))
    except KeyboardInterrupt:
        print("embedded-hil-mcp stopped.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
