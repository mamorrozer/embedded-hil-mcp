"""Zero-modification read-only adapter for AgentHub (agenthub.panel.projects/1)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from ..security.errors import E_POLICY_CONFIG, SecurityError
from ..security.path_guard import validate_root
from ..security.policy import DEFAULT_LIMITS, POLICY_SCHEMA

AGENTHUB_PROJECTS_SCHEMA = "agenthub.panel.projects/1"
_NON_ALIAS_RE = re.compile(r"[^a-z0-9_-]+")


def _sanitize_alias(raw: str, fallback_idx: int, seen: set[str]) -> str:
    cleaned = _NON_ALIAS_RE.sub("-", raw.strip().lower()).strip("-_")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = f"proj-{fallback_idx}"
    base = cleaned[:28]
    candidate = base
    suffix = 2
    while candidate in seen:
        tag = f"-{suffix}"
        candidate = f"{base[: 32 - len(tag)]}{tag}"
        suffix += 1
    seen.add(candidate)
    return candidate


def load_agenthub_projects(path: Path) -> dict[str, Any]:
    """Load and validate an AgentHub projects registry JSON file."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SecurityError(E_POLICY_CONFIG, f"Unable to read AgentHub projects file: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise SecurityError(E_POLICY_CONFIG, f"AgentHub projects file is not valid JSON: {exc}") from exc

    if not isinstance(data, dict) or data.get("schema") != AGENTHUB_PROJECTS_SCHEMA:
        raise SecurityError(
            E_POLICY_CONFIG,
            f"AgentHub projects schema must be {AGENTHUB_PROJECTS_SCHEMA}.",
        )
    if not isinstance(data.get("projects"), list):
        raise SecurityError(E_POLICY_CONFIG, "AgentHub projects.projects must be an array.")
    return data


def build_policy_from_agenthub(
    projects_data: dict[str, Any],
    *,
    max_roots: int = 8,
) -> dict[str, Any]:
    """Translate agenthub.panel.projects/1 into a strict read_only embedded-hil-mcp.policy/1 dict."""
    if not isinstance(projects_data, dict) or projects_data.get("schema") != AGENTHUB_PROJECTS_SCHEMA:
        raise SecurityError(
            E_POLICY_CONFIG,
            f"AgentHub projects schema must be {AGENTHUB_PROJECTS_SCHEMA}.",
        )

    raw_projects = projects_data.get("projects")
    if not isinstance(raw_projects, list):
        raise SecurityError(E_POLICY_CONFIG, "AgentHub projects.projects must be an array.")

    roots: list[dict[str, str]] = []
    mapped_projects: list[dict[str, Any]] = []
    skipped_projects: list[dict[str, Any]] = []
    seen_aliases: set[str] = set()

    for idx, item in enumerate(raw_projects, start=1):
        if not isinstance(item, dict):
            raise SecurityError(E_POLICY_CONFIG, f"Project entry #{idx} must be an object.")

        if item.get("allow_hardware_write") is True or (
            isinstance(item.get("mode"), str) and item["mode"] != "read_only"
        ):
            raise SecurityError(
                E_POLICY_CONFIG,
                f"Project {item.get('id', idx)!r} requested non-read-only escalation, which is forbidden.",
            )

        if item.get("enabled", True) is False:
            skipped_projects.append({"id": item.get("id", f"proj-{idx}"), "reason": "disabled"})
            continue

        if len(roots) >= max_roots:
            skipped_projects.append({"id": item.get("id", f"proj-{idx}"), "reason": "max_roots_reached"})
            continue

        raw_path = item.get("path", "")
        raw_alias = str(item.get("alias") or item.get("id") or item.get("name") or f"proj-{idx}")
        alias = _sanitize_alias(raw_alias, idx, seen_aliases)
        validated = validate_root(raw_path, alias=alias)
        roots.append({"alias": validated.alias, "path": str(validated.path)})
        mapped_projects.append(
            {
                "id": item.get("id", validated.alias),
                "alias": validated.alias,
                "path": str(validated.path),
                "read_only": True,
            }
        )

    policy = {
        "schema": POLICY_SCHEMA,
        "mode": "read_only",
        "real_hardware_allowed": False,
        "roots": roots,
        "limits": dict(DEFAULT_LIMITS),
    }
    return {
        "policy": policy,
        "mapped_projects": mapped_projects,
        "skipped_projects": skipped_projects,
    }


def generate_agenthub_mcp_config(
    projects_path: Path,
    *,
    repo_dir: Path | None = None,
    audit_path: Path | None = None,
) -> dict[str, Any]:
    """Generate a drop-in read-only MCP stdio configuration for AgentHub."""
    args = ["-m", "embedded_hil_mcp", "--agenthub-projects", str(projects_path)]
    if audit_path is not None:
        args.extend(["--audit", str(audit_path)])
    cfg: dict[str, Any] = {
        "command": sys.executable,
        "args": args,
        "transport": "stdio",
        "readOnly": True,
    }
    if repo_dir is not None:
        cfg["cwd"] = str(repo_dir)
    return {"mcpServers": {"embedded-hil-mcp": cfg}}
