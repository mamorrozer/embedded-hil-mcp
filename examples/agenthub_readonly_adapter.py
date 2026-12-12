"""Zero-modification read-only adapter example for AgentHub (agenthub.panel.projects/1)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from embedded_hil_mcp.adapters import (
    AGENTHUB_PROJECTS_SCHEMA,
    build_policy_from_agenthub,
    generate_agenthub_mcp_config,
)
from embedded_hil_mcp.security import PolicyStore

REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    sample_registry = {
        "schema": AGENTHUB_PROJECTS_SCHEMA,
        "projects": [
            {
                "id": "stm32-fixtures",
                "name": "STM32 Offline Fixtures",
                "path": str(REPO_ROOT / "fixtures"),
                "enabled": True,
            },
            {
                "id": "disabled-board",
                "name": "Disabled Board",
                "path": str(REPO_ROOT / "docs"),
                "enabled": False,
            },
        ],
    }

    translated = build_policy_from_agenthub(sample_registry)
    print("=== Translated Read-Only Policy ===")
    print(json.dumps(translated["policy"], indent=2))

    with tempfile.TemporaryDirectory() as td:
        reg_file = Path(td) / "agenthub_projects.json"
        reg_file.write_text(json.dumps(sample_registry, indent=2), encoding="utf-8")

        snap = PolicyStore(agenthub_projects_path=reg_file).snapshot()
        assert snap.fail_closed is False
        assert snap.mode == "read_only"
        assert snap.real_hardware_allowed is False
        assert len(snap.roots) == 1

        mcp_cfg = generate_agenthub_mcp_config(reg_file, repo_dir=REPO_ROOT)
        print("\n=== Drop-In AgentHub MCP Config ===")
        print(json.dumps(mcp_cfg, indent=2))


if __name__ == "__main__":
    main()
