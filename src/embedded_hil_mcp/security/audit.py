"""Minimalist JSONL audit logging with rotation and aggregate summary."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def hash_identifier(value: str, length: int = 16) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


class AuditLog:
    """Records tool allow/deny decisions without storing file contents or raw tokens."""

    def __init__(self, path: Path | None = None, max_bytes: int = 1_000_000) -> None:
        self.path = Path(path) if path else None
        self.max_bytes = max_bytes
        self.seq = 0
        self.last_error: str | None = None
        self._memory_records: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def write(
        self,
        *,
        policy_rev: str,
        tool: str,
        risk_tier: str,
        decision: str,
        status: str,
        error_code: str | None = None,
        target: str | None = None,
        duration_ms: float = 0.0,
        response_bytes: int = 0,
    ) -> None:
        with self._lock:
            self.seq += 1
            record: dict[str, Any] = {
                "seq": self.seq,
                "ts": datetime.now(timezone.utc).isoformat(),
                "policy_rev": policy_rev,
                "tool": tool,
                "risk_tier": risk_tier,
                "decision": decision,
                "status": status,
                "error_code": error_code,
                "target_hash": f"sha256:{hash_identifier(target)}" if target else "none",
                "duration_ms": round(duration_ms, 2),
                "bytes": response_bytes,
            }
            self._memory_records.append(record)
            if len(self._memory_records) > 1000:
                self._memory_records = self._memory_records[-1000:]

            if self.path is None:
                return

            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                line = json.dumps(record, ensure_ascii=False) + "\n"
                if self.path.exists() and self.path.stat().st_size + len(line.encode("utf-8")) > self.max_bytes:
                    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                    rotated = self.path.with_name(f"audit-{stamp}-{secrets.token_hex(3)}.jsonl")
                    self.path.rename(rotated)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                self.last_error = None
            except OSError as exc:
                self.last_error = str(exc)

    def summary(self) -> dict[str, Any]:
        records = self._load_records()
        by_tool: dict[str, int] = {}
        by_decision: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_error: dict[str, int] = {}
        for row in records:
            tool = str(row.get("tool", "unknown"))
            dec = str(row.get("decision", "unknown"))
            st = str(row.get("status", "unknown"))
            by_tool[tool] = by_tool.get(tool, 0) + 1
            by_decision[dec] = by_decision.get(dec, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
            err = row.get("error_code")
            if err:
                by_error[str(err)] = by_error.get(str(err), 0) + 1

        return {
            "file_backed": self.path is not None,
            "records": len(records),
            "first_at": records[0].get("ts") if records else None,
            "last_at": records[-1].get("ts") if records else None,
            "by_tool": by_tool,
            "by_decision": by_decision,
            "by_status": by_status,
            "by_error": by_error,
            "note": "Aggregates only; audit records store hashed targets and never raw contents or tokens.",
        }

    def _load_records(self) -> list[dict[str, Any]]:
        with self._lock:
            if self.path is None or not self.path.exists():
                return list(self._memory_records)
            rows: list[dict[str, Any]] = []
            try:
                with self.path.open("r", encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            rows.append(json.loads(line))
            except (OSError, json.JSONDecodeError):
                return list(self._memory_records)
            return rows
