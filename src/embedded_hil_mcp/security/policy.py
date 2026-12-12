"""Policy loading, fail-closed checks, and live revision tracking."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Sequence

from .errors import E_POLICY, E_POLICY_CONFIG, E_POLICY_STATE, SecurityError
from .path_guard import AuthorizedRoot, _is_within_ci, validate_root

POLICY_SCHEMA = "embedded-hil-mcp.policy/1"

DEFAULT_LIMITS = {
    "max_file_bytes": 16 * 1024 * 1024,
    "max_response_bytes": 512 * 1024,
    "max_sim_requests": 64,
    "max_calls_per_minute": 300,
    "max_concurrent_calls": 16,
}

HARD_LIMITS = {
    "max_file_bytes": 64 * 1024 * 1024,
    "max_response_bytes": 2 * 1024 * 1024,
    "max_sim_requests": 256,
    "max_calls_per_minute": 1000,
    "max_concurrent_calls": 64,
}


@dataclass(frozen=True)
class PolicyLimits:
    max_file_bytes: int = DEFAULT_LIMITS["max_file_bytes"]
    max_response_bytes: int = DEFAULT_LIMITS["max_response_bytes"]
    max_sim_requests: int = DEFAULT_LIMITS["max_sim_requests"]
    max_calls_per_minute: int = DEFAULT_LIMITS["max_calls_per_minute"]
    max_concurrent_calls: int = DEFAULT_LIMITS["max_concurrent_calls"]


@dataclass(frozen=True)
class PolicySnapshot:
    revision: str
    exists: bool
    fail_closed: bool
    error: dict[str, str] | None
    mode: Literal["read_only", "virtual_gated"]
    real_hardware_allowed: bool
    roots: tuple[AuthorizedRoot, ...]
    limits: PolicyLimits
    root_errors: tuple[dict[str, str], ...] = field(default_factory=tuple)


def _short_hash(data: bytes, length: int = 24) -> str:
    return hashlib.sha256(data).hexdigest()[:length]


def _merge_limits(raw: object) -> PolicyLimits:
    if raw is None:
        return PolicyLimits()
    if not isinstance(raw, dict):
        raise SecurityError(E_POLICY_CONFIG, "limits must be an object.")
    merged = dict(DEFAULT_LIMITS)
    for key, val in raw.items():
        if key not in DEFAULT_LIMITS:
            raise SecurityError(E_POLICY_CONFIG, f"Unknown limit key: {key}")
        if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > HARD_LIMITS[key]:
            raise SecurityError(E_POLICY_CONFIG, f"Invalid or excessive limit for {key}: {val!r}")
        merged[key] = val
    return PolicyLimits(**merged)


def _check_state_path_conflict(
    roots: Sequence[AuthorizedRoot],
    state_path: Path | None,
    label: str,
) -> str | None:
    if state_path is None:
        return None
    resolved_state = Path(os.path.realpath(state_path))
    for root in roots:
        if _is_within_ci(root.path, resolved_state):
            return f"{label} path must be outside every authorized root."
    return None


def _empty_snapshot(
    *,
    revision: str = "empty",
    exists: bool = False,
    fail_closed: bool = False,
    error: dict[str, str] | None = None,
) -> PolicySnapshot:
    return PolicySnapshot(
        revision=revision,
        exists=exists,
        fail_closed=fail_closed,
        error=error,
        mode="read_only",
        real_hardware_allowed=False,
        roots=(),
        limits=PolicyLimits(),
    )


class PolicyStore:
    """Loads and validates policy on every call so revocations take effect immediately."""

    def __init__(
        self,
        *,
        config_path: Path | None = None,
        workspaces: Sequence[str | Path] = (),
        audit_path: Path | None = None,
        agenthub_projects_path: Path | None = None,
    ) -> None:
        self.config_path = Path(config_path) if config_path else None
        self.workspaces = [str(w) for w in workspaces]
        self.audit_path = Path(audit_path) if audit_path else None
        self.agenthub_projects_path = Path(agenthub_projects_path) if agenthub_projects_path else None

    def snapshot(self) -> PolicySnapshot:
        if self.config_path is not None:
            return self._load_from_file(self.config_path)
        if self.agenthub_projects_path is not None:
            return self._load_from_agenthub(self.agenthub_projects_path)
        if self.workspaces:
            return self._build_from_workspaces(self.workspaces)
        return _empty_snapshot()

    def _build_from_workspaces(self, workspaces: Sequence[str]) -> PolicySnapshot:
        roots: list[AuthorizedRoot] = []
        root_errors: list[dict[str, str]] = []
        for idx, ws in enumerate(workspaces):
            alias = "workspace" if len(workspaces) == 1 else f"ws{idx + 1}"
            try:
                roots.append(validate_root(ws, alias=alias))
            except SecurityError as exc:
                root_errors.append({"alias": alias, "code": exc.code, "message": exc.message})

        conflict = _check_state_path_conflict(roots, self.audit_path, "audit log")
        if conflict:
            return _empty_snapshot(
                revision="cli-conflict",
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY_STATE, "message": conflict},
            )

        rev = _short_hash("|".join(str(r.path) for r in roots).encode("utf-8"))
        return PolicySnapshot(
            revision=f"cli-{rev}",
            exists=True,
            fail_closed=False,
            error=None,
            mode="read_only",
            real_hardware_allowed=False,
            roots=tuple(roots),
            limits=PolicyLimits(),
            root_errors=tuple(root_errors),
        )

    def _load_from_file(self, path: Path) -> PolicySnapshot:
        try:
            raw_bytes = path.read_bytes()
        except FileNotFoundError:
            return _empty_snapshot()
        except OSError as exc:
            return _empty_snapshot(
                revision="unreadable",
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY, "message": f"Policy file unreadable: {exc}"},
            )

        rev = _short_hash(raw_bytes)
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY_CONFIG, "message": "Policy file is not valid JSON."},
            )

        if not isinstance(data, dict) or data.get("schema") != POLICY_SCHEMA:
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY_CONFIG, "message": f"Policy schema must be {POLICY_SCHEMA}."},
            )

        if data.get("real_hardware_allowed", False) is not False:
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error={
                    "code": E_POLICY_CONFIG,
                    "message": "real_hardware_allowed must be false; direct hardware access is forbidden.",
                },
            )

        mode = data.get("mode", "read_only")
        if mode not in ("read_only", "virtual_gated"):
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY_CONFIG, "message": f"Unsupported mode: {mode!r}"},
            )

        try:
            limits = _merge_limits(data.get("limits"))
        except SecurityError as exc:
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error=exc.to_dict(),
            )

        raw_roots = data.get("roots", [])
        if not isinstance(raw_roots, list) or len(raw_roots) > 8:
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY_CONFIG, "message": "roots must be an array of at most 8 entries."},
            )

        roots: list[AuthorizedRoot] = []
        root_errors: list[dict[str, str]] = []
        seen_aliases: set[str] = set()
        for idx, item in enumerate(raw_roots):
            try:
                if isinstance(item, str):
                    alias, p = f"root{idx + 1}", item
                elif isinstance(item, dict):
                    alias = str(item.get("alias") or f"root{idx + 1}")
                    p = item.get("path", "")
                else:
                    raise SecurityError(E_POLICY_CONFIG, "Root entry must be a string or {alias, path}.")
                if alias in seen_aliases:
                    raise SecurityError(E_POLICY_CONFIG, f"Duplicate root alias: {alias}")
                seen_aliases.add(alias)
                roots.append(validate_root(p, alias=alias))
            except SecurityError as exc:
                root_errors.append({"index": str(idx), "code": exc.code, "message": exc.message})

        for label, spath in (("policy config", path), ("audit log", self.audit_path)):
            conflict = _check_state_path_conflict(roots, spath, label)
            if conflict:
                return _empty_snapshot(
                    revision=rev,
                    exists=True,
                    fail_closed=True,
                    error={"code": E_POLICY_STATE, "message": conflict},
                )

        return PolicySnapshot(
            revision=rev,
            exists=True,
            fail_closed=False,
            error=None,
            mode=mode,
            real_hardware_allowed=False,
            roots=tuple(roots),
            limits=limits,
            root_errors=tuple(root_errors),
        )

    def _load_from_agenthub(self, path: Path) -> PolicySnapshot:
        from ..adapters.agenthub import build_policy_from_agenthub, load_agenthub_projects

        try:
            raw_bytes = path.read_bytes()
        except FileNotFoundError:
            return _empty_snapshot()
        except OSError as exc:
            return _empty_snapshot(
                revision="unreadable",
                exists=True,
                fail_closed=True,
                error={"code": E_POLICY, "message": f"AgentHub projects file unreadable: {exc}"},
            )

        rev = f"ah-{_short_hash(raw_bytes)}"
        try:
            data = load_agenthub_projects(path)
            built = build_policy_from_agenthub(data)
        except SecurityError as exc:
            return _empty_snapshot(
                revision=rev,
                exists=True,
                fail_closed=True,
                error=exc.to_dict(),
            )

        pol = built["policy"]
        roots: list[AuthorizedRoot] = []
        root_errors: list[dict[str, str]] = []
        for idx, item in enumerate(pol.get("roots", [])):
            try:
                roots.append(validate_root(item["path"], alias=item["alias"]))
            except SecurityError as exc:
                root_errors.append({"index": str(idx), "code": exc.code, "message": exc.message})

        for label, spath in (("agenthub projects", path), ("audit log", self.audit_path)):
            conflict = _check_state_path_conflict(roots, spath, label)
            if conflict:
                return _empty_snapshot(
                    revision=rev,
                    exists=True,
                    fail_closed=True,
                    error={"code": E_POLICY_STATE, "message": conflict},
                )

        return PolicySnapshot(
            revision=rev,
            exists=True,
            fail_closed=False,
            error=None,
            mode="read_only",
            real_hardware_allowed=False,
            roots=tuple(roots),
            limits=PolicyLimits(),
            root_errors=tuple(root_errors),
        )
