"""Security, policy, path containment, approval gate, and audit exports."""

from .audit import AuditLog
from .errors import (
    E_APPROVAL_EXPIRED,
    E_APPROVAL_INVALID,
    E_APPROVAL_REPLAYED,
    E_APPROVAL_REQUIRED,
    E_ARGUMENT,
    E_DENIED,
    E_NOT_FOUND,
    E_PATH,
    E_POLICY,
    E_POLICY_CONFIG,
    E_POLICY_STATE,
    E_REAL_HARDWARE_FORBIDDEN,
    E_REPARSE,
    E_ROOT,
    E_TOO_LARGE,
    E_WRITE_DISABLED,
    SecurityError,
)
from .gate import ApprovalAuthority, Proposal, RiskTier, assert_not_real_hardware, enforce_hardware_gate
from .path_guard import AuthorizedRoot, ResolvedPath, resolve_safe_path, validate_root
from .policy import POLICY_SCHEMA, PolicyLimits, PolicySnapshot, PolicyStore

__all__ = [
    "ApprovalAuthority",
    "AuditLog",
    "AuthorizedRoot",
    "E_APPROVAL_EXPIRED",
    "E_APPROVAL_INVALID",
    "E_APPROVAL_REPLAYED",
    "E_APPROVAL_REQUIRED",
    "E_ARGUMENT",
    "E_DENIED",
    "E_NOT_FOUND",
    "E_PATH",
    "E_POLICY",
    "E_POLICY_CONFIG",
    "E_POLICY_STATE",
    "E_REAL_HARDWARE_FORBIDDEN",
    "E_REPARSE",
    "E_ROOT",
    "E_TOO_LARGE",
    "E_WRITE_DISABLED",
    "POLICY_SCHEMA",
    "PolicyLimits",
    "PolicySnapshot",
    "PolicyStore",
    "Proposal",
    "ResolvedPath",
    "RiskTier",
    "SecurityError",
    "assert_not_real_hardware",
    "enforce_hardware_gate",
    "resolve_safe_path",
    "validate_root",
]
