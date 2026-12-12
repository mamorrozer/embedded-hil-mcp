"""Risk tiers, out-of-band approval tokens, and real-hardware blocking."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .errors import (
    E_APPROVAL_EXPIRED,
    E_APPROVAL_INVALID,
    E_APPROVAL_REPLAYED,
    E_APPROVAL_REQUIRED,
    E_REAL_HARDWARE_FORBIDDEN,
    E_WRITE_DISABLED,
    SecurityError,
)
from .policy import PolicySnapshot

_REAL_HARDWARE_PATTERNS = (
    re.compile(r"^(?:\\\\\.\\)?COM\d+$", re.IGNORECASE),
    re.compile(r"^/dev/(?:tty|cu)\.", re.IGNORECASE),
    re.compile(r"^/dev/(?:tty(?:USB|ACM|AMA|S)\d*|serial/|hidraw\d*|spidev\S*|i2c-\d+)", re.IGNORECASE),
    re.compile(
        r"(?:^|[:/\\])(?:stlink|st-link|jlink|j-link|cmsis-dap|openocd|pyocd|daplink|blackmagic|"
        r"swd://|usb://|ftdi://|jtag://|socketcan://|pcan://|peak://|kvaser://)",
        re.IGNORECASE,
    ),
)


class RiskTier(str, Enum):
    READ_ONLY = "read_only"
    VIRTUAL_SIM = "virtual_sim"
    HARDWARE_MUTATING = "hardware_mutating"


def assert_not_real_hardware(target: str) -> None:
    """Block any target referencing a physical serial port, SWD probe, or flasher."""
    cleaned = (target or "").strip()
    for pat in _REAL_HARDWARE_PATTERNS:
        if pat.search(cleaned):
            raise SecurityError(
                E_REAL_HARDWARE_FORBIDDEN,
                f"Target {cleaned!r} appears to reference real hardware, which is strictly forbidden.",
            )


def _canonical_payload_hash(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    action: str
    target: str
    payload_sha256: str
    policy_revision: str
    expires_at: float
    dry_run_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "action": self.action,
            "target": self.target,
            "payload_sha256": self.payload_sha256,
            "policy_revision": self.policy_revision,
            "expires_at": self.expires_at,
            "dry_run_summary": self.dry_run_summary,
            "status": "pending_out_of_band_approval",
        }


@dataclass(frozen=True)
class ApprovalToken:
    proposal_id: str
    action: str
    target: str
    payload_sha256: str
    policy_revision: str
    expires_at: float
    approver: str
    nonce: str
    signature: str

    def serialize(self) -> str:
        body = {
            "proposal_id": self.proposal_id,
            "action": self.action,
            "target": self.target,
            "payload_sha256": self.payload_sha256,
            "policy_revision": self.policy_revision,
            "expires_at": self.expires_at,
            "approver": self.approver,
            "nonce": self.nonce,
            "signature": self.signature,
        }
        return json.dumps(body, separators=(",", ":"))


class ApprovalAuthority:
    """Out-of-band HMAC-signed single-use approval gate.

    Note: ``approve_out_of_band`` is intentionally NEVER registered as an MCP tool,
    preventing a model from self-approving mutating or virtual hardware actions.
    """

    def __init__(self, secret_key: bytes | None = None) -> None:
        self._secret = secret_key or secrets.token_bytes(32)
        self._consumed_nonces: set[str] = set()
        self._lock = threading.Lock()

    def _sign(
        self,
        *,
        proposal_id: str,
        action: str,
        target: str,
        payload_sha256: str,
        policy_revision: str,
        expires_at: float,
        approver: str,
        nonce: str,
    ) -> str:
        msg = "|".join(
            [
                proposal_id,
                action,
                target,
                payload_sha256,
                policy_revision,
                f"{expires_at:.6f}",
                approver,
                nonce,
            ]
        ).encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def propose(
        self,
        *,
        action: str,
        target: str,
        payload: Any,
        policy_revision: str,
        ttl_seconds: float = 300.0,
    ) -> Proposal:
        assert_not_real_hardware(target)
        if isinstance(ttl_seconds, bool) or not math.isfinite(float(ttl_seconds)) or float(ttl_seconds) > 86400.0:
            raise ValueError("ttl_seconds must be finite and <= 86400.0")
        return Proposal(
            proposal_id=f"prop_{secrets.token_hex(8)}",
            action=action,
            target=target,
            payload_sha256=_canonical_payload_hash(payload),
            policy_revision=policy_revision,
            expires_at=time.time() + ttl_seconds,
            dry_run_summary=f"Dry-run proposal: {action} on {target} (not executed)",
        )

    def approve_out_of_band(self, proposal: Proposal, *, approver: str) -> str:
        if not approver or not isinstance(approver, str):
            raise ValueError("approver must be a non-empty string")
        nonce = secrets.token_hex(12)
        sig = self._sign(
            proposal_id=proposal.proposal_id,
            action=proposal.action,
            target=proposal.target,
            payload_sha256=proposal.payload_sha256,
            policy_revision=proposal.policy_revision,
            expires_at=proposal.expires_at,
            approver=approver,
            nonce=nonce,
        )
        return ApprovalToken(
            proposal_id=proposal.proposal_id,
            action=proposal.action,
            target=proposal.target,
            payload_sha256=proposal.payload_sha256,
            policy_revision=proposal.policy_revision,
            expires_at=proposal.expires_at,
            approver=approver,
            nonce=nonce,
            signature=sig,
        ).serialize()

    def consume_and_verify(
        self,
        token_str: str,
        *,
        action: str,
        target: str,
        payload: Any,
        policy_revision: str,
        now: float | None = None,
    ) -> dict[str, str]:
        if not isinstance(token_str, str) or not token_str or len(token_str) > 8192:
            raise SecurityError(E_APPROVAL_INVALID, "Malformed or oversized approval token.")
        try:
            raw = json.loads(token_str)
        except (TypeError, json.JSONDecodeError) as exc:
            raise SecurityError(E_APPROVAL_INVALID, "Malformed approval token.") from exc

        required_keys = (
            "proposal_id",
            "action",
            "target",
            "payload_sha256",
            "policy_revision",
            "expires_at",
            "approver",
            "nonce",
            "signature",
        )
        if not isinstance(raw, dict) or any(k not in raw for k in required_keys):
            raise SecurityError(E_APPROVAL_INVALID, "Approval token missing required fields.")

        raw_exp = raw["expires_at"]
        if isinstance(raw_exp, bool) or not isinstance(raw_exp, (int, float)) or not math.isfinite(float(raw_exp)):
            raise SecurityError(E_APPROVAL_INVALID, "Approval token has invalid expires_at.")
        expires_at = float(raw_exp)

        expected_sig = self._sign(
            proposal_id=str(raw["proposal_id"]),
            action=str(raw["action"]),
            target=str(raw["target"]),
            payload_sha256=str(raw["payload_sha256"]),
            policy_revision=str(raw["policy_revision"]),
            expires_at=expires_at,
            approver=str(raw["approver"]),
            nonce=str(raw["nonce"]),
        )
        if not hmac.compare_digest(expected_sig, str(raw["signature"])):
            raise SecurityError(E_APPROVAL_INVALID, "Approval token signature is invalid.")

        current_time = time.time() if now is None else now
        if current_time > expires_at:
            raise SecurityError(E_APPROVAL_EXPIRED, "Approval token has expired.")

        payload_hash = _canonical_payload_hash(payload)
        if (
            raw["action"] != action
            or raw["target"] != target
            or raw["payload_sha256"] != payload_hash
            or raw["policy_revision"] != policy_revision
        ):
            raise SecurityError(
                E_APPROVAL_INVALID,
                "Approval token binding does not match action, target, payload, or policy revision.",
            )

        nonce = str(raw["nonce"])
        with self._lock:
            if nonce in self._consumed_nonces:
                raise SecurityError(E_APPROVAL_REPLAYED, "Approval token was already consumed (replay denied).")
            self._consumed_nonces.add(nonce)

        return {
            "proposal_id": str(raw["proposal_id"]),
            "approver": str(raw["approver"]),
        }


def enforce_hardware_gate(
    *,
    policy: PolicySnapshot,
    authority: ApprovalAuthority,
    action: str,
    target: str,
    payload: Any,
    approval_token: str | None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Enforce default-deny and out-of-band approval for hardware-mutating actions."""
    assert_not_real_hardware(target)

    if dry_run:
        proposal = authority.propose(
            action=action,
            target=target,
            payload=payload,
            policy_revision=policy.revision,
        )
        return {"executed": False, "proposal": proposal.to_dict()}

    if policy.mode != "virtual_gated":
        raise SecurityError(
            E_WRITE_DISABLED,
            "Hardware/mutating actions are disabled in read_only mode (default-deny).",
        )

    if not target.startswith("virtual://"):
        raise SecurityError(
            E_REAL_HARDWARE_FORBIDDEN,
            "Only virtual:// mock targets are permitted; physical targets are forbidden.",
        )

    if not approval_token:
        raise SecurityError(
            E_APPROVAL_REQUIRED,
            "Out-of-band approval_token is required to execute gated virtual hardware action.",
        )

    verified = authority.consume_and_verify(
        approval_token,
        action=action,
        target=target,
        payload=payload,
        policy_revision=policy.revision,
    )
    return {
        "executed": True,
        "virtual_only": True,
        "action": action,
        "target": target,
        "approval": verified,
    }
