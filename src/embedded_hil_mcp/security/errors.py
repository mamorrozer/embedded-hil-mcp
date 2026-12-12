"""Security error codes and exception type for embedded-hil-mcp."""

from __future__ import annotations

E_POLICY = "E_POLICY"
E_POLICY_CONFIG = "E_POLICY_CONFIG"
E_POLICY_STATE = "E_POLICY_STATE"

E_DENIED = "E_DENIED"
E_PATH = "E_PATH"
E_REPARSE = "E_REPARSE"
E_ROOT = "E_ROOT"

E_WRITE_DISABLED = "E_WRITE_DISABLED"
E_APPROVAL_REQUIRED = "E_APPROVAL_REQUIRED"
E_APPROVAL_INVALID = "E_APPROVAL_INVALID"
E_APPROVAL_EXPIRED = "E_APPROVAL_EXPIRED"
E_APPROVAL_REPLAYED = "E_APPROVAL_REPLAYED"
E_REAL_HARDWARE_FORBIDDEN = "E_REAL_HARDWARE_FORBIDDEN"

E_ARGUMENT = "E_ARGUMENT"
E_NOT_FOUND = "E_NOT_FOUND"
E_TOO_LARGE = "E_TOO_LARGE"
E_RATE_LIMITED = "E_RATE_LIMITED"


class SecurityError(Exception):
    """Machine-readable security or validation rejection."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}
