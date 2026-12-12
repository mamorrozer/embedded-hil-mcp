"""Security, policy, path containment, approval gate, and audit tests."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from embedded_hil_mcp.security import (
    E_APPROVAL_EXPIRED,
    E_APPROVAL_INVALID,
    E_APPROVAL_REPLAYED,
    E_APPROVAL_REQUIRED,
    E_DENIED,
    E_PATH,
    E_POLICY,
    E_POLICY_STATE,
    E_REAL_HARDWARE_FORBIDDEN,
    E_REPARSE,
    E_WRITE_DISABLED,
    ApprovalAuthority,
    AuditLog,
    PolicyStore,
    SecurityError,
    enforce_hardware_gate,
    resolve_safe_path,
    validate_root,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_default_empty_policy_denies_file_access() -> None:
    snap = PolicyStore().snapshot()
    assert snap.exists is False
    assert snap.fail_closed is False
    assert snap.roots == ()
    with pytest.raises(SecurityError) as exc:
        resolve_safe_path(snap.roots, "svd/stm32f407_mini.svd")
    assert exc.value.code == E_DENIED


def test_malformed_policy_triggers_fail_closed(tmp_path: Path) -> None:
    bad_policy = tmp_path / "policy.json"
    bad_policy.write_text("{not-valid-json", encoding="utf-8")
    snap = PolicyStore(config_path=bad_policy).snapshot()
    assert snap.exists is True
    assert snap.fail_closed is True
    assert snap.error is not None


def test_state_path_inside_authorized_root_fails_closed(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    audit_inside = ws / "audit.jsonl"
    snap = PolicyStore(workspaces=[ws], audit_path=audit_inside).snapshot()
    assert snap.fail_closed is True
    assert snap.roots == ()
    assert snap.error is not None
    assert snap.error["code"] == E_POLICY_STATE


def test_real_hardware_allowed_true_in_policy_is_rejected(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "schema": "embedded-hil-mcp.policy/1",
                "mode": "read_only",
                "real_hardware_allowed": True,
                "roots": [str(FIXTURES_DIR)],
            }
        ),
        encoding="utf-8",
    )
    snap = PolicyStore(config_path=policy_file).snapshot()
    assert snap.fail_closed is True


@pytest.mark.parametrize(
    "bad_path,expected_code",
    [
        ("../secret.txt", E_PATH),
        ("svd/../../Windows/win.ini", E_PATH),
        ("C:\\Windows\\win.ini", E_DENIED),
        ("\\\\server\\share\\file.svd", E_PATH),
        ("svd/stm32f407_mini.svd:ads", E_PATH),
        ("CON", E_PATH),
        ("COM1", E_PATH),
        ("svd/file. ", E_PATH),
    ],
)
def test_path_guard_rejects_traversal_and_special_paths(bad_path: str, expected_code: str) -> None:
    root = validate_root(str(FIXTURES_DIR), alias="fixtures")
    with pytest.raises(SecurityError) as exc:
        resolve_safe_path([root], bad_path)
    assert exc.value.code == expected_code


def test_symlink_escape_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    link = ws / "escape.txt"
    try:
        os.symlink(secret, link)
    except OSError:
        # Windows non-elevated host: create a regular file and simulate symlink/reparse escape
        link.write_text("placeholder", encoding="utf-8")
        orig_islink = os.path.islink
        monkeypatch.setattr(
            os.path,
            "islink",
            lambda p: True if os.path.normcase(str(p)) == os.path.normcase(str(link)) else orig_islink(p),
        )

    root = validate_root(str(ws), alias="ws")
    with pytest.raises(SecurityError) as exc:
        resolve_safe_path([root], "escape.txt")
    assert exc.value.code == E_REPARSE


def test_hardware_gate_default_denied_and_approval_lifecycle(tmp_path: Path) -> None:
    auth = ApprovalAuthority(secret_key=b"0123456789abcdef0123456789abcdef")

    # 1. Default read_only mode denies mutating hardware action
    ro_snap = PolicyStore(workspaces=[FIXTURES_DIR]).snapshot()
    with pytest.raises(SecurityError) as exc_ro:
        enforce_hardware_gate(
            policy=ro_snap,
            authority=auth,
            action="erase_flash",
            target="virtual://mock-mcu-0",
            payload={"sector": 0},
            approval_token=None,
        )
    assert exc_ro.value.code == E_WRITE_DISABLED

    # 2. Switch to virtual_gated policy
    pol_path = tmp_path / "policy.json"
    pol_path.write_text(
        json.dumps(
            {
                "schema": "embedded-hil-mcp.policy/1",
                "mode": "virtual_gated",
                "real_hardware_allowed": False,
                "roots": [{"alias": "fixtures", "path": str(FIXTURES_DIR)}],
            }
        ),
        encoding="utf-8",
    )
    vg_snap = PolicyStore(config_path=pol_path).snapshot()
    assert vg_snap.mode == "virtual_gated"

    # 3. Real hardware targets remain strictly forbidden even in virtual_gated mode
    for real_target in ("COM3", "/dev/ttyUSB0", "stlink://001", "jlink://usb"):
        with pytest.raises(SecurityError) as exc_hw:
            enforce_hardware_gate(
                policy=vg_snap,
                authority=auth,
                action="erase_flash",
                target=real_target,
                payload={},
                approval_token=None,
            )
        assert exc_hw.value.code == E_REAL_HARDWARE_FORBIDDEN

    # 4. Missing approval token -> E_APPROVAL_REQUIRED
    with pytest.raises(SecurityError) as exc_req:
        enforce_hardware_gate(
            policy=vg_snap,
            authority=auth,
            action="erase_flash",
            target="virtual://mock-mcu-0",
            payload={"sector": 0},
            approval_token=None,
        )
    assert exc_req.value.code == E_APPROVAL_REQUIRED

    # 5. Dry-run generates proposal; out-of-band approval mints single-use token
    dry = enforce_hardware_gate(
        policy=vg_snap,
        authority=auth,
        action="erase_flash",
        target="virtual://mock-mcu-0",
        payload={"sector": 0},
        approval_token=None,
        dry_run=True,
    )
    assert dry["executed"] is False
    proposal_dict = dry["proposal"]
    assert proposal_dict["status"] == "pending_out_of_band_approval"

    proposal_obj = auth.propose(
        action="erase_flash",
        target="virtual://mock-mcu-0",
        payload={"sector": 0},
        policy_revision=vg_snap.revision,
    )
    token = auth.approve_out_of_band(proposal_obj, approver="human-operator")

    # 6. Tampered payload -> E_APPROVAL_INVALID
    with pytest.raises(SecurityError) as exc_tamper:
        enforce_hardware_gate(
            policy=vg_snap,
            authority=auth,
            action="erase_flash",
            target="virtual://mock-mcu-0",
            payload={"sector": 99},
            approval_token=token,
        )
    assert exc_tamper.value.code == E_APPROVAL_INVALID

    # 7. Valid execution succeeds once
    res = enforce_hardware_gate(
        policy=vg_snap,
        authority=auth,
        action="erase_flash",
        target="virtual://mock-mcu-0",
        payload={"sector": 0},
        approval_token=token,
    )
    assert res["executed"] is True
    assert res["virtual_only"] is True

    # 8. Replay of consumed token -> E_APPROVAL_REPLAYED
    with pytest.raises(SecurityError) as exc_replay:
        enforce_hardware_gate(
            policy=vg_snap,
            authority=auth,
            action="erase_flash",
            target="virtual://mock-mcu-0",
            payload={"sector": 0},
            approval_token=token,
        )
    assert exc_replay.value.code == E_APPROVAL_REPLAYED

    # 9. Expired token -> E_APPROVAL_EXPIRED
    expired_prop = auth.propose(
        action="erase_flash",
        target="virtual://mock-mcu-0",
        payload={"sector": 1},
        policy_revision=vg_snap.revision,
        ttl_seconds=-1.0,
    )
    expired_token = auth.approve_out_of_band(expired_prop, approver="human-operator")
    with pytest.raises(SecurityError) as exc_exp:
        auth.consume_and_verify(
            expired_token,
            action="erase_flash",
            target="virtual://mock-mcu-0",
            payload={"sector": 1},
            policy_revision=vg_snap.revision,
            now=time.time() + 10.0,
        )
    assert exc_exp.value.code == E_APPROVAL_EXPIRED


def test_audit_log_stores_hashes_not_raw_secrets(tmp_path: Path) -> None:
    audit_file = tmp_path / "audit.jsonl"
    log = AuditLog(path=audit_file)
    log.write(
        policy_rev="rev1",
        tool="svd_query_register",
        risk_tier="read_only",
        decision="allow",
        status="ok",
        target="C:\\secret_project\\super_secret.svd",
    )
    log.write(
        policy_rev="rev1",
        tool="hil_hardware_action",
        risk_tier="hardware_mutating",
        decision="deny",
        status="error",
        error_code=E_WRITE_DISABLED,
        target="COM3",
    )
    raw = audit_file.read_text(encoding="utf-8")
    assert "super_secret.svd" not in raw
    summary = log.summary()
    assert summary["records"] == 2
    assert summary["by_decision"] == {"allow": 1, "deny": 1}
