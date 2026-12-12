"""Adversarial security, boundary, malformed input, and concurrency tests."""

from __future__ import annotations

import json
import math
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from embedded_hil_mcp.diagnostics import diff_elf_symbols, resolve_elf_address
from embedded_hil_mcp.protocol.capture import CaptureSession
from embedded_hil_mcp.security import (
    E_APPROVAL_INVALID,
    E_APPROVAL_REPLAYED,
    E_ARGUMENT,
    E_DENIED,
    E_PATH,
    E_RATE_LIMITED,
    E_REAL_HARDWARE_FORBIDDEN,
    E_TOO_LARGE,
    ApprovalAuthority,
    AuditLog,
    PolicyStore,
    SecurityError,
    assert_not_real_hardware,
    enforce_hardware_gate,
)
from embedded_hil_mcp.server import ServerContext, dispatch_tool_call
from embedded_hil_mcp.svd import parse_svd_file

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_oversized_file_and_oversized_response_rejected(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    big_file = ws / "huge.svd"
    big_file.write_text("x" * 2048, encoding="utf-8")

    pol_path = tmp_path / "policy.json"
    pol_path.write_text(
        json.dumps(
            {
                "schema": "embedded-hil-mcp.policy/1",
                "mode": "read_only",
                "real_hardware_allowed": False,
                "roots": [{"alias": "ws", "path": str(ws)}, {"alias": "fixtures", "path": str(FIXTURES_DIR)}],
                "limits": {"max_file_bytes": 512, "max_response_bytes": 400},
            }
        ),
        encoding="utf-8",
    )
    ctx = ServerContext(policy_store=PolicyStore(config_path=pol_path), audit_log=AuditLog())

    payload_big, err_big = dispatch_tool_call("svd_list_peripherals", {"svd_path": "ws/huge.svd"}, ctx)
    assert err_big is True
    assert payload_big["error"]["code"] == E_TOO_LARGE

    payload_resp, err_resp = dispatch_tool_call(
        "svd_list_peripherals",
        {"svd_path": "fixtures/svd/stm32f407_mini.svd"},
        ctx,
    )
    assert err_resp is True
    assert payload_resp["error"]["code"] == E_TOO_LARGE


def test_malformed_xml_xxe_excessive_dim_and_cyclic_derived(tmp_path: Path) -> None:
    xxe = tmp_path / "xxe.svd"
    xxe.write_text('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><device/>', encoding="utf-8")
    with pytest.raises(SecurityError) as exc_xxe:
        parse_svd_file(xxe)
    assert exc_xxe.value.code == E_ARGUMENT

    bad_xml = tmp_path / "broken.svd"
    bad_xml.write_text("<device><peripherals>", encoding="utf-8")
    with pytest.raises(SecurityError) as exc_bad:
        parse_svd_file(bad_xml)
    assert exc_bad.value.code == E_ARGUMENT

    huge_dim = tmp_path / "huge_dim.svd"
    huge_dim.write_text(
        """<device><name>D</name><peripherals><peripheral><name>P</name><baseAddress>0x40000000</baseAddress>
        <registers><register><name>R%s</name><dim>99999</dim><dimIncrement>4</dimIncrement><addressOffset>0</addressOffset></register></registers>
        </peripheral></peripherals></device>""",
        encoding="utf-8",
    )
    with pytest.raises(SecurityError) as exc_dim:
        parse_svd_file(huge_dim)
    assert exc_dim.value.code == E_TOO_LARGE

    cyclic = tmp_path / "cyclic.svd"
    cyclic.write_text(
        """<device><name>D</name><peripherals>
        <peripheral derivedFrom="B"><name>A</name><baseAddress>0x40000000</baseAddress></peripheral>
        <peripheral derivedFrom="A"><name>B</name><baseAddress>0x40001000</baseAddress></peripheral>
        </peripherals></device>""",
        encoding="utf-8",
    )
    with pytest.raises(SecurityError) as exc_cyc:
        parse_svd_file(cyclic)
    assert exc_cyc.value.code == E_ARGUMENT


def test_malformed_elf_and_capture_rejected(tmp_path: Path) -> None:
    fake_elf = tmp_path / "fake.elf"
    fake_elf.write_bytes(b"NOT_AN_ELF_BINARY_0000")
    with pytest.raises(SecurityError) as exc_elf:
        resolve_elf_address(fake_elf, 0x08000000)
    assert exc_elf.value.code == E_ARGUMENT

    trunc_elf = tmp_path / "trunc.elf"
    trunc_elf.write_bytes(b"\x7fELF\x01\x01\x01\x00")
    with pytest.raises(SecurityError) as exc_trunc:
        diff_elf_symbols(FIXTURES_DIR / "elf" / "fault_demo.elf", trunc_elf)
    assert exc_trunc.value.code == E_ARGUMENT

    bad_cap = tmp_path / "bad.jsonl"
    bad_cap.write_text('{"t": 0.1, "dir": "C2S", "hex": "NOTHEX"}\n', encoding="utf-8")
    with pytest.raises(SecurityError) as exc_cap:
        CaptureSession.load(bad_cap)
    assert exc_cap.value.code == E_ARGUMENT


def test_rate_limit_enforced(tmp_path: Path) -> None:
    pol_path = tmp_path / "policy.json"
    pol_path.write_text(
        json.dumps(
            {
                "schema": "embedded-hil-mcp.policy/1",
                "mode": "read_only",
                "real_hardware_allowed": False,
                "roots": [{"alias": "fixtures", "path": str(FIXTURES_DIR)}],
                "limits": {"max_calls_per_minute": 3, "max_concurrent_calls": 4},
            }
        ),
        encoding="utf-8",
    )
    ctx = ServerContext(policy_store=PolicyStore(config_path=pol_path), audit_log=AuditLog())
    for _ in range(3):
        _, err = dispatch_tool_call("hil_get_server_info", {}, ctx)
        assert err is False

    payload, err = dispatch_tool_call("hil_get_server_info", {}, ctx)
    assert err is True
    assert payload["error"]["code"] == E_RATE_LIMITED


def test_approval_token_concurrent_replay_and_nan_bypass_rejected(tmp_path: Path) -> None:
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
    snap = PolicyStore(config_path=pol_path).snapshot()
    auth = ApprovalAuthority(secret_key=b"super-secret-32-byte-signing-key!")
    prop = auth.propose(
        action="reset_virtual",
        target="virtual://mcu-0",
        payload={"bank": 1},
        policy_revision=snap.revision,
    )
    token = auth.approve_out_of_band(prop, approver="operator")

    # Concurrent replay race: exactly 1 succeeds, 9 get E_APPROVAL_REPLAYED
    def _attempt() -> str:
        try:
            enforce_hardware_gate(
                policy=snap,
                authority=auth,
                action="reset_virtual",
                target="virtual://mcu-0",
                payload={"bank": 1},
                approval_token=token,
            )
            return "ALLOW"
        except SecurityError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda _: _attempt(), range(10)))

    assert results.count("ALLOW") == 1
    assert results.count(E_APPROVAL_REPLAYED) == 9

    # NaN expires_at bypass attempt
    raw = json.loads(token)
    raw["expires_at"] = math.nan
    with pytest.raises(SecurityError) as exc_nan:
        auth.consume_and_verify(
            json.dumps(raw),
            action="reset_virtual",
            target="virtual://mcu-0",
            payload={"bank": 1},
            policy_revision=snap.revision,
        )
    assert exc_nan.value.code == E_APPROVAL_INVALID

    # Cross-authority signature forgery
    other_auth = ApprovalAuthority(secret_key=b"different-32-byte-signing-key!!!")
    with pytest.raises(SecurityError) as exc_forge:
        other_auth.consume_and_verify(
            token,
            action="reset_virtual",
            target="virtual://mcu-0",
            payload={"bank": 1},
            policy_revision=snap.revision,
        )
    assert exc_forge.value.code == E_APPROVAL_INVALID

    # Oversized token
    with pytest.raises(SecurityError) as exc_big_tok:
        auth.consume_and_verify(
            "x" * 9000,
            action="reset_virtual",
            target="virtual://mcu-0",
            payload={"bank": 1},
            policy_revision=snap.revision,
        )
    assert exc_big_tok.value.code == E_APPROVAL_INVALID


@pytest.mark.parametrize(
    "hw_target",
    [
        "\\\\.\\COM12",
        "/dev/serial/by-id/usb-STLink",
        "/dev/spidev0.0",
        "/dev/i2c-1",
        "pyocd://target",
        "daplink://0001",
        "socketcan://can0",
        "pcan://PCAN_USBBUS1",
    ],
)
def test_extended_real_hardware_targets_blocked(hw_target: str) -> None:
    with pytest.raises(SecurityError) as exc:
        assert_not_real_hardware(hw_target)
    assert exc.value.code == E_REAL_HARDWARE_FORBIDDEN


def test_cross_platform_path_boundaries(tmp_path: Path) -> None:
    ctx = ServerContext(policy_store=PolicyStore(workspaces=[FIXTURES_DIR]), audit_log=AuditLog())
    for bad_path, code in (
        ("svd/stm32f407_mini.svd:Zone.Identifier", E_PATH),
        ("C:\\Windows\\System32\\drivers\\etc\\hosts", E_DENIED),
        ("svd\\..\\..\\README.md", E_PATH),
    ):
        payload, err = dispatch_tool_call("svd_list_peripherals", {"svd_path": bad_path}, ctx)
        assert err is True
        assert payload["error"]["code"] == code
