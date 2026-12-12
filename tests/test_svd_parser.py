"""CMSIS-SVD parser, inheritance, address lookup, and bitfield codec tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from embedded_hil_mcp.security import E_ARGUMENT, SecurityError
from embedded_hil_mcp.svd import (
    decode_register_value,
    encode_register_value,
    list_peripherals,
    lookup_address,
    parse_svd_file,
    query_register,
)

SVD_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "svd" / "stm32f407_mini.svd"


def test_list_peripherals_and_derived_from() -> None:
    dev = parse_svd_file(SVD_PATH)
    res = list_peripherals(dev)
    assert res["device"] == "STM32F407_MINI"
    assert res["total_peripherals"] == 6
    names = {p["name"] for p in res["peripherals"]}
    assert {"RCC", "GPIOA", "GPIOB", "USART1", "TIM2", "SCB"} <= names

    gpiob = next(p for p in res["peripherals"] if p["name"] == "GPIOB")
    assert gpiob["derived_from"] == "GPIOA"
    assert gpiob["base_address"] == "0x40020400"
    assert gpiob["register_count"] == 4


def test_query_register_and_lookup_address() -> None:
    dev = parse_svd_file(SVD_PATH)
    cr1 = query_register(dev, "USART1", register="CR1")
    assert cr1["register"]["absolute_address"] == "0x4001100C"
    field_names = {f["name"] for f in cr1["register"]["fields"]}
    assert {"RE", "TE", "RXNEIE", "PCE", "M", "UE"} <= field_names

    hit = lookup_address(dev, 0x40011004)
    assert hit["exact_match"] is True
    assert hit["matches"][0]["peripheral"] == "USART1"
    assert hit["matches"][0]["register"]["name"] == "DR"

    gpiob_odr = lookup_address(dev, 0x40020414)
    assert gpiob_odr["exact_match"] is True
    assert gpiob_odr["matches"][0]["peripheral"] == "GPIOB"
    assert gpiob_odr["matches"][0]["register"]["name"] == "ODR"


def test_decode_and_encode_register_value() -> None:
    dev = parse_svd_file(SVD_PATH)
    # 0x0000200C -> UE=1 (bit13), TE=1 (bit3), RE=1 (bit2), M=0 (8bit)
    decoded = decode_register_value(dev, "USART1", "CR1", 0x0000200C)
    by_name = {f["name"]: f for f in decoded["fields"]}
    assert by_name["UE"]["value"] == 1
    assert by_name["TE"]["value"] == 1
    assert by_name["RE"]["value"] == 1
    assert by_name["M"]["enum_name"] == "8bit"
    assert set(decoded["differs_from_reset"]) == {"RE", "TE", "UE"}

    encoded = encode_register_value(dev, "USART1", "CR1", {"UE": 1, "TE": 1, "RE": 1, "M": "9bit"})
    assert int(encoded["encoded_value"], 16) == 0x0000300C

    # Read-only field warning
    ro_enc = encode_register_value(dev, "GPIOA", "IDR", {"IDR0": 1})
    assert ro_enc["warnings"]

    # Out-of-range field error
    with pytest.raises(SecurityError) as exc:
        encode_register_value(dev, "GPIOA", "MODER", {"MODER0": 7})
    assert exc.value.code == E_ARGUMENT
