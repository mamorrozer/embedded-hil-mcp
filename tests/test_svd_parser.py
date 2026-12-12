"""CMSIS-SVD parser, inheritance, address lookup, and bitfield codec tests."""

from __future__ import annotations

import time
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
COMPLEX_SVD_PATH = Path(__file__).resolve().parent.parent / "fixtures" / "svd" / "stm32h7_complex.svd"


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


def test_complex_svd_inheritance_clusters_and_performance() -> None:
    t0 = time.perf_counter()
    dev = parse_svd_file(COMPLEX_SVD_PATH)
    cold_elapsed = time.perf_counter() - t0
    assert cold_elapsed < 1.0

    summary = list_peripherals(dev)
    assert summary["total_peripherals"] >= 20
    total_regs = sum(p["register_count"] for p in summary["peripherals"])
    assert total_regs >= 400

    # 1. 4-hop derivedFrom chain (GPIOA -> GPIOB -> GPIOC -> GPIOD -> GPIOE) + LCKR override
    gpioe = query_register(dev, "GPIOE")
    gpioe_names = {r["name"] for r in gpioe["registers"]}
    assert {"MODER", "IDR", "ODR", "BSRR", "AFRL", "AFRH", "LCKR"} <= gpioe_names

    # enumeratedValues derivedFrom="GPIO_MODE_ENUM" on MODER3
    gpioe_moder = query_register(dev, "GPIOE", register="MODER")
    moder3 = next(f for f in gpioe_moder["register"]["fields"] if f["name"] == "MODER3")
    assert moder3["enumerated_values"] == {"0": "Input", "1": "Output", "2": "Alternate", "3": "Analog"}

    # 2. Forward-reference derivedFrom (UART5 declared before UART4)
    uart5_tdr = query_register(dev, "UART5", register="TDR")
    assert uart5_tdr["register"]["absolute_address"] == "0x40005028"

    # 3. Cluster + dim + dimArrayIndex on DMA1 & derived DMA2
    # STREAM7 starts at 0x10 + 7 * 0x18 = 0xB8 -> DMA2 base 0x40020400 + 0xB8 = 0x400204B8
    dma2_stream7_cr = query_register(dev, "DMA2", register="STREAM7.CR")
    assert dma2_stream7_cr["register"]["absolute_address"] == "0x400204B8"
    decoded_dma = decode_register_value(dev, "DMA2", "STREAM7.CR", 0x04000041)
    by_field = {f["name"]: f for f in decoded_dma["fields"]}
    assert by_field["EN"]["value"] == 1
    assert by_field["DIR"]["enum_name"] == "M2P"
    assert by_field["CHSEL"]["value"] == 2

    # 4. Nested cluster on FDCAN1 & derived FDCAN2
    # BANK2 (0x100 + 2*0x20 = 0x140) + FILTER3 (3*0x08 = 0x18) + MASK (0x04) = 0x15C
    fdcan_mask = query_register(dev, "FDCAN2", register="BANK2.FILTER3.MASK")
    assert fdcan_mask["register"]["absolute_address"] == "0x4000A55C"

    # 5. Register-level derivedFrom (TIM1.CCR4 derivedFrom CCR1)
    tim1_ccr4 = query_register(dev, "TIM1", register="CCR4")
    assert tim1_ccr4["register"]["absolute_address"] == "0x40010040"
    assert tim1_ccr4["register"]["fields"][0]["name"] == "CCR"

    # 6. High-count dim array on NVIC (IPR59)
    nvic_ipr59 = query_register(dev, "NVIC", register="IPR59")
    assert nvic_ipr59["register"]["absolute_address"] == "0xE000E4EC"

    # 7. Fast bisect lookup_address performance check (200 lookups < 0.2s)
    t_lookup = time.perf_counter()
    for i in range(200):
        hit = lookup_address(dev, 0x400204B8 if i % 2 == 0 else 0x4000A55C)
        assert hit["exact_match"] is True
    assert (time.perf_counter() - t_lookup) < 0.2
