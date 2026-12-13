"""CMSIS-SVD parser, workspace pack indexer, and register query exports."""

from .pack_index import index_svd_workspace
from .parser import (
    SvdDevice,
    SvdField,
    SvdPeripheral,
    SvdRegister,
    decode_register_value,
    encode_register_value,
    list_peripherals,
    lookup_address,
    parse_svd_file,
    query_register,
)

__all__ = [
    "SvdDevice",
    "SvdField",
    "SvdPeripheral",
    "SvdRegister",
    "decode_register_value",
    "encode_register_value",
    "index_svd_workspace",
    "list_peripherals",
    "lookup_address",
    "parse_svd_file",
    "query_register",
]
