"""Builds Ubisoft Connect cache files for the tests."""
import ctypes
import os
from ctypes import wintypes

KEY_ID = "0123456789abcdef0123456789abcdef"


def varint(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)


def field(number, value):
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    return varint(number << 3 | 2) + varint(len(value)) + value


def configuration(*games):
    """games: (install_id, launch_id, name, space_id)"""
    records = b""
    for install_id, launch_id, name, space_id in games:
        lines = ["version: 2.0", "root:", f"  name: {name}"]
        if space_id:
            lines.append(f"  space_id: {space_id}")
        lines += ["  start_game:", "    online:", "      executables: []", "#" + "-" * 80, ""]
        content = "\n".join(lines).encode()
        records += field(1, field(1, install_id) + field(2, launch_id) + field(3, content))
    return records


def ownership(*product_ids):
    return b"".join(field(1, field(1, i) + field(2, i) + field(4, b"data")) for i in product_ids)


def legacy_ownership(*product_ids):
    return b"\x04\x01" + b"\x00" * 0x106 + ownership(*product_ids)


def dpapi_protect(data):
    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]

    crypt32 = ctypes.WinDLL("crypt32")
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    buffer = ctypes.create_string_buffer(data, len(data))
    source, target = Blob(len(data), ctypes.addressof(buffer)), Blob()
    assert crypt32.CryptProtectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target))
    try:
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        kernel32.LocalFree(target.pbData)


def encrypt(payload, key, version=1):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, payload, None)
    crypto_info = field(1, 1) + field(2, KEY_ID.encode()) + field(3, nonce) + field(4, sealed[-16:])
    header = field(1, version) + field(2, crypto_info)
    return field(1, field(1, header) + field(2, sealed[:-16]))
