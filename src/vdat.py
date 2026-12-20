"""Decryptor for Ubisoft Connect `.vdat` cache files (client version 13423+).

A `.vdat` file is a protobuf envelope:

    message VdatFile {
        Envelope envelope = 1;
    }
    message Envelope {
        Header header = 1;
        bytes ciphertext = 2;
    }

The header references a 32-byte AES-256-GCM key stored DPAPI-protected in
`%LOCALAPPDATA%\\Ubisoft Game Launcher\\store\\<key_id>.bin`.
The decrypted payload has the same format as the legacy plaintext cache files.
"""
import ctypes
import os
import sys
from ctypes import wintypes

from consts import APPDATA_PATH

_HEADER_VERSION = 1
_ALGORITHM_AES_256_GCM = 1


class VdatError(Exception):
    pass


def _read_varint(data, pos, end):
    value = 0
    shift = 0
    while pos < end and shift < 64:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise VdatError("Invalid protobuf varint in VDAT file")


def _iter_fields(data, start=0, end=None):
    if end is None:
        end = len(data)
    pos = start
    while pos < end:
        tag, pos = _read_varint(data, pos, end)
        number = tag >> 3
        wire = tag & 7
        if not number:
            raise VdatError("Invalid protobuf field number in VDAT file")
        if wire == 0:
            value, pos = _read_varint(data, pos, end)
            yield number, wire, value
        elif wire == 1:
            if pos + 8 > end:
                raise VdatError("Truncated protobuf field in VDAT file")
            yield number, wire, data[pos:pos + 8]
            pos += 8
        elif wire == 2:
            size, pos = _read_varint(data, pos, end)
            if size > end - pos:
                raise VdatError("Invalid protobuf field length in VDAT file")
            yield number, wire, data[pos:pos + size]
            pos += size
        elif wire == 5:
            if pos + 4 > end:
                raise VdatError("Truncated protobuf field in VDAT file")
            yield number, wire, data[pos:pos + 4]
            pos += 4
        else:
            raise VdatError(f"Unsupported protobuf wire type {wire} in VDAT file")


def _parse_envelope(data):
    envelope = None
    for number, wire, value in _iter_fields(data):
        if number == 1 and wire == 2:
            envelope = value
    if envelope is None:
        raise VdatError("VDAT envelope is missing")

    header = None
    ciphertext = None
    for number, wire, value in _iter_fields(envelope):
        if number == 1 and wire == 2:
            header = value
        elif number == 2 and wire == 2:
            ciphertext = value
    if header is None or ciphertext is None:
        raise VdatError("VDAT header or ciphertext is missing")

    version = 0
    crypto_info = None
    for number, wire, value in _iter_fields(header):
        if number == 1 and wire == 0:
            version = value
        elif number == 2 and wire == 2:
            crypto_info = value
    if version != _HEADER_VERSION or crypto_info is None:
        raise VdatError("Unsupported VDAT header version")

    algorithm = 0
    key_id = None
    nonce = None
    tag = None
    for number, wire, value in _iter_fields(crypto_info):
        if number == 1 and wire == 0:
            algorithm = value
        elif number == 2 and wire == 2:
            key_id = value.decode("ascii")
        elif number == 3 and wire == 2:
            nonce = value
        elif number == 4 and wire == 2:
            tag = value
    if algorithm != _ALGORITHM_AES_256_GCM or key_id is None or nonce is None or tag is None:
        raise VdatError("Unsupported VDAT cryptographic parameters")
    if len(key_id) != 32 or not key_id.isalnum() or len(nonce) != 12 or len(tag) != 16:
        raise VdatError("Invalid VDAT key identifier, nonce or tag")

    return key_id, nonce, tag, ciphertext


def is_vdat(data):
    if not data:
        return False
    try:
        _parse_envelope(bytes(data))
    except (VdatError, UnicodeDecodeError, IndexError, ValueError):
        return False
    return True


if sys.platform == "win32":
    class _DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]

    class _AuthCipherModeInfo(ctypes.Structure):
        _fields_ = [
            ("Size", ctypes.c_int),
            ("Version", ctypes.c_int),
            ("Nonce", ctypes.c_void_p),
            ("NonceLength", ctypes.c_int),
            ("AuthData", ctypes.c_void_p),
            ("AuthDataLength", ctypes.c_int),
            ("Tag", ctypes.c_void_p),
            ("TagLength", ctypes.c_int),
            ("MacContext", ctypes.c_void_p),
            ("MacContextLength", ctypes.c_int),
            ("AadLength", ctypes.c_int),
            ("DataLength", ctypes.c_longlong),
            ("Flags", ctypes.c_int),
        ]

    def _load_crypto_libraries():
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        bcrypt = ctypes.WinDLL("bcrypt", use_last_error=True)

        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
            ctypes.POINTER(ctypes.c_void_p), wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.ULONG,
        ]
        bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
        bcrypt.BCryptSetProperty.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
        ]
        bcrypt.BCryptSetProperty.restype = ctypes.c_long
        bcrypt.BCryptGetProperty.argtypes = [
            ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
        ]
        bcrypt.BCryptGetProperty.restype = ctypes.c_long
        bcrypt.BCryptGenerateSymmetricKey.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, wintypes.ULONG,
            ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG,
        ]
        bcrypt.BCryptGenerateSymmetricKey.restype = ctypes.c_long
        bcrypt.BCryptDecrypt.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p,
            ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG), wintypes.ULONG,
        ]
        bcrypt.BCryptDecrypt.restype = ctypes.c_long
        bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        bcrypt.BCryptDestroyKey.restype = ctypes.c_long
        bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
        bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_long

        return crypt32, kernel32, bcrypt


def _dpapi_unprotect(data):
    if sys.platform != "win32":
        raise VdatError("VDAT decryption is supported on Windows only")
    crypt32, kernel32, _ = _load_crypto_libraries()
    blob_in_buffer = ctypes.create_string_buffer(data, len(data))
    blob_in = _DataBlob(len(data), ctypes.addressof(blob_in_buffer))
    blob_out = _DataBlob()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)
    ):
        raise VdatError(f"CryptUnprotectData failed with error {ctypes.get_last_error()}")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _aes_gcm_decrypt(key, nonce, tag, ciphertext):
    if sys.platform != "win32":
        raise VdatError("VDAT decryption is supported on Windows only")
    _, _, bcrypt = _load_crypto_libraries()
    algorithm = ctypes.c_void_p()
    key_handle = ctypes.c_void_p()

    status = bcrypt.BCryptOpenAlgorithmProvider(
        ctypes.byref(algorithm), "AES", None, 0
    )
    if status < 0:
        raise VdatError(f"BCryptOpenAlgorithmProvider failed: 0x{status & 0xFFFFFFFF:08X}")
    try:
        mode = "ChainingModeGCM\0".encode("utf-16-le")
        mode_buffer = ctypes.create_string_buffer(mode, len(mode))
        status = bcrypt.BCryptSetProperty(
            algorithm, "ChainingMode", ctypes.addressof(mode_buffer), len(mode), 0
        )
        if status < 0:
            raise VdatError(f"BCryptSetProperty failed: 0x{status & 0xFFFFFFFF:08X}")

        object_length = wintypes.ULONG()
        result_length = wintypes.ULONG()
        status = bcrypt.BCryptGetProperty(
            algorithm, "ObjectLength", ctypes.byref(object_length),
            ctypes.sizeof(object_length), ctypes.byref(result_length), 0,
        )
        if status < 0:
            raise VdatError(f"BCryptGetProperty failed: 0x{status & 0xFFFFFFFF:08X}")

        key_object = ctypes.create_string_buffer(object_length.value)
        key_buffer = ctypes.create_string_buffer(key, len(key))
        status = bcrypt.BCryptGenerateSymmetricKey(
            algorithm, ctypes.byref(key_handle), ctypes.addressof(key_object),
            object_length.value, ctypes.addressof(key_buffer), len(key), 0,
        )
        if status < 0:
            raise VdatError(f"BCryptGenerateSymmetricKey failed: 0x{status & 0xFFFFFFFF:08X}")

        nonce_buffer = ctypes.create_string_buffer(nonce, len(nonce))
        tag_buffer = ctypes.create_string_buffer(tag, len(tag))
        input_buffer = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        output_buffer = ctypes.create_string_buffer(len(ciphertext))

        info = _AuthCipherModeInfo()
        info.Size = ctypes.sizeof(_AuthCipherModeInfo)
        info.Version = 1
        info.Nonce = ctypes.addressof(nonce_buffer)
        info.NonceLength = len(nonce)
        info.Tag = ctypes.addressof(tag_buffer)
        info.TagLength = len(tag)

        written = wintypes.ULONG()
        status = bcrypt.BCryptDecrypt(
            key_handle, ctypes.addressof(input_buffer), len(ciphertext),
            ctypes.byref(info), None, 0, ctypes.addressof(output_buffer),
            len(ciphertext), ctypes.byref(written), 0,
        )
        if status < 0:
            raise VdatError(f"BCryptDecrypt failed: 0x{status & 0xFFFFFFFF:08X}")
        return output_buffer.raw[:written.value]
    finally:
        if key_handle.value:
            bcrypt.BCryptDestroyKey(key_handle)
        if algorithm.value:
            bcrypt.BCryptCloseAlgorithmProvider(algorithm, 0)


def decrypt_vdat(data):
    """Decrypt `.vdat` bytes, returning the plaintext cache payload."""
    key_id, nonce, tag, ciphertext = _parse_envelope(bytes(data))
    key_path = os.path.join(str(APPDATA_PATH), "store", f"{key_id}.bin")
    try:
        with open(key_path, "rb") as key_file:
            protected_key = key_file.read()
    except OSError as e:
        raise VdatError(f"VDAT key file is not readable: {key_path} ({e})") from e

    key = _dpapi_unprotect(protected_key)
    if len(key) != 32:
        raise VdatError("VDAT key has unexpected length")
    return _aes_gcm_decrypt(key, nonce, tag, ciphertext)
