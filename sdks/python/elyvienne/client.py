from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path
from typing import Optional

ERROR_CODES = {
    0: ("OK", "Success"),
    -1: ("NULL_POINTER", "Null pointer passed to FFI"),
    -2: ("INVALID_UTF8", "Invalid UTF-8 string"),
    -3: ("INVALID_CONFIG", "Invalid Elyvienne client configuration"),
    -4: ("FILE_NOT_FOUND", "Encrypted file not found"),
    -5: ("CLIENT_ID_MISMATCH", "Encrypted file belongs to a different client_id"),
    -6: ("RESOURCE_ID_MISMATCH", "Encrypted resource metadata does not match expected path"),
    -7: ("AUTHORIZATION_DENIED", "Core denied decryption authorization"),
    -8: ("CORE_UNAVAILABLE", "Core authority unavailable (fail-closed)"),
    -9: ("DECRYPTION_FAILED", "AEAD authentication or header decoding failed"),
    -10: ("INTERNAL", "Internal FFI error"),
}


class ElyvienneError(RuntimeError):
    def __init__(self, code_int: int) -> None:
        name, desc = ERROR_CODES.get(code_int, ("UNKNOWN", f"FFI error {code_int}"))
        self.code = name
        self.code_int = code_int
        super().__init__(f"{name}: {desc}")


class _ElyvienneBuffer(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
        ("cap", ctypes.c_size_t),
    ]


def _find_ffi_library() -> Path:
    env_path = os.environ.get("ELYVIENNE_FFI_LIB")
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p
        raise FileNotFoundError(f"ELYVIENNE_FFI_LIB not found: {p}")

    if sys.platform == "darwin":
        lib_name = "libelyvienne_ffi.dylib"
    elif sys.platform == "win32":
        lib_name = "elyvienne_ffi.dll"
    else:
        lib_name = "libelyvienne_ffi.so"

    here = Path(__file__).resolve()
    candidates = [
        here.parent / lib_name,
        here.parents[3] / "target" / "release" / lib_name,
        here.parents[3] / "target" / "debug" / lib_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        f"Could not locate {lib_name}. Build with `cargo build -p elyvienne-ffi` or set ELYVIENNE_FFI_LIB."
    )


def _load_lib() -> ctypes.CDLL:
    lib_path = _find_ffi_library()
    lib = ctypes.CDLL(str(lib_path))

    lib.elyvienne_version.restype = ctypes.c_char_p
    lib.elyvienne_version.argtypes = []

    lib.elyvienne_client_new.restype = ctypes.c_int32
    lib.elyvienne_client_new.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]

    lib.elyvienne_decrypt_file.restype = ctypes.c_int32
    lib.elyvienne_decrypt_file.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(_ElyvienneBuffer),
    ]

    lib.elyvienne_decrypt_bytes.restype = ctypes.c_int32
    lib.elyvienne_decrypt_bytes.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.POINTER(_ElyvienneBuffer),
    ]

    lib.elyvienne_cache_clear.restype = None
    lib.elyvienne_cache_clear.argtypes = [ctypes.c_void_p]

    lib.elyvienne_buffer_free.restype = None
    lib.elyvienne_buffer_free.argtypes = [_ElyvienneBuffer]

    lib.elyvienne_client_free.restype = None
    lib.elyvienne_client_free.argtypes = [ctypes.c_void_p]

    return lib


class ElyvienneClient:
    """Thread-safe Elyvienne Python client backed by Rust `elyvienne-ffi`."""

    def __init__(
        self,
        *,
        core_url: str,
        client_id: str,
        agent_signing_key_hex: str,
        core_public_key_hex: str,
        timeout_ms: int = 5000,
        cache_capacity: int = 1024,
        cache_ttl_secs: int = 15,
        ca_cert_path: Optional[str] = None,
        client_identity_pem_path: Optional[str] = None,
        enable_sse_revocation: bool = True,
    ) -> None:
        self._lib = _load_lib()
        self._handle = ctypes.c_void_p(None)

        cfg = {
            "core_url": core_url,
            "client_id": client_id,
            "agent_signing_key_hex": agent_signing_key_hex,
            "core_public_key_hex": core_public_key_hex,
            "timeout_ms": timeout_ms,
            "cache_capacity": cache_capacity,
            "cache_ttl_secs": cache_ttl_secs,
            "ca_cert_path": ca_cert_path,
            "client_identity_pem_path": client_identity_pem_path,
            "enable_sse_revocation": enable_sse_revocation,
        }
        cfg_bytes = json.dumps(cfg).encode("utf-8")
        rc = self._lib.elyvienne_client_new(cfg_bytes, ctypes.byref(self._handle))
        if rc != 0:
            raise ElyvienneError(rc)

    @property
    def version(self) -> str:
        return self._lib.elyvienne_version().decode("utf-8")

    def decrypt_file(
        self, enc_path: str | Path, expected_resource_id: Optional[str] = None
    ) -> bytes:
        if not self._handle:
            raise RuntimeError("ElyvienneClient is closed")
        buf = _ElyvienneBuffer()
        exp_c = expected_resource_id.encode("utf-8") if expected_resource_id else None
        rc = self._lib.elyvienne_decrypt_file(
            self._handle,
            str(enc_path).encode("utf-8"),
            exp_c,
            ctypes.byref(buf),
        )
        if rc != 0:
            raise ElyvienneError(rc)
        try:
            return bytes(ctypes.string_at(buf.data, buf.len)) if buf.len > 0 else b""
        finally:
            self._lib.elyvienne_buffer_free(buf)

    def decrypt_bytes(
        self, enc_data: bytes, expected_resource_id: Optional[str] = None
    ) -> bytes:
        if not self._handle:
            raise RuntimeError("ElyvienneClient is closed")
        buf = _ElyvienneBuffer()
        arr = (ctypes.c_uint8 * len(enc_data)).from_buffer_copy(enc_data)
        exp_c = expected_resource_id.encode("utf-8") if expected_resource_id else None
        rc = self._lib.elyvienne_decrypt_bytes(
            self._handle,
            arr,
            len(enc_data),
            exp_c,
            ctypes.byref(buf),
        )
        if rc != 0:
            raise ElyvienneError(rc)
        try:
            return bytes(ctypes.string_at(buf.data, buf.len)) if buf.len > 0 else b""
        finally:
            self._lib.elyvienne_buffer_free(buf)

    def clear_cache(self) -> None:
        if self._handle:
            self._lib.elyvienne_cache_clear(self._handle)

    def close(self) -> None:
        if self._handle:
            self._lib.elyvienne_client_free(self._handle)
            self._handle = ctypes.c_void_p(None)

    def __enter__(self) -> "ElyvienneClient":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()
