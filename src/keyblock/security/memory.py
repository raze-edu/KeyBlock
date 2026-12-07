"""Strict memory zeroization and process hardening utilities.

This module MUST remain completely independent of PySide6/Qt so that the CLI
PyInstaller build excludes Qt cleanly.
"""

from __future__ import annotations

import contextlib
import ctypes
import hmac
import sys
from collections.abc import Callable
from typing import Self

_ZeroFn = Callable[[int, int], None]


def _resolve_windows_zero_fn() -> _ZeroFn | None:
    """Resolve the best available Windows memory-zeroing function.

    Lookup chain:
    1. kernel32.RtlSecureZeroMemory
    2. ntdll.RtlSecureZeroMemory
    3. kernel32.RtlZeroMemory
    4. ntdll.RtlZeroMemory
    5. None (caller falls back to ctypes.memset)
    """
    if sys.platform != "win32":
        return None

    candidates = (
        (ctypes.windll.kernel32, "RtlSecureZeroMemory"),
        (ctypes.windll.ntdll, "RtlSecureZeroMemory"),
        (ctypes.windll.kernel32, "RtlZeroMemory"),
        (ctypes.windll.ntdll, "RtlZeroMemory"),
    )
    for dll, symbol in candidates:
        fn = getattr(dll, symbol, None)
        if fn is not None:
            fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            fn.restype = None
            return fn
    return None


def _resolve_memset_fn() -> Callable[[int, int, int], None]:
    """Configure and return ctypes.memset with explicit 64-bit safe argtypes."""
    fn = ctypes.memset
    fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t]
    fn.restype = None
    return fn


_WIN_ZERO_FN: _ZeroFn | None = _resolve_windows_zero_fn()
_MEMSET_FN: Callable[[int, int, int], None] = _resolve_memset_fn()


def secure_zero_memory(address: int, length: int) -> None:
    """Overwrite ``length`` bytes starting at ``address`` with zeros."""
    if length <= 0 or address == 0:
        return
    if _WIN_ZERO_FN is not None:
        _WIN_ZERO_FN(address, length)
    else:
        _MEMSET_FN(address, 0, length)


def secure_zero_bytearray(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in place with zeros, then clear it."""
    length = len(buf)
    if length == 0:
        return
    c_buf = (ctypes.c_char * length).from_buffer(buf)
    try:
        address = ctypes.addressof(c_buf)
        secure_zero_memory(address, length)
    finally:
        # Release the ctypes buffer export before resizing/clearing the bytearray.
        del c_buf
    buf.clear()


class SecureBytes:
    """Mutable byte container that zeroizes its backing buffer on wipe/exit."""

    __slots__ = ("_buf", "_wiped", "__weakref__")

    def __init__(
        self,
        data: bytes | bytearray | memoryview | SecureBytes = b"",
        *,
        take_ownership: bool = False,
    ) -> None:
        if isinstance(data, SecureBytes):
            if data.is_wiped:
                raise ValueError("Cannot copy from wiped SecureBytes")
            self._buf = bytearray(data._buf)
        elif isinstance(data, bytearray):
            self._buf = data if take_ownership else bytearray(data)
        elif isinstance(data, (bytes, memoryview)):
            self._buf = bytearray(data)
        else:
            raise TypeError(
                f"Expected bytes, bytearray, memoryview, or SecureBytes, got {type(data).__name__}"
            )
        self._wiped = False

    @classmethod
    def from_str(cls, text: str) -> SecureBytes:
        """Encode a string as UTF-8 directly into a SecureBytes buffer."""
        if not isinstance(text, str):
            raise TypeError(f"Expected str, got {type(text).__name__}")
        buf = bytearray(text, "utf-8")
        return cls(buf, take_ownership=True)

    @property
    def is_wiped(self) -> bool:
        """Return True if this buffer has been zeroized."""
        return self._wiped

    def wipe(self) -> None:
        """Overwrite the internal buffer with zeros and clear it."""
        if self._wiped:
            return
        try:
            secure_zero_bytearray(self._buf)
        finally:
            self._wiped = True

    def as_memoryview(self) -> memoryview:
        """Return a zero-copy memoryview into the backing buffer.

        Callers should use this via ``with sb.as_memoryview() as mv:`` or call
        ``mv.release()`` before calling ``wipe()``.
        """
        if self._wiped:
            raise ValueError("SecureBytes has been wiped")
        return memoryview(self._buf)

    def to_ephemeral_str(self) -> str:
        """Decode buffer as UTF-8 for immediate short-lived display/output."""
        if self._wiped:
            raise ValueError("SecureBytes has been wiped")
        return self._buf.decode("utf-8")

    def clone(self) -> SecureBytes:
        """Return an independent copy of this SecureBytes."""
        if self._wiped:
            raise ValueError("SecureBytes has been wiped")
        return SecureBytes(self._buf)

    def __len__(self) -> int:
        return 0 if self._wiped else len(self._buf)

    def __bool__(self) -> bool:
        return not self._wiped and len(self._buf) > 0

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SecureBytes):
            return NotImplemented
        if self._wiped or other._wiped:
            return False
        return hmac.compare_digest(self._buf, other._buf)

    def __repr__(self) -> str:
        return f"<SecureBytes [REDACTED len={len(self._buf)}]>"

    def __str__(self) -> str:
        return f"<SecureBytes [REDACTED len={len(self._buf)}]>"

    def __enter__(self) -> Self:
        if self._wiped:
            raise ValueError("SecureBytes has already been wiped")
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.wipe()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.wipe()


def harden_process() -> None:
    """Apply OS-level process hardening (Windows crash dialog suppression)."""
    if sys.platform != "win32":
        return
    # SEM_FAILCRITICALERRORS (0x0001) | SEM_NOGPFAULTERRORBOX (0x0002)
    sem_flags = 0x0001 | 0x0002
    kernel32 = ctypes.windll.kernel32
    set_error_mode = kernel32.SetErrorMode
    set_error_mode.argtypes = [ctypes.c_uint]
    set_error_mode.restype = ctypes.c_uint
    set_error_mode(sem_flags)
