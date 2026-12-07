"""FIDO2 YubiKey provider abstraction, Windows WebAuthn/HID implementation, and test mock."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import sys
from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any

from fido2.client import ClientError, DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.client.windows import WindowsClient
from fido2.ctap import CtapError
from fido2.ctap2.extensions import HmacSecretExtension
from fido2.hid import CtapHidDevice
from fido2.utils import websafe_decode

from keyblock.config import ORIGIN, RP_ID, RP_NAME
from keyblock.security.memory import SecureBytes

PRF_SALT_SIZE_BYTES = 32

_WINERROR_CANCELLED = {
    1223,  # ERROR_CANCELLED
    1460,  # ERROR_TIMEOUT
    0x80090036,  # NTE_USER_CANCELLED
    -2146893770,  # signed NTE_USER_CANCELLED
    0x800704C7,  # HRESULT_FROM_WIN32(ERROR_CANCELLED)
    -2147023673,
}
_WINERROR_NOT_FOUND = {
    1168,  # ERROR_NOT_FOUND
    0x80070490,  # HRESULT_FROM_WIN32(ERROR_NOT_FOUND)
    -2147023728,
    0x80090011,  # NTE_NOT_FOUND
    -2146893807,
}
_WINERROR_UNSUPPORTED = {
    50,  # ERROR_NOT_SUPPORTED
    0x80070032,  # HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)
    -2147024846,
    0x80090029,  # NTE_NOT_SUPPORTED
    -2146893783,
}


class YubiKeyError(Exception):
    """Base exception for FIDO2 / YubiKey hardware operations."""


class YubiKeyCancelledError(YubiKeyError):
    """Raised when the user cancels or times out the YubiKey prompt."""


class YubiKeyNotFoundError(YubiKeyError):
    """Raised when no compatible FIDO2 YubiKey is connected or matching credential found."""


class YubiKeyUnsupportedError(YubiKeyError):
    """Raised when the authenticator does not support the PRF / hmac-secret extension."""


def _is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _extract_winerror(exc: BaseException) -> int | None:
    if isinstance(exc, OSError) and getattr(exc, "winerror", None) is not None:
        return int(exc.winerror)
    cause = getattr(exc, "cause", None)
    if isinstance(cause, BaseException):
        code = _extract_winerror(cause)
        if code is not None:
            return code
    for arg in getattr(exc, "args", ()):
        if isinstance(arg, BaseException):
            code = _extract_winerror(arg)
            if code is not None:
                return code
    return None


def _translate_fido2_error(exc: Exception) -> YubiKeyError:
    winerr = _extract_winerror(exc)
    if winerr in _WINERROR_CANCELLED:
        return YubiKeyCancelledError("YubiKey operation was cancelled or timed out.")
    if winerr in _WINERROR_NOT_FOUND:
        return YubiKeyNotFoundError(
            "No matching FIDO2 YubiKey credential was found. Ensure your YubiKey is connected."
        )
    if winerr in _WINERROR_UNSUPPORTED:
        return YubiKeyUnsupportedError(
            "Authenticator does not support the FIDO2 'prf' / 'hmac-secret' extension. "
            "Please use a YubiKey 5 Series or YubiKey Security Key."
        )

    if isinstance(exc, ClientError):
        if exc.code == ClientError.ERR.TIMEOUT:
            return YubiKeyCancelledError("YubiKey operation timed out or was cancelled.")
        if exc.code == ClientError.ERR.DEVICE_INELIGIBLE:
            return YubiKeyNotFoundError("Connected YubiKey is not eligible for this vault.")
        if exc.code == ClientError.ERR.CONFIGURATION_UNSUPPORTED:
            return YubiKeyUnsupportedError(
                "Authenticator does not support the required FIDO2 PRF configuration."
            )

    msg = str(exc).lower()
    if "cancel" in msg or "timeout" in msg or "timed out" in msg:
        return YubiKeyCancelledError("YubiKey operation was cancelled or timed out.")
    if "not found" in msg or "no device" in msg or "no such" in msg:
        return YubiKeyNotFoundError(
            "No FIDO2 YubiKey detected. Please insert your security key and try again."
        )
    if "unsupported" in msg or "not supported" in msg:
        return YubiKeyUnsupportedError(
            "Authenticator does not support the FIDO2 'prf' / 'hmac-secret' extension."
        )
    return YubiKeyError(f"YubiKey communication failed: {exc}")


def _extract_prf_output(client_extension_results: Any) -> tuple[bool | None, bytes | None]:
    """Extract (enabled, first_bytes) from AuthenticationExtensionsClientOutputs.

    Inspects attribute ``.prf`` first because dict access in python-fido2 v2.x
    serializes raw byte fields into base64url strings.
    """
    if client_extension_results is None:
        return None, None

    prf_obj = getattr(client_extension_results, "prf", None)
    if prf_obj is not None:
        enabled = getattr(prf_obj, "enabled", None)
        results = getattr(prf_obj, "results", None)
        first = getattr(results, "first", None) if results is not None else None
        if isinstance(first, str):
            first = websafe_decode(first)
        elif isinstance(first, (bytearray, memoryview)):
            first = bytes(first)
        return enabled, first

    if isinstance(client_extension_results, Mapping):
        prf_dict = client_extension_results.get("prf")
        if isinstance(prf_dict, Mapping):
            enabled = prf_dict.get("enabled")
            results = prf_dict.get("results")
            first = results.get("first") if isinstance(results, Mapping) else None
            if isinstance(first, str):
                first = websafe_decode(first)
            elif isinstance(first, (bytearray, memoryview)):
                first = bytes(first)
            return enabled, first

    return None, None


class Fido2Provider(ABC):
    """Abstract interface for FIDO2 PRF credential registration and secret derivation."""

    @abstractmethod
    def register_credential(
        self,
        prf_salt: bytes,
        window_handle: int | None = None,
    ) -> tuple[bytes, SecureBytes]:
        """Register a new credential and return (credential_id, prf_secret)."""

    @abstractmethod
    def derive_secret(
        self,
        credential_id: bytes,
        prf_salt: bytes,
        window_handle: int | None = None,
    ) -> SecureBytes:
        """Derive a 32-byte PRF secret for an existing credential_id and prf_salt."""


class WindowsFido2Provider(Fido2Provider):
    """FIDO2 provider using Windows WebAuthn API with raw HID fallback when elevated."""

    def __init__(
        self,
        rp_id: str = RP_ID,
        rp_name: str = RP_NAME,
        origin: str = ORIGIN,
        user_interaction: UserInteraction | None = None,
    ) -> None:
        self.rp_id = rp_id
        self.rp_name = rp_name
        self.origin = origin
        self.user_interaction = user_interaction

    def _create_client(self, window_handle: int | None = None) -> WindowsClient | Fido2Client:
        collector = DefaultClientDataCollector(self.origin)
        if WindowsClient.is_available() and not _is_windows_admin():
            return WindowsClient(
                collector,
                handle=window_handle,
                allow_hmac_secret=True,
            )

        devices = list(CtapHidDevice.list_devices())
        if not devices:
            raise YubiKeyNotFoundError(
                "No FIDO2 YubiKey detected. Please insert your security key and try again."
            )
        return Fido2Client(
            devices[0],
            client_data_collector=collector,
            user_interaction=self.user_interaction or UserInteraction(),
            extensions=[HmacSecretExtension(allow_hmac_secret=True)],
        )

    def register_credential(
        self,
        prf_salt: bytes,
        window_handle: int | None = None,
    ) -> tuple[bytes, SecureBytes]:
        if len(prf_salt) != PRF_SALT_SIZE_BYTES:
            raise ValueError(f"prf_salt must be {PRF_SALT_SIZE_BYTES} bytes")

        client = self._create_client(window_handle=window_handle)
        options: dict[str, Any] = {
            "rp": {"id": self.rp_id, "name": self.rp_name},
            "user": {
                "id": os.urandom(32),
                "name": "keyblock-user",
                "displayName": "KeyBlock Vault Owner",
            },
            "challenge": os.urandom(32),
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -257},
            ],
            "authenticatorSelection": {
                "authenticatorAttachment": "cross-platform",
                "residentKey": "discouraged",
                "userVerification": "preferred",
            },
            "hints": ["security-key"],
            "extensions": {
                "prf": {"eval": {"first": prf_salt}},
            },
        }

        try:
            reg_result = client.make_credential(options)
        except (ClientError, CtapError, OSError) as exc:
            raise _translate_fido2_error(exc) from exc

        cred_data = reg_result.response.attestation_object.auth_data.credential_data
        if cred_data is not None:
            credential_id = bytes(cred_data.credential_id)
        else:
            credential_id = bytes(reg_result.raw_id)

        enabled, first = _extract_prf_output(reg_result.client_extension_results)
        if enabled is False or (enabled is None and first is None):
            raise YubiKeyUnsupportedError(
                "Authenticator does not support the FIDO2 'prf' / 'hmac-secret' extension. "
                "Please use a YubiKey 5 Series or YubiKey Security Key."
            )

        if first is not None:
            return credential_id, SecureBytes(first)

        # Windows WebAuthn often returns enabled=True on make_credential without eval results.
        prf_secret = self.derive_secret(credential_id, prf_salt, window_handle=window_handle)
        return credential_id, prf_secret

    def derive_secret(
        self,
        credential_id: bytes,
        prf_salt: bytes,
        window_handle: int | None = None,
    ) -> SecureBytes:
        if not credential_id:
            raise ValueError("credential_id must not be empty")
        if len(prf_salt) != PRF_SALT_SIZE_BYTES:
            raise ValueError(f"prf_salt must be {PRF_SALT_SIZE_BYTES} bytes")

        client = self._create_client(window_handle=window_handle)
        options: dict[str, Any] = {
            "rpId": self.rp_id,
            "challenge": os.urandom(32),
            "allowCredentials": [
                {
                    "type": "public-key",
                    "id": credential_id,
                    "transports": ["usb", "nfc"],
                }
            ],
            "userVerification": "preferred",
            "hints": ["security-key"],
            "extensions": {
                "prf": {"eval": {"first": prf_salt}},
            },
        }

        try:
            selection = client.get_assertion(options)
            assertion = selection.get_response(0)
        except (ClientError, CtapError, OSError, IndexError) as exc:
            raise _translate_fido2_error(exc) from exc

        _enabled, first = _extract_prf_output(assertion.client_extension_results)
        if first is None or len(first) == 0:
            raise YubiKeyUnsupportedError(
                "YubiKey did not return a PRF secret. Ensure your authenticator supports "
                "the 'prf' / 'hmac-secret' extension."
            )
        return SecureBytes(first)


class MockFido2Provider(Fido2Provider):
    """Deterministic in-memory FIDO2 PRF provider for automated testing."""

    def __init__(
        self,
        master_secret: bytes = b"keyblock-mock-yubikey-master-secret",
        *,
        credential_id: bytes | None = None,
        simulate_cancel: bool = False,
        simulate_not_found: bool = False,
        simulate_unsupported: bool = False,
    ) -> None:
        self._master_secret = bytes(master_secret)
        self._credential_id = (
            bytes(credential_id)
            if credential_id is not None
            else hashlib.sha256(b"keyblock-mock-cred:" + self._master_secret).digest()[:16]
        )
        self.simulate_cancel = simulate_cancel
        self.simulate_not_found = simulate_not_found
        self.simulate_unsupported = simulate_unsupported
        self.register_calls = 0
        self.derive_calls = 0

    def _check_simulated_errors(self) -> None:
        if self.simulate_not_found:
            raise YubiKeyNotFoundError("Simulated missing YubiKey")
        if self.simulate_cancel:
            raise YubiKeyCancelledError("Simulated user cancellation")
        if self.simulate_unsupported:
            raise YubiKeyUnsupportedError("Simulated authenticator without PRF support")

    def register_credential(
        self,
        prf_salt: bytes,
        window_handle: int | None = None,
    ) -> tuple[bytes, SecureBytes]:
        self._check_simulated_errors()
        if len(prf_salt) != PRF_SALT_SIZE_BYTES:
            raise ValueError(f"prf_salt must be {PRF_SALT_SIZE_BYTES} bytes")
        self.register_calls += 1
        secret = hmac.new(
            self._master_secret, self._credential_id + prf_salt, hashlib.sha256
        ).digest()
        return self._credential_id, SecureBytes(secret)

    def derive_secret(
        self,
        credential_id: bytes,
        prf_salt: bytes,
        window_handle: int | None = None,
    ) -> SecureBytes:
        self._check_simulated_errors()
        if not credential_id:
            raise ValueError("credential_id must not be empty")
        if len(prf_salt) != PRF_SALT_SIZE_BYTES:
            raise ValueError(f"prf_salt must be {PRF_SALT_SIZE_BYTES} bytes")
        self.derive_calls += 1
        secret = hmac.new(
            self._master_secret, credential_id + prf_salt, hashlib.sha256
        ).digest()
        return SecureBytes(secret)
