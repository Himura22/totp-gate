"""RFC 6238 TOTP implemented with the Python standard library only.

Codes are compatible with Google Authenticator, Authy, 1Password and every
other standard authenticator app: enroll the base32 secret, get 6-digit
codes every 30 seconds.
"""
from __future__ import annotations

import base64
import hmac
import secrets as _secrets
import struct
import time


def generate_secret(length: int = 20) -> str:
    """Generate a random base32 secret suitable for authenticator apps."""
    return base64.b32encode(_secrets.token_bytes(length)).decode("ascii")


def provisioning_uri(secret: str, account: str, issuer: str = "totp-gate") -> str:
    """otpauth:// URI for QR-code enrollment in authenticator apps."""
    from urllib.parse import quote

    label = f"{quote(issuer)}:{quote(account)}"
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"


def _decode_secret(secret: str) -> bytes:
    normalized = secret.strip().replace(" ", "").upper()
    padding = "=" * (-len(normalized) % 8)
    return base64.b32decode(normalized + padding, casefold=True)


def totp_at(
    secret: str,
    at: float,
    *,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "sha1",
) -> str:
    """The TOTP code for base32 `secret` at Unix time `at`."""
    step = int(at // period)
    message = struct.pack(">Q", step)
    digest = hmac.new(_decode_secret(secret), message, algorithm).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % (10**digits)).zfill(digits)


def verify(
    secret: str,
    code: str,
    *,
    at: float | None = None,
    window: int = 1,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "sha1",
) -> int | None:
    """Verify `code` against the steps within ±`window` of `at`.

    Returns the matched time step (for replay tracking) or None. Comparison
    is constant-time.
    """
    now = time.time() if at is None else at
    candidate = code.strip().replace(" ", "")
    base_step = int(now // period)
    for delta in range(-window, window + 1):
        step = base_step + delta
        expected = totp_at(
            secret, step * period, digits=digits, period=period, algorithm=algorithm
        )
        if hmac.compare_digest(expected, candidate):
            return step
    return None
